use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::RwLock;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::blocker::DomainBlocker;
use crate::control::{constant_time_eq, encode_base64, escape_json_str, json_get_string};
use crate::error::CoreError;
use crate::kill_switch::KillSwitch;
use crate::sanitizer::sanitize_url_string;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const DEFAULT_SANDBOX_IMAGE: &str = "butterbuster-sandbox:latest";

/// Requested sandbox launch mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxMode {
    #[default]
    Auto,
    Docker,
    Mock,
}

impl SandboxMode {
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "docker" => Ok(Self::Docker),
            "mock" | "loopback" => Ok(Self::Mock),
            _ => Err(CoreError::InvalidProxyRequest("unknown sandbox mode")),
        }
    }
}

/// Active backend executing a disposable sandbox session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxBackend {
    Docker,
    Mock,
}

impl SandboxBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Mock => "mock",
        }
    }
}

/// Public metadata describing a running disposable sandbox session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxSessionInfo {
    pub session_id: String,
    pub url: String,
    pub ws_url: String,
    pub backend: SandboxBackend,
}

enum ActiveBackend {
    Docker { container_id: String },
    Mock { task: JoinHandle<()> },
}

struct ActiveSandbox {
    info: SandboxSessionInfo,
    backend: ActiveBackend,
}

/// Orchestrates hardened Alpine Docker containers and local loopback mock RBI WebSockets.
pub struct SandboxManager {
    image: String,
    sessions: RwLock<HashMap<String, ActiveSandbox>>,
}

impl Default for SandboxManager {
    fn default() -> Self {
        Self::new(DEFAULT_SANDBOX_IMAGE)
    }
}

impl SandboxManager {
    pub fn new(image: impl Into<String>) -> Self {
        Self {
            image: image.into(),
            sessions: RwLock::new(HashMap::new()),
        }
    }

    /// Launches a disposable sandbox for `raw_url` (checking kill switch, blocker, and URL sanitizer).
    pub async fn create_session(
        &self,
        raw_url: &str,
        mode: SandboxMode,
        kill_switch: &KillSwitch,
        blocker: &DomainBlocker,
    ) -> Result<SandboxSessionInfo, CoreError> {
        kill_switch.check()?;

        let trimmed = raw_url.trim();
        let host = extract_http_host(trimmed)?;
        if let Some(cat) = blocker.check(host) {
            return Err(CoreError::BlockedDomain(cat));
        }
        let clean_url = sanitize_url_string(trimmed);
        let session_id = random_hex(6)?;
        let ws_token = Zeroizing::new(random_hex(16)?);

        let (info, active_backend) = match mode {
            SandboxMode::Mock => self.start_mock(&session_id, &clean_url, &ws_token).await?,
            SandboxMode::Docker => self.start_docker(&session_id, &clean_url, &ws_token)?,
            SandboxMode::Auto => {
                if is_docker_image_ready(&self.image) {
                    match self.start_docker(&session_id, &clean_url, &ws_token) {
                        Ok(pair) => pair,
                        Err(_) => self.start_mock(&session_id, &clean_url, &ws_token).await?,
                    }
                } else {
                    self.start_mock(&session_id, &clean_url, &ws_token).await?
                }
            }
        };

        let mut guard = self
            .sessions
            .write()
            .map_err(|_| CoreError::InvalidProxyRequest("sandbox lock poisoned"))?;
        guard.insert(
            session_id,
            ActiveSandbox {
                info: info.clone(),
                backend: active_backend,
            },
        );
        Ok(info)
    }

    /// Immediately destroys a running sandbox (`docker rm -f` or aborting loopback WebSocket).
    pub fn destroy_session(&self, session_id: &str) -> bool {
        let removed = self
            .sessions
            .write()
            .ok()
            .and_then(|mut g| g.remove(session_id));
        match removed {
            Some(entry) => {
                teardown_backend(entry.backend);
                true
            }
            None => false,
        }
    }

    /// Destroys all active sandbox sessions immediately (called on `shred_state` or drop).
    pub fn destroy_all(&self) {
        let drained: Vec<ActiveSandbox> = self
            .sessions
            .write()
            .map(|mut g| g.drain().map(|(_, v)| v).collect())
            .unwrap_or_default();
        for entry in drained {
            teardown_backend(entry.backend);
        }
    }

    /// Lists currently active sandbox sessions.
    pub fn list_sessions(&self) -> Vec<SandboxSessionInfo> {
        self.sessions
            .read()
            .map(|g| g.values().map(|s| s.info.clone()).collect())
            .unwrap_or_default()
    }

    fn start_docker(
        &self,
        session_id: &str,
        clean_url: &str,
        ws_token: &str,
    ) -> Result<(SandboxSessionInfo, ActiveBackend), CoreError> {
        let args = docker_run_args(&self.image, ws_token, clean_url);
        let output = Command::new("docker").args(&args).output()?;
        if !output.status.success() {
            return Err(CoreError::InvalidProxyRequest("docker run sandbox failed"));
        }
        let container_id = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if container_id.is_empty() {
            return Err(CoreError::InvalidProxyRequest("empty docker container id"));
        }

        let port_out = Command::new("docker")
            .args(["port", &container_id, "8080/tcp"])
            .output();
        let Ok(po) = port_out else {
            let _ = Command::new("docker")
                .args(["rm", "-f", &container_id])
                .output();
            return Err(CoreError::InvalidProxyRequest("docker port lookup failed"));
        };
        let mapping = String::from_utf8_lossy(&po.stdout);
        let Some(host_port) = mapping
            .lines()
            .next()
            .and_then(|l| l.trim().rsplit_once(':'))
            .and_then(|(_, p)| p.parse::<u16>().ok())
        else {
            let _ = Command::new("docker")
                .args(["rm", "-f", &container_id])
                .output();
            return Err(CoreError::InvalidProxyRequest("invalid docker mapped port"));
        };

        let info = SandboxSessionInfo {
            session_id: session_id.to_string(),
            url: clean_url.to_string(),
            ws_url: format!("ws://127.0.0.1:{host_port}/ws?token={ws_token}"),
            backend: SandboxBackend::Docker,
        };
        Ok((info, ActiveBackend::Docker { container_id }))
    }

    async fn start_mock(
        &self,
        session_id: &str,
        clean_url: &str,
        ws_token: &str,
    ) -> Result<(SandboxSessionInfo, ActiveBackend), CoreError> {
        let listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let addr = listener.local_addr()?;
        let tok = ws_token.to_string();
        let sid = session_id.to_string();
        let initial_url = clean_url.to_string();

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let tok_c = tok.clone();
                let sid_c = sid.clone();
                let url_c = initial_url.clone();
                tokio::spawn(async move {
                    let _ = serve_mock_ws(stream, &tok_c, &sid_c, &url_c).await;
                });
            }
        });

        let info = SandboxSessionInfo {
            session_id: session_id.to_string(),
            url: clean_url.to_string(),
            ws_url: format!("ws://{addr}/ws?token={ws_token}"),
            backend: SandboxBackend::Mock,
        };
        Ok((info, ActiveBackend::Mock { task }))
    }
}

impl Drop for SandboxManager {
    fn drop(&mut self) {
        self.destroy_all();
    }
}

fn teardown_backend(backend: ActiveBackend) {
    match backend {
        ActiveBackend::Docker { container_id } => {
            let _ = Command::new("docker")
                .args(["rm", "-f", &container_id])
                .output();
        }
        ActiveBackend::Mock { task } => {
            task.abort();
        }
    }
}

/// Builds hardened non-root, read-only, resource-capped `docker run` arguments.
pub fn docker_run_args(image: &str, token: &str, target_url: &str) -> Vec<String> {
    vec![
        "run".into(),
        "-d".into(),
        "--rm".into(),
        "--read-only".into(),
        "--cap-drop=ALL".into(),
        "--security-opt=no-new-privileges:true".into(),
        "--pids-limit=128".into(),
        "--memory=512m".into(),
        "--cpus=1.0".into(),
        "--user=10001:10001".into(),
        "--tmpfs=/tmp:rw,noexec,nosuid,size=128m".into(),
        "--tmpfs=/dev/shm:rw,noexec,nosuid,size=128m".into(),
        "-p".into(),
        "127.0.0.1:0:8080".into(),
        "-e".into(),
        format!("BB_SANDBOX_TOKEN={token}"),
        "-e".into(),
        format!("BB_TARGET_URL={target_url}"),
        image.into(),
    ]
}

fn is_docker_image_ready(image: &str) -> bool {
    Command::new("docker")
        .args(["image", "inspect", image])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn extract_http_host(raw_url: &str) -> Result<&str, CoreError> {
    let rest = raw_url
        .strip_prefix("https://")
        .or_else(|| raw_url.strip_prefix("http://"))
        .ok_or(CoreError::InvalidProxyRequest(
            "sandbox URL must start with http:// or https://",
        ))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(CoreError::InvalidProxyRequest("invalid sandbox URL host"));
    }
    let host = if authority.starts_with('[') {
        authority
            .find(']')
            .map(|end| &authority[1..end])
            .ok_or(CoreError::InvalidProxyRequest("invalid IPv6 host"))?
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    if host.is_empty() {
        return Err(CoreError::InvalidProxyRequest("empty sandbox URL host"));
    }
    Ok(host)
}

fn random_hex(num_bytes: usize) -> Result<String, CoreError> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::getrandom(&mut buf).map_err(|_| CoreError::AuthError("CSPRNG failed"))?;
    let mut hex = String::with_capacity(num_bytes * 2);
    for b in buf {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

async fn serve_mock_ws(
    mut stream: TcpStream,
    expected_token: &str,
    session_id: &str,
    initial_url: &str,
) -> Result<(), CoreError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let head_end;
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos;
            break;
        }
        if buf.len() > 8192 {
            return Ok(());
        }
    }

    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| CoreError::InvalidProxyRequest("non-UTF-8 WS upgrade"))?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let path = req_line.split_whitespace().nth(1).unwrap_or("/");

    let mut ws_key: Option<String> = None;
    let mut bearer_tok: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl == "sec-websocket-key" {
                ws_key = Some(vt.to_string());
            } else if kl == "authorization" {
                bearer_tok = vt.strip_prefix("Bearer ").map(|s| s.trim().to_string());
            }
        }
    }

    let query_tok = path
        .split_once('?')
        .and_then(|(_, q)| q.split('&').find_map(|p| p.strip_prefix("token=")))
        .unwrap_or("");
    let supplied = bearer_tok.as_deref().unwrap_or(query_tok);
    if !constant_time_eq(supplied.as_bytes(), expected_token.as_bytes()) {
        let _ = stream
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }

    let Some(key) = ws_key else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    };

    let accept = compute_ws_accept(&key);
    let upgrade = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(upgrade.as_bytes()).await?;

    let mut cur_url = initial_url.to_string();
    let mut clicks = 0u64;
    let mut last_click: Option<(u64, u64)> = None;

    let initial_frame = render_mock_frame_json(session_id, &cur_url, clicks, last_click);
    write_ws_text(&mut stream, &initial_frame).await?;

    let mut rx_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        match tokio::time::timeout(Duration::from_millis(750), stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(n)) => {
                rx_buf.extend_from_slice(&tmp[..n]);
                while let Some((opcode, payload, consumed)) = try_decode_ws_frame(&rx_buf) {
                    rx_buf.drain(..consumed);
                    if opcode == 0x8 {
                        return Ok(());
                    }
                    if opcode == 0x9 {
                        write_ws_pong(&mut stream, &payload).await?;
                        continue;
                    }
                    if opcode == 0x1 {
                        if let Ok(txt) = std::str::from_utf8(&payload) {
                            match json_get_string(txt, "type").as_deref() {
                                Some("destroy") => return Ok(()),
                                Some("navigate") => {
                                    if let Some(u) = json_get_string(txt, "url") {
                                        if extract_http_host(&u).is_ok() {
                                            cur_url = sanitize_url_string(&u);
                                        }
                                    }
                                }
                                Some("click") => {
                                    clicks += 1;
                                    last_click = Some((
                                        json_get_u64(txt, "x").unwrap_or(0),
                                        json_get_u64(txt, "y").unwrap_or(0),
                                    ));
                                }
                                _ => {}
                            }
                            let frame =
                                render_mock_frame_json(session_id, &cur_url, clicks, last_click);
                            write_ws_text(&mut stream, &frame).await?;
                        }
                    }
                }
            }
            Err(_) => {
                let frame = render_mock_frame_json(session_id, &cur_url, clicks, last_click);
                if write_ws_text(&mut stream, &frame).await.is_err() {
                    break;
                }
            }
        }
    }

    Ok(())
}

fn render_mock_frame_json(
    session_id: &str,
    url: &str,
    clicks: u64,
    last_click: Option<(u64, u64)>,
) -> String {
    let url_safe: String = url
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '<' | '>' | '"' | '\'' | '&'))
        .take(120)
        .collect();
    let click_label = match last_click {
        Some((x, y)) => format!("Clicks: {clicks} (last: {x}, {y})"),
        None => format!("Clicks: {clicks}"),
    };
    let svg = format!(
        "<svg xmlns='http://www.w3.org/2000/svg' width='960' height='540' viewBox='0 0 960 540'>\
<rect width='960' height='540' fill='#0B1220'/>\
<rect x='24' y='24' width='912' height='492' rx='12' fill='#111827' stroke='#273244' stroke-width='2'/>\
<rect x='24' y='24' width='912' height='48' rx='12' fill='#1F2937'/>\
<circle cx='52' cy='48' r='7' fill='#10B981'/>\
<text x='72' y='53' fill='#F9FAFB' font-family='sans-serif' font-size='15' font-weight='bold'>Cloud Isolated Sandbox ({session_id})</text>\
<text x='48' y='118' fill='#F59E0B' font-family='monospace' font-size='16'>URL: {url_safe}</text>\
<text x='48' y='158' fill='#9CA3AF' font-family='sans-serif' font-size='14'>Remote Browser Isolation Frame Stream (Local Loopback Mock Mode)</text>\
<text x='48' y='194' fill='#10B981' font-family='monospace' font-size='14'>{click_label}</text>\
<rect x='48' y='230' width='864' height='246' rx='8' fill='#0B1220' stroke='#273244'/>\
<text x='72' y='275' fill='#9CA3AF' font-family='sans-serif' font-size='14'>Untrusted content executes remotely outside host memory and OS filesystem.</text>\
<text x='72' y='305' fill='#9CA3AF' font-family='sans-serif' font-size='14'>Click anywhere in this viewport or navigate above; close tab to destroy container.</text>\
</svg>"
    );
    let b64 = encode_base64(svg.as_bytes());
    let escaped_url = escape_json_str(url);
    format!("{{\"type\":\"frame\",\"mime\":\"image/svg+xml\",\"url\":\"{escaped_url}\",\"data\":\"{b64}\"}}")
}

fn json_get_u64(body: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\"");
    let pos = body.find(&pat)?;
    let after = body[pos + pat.len()..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

pub(crate) fn compute_ws_accept(client_key: &str) -> String {
    let mut combined = client_key.trim().as_bytes().to_vec();
    combined.extend_from_slice(WS_GUID.as_bytes());
    encode_base64(&sha1_digest(&combined))
}

async fn write_ws_text(stream: &mut TcpStream, text: &str) -> Result<(), CoreError> {
    write_ws_frame(stream, 0x81, text.as_bytes()).await
}

async fn write_ws_pong(stream: &mut TcpStream, payload: &[u8]) -> Result<(), CoreError> {
    write_ws_frame(stream, 0x8A, payload).await
}

async fn write_ws_frame(
    stream: &mut TcpStream,
    first_byte: u8,
    data: &[u8],
) -> Result<(), CoreError> {
    let len = data.len();
    let mut frame = Vec::with_capacity(len + 10);
    frame.push(first_byte);
    if len < 126 {
        frame.push(len as u8);
    } else if len < 65536 {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(data);
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

fn try_decode_ws_frame(buf: &[u8]) -> Option<(u8, Vec<u8>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let opcode = buf[0] & 0x0F;
    let masked = (buf[1] & 0x80) != 0;
    let mut idx = 2usize;
    let len = match buf[1] & 0x7F {
        126 => {
            if buf.len() < idx + 2 {
                return None;
            }
            let v = u16::from_be_bytes([buf[idx], buf[idx + 1]]) as usize;
            idx += 2;
            v
        }
        127 => {
            if buf.len() < idx + 8 {
                return None;
            }
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&buf[idx..idx + 8]);
            idx += 8;
            u64::from_be_bytes(arr) as usize
        }
        v => v as usize,
    };
    if len > 1024 * 1024 {
        return None;
    }
    let mask_len = if masked { 4 } else { 0 };
    if buf.len() < idx + mask_len + len {
        return None;
    }
    let mut payload = buf[idx + mask_len..idx + mask_len + len].to_vec();
    if masked {
        let mask = &buf[idx..idx + 4];
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Some((opcode, payload, idx + mask_len + len))
}

/// FIPS 180-4 SHA-1 used strictly for RFC 6455 Sec-WebSocket-Accept handshakes.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in w[..16].iter_mut().enumerate() {
            let off = i * 4;
            *word =
                u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn computes_rfc6455_websocket_accept_vector() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn builds_hardened_non_root_readonly_docker_args() {
        let args = docker_run_args(
            "butterbuster-sandbox:latest",
            "tok123",
            "https://example.com/",
        );
        assert!(args.contains(&"--read-only".to_string()));
        assert!(args.contains(&"--cap-drop=ALL".to_string()));
        assert!(args.contains(&"--security-opt=no-new-privileges:true".to_string()));
        assert!(args.contains(&"--user=10001:10001".to_string()));
        assert!(args.contains(&"--memory=512m".to_string()));
        assert!(args.contains(&"127.0.0.1:0:8080".to_string()));
    }

    #[tokio::test]
    async fn mock_sandbox_streams_authenticated_frames_and_destroys_cleanly() {
        let mgr = Arc::new(SandboxManager::default());
        let ks = KillSwitch::new();
        let blocker = DomainBlocker::starter().unwrap();

        // Blocked tracker domain must be rejected before launching any sandbox
        assert!(matches!(
            mgr.create_session(
                "https://ad.doubleclick.net/pixel",
                SandboxMode::Mock,
                &ks,
                &blocker
            )
            .await,
            Err(CoreError::BlockedDomain(_))
        ));

        let info = mgr
            .create_session(
                "https://example.com/?utm_source=x&q=1",
                SandboxMode::Mock,
                &ks,
                &blocker,
            )
            .await
            .unwrap();
        assert_eq!(info.backend, SandboxBackend::Mock);
        assert_eq!(info.url, "https://example.com/?q=1");
        assert_eq!(mgr.list_sessions().len(), 1);

        // Connect over TCP and perform RFC 6455 handshake with valid token
        let without_scheme = info.ws_url.strip_prefix("ws://").unwrap();
        let (addr_str, path_query) = without_scheme.split_once('/').unwrap();
        let mut ws = TcpStream::connect(addr_str).await.unwrap();
        let upgrade = format!(
            "GET /{path_query} HTTP/1.1\r\nHost: {addr_str}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        ws.write_all(upgrade.as_bytes()).await.unwrap();

        let mut rx = vec![0u8; 4096];
        let n = ws.read(&mut rx).await.unwrap();
        let head = String::from_utf8_lossy(&rx[..n]);
        assert!(head.contains("101 Switching Protocols"));
        assert!(head.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

        // Read initial SVG frame pushed by sandbox
        let split = rx[..n].windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let mut frame_buf = rx[split + 4..n].to_vec();
        if try_decode_ws_frame(&frame_buf).is_none() {
            let m = ws.read(&mut rx).await.unwrap();
            frame_buf.extend_from_slice(&rx[..m]);
        }
        let (op, payload, _) = try_decode_ws_frame(&frame_buf).unwrap();
        assert_eq!(op, 0x1);
        let msg = String::from_utf8(payload).unwrap();
        assert!(msg.contains("image/svg+xml"));

        assert!(mgr.destroy_session(&info.session_id));
        assert!(mgr.list_sessions().is_empty());
    }
}
