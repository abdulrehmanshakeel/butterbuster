use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::engine::ButterBusterEngine;
use crate::error::CoreError;
use crate::routing::{RelayProtocol, RoutingMode};

const MAX_CTRL_REQUEST_BYTES: usize = 16 * 1024;

/// Token-authenticated local loopback HTTP/1.1 control server for Desktop shells.
pub struct ControlServer {
    local_addr: SocketAddr,
    token: Zeroizing<String>,
    task: JoinHandle<()>,
}

impl ControlServer {
    /// Binds an authenticated loopback control server on `listen_addr` (must be loopback).
    pub async fn start(
        listen_addr: SocketAddr,
        engine: Arc<ButterBusterEngine>,
    ) -> Result<Self, CoreError> {
        if !listen_addr.ip().is_loopback() {
            return Err(CoreError::InvalidProxyRequest(
                "control API must bind to loopback only",
            ));
        }

        let mut raw_tok = [0u8; 16];
        getrandom::getrandom(&mut raw_tok)
            .map_err(|_| CoreError::AuthError("control token CSPRNG failed"))?;
        let mut hex = String::with_capacity(32);
        for b in raw_tok {
            hex.push_str(&format!("{b:02x}"));
        }
        let token = Zeroizing::new(hex);

        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let tok_clone = token.clone();

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let eng = Arc::clone(&engine);
                let tok = tok_clone.clone();
                tokio::spawn(async move {
                    let _ = handle_control_conn(stream, &eng, &tok).await;
                });
            }
        });

        Ok(Self {
            local_addr,
            token,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Per-session bearer token required via `Authorization: Bearer <token>`.
    pub fn bearer_token(&self) -> &str {
        &self.token
    }

    pub async fn shutdown(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

async fn handle_control_conn(
    mut stream: TcpStream,
    engine: &ButterBusterEngine,
    expected_token: &str,
) -> Result<(), CoreError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let head_end;

    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        if buf.len() + n > MAX_CTRL_REQUEST_BYTES {
            write_json(
                &mut stream,
                "413 Payload Too Large",
                r#"{"error":"too_large"}"#,
            )
            .await;
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos;
            break;
        }
    }

    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| CoreError::InvalidProxyRequest("non-UTF-8 control headers"))?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next().unwrap_or("").to_string();
    let path = req_parts.next().unwrap_or("").to_string();

    let mut content_len = 0usize;
    let mut authorized = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name_lc = name.trim().to_ascii_lowercase();
            let val_trimmed = val.trim();
            if name_lc == "content-length" {
                content_len = val_trimmed.parse::<usize>().unwrap_or(0);
            } else if name_lc == "authorization" {
                if let Some(tok) = val_trimmed.strip_prefix("Bearer ") {
                    authorized = constant_time_eq(tok.trim().as_bytes(), expected_token.as_bytes());
                }
            }
        }
    }

    if !authorized {
        write_json(
            &mut stream,
            "401 Unauthorized",
            r#"{"error":"unauthorized"}"#,
        )
        .await;
        return Ok(());
    }

    let body_start = head_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if buf.len() + n > MAX_CTRL_REQUEST_BYTES {
            write_json(
                &mut stream,
                "413 Payload Too Large",
                r#"{"error":"too_large"}"#,
            )
            .await;
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body_end = (body_start + content_len).min(buf.len());
    let body = std::str::from_utf8(&buf[body_start..body_end])
        .unwrap_or("")
        .trim();

    match (method.as_str(), path.as_str()) {
        ("GET", "/health") => {
            write_json(&mut stream, "200 OK", r#"{"status":"ok"}"#).await;
        }
        ("GET", "/stats") => {
            let s = engine.stats();
            let json = format!(
                concat!(
                    "{{\"routing_mode\":\"{}\",\"circuit_epoch\":{},",
                    "\"kill_switch_engaged\":{},\"active_connections\":{},",
                    "\"bytes_in\":{},\"bytes_out\":{},",
                    "\"blocked_requests\":{},\"blocked_ads\":{},",
                    "\"blocked_trackers\":{},\"blocked_malware\":{},\"total_blocked\":{}}}"
                ),
                s.routing_mode.as_str(),
                s.circuit_epoch,
                s.kill_switch_engaged,
                s.active_connections,
                s.bytes_in,
                s.bytes_out,
                s.blocked_requests,
                s.blocked_ads,
                s.blocked_trackers,
                s.blocked_malware,
                s.total_blocked
            );
            write_json(&mut stream, "200 OK", &json).await;
        }
        ("POST", "/rotate") => {
            let epoch = engine.rotate_circuit();
            let json = format!("{{\"circuit_epoch\":{epoch}}}");
            write_json(&mut stream, "200 OK", &json).await;
        }
        ("POST", "/shred") => {
            engine.shred_state();
            write_json(&mut stream, "200 OK", r#"{"shredded":true}"#).await;
        }
        ("POST", "/kill-switch/engage") => {
            engine.engage_kill_switch();
            write_json(&mut stream, "200 OK", r#"{"kill_switch_engaged":true}"#).await;
        }
        ("POST", "/kill-switch/reset") => {
            engine.reset_kill_switch();
            write_json(&mut stream, "200 OK", r#"{"kill_switch_engaged":false}"#).await;
        }
        ("POST", "/mode") => {
            let next = parse_mode_body(body);
            match next.and_then(|m| engine.set_routing_mode(m)) {
                Ok(()) => {
                    let json = format!(
                        "{{\"routing_mode\":\"{}\"}}",
                        engine.routing_mode_kind().as_str()
                    );
                    write_json(&mut stream, "200 OK", &json).await;
                }
                Err(_) => {
                    write_json(
                        &mut stream,
                        "400 Bad Request",
                        r#"{"error":"invalid_mode"}"#,
                    )
                    .await;
                }
            }
        }
        _ => {
            write_json(&mut stream, "404 Not Found", r#"{"error":"not_found"}"#).await;
        }
    }

    Ok(())
}

fn parse_mode_body(body: &str) -> Result<RoutingMode, CoreError> {
    if body == "fast" || body == "fast_encrypted" {
        return Ok(RoutingMode::FastEncrypted);
    }
    if body == "stealth" || body == "stealth_onion" {
        return Ok(RoutingMode::StealthOnion { bridge: None });
    }
    if let Some(rest) = body.strip_prefix("multihop:") {
        if let Some((addr_str, sni)) = rest.rsplit_once('|') {
            let entry_relay: SocketAddr = addr_str
                .parse()
                .map_err(|_| CoreError::InvalidProxyRequest("invalid multihop relay addr"))?;
            return Ok(RoutingMode::MultiHopPro {
                entry_relay,
                entry_sni: sni.to_string(),
                protocol: RelayProtocol::Socks5OverTls,
            });
        }
    }
    Err(CoreError::InvalidProxyRequest(
        "unknown routing mode payload",
    ))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn write_json(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}
