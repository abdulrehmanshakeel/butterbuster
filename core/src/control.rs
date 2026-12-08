use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::config::{HttpsOnlyLevel, RuntimeSettings, SearchEngine};
use crate::engine::ButterBusterEngine;
use crate::error::CoreError;
use crate::routing::{BridgeConfig, PluggableTransport, RelayProtocol, RoutingMode};

const MAX_CTRL_REQUEST_BYTES: usize = 256 * 1024;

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
                None,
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
    let mut origin_header: Option<String> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name_lc = name.trim().to_ascii_lowercase();
            let val_trimmed = val.trim();
            if name_lc == "content-length" {
                content_len = val_trimmed.parse::<usize>().unwrap_or(0);
            } else if name_lc == "origin" {
                origin_header = Some(val_trimmed.to_string());
            } else if name_lc == "authorization" {
                if let Some(tok) = val_trimmed.strip_prefix("Bearer ") {
                    authorized = constant_time_eq(tok.trim().as_bytes(), expected_token.as_bytes());
                }
            }
        }
    }

    let cors_origin = allowed_cors_origin(origin_header.as_deref());
    if method == "OPTIONS" {
        write_preflight(&mut stream, cors_origin).await;
        return Ok(());
    }

    if !authorized {
        write_json(
            &mut stream,
            "401 Unauthorized",
            r#"{"error":"unauthorized"}"#,
            cors_origin,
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
                cors_origin,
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
            write_json(&mut stream, "200 OK", r#"{"status":"ok"}"#, cors_origin).await;
        }
        ("GET", "/stats") => {
            let s = engine.stats();
            let recent_json = render_recent_json(&engine.recent_blocked());
            let json = format!(
                concat!(
                    "{{\"routing_mode\":\"{}\",\"circuit_epoch\":{},",
                    "\"kill_switch_engaged\":{},\"blocker_enabled\":{},",
                    "\"active_connections\":{},\"bytes_in\":{},\"bytes_out\":{},",
                    "\"blocked_requests\":{},\"blocked_ads\":{},",
                    "\"blocked_trackers\":{},\"blocked_malware\":{},",
                    "\"total_blocked\":{},\"recent_blocked\":{}}}"
                ),
                s.routing_mode.as_str(),
                s.circuit_epoch,
                s.kill_switch_engaged,
                s.blocker_enabled,
                s.active_connections,
                s.bytes_in,
                s.bytes_out,
                s.blocked_requests,
                s.blocked_ads,
                s.blocked_trackers,
                s.blocked_malware,
                s.total_blocked,
                recent_json
            );
            write_json(&mut stream, "200 OK", &json, cors_origin).await;
        }
        ("POST", "/rotate") => {
            let epoch = engine.rotate_circuit();
            let json = format!("{{\"circuit_epoch\":{epoch}}}");
            write_json(&mut stream, "200 OK", &json, cors_origin).await;
        }
        ("POST", "/shred") => {
            engine.shred_state();
            write_json(&mut stream, "200 OK", r#"{"shredded":true}"#, cors_origin).await;
        }
        ("POST", "/blocker") | ("POST", "/blocker/toggle") => {
            let next = match body {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                _ => !engine.is_blocker_enabled(),
            };
            engine.set_blocker_enabled(next);
            let json = format!("{{\"blocker_enabled\":{next}}}");
            write_json(&mut stream, "200 OK", &json, cors_origin).await;
        }
        ("POST", "/kill-switch/engage") => {
            engine.engage_kill_switch();
            write_json(
                &mut stream,
                "200 OK",
                r#"{"kill_switch_engaged":true}"#,
                cors_origin,
            )
            .await;
        }
        ("POST", "/kill-switch/reset") => {
            engine.reset_kill_switch();
            write_json(
                &mut stream,
                "200 OK",
                r#"{"kill_switch_engaged":false}"#,
                cors_origin,
            )
            .await;
        }
        ("POST", "/mode") => {
            let next = parse_mode_body(body);
            match next.and_then(|m| engine.set_routing_mode(m)) {
                Ok(()) => {
                    let json = format!(
                        "{{\"routing_mode\":\"{}\"}}",
                        engine.routing_mode_kind().as_str()
                    );
                    write_json(&mut stream, "200 OK", &json, cors_origin).await;
                }
                Err(_) => {
                    write_json(
                        &mut stream,
                        "400 Bad Request",
                        r#"{"error":"invalid_mode"}"#,
                        cors_origin,
                    )
                    .await;
                }
            }
        }
        ("GET", "/vault/status") => {
            let has_vault = engine.has_persisted_vault();
            let json = format!("{{\"has_vault\":{has_vault}}}");
            write_json(&mut stream, "200 OK", &json, cors_origin).await;
        }
        ("POST", "/vault/seal") => match handle_vault_seal(engine, body) {
            Ok((sealed, saved)) => {
                let b64 = encode_base64(&sealed);
                let json = format!(
                    "{{\"sealed_b64\":\"{b64}\",\"saved\":{saved},\"bytes\":{}}}",
                    sealed.len()
                );
                write_json(&mut stream, "200 OK", &json, cors_origin).await;
            }
            Err(_) => {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    r#"{"error":"vault_seal_failed"}"#,
                    cors_origin,
                )
                .await;
            }
        },
        ("POST", "/vault/open") => match handle_vault_open(engine, body) {
            Ok(plain) => {
                let b64 = encode_base64(&plain);
                let json = format!("{{\"data_b64\":\"{b64}\"}}");
                write_json(&mut stream, "200 OK", &json, cors_origin).await;
            }
            Err(_) => {
                write_json(
                    &mut stream,
                    "403 Forbidden",
                    r#"{"error":"vault_open_failed"}"#,
                    cors_origin,
                )
                .await;
            }
        },
        ("POST", "/vault/wipe") => match engine.wipe_persisted_vault() {
            Ok(()) => {
                write_json(&mut stream, "200 OK", r#"{"wiped":true}"#, cors_origin).await;
            }
            Err(_) => {
                write_json(
                    &mut stream,
                    "500 Internal Server Error",
                    r#"{"error":"vault_wipe_failed"}"#,
                    cors_origin,
                )
                .await;
            }
        },
        ("GET", "/settings") => {
            let s = engine.settings();
            let json = render_settings_json(&s, engine.blocklist_domain_count());
            write_json(&mut stream, "200 OK", &json, cors_origin).await;
        }
        ("POST", "/settings") => match apply_settings_body(engine, body) {
            Ok(updated) => {
                let json = render_settings_json(&updated, engine.blocklist_domain_count());
                write_json(&mut stream, "200 OK", &json, cors_origin).await;
            }
            Err(_) => {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    r#"{"error":"invalid_settings"}"#,
                    cors_origin,
                )
                .await;
            }
        },
        ("POST", "/blocker/update") => {
            let url = json_get_string(body, "url").unwrap_or_else(|| body.to_string());
            match engine.update_blocklist_from_url(url.trim()).await {
                Ok(count) => {
                    let json = format!("{{\"updated_domains\":{count}}}");
                    write_json(&mut stream, "200 OK", &json, cors_origin).await;
                }
                Err(_) => {
                    write_json(
                        &mut stream,
                        "400 Bad Request",
                        r#"{"error":"blocklist_update_failed"}"#,
                        cors_origin,
                    )
                    .await;
                }
            }
        }
        ("POST", "/sandbox/create") => {
            let raw_url = json_get_string(body, "url").unwrap_or_default();
            let mode = match json_get_string(body, "mode") {
                Some(m) => match crate::sandbox::SandboxMode::parse(&m) {
                    Ok(parsed) => parsed,
                    Err(_) => {
                        write_json(
                            &mut stream,
                            "400 Bad Request",
                            r#"{"error":"invalid_sandbox_mode"}"#,
                            cors_origin,
                        )
                        .await;
                        return Ok(());
                    }
                },
                None => crate::sandbox::SandboxMode::Auto,
            };
            match engine.create_sandbox(raw_url.trim(), mode).await {
                Ok(info) => {
                    let json = render_sandbox_json(&info);
                    write_json(&mut stream, "200 OK", &json, cors_origin).await;
                }
                Err(_) => {
                    write_json(
                        &mut stream,
                        "400 Bad Request",
                        r#"{"error":"sandbox_create_failed"}"#,
                        cors_origin,
                    )
                    .await;
                }
            }
        }
        ("POST", "/sandbox/destroy") => {
            let id = json_get_string(body, "session_id").unwrap_or_default();
            let destroyed = engine.destroy_sandbox(id.trim());
            let json = format!("{{\"destroyed\":{destroyed}}}");
            write_json(&mut stream, "200 OK", &json, cors_origin).await;
        }
        ("GET", "/sandbox/list") => {
            let sessions = engine.list_sandboxes();
            let mut arr = String::from("[");
            for (idx, info) in sessions.iter().enumerate() {
                if idx > 0 {
                    arr.push(',');
                }
                arr.push_str(&render_sandbox_json(info));
            }
            arr.push(']');
            let json = format!("{{\"sessions\":{arr}}}");
            write_json(&mut stream, "200 OK", &json, cors_origin).await;
        }
        ("POST", "/update/check") => {
            let manifest_url = json_get_string(body, "manifest_url")
                .unwrap_or_else(|| "https://releases.butterbuster.net/latest.json".into());
            let sig_url =
                json_get_string(body, "sig_url").unwrap_or_else(|| format!("{manifest_url}.sig"));
            let current_ver = json_get_string(body, "current_version")
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").into());
            match engine
                .check_for_updates(
                    manifest_url.trim(),
                    sig_url.trim(),
                    &crate::updater::DEFAULT_UPDATE_PUBKEY,
                    current_ver.trim(),
                )
                .await
            {
                Ok(res) => {
                    let json = format!(
                        "{{\"update_available\":{},\"version\":\"{}\",\"url\":\"{}\",\"sha256\":\"{}\",\"notes\":\"{}\"}}",
                        res.update_available,
                        escape_json_str(&res.manifest.version),
                        escape_json_str(&res.manifest.url),
                        escape_json_str(&res.manifest.sha256),
                        escape_json_str(&res.manifest.notes),
                    );
                    write_json(&mut stream, "200 OK", &json, cors_origin).await;
                }
                Err(_) => {
                    write_json(
                        &mut stream,
                        "400 Bad Request",
                        r#"{"error":"update_check_failed"}"#,
                        cors_origin,
                    )
                    .await;
                }
            }
        }
        ("GET", "/account/entitlement") => {
            let pro = engine.auth().is_pro();
            let json = format!(
                "{{\"pro_active\":{pro},\"features\":{{\"multi_hop\":{pro},\"mixnet\":{pro},\"cloud_sandbox\":{pro},\"device_sync\":{pro}}}}}"
            );
            write_json(&mut stream, "200 OK", &json, cors_origin).await;
        }
        ("POST", "/account/validate") => {
            let code = json_get_string(body, "account_code").unwrap_or_default();
            let activate_pro = json_get_bool(body, "pro_active").unwrap_or(false);
            match crate::auth::format_account_code(&code) {
                Ok(formatted) => {
                    if activate_pro {
                        engine.auth().set_pro(true);
                    }
                    let pro = engine.auth().is_pro();
                    let json = format!(
                        "{{\"valid\":true,\"account_code\":\"{}\",\"pro_active\":{pro}}}",
                        escape_json_str(&formatted)
                    );
                    write_json(&mut stream, "200 OK", &json, cors_origin).await;
                }
                Err(_) => {
                    write_json(
                        &mut stream,
                        "400 Bad Request",
                        r#"{"valid":false,"error":"invalid_account_code"}"#,
                        cors_origin,
                    )
                    .await;
                }
            }
        }
        _ => {
            write_json(
                &mut stream,
                "404 Not Found",
                r#"{"error":"not_found"}"#,
                cors_origin,
            )
            .await;
        }
    }

    Ok(())
}

fn handle_vault_seal(
    engine: &ButterBusterEngine,
    body: &str,
) -> Result<(Vec<u8>, bool), CoreError> {
    let pass_b64 = json_get_string(body, "passphrase_b64")
        .ok_or(CoreError::VaultError("missing passphrase_b64"))?;
    let data_b64 =
        json_get_string(body, "data_b64").ok_or(CoreError::VaultError("missing data_b64"))?;
    let pass = Zeroizing::new(decode_base64(&pass_b64)?);
    let plain = Zeroizing::new(decode_base64(&data_b64)?);
    engine.seal_and_store_vault(&pass, &plain)
}

fn handle_vault_open(
    engine: &ButterBusterEngine,
    body: &str,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let pass_b64 = json_get_string(body, "passphrase_b64")
        .ok_or(CoreError::VaultError("missing passphrase_b64"))?;
    let pass = Zeroizing::new(decode_base64(&pass_b64)?);
    let sealed_opt = match json_get_string(body, "sealed_b64") {
        Some(s) if !s.is_empty() => Some(decode_base64(&s)?),
        _ => None,
    };
    engine.open_stored_or_given_vault(&pass, sealed_opt.as_deref())
}

fn apply_settings_body(
    engine: &ButterBusterEngine,
    body: &str,
) -> Result<RuntimeSettings, CoreError> {
    let mut next = engine.settings();
    if let Some(se) = json_get_string(body, "search_engine") {
        next.search_engine = SearchEngine::parse(&se)?;
    }
    if let Some(hl) = json_get_string(body, "https_only") {
        next.https_only = HttpsOnlyLevel::parse(&hl)?;
    }
    if let Some(doh) = json_get_string(body, "doh_url") {
        next.doh_url = doh;
    }
    if let Some(br) = json_get_string(body, "bridge_line") {
        let trimmed = br.trim().to_string();
        next.bridge_line = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
    }
    if let Some(v) = json_get_bool(body, "clear_history") {
        next.clear_on_exit.clear_history = v;
    }
    if let Some(v) = json_get_bool(body, "clear_cookies") {
        next.clear_on_exit.clear_cookies = v;
    }
    if let Some(v) = json_get_bool(body, "clear_cache") {
        next.clear_on_exit.clear_cache = v;
    }
    if let Some(v) = json_get_bool(body, "letterboxing") {
        next.letterboxing = v;
    }
    if let Some(v) = json_get_bool(body, "clear_downloads") {
        next.clear_on_exit.clear_downloads = v;
    }
    if let Some(v) = json_get_bool(body, "shred_vault_ram") {
        next.clear_on_exit.shred_vault_ram = v;
    }
    engine.update_settings(next.clone())?;
    Ok(next)
}

fn render_settings_json(s: &RuntimeSettings, blocklist_domains: usize) -> String {
    let doh_escaped = escape_json_str(&s.doh_url);
    let bridge_escaped = escape_json_str(s.bridge_line.as_deref().unwrap_or(""));
    format!(
        concat!(
            "{{\"search_engine\":\"{}\",\"https_only\":\"{}\",",
            "\"doh_url\":\"{}\",\"bridge_line\":\"{}\",",
            "\"letterboxing\":{},\"blocklist_domains\":{},",
            "\"clear_on_exit\":{{\"clear_history\":{},\"clear_cookies\":{},",
            "\"clear_cache\":{},\"clear_downloads\":{},\"shred_vault_ram\":{}}}}}"
        ),
        s.search_engine.as_str(),
        s.https_only.as_str(),
        doh_escaped,
        bridge_escaped,
        s.letterboxing,
        blocklist_domains,
        s.clear_on_exit.clear_history,
        s.clear_on_exit.clear_cookies,
        s.clear_on_exit.clear_cache,
        s.clear_on_exit.clear_downloads,
        s.clear_on_exit.shred_vault_ram
    )
}

pub(crate) fn escape_json_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' => {}
            c if !c.is_control() => out.push(c),
            _ => {}
        }
    }
    out
}

pub(crate) fn json_get_string(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let pos = body.find(&pat)?;
    let after_key = body[pos + pat.len()..].trim_start();
    let after_colon = after_key.strip_prefix(':')?.trim_start();
    let after_quote = after_colon.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = after_quote.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => {
                if let Some(esc) = chars.next() {
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                }
            }
            other => out.push(other),
        }
    }
    None
}

fn json_get_bool(body: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{key}\"");
    let pos = body.find(&pat)?;
    let after_key = body[pos + pat.len()..].trim_start();
    let after_colon = after_key.strip_prefix(':')?.trim_start();
    if after_colon.starts_with("true") {
        Some(true)
    } else if after_colon.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[(n >> 18) & 63] as char);
        out.push(TBL[(n >> 12) & 63] as char);
        out.push(if chunk.len() > 1 {
            TBL[(n >> 6) & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[n & 63] as char
        } else {
            '='
        });
    }
    out
}

fn decode_base64(input: &str) -> Result<Vec<u8>, CoreError> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err(CoreError::VaultError("invalid base64 length"));
    }
    let val = |c: u8| -> Result<u8, CoreError> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(CoreError::VaultError("invalid base64 character")),
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

fn parse_mode_body(body: &str) -> Result<RoutingMode, CoreError> {
    if body == "fast" || body == "fast_encrypted" {
        return Ok(RoutingMode::FastEncrypted);
    }
    if body == "stealth" || body == "stealth_onion" {
        return Ok(RoutingMode::StealthOnion { bridge: None });
    }
    if let Some(rest) = body.strip_prefix("stealth:") {
        let trimmed = rest.trim();
        let bridge = if trimmed.is_empty() {
            None
        } else {
            Some(BridgeConfig::new(trimmed, PluggableTransport::None)?)
        };
        return Ok(RoutingMode::StealthOnion { bridge });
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

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn allowed_cors_origin(origin: Option<&str>) -> Option<&str> {
    let o = origin?.trim();
    if o.starts_with("moz-extension://") || o.starts_with("http://127.0.0.1") {
        Some(o)
    } else {
        None
    }
}

fn render_sandbox_json(info: &crate::sandbox::SandboxSessionInfo) -> String {
    format!(
        "{{\"session_id\":\"{}\",\"url\":\"{}\",\"ws_url\":\"{}\",\"backend\":\"{}\"}}",
        escape_json_str(&info.session_id),
        escape_json_str(&info.url),
        escape_json_str(&info.ws_url),
        info.backend.as_str()
    )
}

fn render_recent_json(entries: &[(String, crate::blocker::BlockCategory)]) -> String {
    let mut out = String::from("[");
    for (idx, (host, cat)) in entries.iter().rev().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let escaped: String = host
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .collect();
        out.push_str(&format!(
            "{{\"host\":\"{escaped}\",\"category\":\"{}\"}}",
            cat.as_str()
        ));
    }
    out.push(']');
    out
}

async fn write_preflight(stream: &mut TcpStream, cors_origin: Option<&str>) {
    let cors = cors_origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\n"))
        .unwrap_or_default();
    let resp = format!(
        "HTTP/1.1 204 No Content\r\n{cors}Access-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn write_json(stream: &mut TcpStream, status: &str, body: &str, cors_origin: Option<&str>) {
    let cors = cors_origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Headers: Authorization, Content-Type\r\n"))
        .unwrap_or_default();
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{cors}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}
