use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::blocker::DomainBlocker;
use crate::dns::DnsResolver;
use crate::error::CoreError;
use crate::kill_switch::KillSwitch;
use crate::proxy::connect_via_resolver;
use crate::routing::RoutingController;
use crate::stats::RuntimeCounters;

const MAX_HEADER_BYTES: usize = 8 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Handles an HTTP proxy client connection, permitting only `CONNECT host:port`.
pub async fn handle(
    mut client: TcpStream,
    resolver: &dyn DnsResolver,
    kill_switch: &KillSwitch,
    blocker: &DomainBlocker,
    routing: &RoutingController,
    counters: &RuntimeCounters,
    connect_timeout: Duration,
) -> Result<(), CoreError> {
    let head = read_request_head(&mut client).await?;
    let first_line = head
        .lines()
        .next()
        .ok_or(CoreError::InvalidProxyRequest("empty HTTP request"))?;

    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let authority = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");

    if !version.starts_with("HTTP/1.") {
        write_http_error(&mut client, "400 Bad Request", "Unsupported HTTP version").await;
        return Err(CoreError::InvalidProxyRequest("invalid HTTP version"));
    }

    if !method.eq_ignore_ascii_case("CONNECT") {
        write_http_error(
            &mut client,
            "405 Method Not Allowed",
            "Only CONNECT is supported",
        )
        .await;
        return Err(CoreError::UnsupportedCommand("non-CONNECT HTTP method"));
    }

    let (host, port) = match parse_authority(authority) {
        Ok(pair) => pair,
        Err(err) => {
            write_http_error(&mut client, "400 Bad Request", "Invalid CONNECT authority").await;
            return Err(err);
        }
    };

    let mut upstream = match connect_via_resolver(
        resolver,
        kill_switch,
        blocker,
        routing,
        host,
        port,
        connect_timeout,
    )
    .await
    {
        Ok(stream) => stream,
        Err(CoreError::KillSwitchEngaged) => {
            write_http_error(
                &mut client,
                "503 Service Unavailable",
                "Kill switch engaged",
            )
            .await;
            return Err(CoreError::KillSwitchEngaged);
        }
        Err(CoreError::BlockedDomain(cat)) => {
            write_http_error(&mut client, "403 Forbidden", "Blocked by ButterBuster").await;
            return Err(CoreError::BlockedDomain(cat));
        }
        Err(CoreError::UnsupportedCommand(msg)) => {
            write_http_error(&mut client, "403 Forbidden", msg).await;
            return Err(CoreError::UnsupportedCommand(msg));
        }
        Err(err) => {
            write_http_error(&mut client, "502 Bad Gateway", "Upstream connection failed").await;
            return Err(err);
        }
    };

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    if let Ok((bytes_in, bytes_out)) =
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await
    {
        counters.record_bytes(bytes_in, bytes_out);
    }
    Ok(())
}

async fn read_request_head(stream: &mut TcpStream) -> Result<String, CoreError> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];

    let read_fut = async {
        loop {
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                return Err(CoreError::InvalidProxyRequest("EOF before HTTP header end"));
            }
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                break;
            }
            if buf.len() >= MAX_HEADER_BYTES {
                return Err(CoreError::InvalidProxyRequest("HTTP header exceeded 8 KB"));
            }
        }
        String::from_utf8(buf)
            .map_err(|_| CoreError::InvalidProxyRequest("non-UTF-8 HTTP request header"))
    };

    timeout(HEADER_READ_TIMEOUT, read_fut)
        .await
        .map_err(|_| CoreError::Timeout("HTTP CONNECT header read"))?
}

fn parse_authority(authority: &str) -> Result<(&str, u16), CoreError> {
    if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or(CoreError::InvalidProxyRequest("unclosed IPv6 bracket"))?;
        let host = &authority[1..end];
        let rest = &authority[end + 1..];
        let port_str = rest
            .strip_prefix(':')
            .ok_or(CoreError::InvalidProxyRequest(
                "missing port after IPv6 host",
            ))?;
        let port = parse_port(port_str)?;
        return Ok((host, port));
    }

    let (host, port_str) = authority
        .rsplit_once(':')
        .ok_or(CoreError::InvalidProxyRequest(
            "missing :port in CONNECT target",
        ))?;
    if host.is_empty() {
        return Err(CoreError::InvalidProxyRequest("empty CONNECT host"));
    }
    let port = parse_port(port_str)?;
    Ok((host, port))
}

fn parse_port(raw: &str) -> Result<u16, CoreError> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| CoreError::InvalidProxyRequest("invalid TCP port"))?;
    if port == 0 {
        return Err(CoreError::InvalidProxyRequest("port 0 is not allowed"));
    }
    Ok(port)
}

async fn write_http_error(stream: &mut TcpStream, status: &str, body: &str) {
    let msg = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(msg.as_bytes()).await;
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_domain_ipv4_and_ipv6_authorities() {
        assert_eq!(
            parse_authority("example.com:443").unwrap(),
            ("example.com", 443)
        );
        assert_eq!(
            parse_authority("127.0.0.1:8080").unwrap(),
            ("127.0.0.1", 8080)
        );
        assert_eq!(parse_authority("[::1]:443").unwrap(), ("::1", 443));
    }

    #[test]
    fn rejects_invalid_authorities() {
        assert!(parse_authority("example.com").is_err());
        assert!(parse_authority(":443").is_err());
        assert!(parse_authority("example.com:0").is_err());
        assert!(parse_authority("[::1:443").is_err());
    }
}
