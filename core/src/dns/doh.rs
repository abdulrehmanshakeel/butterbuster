use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::config::DohEndpoint;
use crate::error::CoreError;

/// Boxed `Send` future alias used to keep trait boundaries minimal without `async-trait`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const MAX_DOH_RESPONSE_BYTES: usize = 64 * 1024;

/// Transport abstraction for DNS-over-HTTPS wire exchanges.
pub trait DohTransport: Send + Sync {
    fn exchange<'a>(
        &'a self,
        endpoint: &'a DohEndpoint,
        wire_query: &'a [u8],
        query_timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>>;
}

/// Builds a shared pure-Rust `TlsConnector` backed by Mozilla roots and `ring`.
pub(crate) fn build_rustls_connector() -> TlsConnector {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

/// Pure-Rust TLS (`rustls` + `webpki-roots`) HTTP/1.1 DoH transport.
#[derive(Clone)]
pub struct RustlsDohTransport {
    connector: TlsConnector,
}

impl RustlsDohTransport {
    /// Initializes a `rustls` client configuration using embedded Mozilla roots and `ring`.
    pub fn new() -> Self {
        Self {
            connector: build_rustls_connector(),
        }
    }
}

impl Default for RustlsDohTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl DohTransport for RustlsDohTransport {
    fn exchange<'a>(
        &'a self,
        endpoint: &'a DohEndpoint,
        wire_query: &'a [u8],
        query_timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        Box::pin(async move {
            timeout(query_timeout, self.send_post(endpoint, wire_query))
                .await
                .map_err(|_| CoreError::Timeout("DoH HTTPS query"))?
        })
    }
}

impl RustlsDohTransport {
    async fn send_post(
        &self,
        endpoint: &DohEndpoint,
        wire_query: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let tcp = TcpStream::connect(endpoint.addr).await?;
        let server_name = ServerName::from(endpoint.addr.ip());
        let mut tls = self
            .connector
            .connect(server_name, tcp)
            .await
            .map_err(CoreError::Io)?;

        let req_head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            endpoint.path,
            endpoint.host,
            wire_query.len()
        );
        tls.write_all(req_head.as_bytes()).await?;
        tls.write_all(wire_query).await?;
        tls.flush().await?;

        let mut raw = Vec::with_capacity(2048);
        let mut buf = [0u8; 2048];
        loop {
            let n = tls.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_DOH_RESPONSE_BYTES {
                return Err(CoreError::DnsFailed("DoH response exceeded 64 KB limit"));
            }
            raw.extend_from_slice(&buf[..n]);
        }

        parse_http_doh_response(&raw)
    }
}

/// Parses an HTTP/1.1 DoH response (`200 OK`) and decodes chunked bodies if present.
pub(crate) fn parse_http_doh_response(raw: &[u8]) -> Result<Vec<u8>, CoreError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(CoreError::DnsFailed("incomplete DoH HTTP response headers"))?;

    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| CoreError::DnsFailed("non-UTF-8 DoH HTTP headers"))?;
    let body = &raw[split + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 200 {
        return Err(CoreError::DnsFailed("DoH server returned non-200 status"));
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name_lc = name.trim().to_ascii_lowercase();
            let val_trimmed = val.trim();
            if name_lc == "content-length" {
                content_length = val_trimmed.parse::<usize>().ok();
            } else if name_lc == "transfer-encoding"
                && val_trimmed.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    if is_chunked {
        decode_chunked(body)
    } else if let Some(len) = content_length {
        if body.len() < len {
            return Err(CoreError::DnsFailed("truncated DoH HTTP body"));
        }
        Ok(body[..len].to_vec())
    } else {
        Ok(body.to_vec())
    }
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or(CoreError::DnsFailed("malformed chunked DoH body"))?;
        let size_str = std::str::from_utf8(&data[..line_end])
            .map_err(|_| CoreError::DnsFailed("invalid chunk size encoding"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| CoreError::DnsFailed("invalid hex chunk size"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err(CoreError::DnsFailed("truncated chunked DoH payload"));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_content_length_http_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 4\r\n\r\n\x01\x02\x03\x04";
        assert_eq!(parse_http_doh_response(raw).unwrap(), vec![1, 2, 3, 4]);
    }

    #[test]
    fn parses_chunked_http_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n\xaa\xbb\r\n2\r\n\xcc\xdd\r\n0\r\n\r\n";
        assert_eq!(
            parse_http_doh_response(raw).unwrap(),
            vec![0xaa, 0xbb, 0xcc, 0xdd]
        );
    }

    #[test]
    fn rejects_non_200_http_response() {
        let raw = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
        assert!(matches!(
            parse_http_doh_response(raw),
            Err(CoreError::DnsFailed(_))
        ));
    }
}
