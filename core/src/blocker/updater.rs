use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::blocker::{normalize_host, BlockCategory, DomainBlocker};
use crate::dns::doh::{build_rustls_connector, BoxFuture};
use crate::dns::DnsResolver;
use crate::error::CoreError;
use crate::kill_switch::KillSwitch;

const MAX_UPDATE_BYTES: usize = 2 * 1024 * 1024;

/// Parsed HTTPS URL components without pulling in the `url` crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpsUrl<'a> {
    pub host: &'a str,
    pub port: u16,
    pub path: &'a str,
}

pub(crate) fn parse_https_url(raw: &str) -> Result<HttpsUrl<'_>, CoreError> {
    let rest = raw
        .strip_prefix("https://")
        .ok_or(CoreError::BlocklistError(
            "blocklist updates require https://",
        ))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(CoreError::BlocklistError(
            "invalid blocklist update authority",
        ));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => {
            let parsed = p
                .parse::<u16>()
                .map_err(|_| CoreError::BlocklistError("invalid update port"))?;
            if parsed == 0 {
                return Err(CoreError::BlocklistError("port 0 not allowed"));
            }
            (h, parsed)
        }
        _ => (authority, 443),
    };
    if host.is_empty() {
        return Err(CoreError::BlocklistError("empty update host"));
    }
    Ok(HttpsUrl { host, port, path })
}

/// Transport trait for privacy-safe HTTPS blocklist fetching.
pub trait UpdateTransport: Send + Sync {
    fn fetch_https<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        path: &'a str,
        fetch_timeout: Duration,
    ) -> BoxFuture<'a, Result<String, CoreError>>;
}

/// Privacy-safe HTTPS fetcher routed strictly through DoH + `KillSwitch` + `rustls`.
///
/// Sends zero cookies, zero device identifiers, and zero OS UDP port 53 queries.
pub struct RustlsUpdateTransport {
    resolver: Arc<dyn DnsResolver>,
    kill_switch: Arc<KillSwitch>,
    connector: TlsConnector,
}

impl RustlsUpdateTransport {
    /// Creates a new fail-closed HTTPS updater transport.
    pub fn new(resolver: Arc<dyn DnsResolver>, kill_switch: Arc<KillSwitch>) -> Self {
        Self {
            resolver,
            kill_switch,
            connector: build_rustls_connector(),
        }
    }

    async fn fetch_inner(&self, host: &str, port: u16, path: &str) -> Result<String, CoreError> {
        self.kill_switch.check()?;
        let addrs = self.resolver.resolve_host(host, port).await?;
        let target = addrs
            .first()
            .copied()
            .ok_or(CoreError::DnsFailed("no addresses for update host"))?;

        let tcp = TcpStream::connect(target).await?;
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| CoreError::BlocklistError("invalid TLS server name"))?;
        let mut tls = self.connector.connect(server_name, tcp).await?;

        // Minimal, non-identifying HTTP/1.1 GET (no cookies, no ETag, no device User-Agent).
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ButterBuster\r\nAccept: text/plain\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;

        let mut raw = Vec::with_capacity(8192);
        let mut buf = [0u8; 4096];
        loop {
            let n = tls.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_UPDATE_BYTES {
                return Err(CoreError::BlocklistError(
                    "blocklist update exceeded 2 MB limit",
                ));
            }
            raw.extend_from_slice(&buf[..n]);
        }

        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(CoreError::BlocklistError("incomplete HTTP update headers"))?;
        let head = std::str::from_utf8(&raw[..split])
            .map_err(|_| CoreError::BlocklistError("non-UTF-8 HTTP update headers"))?;
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if status != 200 {
            return Err(CoreError::BlocklistError(
                "non-200 blocklist update response",
            ));
        }

        String::from_utf8(raw[split + 4..].to_vec())
            .map_err(|_| CoreError::BlocklistError("blocklist body is not valid UTF-8"))
    }
}

impl UpdateTransport for RustlsUpdateTransport {
    fn fetch_https<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        path: &'a str,
        fetch_timeout: Duration,
    ) -> BoxFuture<'a, Result<String, CoreError>> {
        Box::pin(async move {
            timeout(fetch_timeout, self.fetch_inner(host, port, path))
                .await
                .map_err(|_| CoreError::Timeout("blocklist update fetch"))?
        })
    }
}

/// Parses hosts-file (`0.0.0.0 domain`), Adblock (`||domain^`), or plain domain filter lists.
pub fn parse_filter_list(
    raw: &str,
    default_category: BlockCategory,
) -> Vec<(String, BlockCategory)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let no_comment = line.split('#').next().unwrap_or("").trim();
        if no_comment.is_empty() || no_comment.starts_with('!') || no_comment.starts_with('[') {
            continue;
        }

        let token = if let Some(rest) = no_comment
            .strip_prefix("0.0.0.0")
            .or_else(|| no_comment.strip_prefix("127.0.0.1"))
            .or_else(|| no_comment.strip_prefix("::1"))
        {
            rest.split_whitespace().next().unwrap_or("")
        } else if let Some(abp) = no_comment.strip_prefix("||") {
            let domain_part = abp.split('^').next().unwrap_or("");
            if domain_part.contains('/') || domain_part.contains('*') {
                continue;
            }
            domain_part
        } else {
            no_comment.split_whitespace().next().unwrap_or("")
        };

        let lower = token.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "localhost" | "localhost.localdomain" | "local" | "broadcasthost"
        ) {
            continue;
        }

        if let Some(norm) = normalize_host(&lower) {
            out.push((norm, default_category));
        }
    }
    out
}

/// Privacy-safe blocklist updater enforcing HTTPS, KillSwitch, and atomic swap.
pub struct BlocklistUpdater<T: UpdateTransport> {
    transport: T,
    kill_switch: Arc<KillSwitch>,
    fetch_timeout: Duration,
}

impl<T: UpdateTransport> BlocklistUpdater<T> {
    pub fn new(transport: T, kill_switch: Arc<KillSwitch>, fetch_timeout: Duration) -> Self {
        Self {
            transport,
            kill_switch,
            fetch_timeout,
        }
    }

    /// Fetches, parses, validates, and atomically updates `blocker`.
    pub async fn update_from_url(
        &self,
        url: &str,
        category: BlockCategory,
        blocker: &DomainBlocker,
    ) -> Result<usize, CoreError> {
        self.kill_switch.check()?;
        let parsed = parse_https_url(url)?;
        let body = self
            .transport
            .fetch_https(parsed.host, parsed.port, parsed.path, self.fetch_timeout)
            .await?;
        let entries = parse_filter_list(&body, category);
        blocker.replace_from_domains(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockUpdateTransport {
        body: Result<String, CoreError>,
    }

    impl UpdateTransport for MockUpdateTransport {
        fn fetch_https<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
            _path: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<String, CoreError>> {
            Box::pin(async move {
                match &self.body {
                    Ok(s) => Ok(s.clone()),
                    Err(_) => Err(CoreError::BlocklistError("simulated fetch error")),
                }
            })
        }
    }

    #[test]
    fn parses_hosts_adblock_and_plain_domains() {
        let raw = "\
# Comment
! Adblock header
0.0.0.0 localhost
0.0.0.0 ad.example.org # inline comment
127.0.0.1 tracker.example.net
||pixel.example.com^$third-party
||bad.example.com/path/*
clean-domain.org
";
        let parsed = parse_filter_list(raw, BlockCategory::Tracker);
        assert_eq!(
            parsed,
            vec![
                ("ad.example.org".to_string(), BlockCategory::Tracker),
                ("tracker.example.net".to_string(), BlockCategory::Tracker),
                ("pixel.example.com".to_string(), BlockCategory::Tracker),
                ("clean-domain.org".to_string(), BlockCategory::Tracker),
            ]
        );
    }

    #[tokio::test]
    async fn updater_rejects_http_and_respects_kill_switch() {
        let ks = Arc::new(KillSwitch::new());
        let blocker = DomainBlocker::starter().unwrap();
        let initial_count = blocker.domain_count();

        let updater = BlocklistUpdater::new(
            MockUpdateTransport {
                body: Ok("0.0.0.0 new-tracker.test\n".into()),
            },
            Arc::clone(&ks),
            Duration::from_secs(2),
        );

        // Plain HTTP clearnet update must be rejected
        assert!(matches!(
            updater
                .update_from_url(
                    "http://insecure.test/list.txt",
                    BlockCategory::Tracker,
                    &blocker
                )
                .await,
            Err(CoreError::BlocklistError(_))
        ));
        assert_eq!(blocker.domain_count(), initial_count);

        // Kill switch engaged must block update before any fetch
        ks.engage();
        assert!(matches!(
            updater
                .update_from_url(
                    "https://safe.test/list.txt",
                    BlockCategory::Tracker,
                    &blocker
                )
                .await,
            Err(CoreError::KillSwitchEngaged)
        ));

        // Reset kill switch -> update succeeds and atomically swaps table
        ks.reset();
        let count = updater
            .update_from_url(
                "https://safe.test/list.txt",
                BlockCategory::Tracker,
                &blocker,
            )
            .await
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            blocker.check("sub.new-tracker.test"),
            Some(BlockCategory::Tracker)
        );
    }
}
