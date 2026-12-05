use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use crate::error::CoreError;

/// Direct-IP DoH upstream endpoint (requires no OS UDP port 53 bootstrap lookup).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohEndpoint {
    pub addr: SocketAddr,
    pub host: String,
    pub path: String,
}

impl DohEndpoint {
    /// Creates a DoH endpoint anchored to a literal IP socket address.
    pub fn new(addr: SocketAddr, host: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            addr,
            host: host.into(),
            path: path.into(),
        }
    }
}

/// Built-in privacy-preserving DoH providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DohProvider {
    #[default]
    Cloudflare,
    Quad9,
}

impl DohProvider {
    /// Returns direct-IP DoH endpoints so bootstrapping never touches OS UDP port 53.
    pub fn endpoints(self) -> Vec<DohEndpoint> {
        match self {
            Self::Cloudflare => vec![
                DohEndpoint::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
                    "cloudflare-dns.com",
                    "/dns-query",
                ),
                DohEndpoint::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)), 443),
                    "cloudflare-dns.com",
                    "/dns-query",
                ),
            ],
            Self::Quad9 => vec![
                DohEndpoint::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 443),
                    "dns.quad9.net",
                    "/dns-query",
                ),
                DohEndpoint::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(149, 112, 112, 112)), 443),
                    "dns.quad9.net",
                    "/dns-query",
                ),
            ],
        }
    }
}

/// Configuration for the local proxy server, DoH resolver, and fail-closed kill switch.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Local loopback socket address to listen on (must be loopback in normal operation).
    pub listen_addr: SocketAddr,
    /// Ordered DoH upstream endpoints.
    pub doh_endpoints: Vec<DohEndpoint>,
    /// Timeout for a single DoH upstream query.
    pub doh_timeout: Duration,
    /// Timeout for connecting to the resolved upstream TCP target.
    pub connect_timeout: Duration,
    /// Maximum number of hostnames retained in the in-memory DNS cache.
    pub max_cache_entries: usize,
    /// When true, any DoH failure automatically trips the fail-closed kill switch.
    pub trip_kill_switch_on_dns_failure: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 9050),
            doh_endpoints: DohProvider::Cloudflare.endpoints(),
            doh_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(10),
            max_cache_entries: 1024,
            trip_kill_switch_on_dns_failure: true,
        }
    }
}

impl ProxyConfig {
    /// Creates a config using one of the built-in DoH providers.
    pub fn with_provider(listen_addr: SocketAddr, provider: DohProvider) -> Self {
        Self {
            listen_addr,
            doh_endpoints: provider.endpoints(),
            ..Self::default()
        }
    }
}

/// Supported privacy-respecting default search engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SearchEngine {
    #[default]
    DuckDuckGo,
    Startpage,
    Brave,
}

impl SearchEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DuckDuckGo => "duckduckgo",
            Self::Startpage => "startpage",
            Self::Brave => "brave",
        }
    }

    pub fn policy_name(self) -> &'static str {
        match self {
            Self::DuckDuckGo => "DuckDuckGo",
            Self::Startpage => "Startpage",
            Self::Brave => "Brave",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "duckduckgo" | "ddg" => Ok(Self::DuckDuckGo),
            "startpage" => Ok(Self::Startpage),
            "brave" => Ok(Self::Brave),
            _ => Err(CoreError::InvalidProxyRequest("unknown search engine")),
        }
    }
}

/// HTTPS-Only enforcement level applied by the desktop/mobile engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpsOnlyLevel {
    #[default]
    Strict,
    Relaxed,
    Off,
}

impl HttpsOnlyLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Relaxed => "relaxed",
            Self::Off => "off",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "relaxed" => Ok(Self::Relaxed),
            "off" => Ok(Self::Off),
            _ => Err(CoreError::InvalidProxyRequest("unknown https_only level")),
        }
    }
}

/// Per-category Clear-on-Exit rules (all enabled by default per SECURITY_SPEC.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClearOnExitRules {
    pub clear_history: bool,
    pub clear_cookies: bool,
    pub clear_cache: bool,
    pub clear_downloads: bool,
    pub shred_vault_ram: bool,
}

impl Default for ClearOnExitRules {
    fn default() -> Self {
        Self {
            clear_history: true,
            clear_cookies: true,
            clear_cache: true,
            clear_downloads: true,
            shred_vault_ram: true,
        }
    }
}

/// Shared runtime settings exposed to Desktop & Android settings UIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSettings {
    pub search_engine: SearchEngine,
    pub https_only: HttpsOnlyLevel,
    pub doh_url: String,
    pub bridge_line: Option<String>,
    pub letterboxing: bool,
    pub clear_on_exit: ClearOnExitRules,
}

impl Default for RuntimeSettings {
    fn default() -> Self {
        Self {
            search_engine: SearchEngine::DuckDuckGo,
            https_only: HttpsOnlyLevel::Strict,
            doh_url: "https://1.1.1.1/dns-query".to_string(),
            bridge_line: None,
            letterboxing: false,
            clear_on_exit: ClearOnExitRules::default(),
        }
    }
}

/// Parses a preset (`cloudflare`, `quad9`) or literal-IP `https://<ip>[:port]/path` DoH URL
/// so DoH bootstrapping never falls back to OS UDP port 53.
pub fn parse_doh_endpoints(raw: &str) -> Result<Vec<DohEndpoint>, CoreError> {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "cloudflare" | "https://1.1.1.1/dns-query" => {
            return Ok(DohProvider::Cloudflare.endpoints())
        }
        "quad9" | "https://9.9.9.9/dns-query" => return Ok(DohProvider::Quad9.endpoints()),
        _ => {}
    }

    let rest = trimmed
        .strip_prefix("https://")
        .ok_or(CoreError::InvalidProxyRequest(
            "custom DoH URL must use https://",
        ))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/dns-query"),
    };
    let (ip, port) = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or(CoreError::InvalidProxyRequest("invalid IPv6 DoH authority"))?;
        let ip: IpAddr = authority[1..end]
            .parse()
            .map_err(|_| CoreError::InvalidProxyRequest("DoH host must be a literal IP"))?;
        let after = &authority[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| CoreError::InvalidProxyRequest("invalid DoH port"))?,
            None if after.is_empty() => 443,
            None => return Err(CoreError::InvalidProxyRequest("invalid DoH authority")),
        };
        (ip, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let ip: IpAddr = h
            .parse()
            .map_err(|_| CoreError::InvalidProxyRequest("DoH host must be a literal IP"))?;
        let port = p
            .parse::<u16>()
            .map_err(|_| CoreError::InvalidProxyRequest("invalid DoH port"))?;
        (ip, port)
    } else {
        let ip: IpAddr = authority
            .parse()
            .map_err(|_| CoreError::InvalidProxyRequest("DoH host must be a literal IP"))?;
        (ip, 443)
    };
    if port == 0 {
        return Err(CoreError::InvalidProxyRequest("DoH port 0 not allowed"));
    }
    Ok(vec![DohEndpoint::new(
        SocketAddr::new(ip, port),
        ip.to_string(),
        path,
    )])
}
