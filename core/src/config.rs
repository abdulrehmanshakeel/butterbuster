use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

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
