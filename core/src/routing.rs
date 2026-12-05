use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::auth::AuthState;
use crate::dns::doh::{build_rustls_connector, BoxFuture};
use crate::dns::DnsResolver;
use crate::error::CoreError;
use crate::kill_switch::KillSwitch;
use crate::proxy::connect_addr_list;
use crate::stats::RuntimeCounters;

/// Unified async stream trait returned by all routing modes.
pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

/// Heap-boxed bidirectional transport stream.
pub type BoxedStream = Box<dyn AsyncStream>;

/// Pluggable transport options for censorship-resistant Tor bridges (`StealthOnion`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluggableTransport {
    None,
    Obfs4 { transport_bin: Option<String> },
    Snowflake { transport_bin: Option<String> },
    WebTunnel { transport_bin: Option<String> },
}

/// Tor bridge configuration used when `RoutingMode::StealthOnion` routes through a bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeConfig {
    pub bridge_line: String,
    pub transport: PluggableTransport,
}

impl BridgeConfig {
    /// Validates a non-empty Tor bridge line (e.g. `obfs4 <ip:port> <fp> cert=... iat-mode=0`).
    pub fn new(
        bridge_line: impl Into<String>,
        transport: PluggableTransport,
    ) -> Result<Self, CoreError> {
        let line = bridge_line.into();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
            return Err(CoreError::InvalidProxyRequest("invalid Tor bridge line"));
        }
        Ok(Self {
            bridge_line: trimmed.to_string(),
            transport,
        })
    }
}

/// Pro multi-hop relay transport protocol selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayProtocol {
    Socks5OverTls,
    WireGuard,
    Mixnet,
}

/// Active privacy routing mode shared by Desktop and Android.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RoutingMode {
    /// Direct `rustls` TLS / TCP connections resolved strictly via DoH + Blocker.
    #[default]
    FastEncrypted,
    /// Feature-gated `arti-client` Tor onion routing with optional bridge / PT config.
    StealthOnion { bridge: Option<BridgeConfig> },
    /// Multi-hop Pro relay (SOCKS5-over-TLS, WireGuard, or Mixnet connector).
    MultiHopPro {
        entry_relay: SocketAddr,
        entry_sni: String,
        protocol: RelayProtocol,
    },
}

/// Lightweight tag representing the current routing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutingModeKind {
    FastEncrypted,
    StealthOnion,
    MultiHopPro,
}

impl RoutingModeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FastEncrypted => "fast_encrypted",
            Self::StealthOnion => "stealth_onion",
            Self::MultiHopPro => "multi_hop_pro",
        }
    }
}

impl RoutingMode {
    pub fn kind(&self) -> RoutingModeKind {
        match self {
            Self::FastEncrypted => RoutingModeKind::FastEncrypted,
            Self::StealthOnion { .. } => RoutingModeKind::StealthOnion,
            Self::MultiHopPro { .. } => RoutingModeKind::MultiHopPro,
        }
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        if let Self::MultiHopPro {
            entry_relay,
            entry_sni,
            ..
        } = self
        {
            if entry_relay.port() == 0 || entry_sni.trim().is_empty() {
                return Err(CoreError::InvalidProxyRequest(
                    "invalid MultiHopPro relay config",
                ));
            }
        }
        Ok(())
    }
}

/// Request parameters passed to a `MultiHopConnector`.
#[derive(Debug, Clone, Copy)]
pub struct RelayTarget<'a> {
    pub entry_relay: SocketAddr,
    pub entry_sni: &'a str,
    pub protocol: RelayProtocol,
    pub target_host: &'a str,
    pub target_port: u16,
    pub auth_header: Option<&'a str>,
    pub connect_timeout: Duration,
}

/// Clean connector trait for Multi-Hop Pro relays (WireGuard / SOCKS5-over-TLS / Mixnet).
pub trait MultiHopConnector: Send + Sync {
    fn connect_via_relay<'a>(
        &'a self,
        target: RelayTarget<'a>,
    ) -> BoxFuture<'a, Result<BoxedStream, CoreError>>;
}

/// Default `rustls` + SOCKS5-over-TLS relay connector for `RoutingMode::MultiHopPro`.
#[derive(Clone)]
pub struct TlsSocks5RelayConnector;

impl MultiHopConnector for TlsSocks5RelayConnector {
    fn connect_via_relay<'a>(
        &'a self,
        target: RelayTarget<'a>,
    ) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
        Box::pin(async move {
            if target.protocol != RelayProtocol::Socks5OverTls {
                return Err(CoreError::UnsupportedCommand(
                    "WireGuard/Mixnet require external tunnel connector",
                ));
            }
            if target.target_host.len() > 253 || target.target_host.is_empty() {
                return Err(CoreError::InvalidProxyRequest(
                    "invalid MultiHopPro target host",
                ));
            }

            let tcp = timeout(
                target.connect_timeout,
                TcpStream::connect(target.entry_relay),
            )
            .await
            .map_err(|_| CoreError::Timeout("relay TCP connect"))??;
            let connector = build_rustls_connector();
            let sni = ServerName::try_from(target.entry_sni.to_string())
                .map_err(|_| CoreError::InvalidProxyRequest("invalid relay SNI"))?;
            let mut tls = timeout(target.connect_timeout, connector.connect(sni, tcp))
                .await
                .map_err(|_| CoreError::Timeout("relay TLS handshake"))??;

            // SOCKS5 client handshake over TLS tunnel (relay performs exit DNS resolution).
            tls.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut sel = [0u8; 2];
            tls.read_exact(&mut sel).await?;
            if sel != [0x05, 0x00] {
                return Err(CoreError::InvalidProxyRequest(
                    "relay rejected SOCKS5 no-auth",
                ));
            }

            let mut req = Vec::with_capacity(7 + target.target_host.len());
            req.extend_from_slice(&[0x05, 0x01, 0x00]);
            if let Ok(ip) = target.target_host.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => {
                        req.push(0x01);
                        req.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        req.push(0x04);
                        req.extend_from_slice(&v6.octets());
                    }
                }
            } else {
                req.push(0x03);
                req.push(target.target_host.len() as u8);
                req.extend_from_slice(target.target_host.as_bytes());
            }
            req.extend_from_slice(&target.target_port.to_be_bytes());
            tls.write_all(&req).await?;
            tls.flush().await?;

            let mut rep_head = [0u8; 4];
            tls.read_exact(&mut rep_head).await?;
            if rep_head[0] != 0x05 || rep_head[1] != 0x00 {
                return Err(CoreError::InvalidProxyRequest(
                    "relay SOCKS5 CONNECT failed",
                ));
            }
            match rep_head[3] {
                0x01 => {
                    let mut tail = [0u8; 6];
                    tls.read_exact(&mut tail).await?;
                }
                0x04 => {
                    let mut tail = [0u8; 18];
                    tls.read_exact(&mut tail).await?;
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    tls.read_exact(&mut len).await?;
                    let mut tail = vec![0u8; (len[0] as usize) + 2];
                    tls.read_exact(&mut tail).await?;
                }
                _ => return Err(CoreError::InvalidProxyRequest("invalid relay SOCKS5 ATYP")),
            }

            let stream: BoxedStream = Box::new(tls);
            Ok(stream)
        })
    }
}

/// Manages active `RoutingMode`, circuit rotation, Tor client lifecycle, and state shredding.
pub struct RoutingController {
    mode: RwLock<RoutingMode>,
    kill_switch: Arc<KillSwitch>,
    counters: Arc<RuntimeCounters>,
    auth: Arc<AuthState>,
    multihop_connector: Arc<dyn MultiHopConnector>,
    #[cfg(feature = "tor")]
    tor_client: tokio::sync::Mutex<
        Option<Arc<arti_client::TorClient<tor_rtcompat::tokio::TokioRustlsRuntime>>>,
    >,
}

impl RoutingController {
    pub fn new(
        initial_mode: RoutingMode,
        kill_switch: Arc<KillSwitch>,
        counters: Arc<RuntimeCounters>,
        auth: Arc<AuthState>,
    ) -> Self {
        Self::with_connector(
            initial_mode,
            kill_switch,
            counters,
            auth,
            Arc::new(TlsSocks5RelayConnector),
        )
    }

    pub fn with_connector(
        initial_mode: RoutingMode,
        kill_switch: Arc<KillSwitch>,
        counters: Arc<RuntimeCounters>,
        auth: Arc<AuthState>,
        multihop_connector: Arc<dyn MultiHopConnector>,
    ) -> Self {
        Self {
            mode: RwLock::new(initial_mode),
            kill_switch,
            counters,
            auth,
            multihop_connector,
            #[cfg(feature = "tor")]
            tor_client: tokio::sync::Mutex::new(None),
        }
    }

    /// Switches routing mode, bumping circuit epoch cleanly.
    pub fn set_mode(&self, next: RoutingMode) -> Result<(), CoreError> {
        next.validate()?;
        let mut guard = self
            .mode
            .write()
            .map_err(|_| CoreError::InvalidProxyRequest("routing mode lock poisoned"))?;
        *guard = next;
        self.counters.bump_circuit_epoch();
        Ok(())
    }

    /// Returns a clone of the current `RoutingMode`.
    pub fn mode(&self) -> RoutingMode {
        self.mode
            .read()
            .map(|g| g.clone())
            .unwrap_or(RoutingMode::FastEncrypted)
    }

    /// Returns the lightweight kind tag for the current `RoutingMode`.
    pub fn mode_kind(&self) -> RoutingModeKind {
        self.mode
            .read()
            .map(|g| g.kind())
            .unwrap_or(RoutingModeKind::FastEncrypted)
    }

    /// Rotates circuit isolation epoch (and isolates the Arti Tor client when `tor` is enabled).
    pub fn rotate_circuit(&self) -> u64 {
        #[cfg(feature = "tor")]
        if let Ok(mut guard) = self.tor_client.try_lock() {
            if let Some(client) = guard.take() {
                *guard = Some(client.isolated_client());
            }
        }
        self.counters.bump_circuit_epoch()
    }

    /// Drops ephemeral Tor handles, resets routing to `FastEncrypted`, and bumps circuit epoch.
    pub fn shred_state(&self) {
        #[cfg(feature = "tor")]
        if let Ok(mut guard) = self.tor_client.try_lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.mode.write() {
            *guard = RoutingMode::FastEncrypted;
        }
        self.counters.bump_circuit_epoch();
    }

    /// Opens an outbound stream using the active `RoutingMode` (fail-closed on errors).
    pub async fn connect(
        &self,
        resolver: &dyn DnsResolver,
        host: &str,
        port: u16,
        connect_timeout: Duration,
    ) -> Result<BoxedStream, CoreError> {
        self.kill_switch.check()?;

        match self.mode() {
            RoutingMode::FastEncrypted => {
                let addrs = resolver.resolve_host(host, port).await?;
                let tcp = connect_addr_list(&addrs, connect_timeout).await?;
                let stream: BoxedStream = Box::new(tcp);
                Ok(stream)
            }
            RoutingMode::StealthOnion { bridge } => {
                self.connect_tor(host, port, bridge.as_ref(), connect_timeout)
                    .await
            }
            RoutingMode::MultiHopPro {
                entry_relay,
                entry_sni,
                protocol,
            } => {
                let auth_header = self.auth.authorization_header();
                self.multihop_connector
                    .connect_via_relay(RelayTarget {
                        entry_relay,
                        entry_sni: &entry_sni,
                        protocol,
                        target_host: host,
                        target_port: port,
                        auth_header: auth_header.as_deref().map(String::as_str),
                        connect_timeout,
                    })
                    .await
            }
        }
    }

    #[cfg(feature = "tor")]
    async fn connect_tor(
        &self,
        host: &str,
        port: u16,
        bridge: Option<&BridgeConfig>,
        connect_timeout: Duration,
    ) -> Result<BoxedStream, CoreError> {
        use arti_client::config::{BoolOrAuto, BridgeConfigBuilder, CfgPath, TorClientConfig};
        use arti_client::TorClient;
        use tor_rtcompat::tokio::TokioRustlsRuntime;

        let client = {
            let mut guard = self.tor_client.lock().await;
            if let Some(existing) = guard.as_ref() {
                Arc::clone(existing)
            } else {
                let mut builder = TorClientConfig::builder();
                if let Some(b) = bridge {
                    let parsed: BridgeConfigBuilder = b
                        .bridge_line
                        .parse()
                        .map_err(|_| CoreError::InvalidProxyRequest("invalid Tor bridge line"))?;
                    builder.bridges().bridges().push(parsed);
                    builder.bridges().enabled(BoolOrAuto::Explicit(true));

                    let mut pt_opt: Option<(&str, &Option<String>)> = None;
                    match &b.transport {
                        PluggableTransport::None => {}
                        PluggableTransport::Obfs4 { transport_bin } => {
                            pt_opt = Some(("obfs4", transport_bin));
                        }
                        PluggableTransport::Snowflake { transport_bin } => {
                            pt_opt = Some(("snowflake", transport_bin));
                        }
                        PluggableTransport::WebTunnel { transport_bin } => {
                            pt_opt = Some(("webtunnel", transport_bin));
                        }
                    }
                    if let Some((proto, Some(bin_path))) = pt_opt {
                        let mut pt = arti_client::config::pt::TransportConfigBuilder::default();
                        let proto_parsed = proto.parse().map_err(|_| {
                            CoreError::InvalidProxyRequest("invalid pluggable transport name")
                        })?;
                        pt.protocols(vec![proto_parsed])
                            .path(CfgPath::new(bin_path.clone()))
                            .run_on_startup(true);
                        builder.bridges().transports().push(pt);
                    }
                }
                let cfg = builder
                    .build()
                    .map_err(|_| CoreError::InvalidProxyRequest("invalid Tor client config"))?;
                let rt = TokioRustlsRuntime::current().map_err(|_| {
                    CoreError::UnsupportedCommand("TokioRustlsRuntime not active for Tor")
                })?;
                let bootstrapped = timeout(
                    connect_timeout.max(Duration::from_secs(30)),
                    TorClient::with_runtime(rt)
                        .config(cfg)
                        .create_bootstrapped(),
                )
                .await
                .map_err(|_| CoreError::Timeout("Tor bootstrap"))?
                .map_err(|_| CoreError::DnsFailed("Tor bootstrap failed"))?;
                *guard = Some(Arc::clone(&bootstrapped));
                bootstrapped
            }
        };

        let stream = timeout(connect_timeout, client.connect((host, port)))
            .await
            .map_err(|_| CoreError::Timeout("Tor stream connect"))?
            .map_err(|_| CoreError::DnsFailed("Tor circuit connect failed"))?;
        let boxed: BoxedStream = Box::new(stream);
        Ok(boxed)
    }

    #[cfg(not(feature = "tor"))]
    async fn connect_tor(
        &self,
        _host: &str,
        _port: u16,
        _bridge: Option<&BridgeConfig>,
        _connect_timeout: Duration,
    ) -> Result<BoxedStream, CoreError> {
        // Strict fail-closed: never fall back to clearnet if StealthOnion was requested without tor feature.
        Err(CoreError::UnsupportedCommand(
            "StealthOnion requires building with the 'tor' Cargo feature",
        ))
    }
}

/// Formats an `IpAddr` into a canonical `SocketAddr` when literal IP routing is needed.
#[allow(dead_code)]
pub(crate) fn literal_socket_addr(ip: IpAddr, port: u16) -> SocketAddr {
    match ip {
        IpAddr::V4(v4) => SocketAddr::new(IpAddr::V4(Ipv4Addr::from(v4.octets())), port),
        IpAddr::V6(v6) => SocketAddr::new(IpAddr::V6(Ipv6Addr::from(v6.octets())), port),
    }
}
