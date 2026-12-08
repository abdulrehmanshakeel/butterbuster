use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use butterbuster_core::{
    format_account_code as core_format_account_code,
    generate_account_code as core_generate_account_code, open_vault as core_open_vault,
    sanitize_url_string, seal_vault as core_seal_vault,
    validate_account_code as core_validate_account_code, BridgeConfig, ButterBusterEngine,
    CoreError, DohProvider, PluggableTransport, ProxyConfig, ProxyServer, RelayProtocol,
    RoutingMode, RuntimeStats, PRIVACY_SHIELD_JS,
};

uniffi::setup_scaffolding!();

/// Minimal FFI error enum exposed across Desktop and Android boundaries.
#[derive(Debug, uniffi::Error)]
pub enum FfiError {
    InvalidInput(String),
    CryptoFailed(String),
    RuntimeFailed(String),
}

impl fmt::Display for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::CryptoFailed(msg) => write!(f, "crypto error: {msg}"),
            Self::RuntimeFailed(msg) => write!(f, "runtime error: {msg}"),
        }
    }
}

impl std::error::Error for FfiError {}

impl From<CoreError> for FfiError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::VaultError(m) => Self::CryptoFailed(m.to_string()),
            CoreError::AuthError(m) | CoreError::InvalidProxyRequest(m) => {
                Self::InvalidInput(m.to_string())
            }
            other => Self::RuntimeFailed(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum FfiDohProvider {
    Cloudflare,
    Quad9,
}

impl From<FfiDohProvider> for DohProvider {
    fn from(p: FfiDohProvider) -> Self {
        match p {
            FfiDohProvider::Cloudflare => Self::Cloudflare,
            FfiDohProvider::Quad9 => Self::Quad9,
        }
    }
}

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum FfiRelayProtocol {
    Socks5OverTls,
    WireGuard,
    Mixnet,
}

impl From<FfiRelayProtocol> for RelayProtocol {
    fn from(p: FfiRelayProtocol) -> Self {
        match p {
            FfiRelayProtocol::Socks5OverTls => Self::Socks5OverTls,
            FfiRelayProtocol::WireGuard => Self::WireGuard,
            FfiRelayProtocol::Mixnet => Self::Mixnet,
        }
    }
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiRoutingMode {
    FastEncrypted,
    StealthOnion {
        bridge_line: Option<String>,
        transport: Option<String>,
        transport_bin: Option<String>,
    },
    MultiHopPro {
        entry_relay: String,
        entry_sni: String,
        protocol: FfiRelayProtocol,
    },
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRuntimeStats {
    pub routing_mode: String,
    pub circuit_epoch: u64,
    pub kill_switch_engaged: bool,
    pub blocker_enabled: bool,
    pub active_connections: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub blocked_requests: u64,
    pub blocked_ads: u64,
    pub blocked_trackers: u64,
    pub blocked_malware: u64,
    pub total_blocked: u64,
}

impl From<RuntimeStats> for FfiRuntimeStats {
    fn from(s: RuntimeStats) -> Self {
        Self {
            routing_mode: s.routing_mode.as_str().to_string(),
            circuit_epoch: s.circuit_epoch,
            kill_switch_engaged: s.kill_switch_engaged,
            blocker_enabled: s.blocker_enabled,
            active_connections: s.active_connections,
            bytes_in: s.bytes_in,
            bytes_out: s.bytes_out,
            blocked_requests: s.blocked_requests,
            blocked_ads: s.blocked_ads,
            blocked_trackers: s.blocked_trackers,
            blocked_malware: s.blocked_malware,
            total_blocked: s.total_blocked,
        }
    }
}

/// Thin shared handle over `ButterBusterEngine` + runtime for Android JNI and Desktop FFI.
#[derive(uniffi::Object)]
pub struct ButterBusterHandle {
    runtime: tokio::runtime::Runtime,
    engine: Arc<ButterBusterEngine>,
    server: Mutex<Option<ProxyServer>>,
}

#[uniffi::export]
impl ButterBusterHandle {
    #[uniffi::constructor]
    pub fn new(listen_addr: String, provider: FfiDohProvider) -> Result<Arc<Self>, FfiError> {
        let addr: SocketAddr = listen_addr
            .parse()
            .map_err(|_| FfiError::InvalidInput("invalid listen address".into()))?;
        if !addr.ip().is_loopback() {
            return Err(FfiError::InvalidInput(
                "proxy listen address must be loopback".into(),
            ));
        }

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_io()
            .enable_time()
            .build()
            .map_err(|e| FfiError::RuntimeFailed(e.to_string()))?;
        let engine = Arc::new(ButterBusterEngine::new(ProxyConfig::with_provider(
            addr,
            provider.into(),
        ))?);

        Ok(Arc::new(Self {
            runtime,
            engine,
            server: Mutex::new(None),
        }))
    }

    pub fn start(&self) -> Result<String, FfiError> {
        let mut guard = self
            .server
            .lock()
            .map_err(|_| FfiError::RuntimeFailed("server lock poisoned".into()))?;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.local_addr().to_string());
        }
        let srv = self.runtime.block_on(self.engine.start_proxy())?;
        let bound = srv.local_addr().to_string();
        *guard = Some(srv);
        Ok(bound)
    }

    pub fn stop(&self) {
        if let Ok(mut guard) = self.server.lock() {
            if let Some(srv) = guard.take() {
                self.runtime.block_on(srv.shutdown());
            }
        }
    }

    pub fn set_routing_mode(&self, mode: FfiRoutingMode) -> Result<(), FfiError> {
        let next = match mode {
            FfiRoutingMode::FastEncrypted => RoutingMode::FastEncrypted,
            FfiRoutingMode::StealthOnion {
                bridge_line,
                transport,
                transport_bin,
            } => {
                let bridge = match bridge_line {
                    Some(line) => {
                        let pt = match transport.as_deref() {
                            Some("obfs4") => PluggableTransport::Obfs4 { transport_bin },
                            Some("snowflake") => PluggableTransport::Snowflake { transport_bin },
                            Some("webtunnel") => PluggableTransport::WebTunnel { transport_bin },
                            None | Some("none") => PluggableTransport::None,
                            Some(_) => {
                                return Err(FfiError::InvalidInput(
                                    "unknown pluggable transport".into(),
                                ))
                            }
                        };
                        Some(BridgeConfig::new(line, pt)?)
                    }
                    None => None,
                };
                RoutingMode::StealthOnion { bridge }
            }
            FfiRoutingMode::MultiHopPro {
                entry_relay,
                entry_sni,
                protocol,
            } => {
                let addr: SocketAddr = entry_relay
                    .parse()
                    .map_err(|_| FfiError::InvalidInput("invalid relay address".into()))?;
                RoutingMode::MultiHopPro {
                    entry_relay: addr,
                    entry_sni,
                    protocol: protocol.into(),
                }
            }
        };
        Ok(self.engine.set_routing_mode(next)?)
    }

    pub fn routing_mode(&self) -> String {
        self.engine.routing_mode_kind().as_str().to_string()
    }

    pub fn rotate_circuit(&self) -> u64 {
        self.engine.rotate_circuit()
    }

    pub fn shred_state(&self) {
        self.engine.shred_state();
    }

    pub fn set_account_session(
        &self,
        account_code: String,
        bearer_token: String,
    ) -> Result<String, FfiError> {
        Ok(self
            .engine
            .set_account_session(&account_code, &bearer_token)?)
    }

    pub fn is_pro(&self) -> bool {
        self.engine.auth().is_pro()
    }

    pub fn set_pro_active(&self, active: bool) {
        self.engine.auth().set_pro(active);
    }

    pub fn engage_kill_switch(&self) {
        self.engine.engage_kill_switch();
    }

    pub fn reset_kill_switch(&self) {
        self.engine.reset_kill_switch();
    }

    pub fn set_blocker_enabled(&self, enabled: bool) {
        self.engine.set_blocker_enabled(enabled);
    }

    pub fn stats(&self) -> FfiRuntimeStats {
        self.engine.stats().into()
    }
}

#[uniffi::export]
pub fn sanitize_url(raw_url: String) -> String {
    sanitize_url_string(&raw_url)
}

#[uniffi::export]
pub fn seal_vault(passphrase: String, plaintext: Vec<u8>) -> Result<Vec<u8>, FfiError> {
    Ok(core_seal_vault(passphrase.as_bytes(), &plaintext)?)
}

#[uniffi::export]
pub fn open_vault(passphrase: String, sealed: Vec<u8>) -> Result<Vec<u8>, FfiError> {
    let dec = core_open_vault(passphrase.as_bytes(), &sealed)?;
    Ok(dec.to_vec())
}

#[uniffi::export]
pub fn generate_account_code() -> Result<String, FfiError> {
    let code = core_generate_account_code()?;
    Ok((*code).clone())
}

#[uniffi::export]
pub fn format_account_code(raw: String) -> Result<String, FfiError> {
    Ok(core_format_account_code(&raw)?)
}

#[uniffi::export]
pub fn validate_account_code(raw: String) -> bool {
    core_validate_account_code(&raw)
}

#[uniffi::export]
pub fn privacy_shield_js() -> String {
    PRIVACY_SHIELD_JS.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_vault_account_and_handle_lifecycle() {
        let sealed = seal_vault("passphrase-123".into(), b"bookmark-bytes".to_vec()).unwrap();
        let opened = open_vault("passphrase-123".into(), sealed).unwrap();
        assert_eq!(opened, b"bookmark-bytes");

        let code = generate_account_code().unwrap();
        assert!(validate_account_code(code.clone()));

        let handle =
            ButterBusterHandle::new("127.0.0.1:0".into(), FfiDohProvider::Cloudflare).unwrap();
        let bound = handle.start().unwrap();
        assert!(bound.starts_with("127.0.0.1:"));

        handle
            .set_account_session(code, "tok_ffi_test".into())
            .unwrap();
        handle
            .set_routing_mode(FfiRoutingMode::StealthOnion {
                bridge_line: None,
                transport: None,
                transport_bin: None,
            })
            .unwrap();
        assert_eq!(handle.routing_mode(), "stealth_onion");
        assert!(handle.rotate_circuit() >= 3);

        handle.shred_state();
        assert_eq!(handle.routing_mode(), "fast_encrypted");
        let stats = handle.stats();
        assert_eq!(stats.active_connections, 0);
        assert_eq!(stats.bytes_in, 0);
        assert_eq!(stats.bytes_out, 0);

        handle.stop();
        assert!(privacy_shield_js().contains("RTCPeerConnection"));
        assert_eq!(
            sanitize_url("https://a.test/?utm_source=x&q=1".into()),
            "https://a.test/?q=1"
        );
    }
}
