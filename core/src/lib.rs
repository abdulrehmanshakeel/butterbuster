//! `butterbuster-core`: shared privacy proxy, DoH resolver, blocker, URL sanitizer, vault crypto, routing, and fail-closed kill switch.

pub mod auth;
pub mod blocker;
pub mod config;
pub mod control;
pub mod dns;
pub mod engine;
pub mod error;
pub mod kill_switch;
pub mod proxy;
pub mod routing;
pub mod sandbox;
pub mod sanitizer;
pub mod stats;
pub mod updater;
pub mod vault;

/// Shared anti-fingerprinting & WebRTC guard script injected by both Desktop and Android shells.
pub const PRIVACY_SHIELD_JS: &str = include_str!("../../assets/js/privacy_shield.js");

pub use auth::{
    format_account_code, generate_account_code, validate_account_code, AuthState, ProFeature,
};
pub use blocker::updater::{
    parse_filter_list, BlocklistUpdater, RustlsUpdateTransport, UpdateTransport,
};
pub use blocker::{BlockCategory, BlockStats, DomainBlocker};
pub use config::{
    parse_doh_endpoints, ClearOnExitRules, DohEndpoint, DohProvider, HttpsOnlyLevel, ProxyConfig,
    RuntimeSettings, SearchEngine,
};
pub use control::ControlServer;
pub use dns::cache::DnsCache;
pub use dns::doh::{DohTransport, RustlsDohTransport};
pub use dns::{DnsResolver, DohResolver};
pub use engine::ButterBusterEngine;
pub use error::CoreError;
pub use kill_switch::{KillSwitch, KillSwitchStats};
pub use proxy::ProxyServer;
pub use routing::{
    BridgeConfig, MultiHopConnector, PluggableTransport, RelayProtocol, RelayTarget,
    RoutingController, RoutingMode, RoutingModeKind, TlsSocks5RelayConnector,
};
pub use sandbox::{
    docker_run_args, SandboxBackend, SandboxManager, SandboxMode, SandboxSessionInfo,
};
pub use sanitizer::{sanitize_url, sanitize_url_string, SanitizeResult};
pub use stats::{RuntimeCounters, RuntimeStats};
pub use updater::{
    fetch_and_verify_update, verify_manifest_signature, verify_payload_sha256, UpdateCheckResult,
    UpdateManifest, DEFAULT_UPDATE_PUBKEY,
};
pub use vault::{open_vault, seal_vault};
