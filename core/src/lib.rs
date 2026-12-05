//! `butterbuster-core`: shared privacy proxy, DoH resolver, domain blocker, URL sanitizer, and fail-closed kill switch.

pub mod blocker;
pub mod config;
pub mod dns;
pub mod error;
pub mod kill_switch;
pub mod proxy;
pub mod sanitizer;

/// Shared anti-fingerprinting & WebRTC guard script injected by both Desktop and Android shells.
pub const PRIVACY_SHIELD_JS: &str = include_str!("../../assets/js/privacy_shield.js");

pub use blocker::updater::{
    parse_filter_list, BlocklistUpdater, RustlsUpdateTransport, UpdateTransport,
};
pub use blocker::{BlockCategory, BlockStats, DomainBlocker};
pub use config::{DohEndpoint, DohProvider, ProxyConfig};
pub use dns::cache::DnsCache;
pub use dns::doh::{DohTransport, RustlsDohTransport};
pub use dns::{DnsResolver, DohResolver};
pub use error::CoreError;
pub use kill_switch::{KillSwitch, KillSwitchStats};
pub use proxy::ProxyServer;
pub use sanitizer::{sanitize_url, sanitize_url_string, SanitizeResult};
