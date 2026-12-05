//! `butterbuster-core`: shared privacy proxy, DoH resolver, and fail-closed kill switch.

pub mod config;
pub mod dns;
pub mod error;
pub mod kill_switch;
pub mod proxy;

pub use config::{DohEndpoint, DohProvider, ProxyConfig};
pub use dns::cache::DnsCache;
pub use dns::doh::{DohTransport, RustlsDohTransport};
pub use dns::{DnsResolver, DohResolver};
pub use error::CoreError;
pub use kill_switch::{KillSwitch, KillSwitchStats};
pub use proxy::ProxyServer;
