use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::auth::AuthState;
use crate::blocker::{BlockCategory, DomainBlocker};
use crate::config::ProxyConfig;
use crate::dns::cache::DnsCache;
use crate::dns::{DnsResolver, DohResolver};
use crate::error::CoreError;
use crate::kill_switch::KillSwitch;
use crate::proxy::ProxyServer;
use crate::routing::{RoutingController, RoutingMode, RoutingModeKind};
use crate::sanitizer::{sanitize_url, SanitizeResult};
use crate::stats::{RuntimeCounters, RuntimeStats};
use crate::vault::{open_vault, seal_vault};

/// Single reusable ButterBuster engine coordinator shared across Desktop and Android.
pub struct ButterBusterEngine {
    config: ProxyConfig,
    kill_switch: Arc<KillSwitch>,
    dns_cache: Arc<DnsCache>,
    blocker: Arc<DomainBlocker>,
    auth: Arc<AuthState>,
    counters: Arc<RuntimeCounters>,
    routing: Arc<RoutingController>,
    resolver: Arc<dyn DnsResolver>,
    shred_epoch: AtomicU64,
}

impl ButterBusterEngine {
    /// Initializes a new engine with starter blocklist, DoH resolver, and `FastEncrypted` mode.
    pub fn new(config: ProxyConfig) -> Result<Self, CoreError> {
        let blocker = Arc::new(DomainBlocker::starter()?);
        let kill_switch = Arc::new(KillSwitch::new());
        let dns_cache = Arc::new(DnsCache::new(config.max_cache_entries));
        let resolver: Arc<dyn DnsResolver> = Arc::new(DohResolver::new(
            config.doh_endpoints.clone(),
            config.doh_timeout,
            config.trip_kill_switch_on_dns_failure,
            Arc::clone(&dns_cache),
            Arc::clone(&kill_switch),
        ));
        Ok(Self::with_components(
            config,
            resolver,
            dns_cache,
            kill_switch,
            blocker,
        ))
    }

    /// Initializes an engine with caller-supplied components (for tests or custom transports).
    pub fn with_components(
        config: ProxyConfig,
        resolver: Arc<dyn DnsResolver>,
        dns_cache: Arc<DnsCache>,
        kill_switch: Arc<KillSwitch>,
        blocker: Arc<DomainBlocker>,
    ) -> Self {
        let auth = Arc::new(AuthState::new());
        let counters = Arc::new(RuntimeCounters::new());
        let routing = Arc::new(RoutingController::new(
            RoutingMode::FastEncrypted,
            Arc::clone(&kill_switch),
            Arc::clone(&counters),
            Arc::clone(&auth),
        ));
        Self {
            config,
            kill_switch,
            dns_cache,
            blocker,
            auth,
            counters,
            routing,
            resolver,
            shred_epoch: AtomicU64::new(0),
        }
    }

    /// Starts the local `127.0.0.1` HTTP CONNECT + SOCKS5 proxy bound to this engine.
    pub async fn start_proxy(&self) -> Result<ProxyServer, CoreError> {
        ProxyServer::start_with_engine(
            self.config.clone(),
            Arc::clone(&self.resolver),
            Arc::clone(&self.dns_cache),
            Arc::clone(&self.kill_switch),
            Arc::clone(&self.blocker),
            Arc::clone(&self.routing),
            Arc::clone(&self.counters),
        )
        .await
    }

    pub fn set_routing_mode(&self, mode: RoutingMode) -> Result<(), CoreError> {
        self.routing.set_mode(mode)
    }

    pub fn routing_mode(&self) -> RoutingMode {
        self.routing.mode()
    }

    pub fn routing_mode_kind(&self) -> RoutingModeKind {
        self.routing.mode_kind()
    }

    /// Rotates active circuit/isolation epoch and clears cached DNS entries.
    pub fn rotate_circuit(&self) -> u64 {
        self.dns_cache.clear();
        self.routing.rotate_circuit()
    }

    /// Shreds all RAM-resident session state (DNS cache, auth token/code, recent blocks, Tor state, byte counters).
    pub fn shred_state(&self) {
        self.dns_cache.clear();
        self.auth.clear();
        self.blocker.clear_recent();
        self.counters.reset_bytes();
        self.routing.shred_state();
        self.shred_epoch.fetch_add(1, Ordering::Release);
    }

    pub fn shred_epoch(&self) -> u64 {
        self.shred_epoch.load(Ordering::Acquire)
    }

    pub fn set_blocker_enabled(&self, enabled: bool) {
        self.blocker.set_enabled(enabled);
    }

    pub fn is_blocker_enabled(&self) -> bool {
        self.blocker.is_enabled()
    }

    pub fn recent_blocked(&self) -> Vec<(String, BlockCategory)> {
        self.blocker.recent_blocked()
    }

    pub fn set_account_session(
        &self,
        account_code: &str,
        bearer_token: &str,
    ) -> Result<String, CoreError> {
        self.auth.set_session(account_code, bearer_token)
    }

    pub fn is_authenticated(&self) -> bool {
        self.auth.is_authenticated()
    }

    pub fn engage_kill_switch(&self) {
        self.kill_switch.engage();
    }

    pub fn reset_kill_switch(&self) {
        self.kill_switch.reset();
    }

    pub fn sanitize_url(&self, raw_url: &str) -> SanitizeResult {
        sanitize_url(raw_url)
    }

    pub fn seal_vault(&self, passphrase: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        seal_vault(passphrase, plaintext)
    }

    pub fn open_vault(
        &self,
        passphrase: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        open_vault(passphrase, sealed)
    }

    pub fn stats(&self) -> RuntimeStats {
        RuntimeStats::from_parts(
            self.routing.mode_kind(),
            &self.counters,
            self.kill_switch.stats(),
            self.blocker.stats(),
            self.blocker.is_enabled(),
        )
    }

    pub fn kill_switch(&self) -> &Arc<KillSwitch> {
        &self.kill_switch
    }

    pub fn dns_cache(&self) -> &Arc<DnsCache> {
        &self.dns_cache
    }

    pub fn blocker(&self) -> &Arc<DomainBlocker> {
        &self.blocker
    }

    pub fn auth(&self) -> &Arc<AuthState> {
        &self.auth
    }

    pub fn counters(&self) -> &Arc<RuntimeCounters> {
        &self.counters
    }

    pub fn routing(&self) -> &Arc<RoutingController> {
        &self.routing
    }
}
