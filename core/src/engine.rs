use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::auth::AuthState;
use crate::blocker::updater::{BlocklistUpdater, RustlsUpdateTransport, UpdateTransport};
use crate::blocker::{BlockCategory, DomainBlocker};
use crate::config::{parse_doh_endpoints, ProxyConfig, RuntimeSettings};
use crate::dns::cache::DnsCache;
use crate::dns::{DnsResolver, DohResolver};
use crate::error::CoreError;
use crate::kill_switch::KillSwitch;
use crate::proxy::ProxyServer;
use crate::routing::{
    BridgeConfig, PluggableTransport, RoutingController, RoutingMode, RoutingModeKind,
};
use crate::sandbox::{SandboxManager, SandboxMode, SandboxSessionInfo};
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
    settings: RwLock<RuntimeSettings>,
    vault_path: RwLock<Option<PathBuf>>,
    update_transport: RwLock<Option<Arc<dyn UpdateTransport>>>,
    sandbox: Arc<SandboxManager>,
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
            settings: RwLock::new(RuntimeSettings::default()),
            vault_path: RwLock::new(None),
            update_transport: RwLock::new(None),
            sandbox: Arc::new(SandboxManager::default()),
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

    /// Shreds all RAM-resident session state (DNS cache, auth token/code, recent blocks, sandboxes, Tor state, byte counters).
    pub fn shred_state(&self) {
        self.dns_cache.clear();
        self.auth.clear();
        self.blocker.clear_recent();
        self.counters.reset_bytes();
        self.routing.shred_state();
        self.sandbox.destroy_all();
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

    /// Configures an optional disk path where ONLY encrypted (`BBV1`) vault bytes may be saved.
    pub fn set_vault_path(&self, path: Option<PathBuf>) {
        if let Ok(mut guard) = self.vault_path.write() {
            *guard = path;
        }
    }

    pub fn has_persisted_vault(&self) -> bool {
        self.vault_path
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|p| p.is_file()))
            .unwrap_or(false)
    }

    /// Encrypts `plaintext` with Argon2id + AES-256-GCM and persists the ciphertext if `vault_path` is set.
    pub fn seal_and_store_vault(
        &self,
        passphrase: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, bool), CoreError> {
        let sealed = seal_vault(passphrase, plaintext)?;
        let maybe_path = self.vault_path.read().ok().and_then(|g| g.clone());
        let saved = if let Some(path) = maybe_path {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, &sealed)?;
            true
        } else {
            false
        };
        Ok((sealed, saved))
    }

    /// Opens either explicit `sealed_opt` bytes or the persisted encrypted `vault_path` file.
    pub fn open_stored_or_given_vault(
        &self,
        passphrase: &[u8],
        sealed_opt: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if let Some(bytes) = sealed_opt {
            return open_vault(passphrase, bytes);
        }
        let path = self
            .vault_path
            .read()
            .ok()
            .and_then(|g| g.clone())
            .ok_or(CoreError::VaultError("no persisted vault file configured"))?;
        let bytes = fs::read(path).map_err(|_| CoreError::VaultError("vault file not found"))?;
        open_vault(passphrase, &bytes)
    }

    /// Deletes any persisted encrypted vault file from disk.
    pub fn wipe_persisted_vault(&self) -> Result<(), CoreError> {
        let maybe_path = self.vault_path.read().ok().and_then(|g| g.clone());
        if let Some(path) = maybe_path {
            if path.exists() {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    pub fn settings(&self) -> RuntimeSettings {
        self.settings.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Validates and applies updated runtime settings (custom DoH, search engine, HTTPS-Only, bridge, clear-on-exit).
    pub fn update_settings(&self, next: RuntimeSettings) -> Result<(), CoreError> {
        let endpoints = parse_doh_endpoints(&next.doh_url)?;
        self.resolver.set_endpoints(endpoints);

        if let Some(ref line) = next.bridge_line {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                let bridge = BridgeConfig::new(trimmed, PluggableTransport::None)?;
                if matches!(self.routing_mode(), RoutingMode::StealthOnion { .. }) {
                    self.routing.set_mode(RoutingMode::StealthOnion {
                        bridge: Some(bridge),
                    })?;
                }
            }
        }

        if let Ok(mut guard) = self.settings.write() {
            *guard = next;
        }
        Ok(())
    }

    /// Installs a custom `UpdateTransport` (used by tests to verify offline blocklist updates).
    pub fn set_update_transport(&self, transport: Arc<dyn UpdateTransport>) {
        if let Ok(mut guard) = self.update_transport.write() {
            *guard = Some(transport);
        }
    }

    /// Fetches and atomically swaps a remote HTTPS blocklist using the fail-closed DoH + rustls stack.
    pub async fn update_blocklist_from_url(&self, url: &str) -> Result<usize, CoreError> {
        struct ArcTransport(Arc<dyn UpdateTransport>);
        impl UpdateTransport for ArcTransport {
            fn fetch_https<'a>(
                &'a self,
                host: &'a str,
                port: u16,
                path: &'a str,
                fetch_timeout: Duration,
            ) -> crate::dns::doh::BoxFuture<'a, Result<String, CoreError>> {
                self.0.fetch_https(host, port, path, fetch_timeout)
            }
        }

        let custom = self.update_transport.read().ok().and_then(|g| g.clone());
        let transport: Arc<dyn UpdateTransport> = custom.unwrap_or_else(|| {
            Arc::new(RustlsUpdateTransport::new(
                Arc::clone(&self.resolver),
                Arc::clone(&self.kill_switch),
            ))
        });

        let updater = BlocklistUpdater::new(
            ArcTransport(transport),
            Arc::clone(&self.kill_switch),
            Duration::from_secs(10),
        );
        updater
            .update_from_url(url, BlockCategory::Tracker, &self.blocker)
            .await
    }

    pub fn blocklist_domain_count(&self) -> usize {
        self.blocker.domain_count()
    }

    /// Fetches and Ed25519-verifies an update manifest over DoH + rustls (zero machine IDs).
    pub async fn check_for_updates(
        &self,
        manifest_url: &str,
        sig_url: &str,
        pubkey_bytes: &[u8; 32],
        current_version: &str,
    ) -> Result<crate::updater::UpdateCheckResult, CoreError> {
        let custom = self.update_transport.read().ok().and_then(|g| g.clone());
        let transport: Arc<dyn UpdateTransport> = custom.unwrap_or_else(|| {
            Arc::new(RustlsUpdateTransport::new(
                Arc::clone(&self.resolver),
                Arc::clone(&self.kill_switch),
            ))
        });
        crate::updater::fetch_and_verify_update(
            transport.as_ref(),
            &self.kill_switch,
            manifest_url,
            sig_url,
            pubkey_bytes,
            current_version,
            Duration::from_secs(10),
        )
        .await
    }

    pub async fn create_sandbox(
        &self,
        raw_url: &str,
        mode: SandboxMode,
    ) -> Result<SandboxSessionInfo, CoreError> {
        self.sandbox
            .create_session(raw_url, mode, &self.kill_switch, &self.blocker)
            .await
    }

    pub fn destroy_sandbox(&self, session_id: &str) -> bool {
        self.sandbox.destroy_session(session_id)
    }

    pub fn list_sandboxes(&self) -> Vec<SandboxSessionInfo> {
        self.sandbox.list_sessions()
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
