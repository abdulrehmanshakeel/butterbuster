use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Child;
use std::sync::Arc;

use butterbuster_core::{
    ButterBusterEngine, ControlServer, CoreError, DohProvider, ProxyConfig, ProxyServer,
    RoutingMode, RuntimeStats,
};

use crate::job::JobGuard;
use crate::profile::EphemeralProfile;
use crate::runtime::launch_runtime;

/// Errors returned by the Desktop shell lifecycle manager.
#[derive(Debug)]
pub enum DesktopError {
    Core(CoreError),
    Io(io::Error),
}

impl fmt::Display for DesktopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(e) => write!(f, "core error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for DesktopError {}

impl From<CoreError> for DesktopError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl From<io::Error> for DesktopError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Configuration for launching a ButterBuster Desktop browser session.
#[derive(Debug, Clone)]
pub struct DesktopConfig {
    pub proxy_config: ProxyConfig,
    pub enable_control_api: bool,
    pub runtime_binary: Option<PathBuf>,
    pub start_url: Option<String>,
}

impl DesktopConfig {
    /// Creates a loopback-only configuration backed by `butterbuster-core`.
    pub fn with_provider(provider: DohProvider) -> Self {
        Self {
            proxy_config: ProxyConfig::with_provider(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                provider,
            ),
            enable_control_api: true,
            runtime_binary: None,
            start_url: None,
        }
    }
}

/// Supervises the in-process `butterbuster-core` proxy/control plane, ephemeral profile, and
/// Windows Job Object child runtime, guaranteeing zero orphaned processes or disk residue.
pub struct DesktopSession {
    engine: Arc<ButterBusterEngine>,
    proxy: Option<ProxyServer>,
    control: Option<ControlServer>,
    profile: EphemeralProfile,
    job: JobGuard,
    child: Option<Child>,
    runtime_binary: Option<PathBuf>,
    start_url: Option<String>,
}

impl DesktopSession {
    /// Starts `butterbuster-core` with encrypted vault storage under `%LOCALAPPDATA%\ButterBuster\vault.bbv1`
    /// (created on disk ONLY when the user explicitly saves the encrypted vault).
    pub async fn start(cfg: DesktopConfig) -> Result<Self, DesktopError> {
        let engine = Arc::new(ButterBusterEngine::new(cfg.proxy_config.clone())?);
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let vault_file = PathBuf::from(local_app)
                .join("ButterBuster")
                .join("vault.bbv1");
            engine.set_vault_path(Some(vault_file));
        }
        Self::start_with_engine(engine, cfg).await
    }

    /// Starts a session using a pre-constructed `ButterBusterEngine` (useful for tests/custom resolvers).
    pub async fn start_with_engine(
        engine: Arc<ButterBusterEngine>,
        cfg: DesktopConfig,
    ) -> Result<Self, DesktopError> {
        let job = JobGuard::new()?;
        let proxy = engine.start_proxy().await?;
        let proxy_addr = proxy.local_addr();

        let control = if cfg.enable_control_api {
            let ctrl = ControlServer::start(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                Arc::clone(&engine),
            )
            .await?;
            Some(ctrl)
        } else {
            None
        };

        let ctrl_pair = control.as_ref().map(|c| (c.local_addr(), c.bearer_token()));
        let mut settings = engine.settings();
        if matches!(engine.routing_mode(), RoutingMode::StealthOnion { .. }) {
            settings.letterboxing = true;
        }
        let profile = EphemeralProfile::create_with_settings(proxy_addr, ctrl_pair, &settings)?;
        let child = match cfg.runtime_binary.as_deref() {
            Some(bin) => Some(launch_runtime(
                bin,
                &profile,
                cfg.start_url.as_deref(),
                &job,
            )?),
            None => None,
        };

        Ok(Self {
            engine,
            proxy: Some(proxy),
            control,
            profile,
            job,
            child,
            runtime_binary: cfg.runtime_binary,
            start_url: cfg.start_url,
        })
    }

    pub fn engine(&self) -> &Arc<ButterBusterEngine> {
        &self.engine
    }

    pub fn proxy_addr(&self) -> Option<SocketAddr> {
        self.proxy.as_ref().map(ProxyServer::local_addr)
    }

    pub fn control_addr(&self) -> Option<SocketAddr> {
        self.control.as_ref().map(ControlServer::local_addr)
    }

    pub fn control_token(&self) -> Option<&str> {
        self.control.as_ref().map(ControlServer::bearer_token)
    }

    pub fn profile_dir(&self) -> &std::path::Path {
        self.profile.path()
    }

    pub fn stats(&self) -> RuntimeStats {
        self.engine.stats()
    }

    /// Blocks until the supervised browser process exits (no-op if launched in engine-only mode).
    pub fn wait_for_runtime(&mut self) -> io::Result<()> {
        if let Some(child) = self.child.as_mut() {
            let _ = child.wait()?;
        }
        Ok(())
    }

    /// Non-blocking poll for whether the supervised browser process has exited.
    pub fn try_wait_runtime(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(child) => child.try_wait(),
            None => Ok(None),
        }
    }

    /// Terminates running browser processes, shreds RAM state & disk profile, and relaunches cleanly.
    pub async fn shred_and_relaunch(&mut self) -> Result<(), DesktopError> {
        self.cleanup_sync_resources();
        self.profile.shred();
        self.engine.shred_state();

        let proxy_addr = self
            .proxy_addr()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "proxy offline"))?;
        let ctrl_pair = self
            .control
            .as_ref()
            .map(|c| (c.local_addr(), c.bearer_token()));

        let mut settings = self.engine.settings();
        if matches!(self.engine.routing_mode(), RoutingMode::StealthOnion { .. }) {
            settings.letterboxing = true;
        }
        self.profile = EphemeralProfile::create_with_settings(proxy_addr, ctrl_pair, &settings)?;
        if let Some(bin) = self.runtime_binary.as_deref() {
            self.child = Some(launch_runtime(
                bin,
                &self.profile,
                self.start_url.as_deref(),
                &self.job,
            )?);
        }
        Ok(())
    }

    /// Terminates child processes, stops proxy/control servers, shreds RAM state, and deletes profile.
    pub async fn shutdown(mut self) {
        self.cleanup_sync_resources();
        if let Some(ctrl) = self.control.take() {
            ctrl.shutdown().await;
        }
        if let Some(srv) = self.proxy.take() {
            srv.shutdown().await;
        }
        self.engine.shred_state();
        self.profile.shred();
    }

    fn cleanup_sync_resources(&mut self) {
        self.job.terminate_all();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for DesktopSession {
    fn drop(&mut self) {
        self.cleanup_sync_resources();
        self.engine.shred_state();
        self.profile.shred();
    }
}
