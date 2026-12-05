pub mod http_connect;
pub mod socks5;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::auth::AuthState;
use crate::blocker::DomainBlocker;
use crate::config::ProxyConfig;
use crate::dns::cache::DnsCache;
use crate::dns::{DnsResolver, DohResolver};
use crate::error::CoreError;
use crate::kill_switch::KillSwitch;
use crate::routing::{BoxedStream, RoutingController, RoutingMode};
use crate::stats::RuntimeCounters;

/// Running local proxy server handle on `127.0.0.1` supporting HTTP CONNECT and SOCKS5.
pub struct ProxyServer {
    local_addr: SocketAddr,
    kill_switch: Arc<KillSwitch>,
    dns_cache: Arc<DnsCache>,
    blocker: Arc<DomainBlocker>,
    routing: Arc<RoutingController>,
    counters: Arc<RuntimeCounters>,
    task: JoinHandle<()>,
}

impl ProxyServer {
    /// Starts the proxy server using the configured `rustls` DoH provider and starter blocklist.
    pub async fn start(config: ProxyConfig) -> Result<Self, CoreError> {
        let kill_switch = Arc::new(KillSwitch::new());
        let dns_cache = Arc::new(DnsCache::new(config.max_cache_entries));
        let blocker = Arc::new(DomainBlocker::starter()?);
        let auth = Arc::new(AuthState::new());
        let counters = Arc::new(RuntimeCounters::new());
        let routing = Arc::new(RoutingController::new(
            RoutingMode::FastEncrypted,
            Arc::clone(&kill_switch),
            Arc::clone(&counters),
            auth,
        ));
        let resolver = Arc::new(DohResolver::new(
            config.doh_endpoints.clone(),
            config.doh_timeout,
            config.trip_kill_switch_on_dns_failure,
            Arc::clone(&dns_cache),
            Arc::clone(&kill_switch),
        ));
        Self::start_with_engine(
            config,
            resolver,
            dns_cache,
            kill_switch,
            blocker,
            routing,
            counters,
        )
        .await
    }

    /// Starts the proxy server with caller-supplied resolver, cache, and kill switch (empty blocker).
    pub async fn start_with_components(
        config: ProxyConfig,
        resolver: Arc<dyn DnsResolver>,
        dns_cache: Arc<DnsCache>,
        kill_switch: Arc<KillSwitch>,
    ) -> Result<Self, CoreError> {
        Self::start_with_all(
            config,
            resolver,
            dns_cache,
            kill_switch,
            Arc::new(DomainBlocker::empty()),
        )
        .await
    }

    /// Starts the proxy server with caller-supplied resolver, cache, kill switch, and domain blocker.
    pub async fn start_with_all(
        config: ProxyConfig,
        resolver: Arc<dyn DnsResolver>,
        dns_cache: Arc<DnsCache>,
        kill_switch: Arc<KillSwitch>,
        blocker: Arc<DomainBlocker>,
    ) -> Result<Self, CoreError> {
        let auth = Arc::new(AuthState::new());
        let counters = Arc::new(RuntimeCounters::new());
        let routing = Arc::new(RoutingController::new(
            RoutingMode::FastEncrypted,
            Arc::clone(&kill_switch),
            Arc::clone(&counters),
            auth,
        ));
        Self::start_with_engine(
            config,
            resolver,
            dns_cache,
            kill_switch,
            blocker,
            routing,
            counters,
        )
        .await
    }

    /// Starts the proxy server bound to shared engine routing and runtime counters.
    pub async fn start_with_engine(
        config: ProxyConfig,
        resolver: Arc<dyn DnsResolver>,
        dns_cache: Arc<DnsCache>,
        kill_switch: Arc<KillSwitch>,
        blocker: Arc<DomainBlocker>,
        routing: Arc<RoutingController>,
        counters: Arc<RuntimeCounters>,
    ) -> Result<Self, CoreError> {
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;

        let ks = Arc::clone(&kill_switch);
        let blk = Arc::clone(&blocker);
        let rtg = Arc::clone(&routing);
        let cnt = Arc::clone(&counters);
        let connect_timeout = config.connect_timeout;

        let task = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let res = Arc::clone(&resolver);
                let ks_conn = Arc::clone(&ks);
                let blk_conn = Arc::clone(&blk);
                let rtg_conn = Arc::clone(&rtg);
                let cnt_conn = Arc::clone(&cnt);
                tokio::spawn(async move {
                    let _ = dispatch_connection(
                        stream,
                        res.as_ref(),
                        &ks_conn,
                        &blk_conn,
                        &rtg_conn,
                        &cnt_conn,
                        connect_timeout,
                    )
                    .await;
                });
            }
        });

        Ok(Self {
            local_addr,
            kill_switch,
            dns_cache,
            blocker,
            routing,
            counters,
            task,
        })
    }

    /// Bound loopback socket address (useful when binding `127.0.0.1:0` in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Shared fail-closed kill switch controller.
    pub fn kill_switch(&self) -> &Arc<KillSwitch> {
        &self.kill_switch
    }

    /// Shared in-memory DNS cache.
    pub fn dns_cache(&self) -> &Arc<DnsCache> {
        &self.dns_cache
    }

    /// Shared domain blocker.
    pub fn blocker(&self) -> &Arc<DomainBlocker> {
        &self.blocker
    }

    /// Shared routing controller.
    pub fn routing(&self) -> &Arc<RoutingController> {
        &self.routing
    }

    /// Shared runtime connection & byte counters.
    pub fn counters(&self) -> &Arc<RuntimeCounters> {
        &self.counters
    }

    /// Signals shutdown, clears the in-memory DNS cache, and aborts the accept loop.
    pub async fn shutdown(self) {
        self.task.abort();
        self.dns_cache.clear();
        let _ = self.task.await;
    }

    /// Waits until the accept loop terminates.
    pub async fn wait(self) {
        let _ = self.task.await;
    }
}

async fn dispatch_connection(
    stream: TcpStream,
    resolver: &dyn DnsResolver,
    kill_switch: &KillSwitch,
    blocker: &DomainBlocker,
    routing: &RoutingController,
    counters: &Arc<RuntimeCounters>,
    connect_timeout: Duration,
) -> Result<(), CoreError> {
    let _guard = counters.track_connection();
    let mut first = [0u8; 1];
    let n = stream.peek(&mut first).await?;
    if n == 0 {
        return Ok(());
    }
    if first[0] == 0x05 {
        socks5::handle(
            stream,
            resolver,
            kill_switch,
            blocker,
            routing,
            counters,
            connect_timeout,
        )
        .await
    } else {
        http_connect::handle(
            stream,
            resolver,
            kill_switch,
            blocker,
            routing,
            counters,
            connect_timeout,
        )
        .await
    }
}

/// Shared fail-closed target dialer used by both HTTP CONNECT and SOCKS5 handlers.
pub(crate) async fn connect_via_resolver(
    resolver: &dyn DnsResolver,
    kill_switch: &KillSwitch,
    blocker: &DomainBlocker,
    routing: &RoutingController,
    host: &str,
    port: u16,
    connect_timeout: Duration,
) -> Result<BoxedStream, CoreError> {
    kill_switch.check()?;
    if port == 53 {
        return Err(CoreError::UnsupportedCommand(
            "plaintext TCP/UDP port 53 DNS is blocked",
        ));
    }
    if let Some(category) = blocker.check(host) {
        return Err(CoreError::BlockedDomain(category));
    }
    routing.connect(resolver, host, port, connect_timeout).await
}

/// Attempts TCP connections across resolved candidate socket addresses with timeout.
pub(crate) async fn connect_addr_list(
    addrs: &[SocketAddr],
    connect_timeout: Duration,
) -> Result<TcpStream, CoreError> {
    let mut last_err: Option<CoreError> = None;
    for &addr in addrs {
        match timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last_err = Some(CoreError::Io(err)),
            Err(_) => last_err = Some(CoreError::Timeout("upstream TCP connect")),
        }
    }
    Err(last_err.unwrap_or(CoreError::DnsFailed("no target addresses available")))
}
