pub mod cache;
pub mod doh;
pub mod wire;

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::config::DohEndpoint;
use crate::error::CoreError;
use crate::kill_switch::KillSwitch;

use cache::DnsCache;
use doh::{BoxFuture, DohTransport, RustlsDohTransport};
use wire::{build_query, parse_response, RecordType};

/// Trait for resolving hostnames into socket addresses without touching OS UDP port 53.
pub trait DnsResolver: Send + Sync {
    fn resolve_host<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, CoreError>>;

    /// Updates upstream DoH endpoints at runtime when supported by the resolver.
    fn set_endpoints(&self, _endpoints: Vec<DohEndpoint>) {}
}

/// Fail-closed DoH resolver backed by an in-memory cache and kill switch.
pub struct DohResolver<T: DohTransport = RustlsDohTransport> {
    endpoints: RwLock<Vec<DohEndpoint>>,
    doh_timeout: Duration,
    trip_on_failure: bool,
    cache: Arc<DnsCache>,
    kill_switch: Arc<KillSwitch>,
    transport: T,
}

impl DohResolver<RustlsDohTransport> {
    /// Creates a DoH resolver using `rustls` over direct-IP DoH endpoints.
    pub fn new(
        endpoints: Vec<DohEndpoint>,
        doh_timeout: Duration,
        trip_on_failure: bool,
        cache: Arc<DnsCache>,
        kill_switch: Arc<KillSwitch>,
    ) -> Self {
        Self::with_transport(
            endpoints,
            doh_timeout,
            trip_on_failure,
            cache,
            kill_switch,
            RustlsDohTransport::new(),
        )
    }
}

impl<T: DohTransport> DohResolver<T> {
    /// Creates a DoH resolver with an injectable transport (useful for offline unit tests).
    pub fn with_transport(
        endpoints: Vec<DohEndpoint>,
        doh_timeout: Duration,
        trip_on_failure: bool,
        cache: Arc<DnsCache>,
        kill_switch: Arc<KillSwitch>,
        transport: T,
    ) -> Self {
        Self {
            endpoints: RwLock::new(endpoints),
            doh_timeout,
            trip_on_failure,
            cache,
            kill_switch,
            transport,
        }
    }

    async fn query_doh_endpoints(&self, domain: &str) -> Result<(Vec<IpAddr>, u64), CoreError> {
        let endpoints = self.endpoints.read().map(|g| g.clone()).unwrap_or_default();
        if endpoints.is_empty() {
            return Err(CoreError::DnsFailed("no DoH endpoints configured"));
        }

        let query_a = build_query(domain, RecordType::A)?;
        let query_aaaa = build_query(domain, RecordType::Aaaa)?;

        for endpoint in &endpoints {
            if let Ok(raw) = self
                .transport
                .exchange(endpoint, &query_a, self.doh_timeout)
                .await
            {
                if let Ok(ans) = parse_response(&raw) {
                    return Ok((ans.ips, ans.ttl_secs));
                }
            }
            if let Ok(raw) = self
                .transport
                .exchange(endpoint, &query_aaaa, self.doh_timeout)
                .await
            {
                if let Ok(ans) = parse_response(&raw) {
                    return Ok((ans.ips, ans.ttl_secs));
                }
            }
        }

        Err(CoreError::DnsFailed("all DoH upstreams failed"))
    }
}

impl<T: DohTransport + 'static> DnsResolver for DohResolver<T> {
    fn set_endpoints(&self, endpoints: Vec<DohEndpoint>) {
        if let Ok(mut guard) = self.endpoints.write() {
            *guard = endpoints;
        }
        self.cache.clear();
    }

    fn resolve_host<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, CoreError>> {
        Box::pin(async move {
            // Fail closed immediately if kill switch is already engaged.
            self.kill_switch.check()?;

            let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = unbracketed.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }

            let key = unbracketed.trim_end_matches('.').to_ascii_lowercase();
            if let Some(cached_ips) = self.cache.get(&key) {
                return Ok(cached_ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect());
            }

            match self.query_doh_endpoints(&key).await {
                Ok((ips, ttl_secs)) => {
                    self.cache
                        .insert(key, ips.clone(), Duration::from_secs(ttl_secs));
                    Ok(ips
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect())
                }
                Err(err) => {
                    self.kill_switch
                        .record_upstream_failure(self.trip_on_failure);
                    Err(err)
                }
            }
        })
    }
}
