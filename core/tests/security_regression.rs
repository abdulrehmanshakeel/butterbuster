use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use butterbuster_core::dns::doh::BoxFuture;
use butterbuster_core::routing::BoxedStream;
use butterbuster_core::{
    parse_doh_endpoints, AuthState, ButterBusterEngine, ControlServer, CoreError, DnsCache,
    DohEndpoint, DohResolver, DohTransport, DomainBlocker, KillSwitch, MultiHopConnector,
    ProxyConfig, ProxyServer, RelayProtocol, RelayTarget, RoutingController, RoutingMode,
    RuntimeCounters, SandboxMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

struct SwitchableDohTransport {
    calls: AtomicUsize,
    should_fail: AtomicBool,
}

impl SwitchableDohTransport {
    fn new(should_fail: bool) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            should_fail: AtomicBool::new(should_fail),
        }
    }
}

struct SharedDoh(Arc<SwitchableDohTransport>);

impl DohTransport for SharedDoh {
    fn exchange<'a>(
        &'a self,
        _endpoint: &'a DohEndpoint,
        wire_query: &'a [u8],
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        Box::pin(async move {
            self.0.calls.fetch_add(1, Ordering::SeqCst);
            if self.0.should_fail.load(Ordering::SeqCst) {
                return Err(CoreError::DnsFailed("simulated upstream DoH outage"));
            }
            let question = &wire_query[12..];
            let mut resp = Vec::with_capacity(12 + question.len() + 16);
            resp.extend_from_slice(&[0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
            resp.extend_from_slice(question);
            resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 127, 0, 0, 1]);
            Ok(resp)
        })
    }
}

struct FailingRelayConnector(AtomicUsize);

impl MultiHopConnector for FailingRelayConnector {
    fn connect_via_relay<'a>(
        &'a self,
        _target: RelayTarget<'a>,
    ) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(CoreError::DnsFailed("simulated relay outage"))
        })
    }
}

fn base_config() -> ProxyConfig {
    ProxyConfig {
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        doh_endpoints: vec![DohEndpoint::new(
            "127.0.0.1:443".parse().unwrap(),
            "mock.doh",
            "/dns-query",
        )],
        doh_timeout: Duration::from_secs(1),
        connect_timeout: Duration::from_secs(1),
        max_cache_entries: 64,
        trip_kill_switch_on_dns_failure: true,
    }
}

async fn spawn_canary_echo() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"canary").await;
        }
    });
    (addr, hits)
}

#[tokio::test]
async fn kill_switch_fails_closed_across_doh_tor_multihop_and_sandbox() {
    let (canary_addr, canary_hits) = spawn_canary_echo().await;
    let cfg = base_config();
    let cache = Arc::new(DnsCache::new(cfg.max_cache_entries));
    let ks = Arc::new(KillSwitch::new());
    let blocker = Arc::new(DomainBlocker::starter().unwrap());
    let auth = Arc::new(AuthState::new());
    let counters = Arc::new(RuntimeCounters::new());
    let relay = Arc::new(FailingRelayConnector(AtomicUsize::new(0)));

    let transport = Arc::new(SwitchableDohTransport::new(true));
    let resolver = Arc::new(DohResolver::with_transport(
        cfg.doh_endpoints.clone(),
        cfg.doh_timeout,
        true,
        Arc::clone(&cache),
        Arc::clone(&ks),
        SharedDoh(Arc::clone(&transport)),
    ));

    let routing = Arc::new(RoutingController::with_connector(
        RoutingMode::FastEncrypted,
        Arc::clone(&ks),
        Arc::clone(&counters),
        Arc::clone(&auth),
        Arc::clone(&relay) as Arc<dyn MultiHopConnector>,
    ));

    let proxy = ProxyServer::start_with_engine(
        cfg.clone(),
        Arc::clone(&resolver) as Arc<dyn butterbuster_core::DnsResolver>,
        Arc::clone(&cache),
        Arc::clone(&ks),
        Arc::clone(&blocker),
        Arc::clone(&routing),
        Arc::clone(&counters),
    )
    .await
    .unwrap();

    // 1. Upstream DoH outage trips fail-closed KillSwitch and returns HTTP 502 (never clearnet OS DNS)
    {
        let mut c = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "CONNECT failclosed.example:{0} HTTP/1.1\r\nHost: failclosed.example:{0}\r\n\r\n",
            canary_addr.port()
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 256];
        let n = c.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 502"));
        assert!(ks.is_engaged());
    }

    // 2. While engaged, even direct literal-IP HTTP CONNECT and SOCKS5 fail closed
    {
        let mut c = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{0} HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\n\r\n",
            canary_addr.port()
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 256];
        let n = c.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 503"));
    }
    assert_eq!(
        canary_hits.load(Ordering::SeqCst),
        0,
        "canary TCP listener must never receive direct clearnet packets when blocked"
    );

    // 3. Tor / StealthOnion unavailable must fail closed (never fall back to FastEncrypted clearnet)
    ks.reset();
    routing
        .set_mode(RoutingMode::StealthOnion { bridge: None })
        .unwrap();
    if !cfg!(feature = "tor") {
        let mut c = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{0} HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\n\r\n",
            canary_addr.port()
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 256];
        let n = c.read(&mut resp).await.unwrap();
        let reply = String::from_utf8_lossy(&resp[..n]);
        assert!(reply.starts_with("HTTP/1.1 403"), "got {reply}");
        assert_eq!(canary_hits.load(Ordering::SeqCst), 0);
    }

    // 4. MultiHopPro with failing relay must fail closed (never fall back to direct TCP)
    routing
        .set_mode(RoutingMode::MultiHopPro {
            entry_relay: "127.0.0.1:8443".parse().unwrap(),
            entry_sni: "relay.butterbuster.test".into(),
            protocol: RelayProtocol::Socks5OverTls,
        })
        .unwrap();
    {
        let mut c = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{0} HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\n\r\n",
            canary_addr.port()
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 256];
        let n = c.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 502"));
        assert_eq!(relay.0.load(Ordering::SeqCst), 1);
        assert_eq!(canary_hits.load(Ordering::SeqCst), 0);
    }

    // 5. ControlServer /kill-switch/engage also blocks Cloud Sandbox launches
    let engine = Arc::new(ButterBusterEngine::with_components(
        cfg,
        resolver,
        Arc::clone(&cache),
        Arc::clone(&ks),
        blocker,
    ));
    let ctrl = ControlServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&engine))
        .await
        .unwrap();
    let mut engage_req = TcpStream::connect(ctrl.local_addr()).await.unwrap();
    let http_req = format!(
        "POST /kill-switch/engage HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\n\r\n",
        ctrl.bearer_token()
    );
    engage_req.write_all(http_req.as_bytes()).await.unwrap();
    let mut engage_resp = [0u8; 256];
    let n = engage_req.read(&mut engage_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&engage_resp[..n]).contains("\"kill_switch_engaged\":true"));
    let sbx_res = engine
        .create_sandbox("https://example.com", SandboxMode::Mock)
        .await;
    assert!(matches!(sbx_res, Err(CoreError::KillSwitchEngaged)));

    ctrl.shutdown().await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn dns_leak_suite_blocks_port_53_udp_tcp_and_enforces_doh_only() {
    let cfg = base_config();
    let cache = Arc::new(DnsCache::new(cfg.max_cache_entries));
    let ks = Arc::new(KillSwitch::new());
    let transport = Arc::new(SwitchableDohTransport::new(false));
    let resolver = Arc::new(DohResolver::with_transport(
        cfg.doh_endpoints.clone(),
        cfg.doh_timeout,
        true,
        Arc::clone(&cache),
        Arc::clone(&ks),
        SharedDoh(Arc::clone(&transport)),
    ));

    let proxy = ProxyServer::start_with_components(
        cfg,
        Arc::clone(&resolver) as Arc<dyn butterbuster_core::DnsResolver>,
        Arc::clone(&cache),
        Arc::clone(&ks),
    )
    .await
    .unwrap();

    // Verify custom DoH URL parser never permits plaintext HTTP or domain names needing OS port 53
    assert!(parse_doh_endpoints("http://1.1.1.1/dns-query").is_err());
    assert!(parse_doh_endpoints("https://dns.google/dns-query").is_err());
    assert!(parse_doh_endpoints("https://1.1.1.1/dns-query").is_ok());

    // Canary local UDP socket ensures no UDP packet is routed out through ProxyServer
    let udp_canary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp_canary.local_addr().unwrap().port();

    // 1. Plaintext TCP DNS port 53 over HTTP CONNECT must be blocked with 403 and 0 DoH calls
    {
        let mut c = TcpStream::connect(proxy.local_addr()).await.unwrap();
        c.write_all(b"CONNECT 8.8.8.8:53 HTTP/1.1\r\nHost: 8.8.8.8:53\r\n\r\n")
            .await
            .unwrap();
        let mut resp = [0u8; 256];
        let n = c.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 403"));
    }

    // 2. Plaintext TCP DNS port 53 over SOCKS5 must be rejected with REP_NOT_ALLOWED (0x02)
    {
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await.unwrap();
        // ATYP_IPV4 1.1.1.1:53
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0, 53])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0..2], [0x05, 0x02]);
    }

    // 3. SOCKS5 UDP ASSOCIATE (CMD=0x03) targeting our canary UDP port must be rejected (0x07)
    {
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await.unwrap();
        let mut req = vec![0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&udp_port.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0..2], [0x05, 0x07]);
        let mut udp_buf = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(40), udp_canary.recv(&mut udp_buf))
                .await
                .is_err()
        );
    }

    assert_eq!(transport.calls.load(Ordering::SeqCst), 0);

    // 4. Non-existent `.invalid` hostname resolves strictly through DohTransport mock (proving zero OS DNS fallback)
    let (canary_addr, canary_hits) = spawn_canary_echo().await;
    {
        let mut c = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "CONNECT dns-canary.invalid:{0} HTTP/1.1\r\nHost: dns-canary.invalid:{0}\r\n\r\n",
            canary_addr.port()
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 256];
        let n = c.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"));
        c.write_all(b"ping").await.unwrap();
        let mut data = [0u8; 16];
        let dn = c.read(&mut data).await.unwrap();
        assert_eq!(&data[..dn], b"canary");
    }
    assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
    assert_eq!(canary_hits.load(Ordering::SeqCst), 1);

    proxy.shutdown().await;
    assert!(cache.is_empty());
}

#[tokio::test]
async fn healthy_doh_nxdomain_and_nodata_do_not_falsely_trip_kill_switch() {
    struct NegativeDoh;
    impl DohTransport for NegativeDoh {
        fn exchange<'a>(
            &'a self,
            _endpoint: &'a DohEndpoint,
            wire_query: &'a [u8],
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
            Box::pin(async move {
                let q = &wire_query[12..];
                let qtype = u16::from_be_bytes([q[q.len() - 4], q[q.len() - 3]]);
                // Return NXDOMAIN for domains containing "nxdomain", else NODATA for A and ::1 for AAAA.
                let is_nx = q.windows(8).any(|w| w == b"nxdomain");
                let mut resp = Vec::with_capacity(12 + q.len() + 28);
                if is_nx {
                    resp.extend_from_slice(&[0, 0, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0]);
                    resp.extend_from_slice(q);
                } else if qtype == 1 {
                    // NOERROR with 0 answers (IPv6-only host)
                    resp.extend_from_slice(&[0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
                    resp.extend_from_slice(q);
                } else {
                    // NOERROR with AAAA ::1
                    resp.extend_from_slice(&[0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                    resp.extend_from_slice(q);
                    resp.extend_from_slice(&[
                        0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 1,
                    ]);
                }
                Ok(resp)
            })
        }
    }

    let cfg = base_config();
    let cache = Arc::new(DnsCache::new(64));
    let ks = Arc::new(KillSwitch::new());
    let resolver = DohResolver::with_transport(
        cfg.doh_endpoints,
        cfg.doh_timeout,
        true,
        cache,
        Arc::clone(&ks),
        NegativeDoh,
    );

    let nx_res =
        butterbuster_core::DnsResolver::resolve_host(&resolver, "nxdomain.test", 443).await;
    assert!(matches!(nx_res, Err(CoreError::DnsFailed(_))));
    assert!(
        !ks.is_engaged(),
        "healthy NXDOMAIN from DoH must not trip global kill switch"
    );

    let v6_res = butterbuster_core::DnsResolver::resolve_host(&resolver, "ipv6only.test", 443)
        .await
        .expect("NODATA on A should fall through to AAAA");
    assert_eq!(v6_res.len(), 1);
    assert!(v6_res[0].is_ipv6());
    assert!(!ks.is_engaged());
}

#[test]
fn core_cargo_enforces_minimal_release_profile_and_zero_banned_tls_bloat() {
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("read core Cargo.toml");
    assert!(manifest.contains("opt-level = \"z\""));
    assert!(manifest.contains("lto = true"));
    assert!(manifest.contains("codegen-units = 1"));
    assert!(manifest.contains("strip = true"));
    assert!(manifest.contains("panic = \"abort\""));

    assert!(!manifest.contains("openssl"));
    assert!(!manifest.contains("native-tls"));
    assert!(!manifest.contains("\"full\""));
}
