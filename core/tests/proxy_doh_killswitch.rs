use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use butterbuster_core::dns::doh::BoxFuture;
use butterbuster_core::{
    CoreError, DnsCache, DohEndpoint, DohResolver, DohTransport, DomainBlocker, KillSwitch,
    ProxyConfig, ProxyServer, PRIVACY_SHIELD_JS,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct MockDohTransport {
    calls: AtomicUsize,
    fail: bool,
    answer_ip: Ipv4Addr,
}

impl DohTransport for MockDohTransport {
    fn exchange<'a>(
        &'a self,
        _endpoint: &'a DohEndpoint,
        wire_query: &'a [u8],
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(CoreError::DnsFailed("simulated DoH outage"));
            }

            // Echo the question section from wire_query into a valid DNS A response
            let question = &wire_query[12..];
            let mut resp = Vec::with_capacity(12 + question.len() + 16);
            resp.extend_from_slice(&[0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
            resp.extend_from_slice(question);
            // Pointer to question name (0xC00C), Type A, Class IN, TTL 120, RDLEN 4, IP
            resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4]);
            resp.extend_from_slice(&self.answer_ip.octets());
            Ok(resp)
        })
    }
}

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn test_config() -> ProxyConfig {
    ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        doh_endpoints: vec![DohEndpoint::new(
            "127.0.0.1:443".parse().unwrap(),
            "mock.doh",
            "/dns-query",
        )],
        doh_timeout: Duration::from_secs(2),
        connect_timeout: Duration::from_secs(2),
        max_cache_entries: 64,
        trip_kill_switch_on_dns_failure: true,
    }
}

#[tokio::test]
async fn http_connect_uses_doh_and_in_memory_cache() {
    let echo_addr = spawn_echo_server().await;
    let cfg = test_config();
    let cache = Arc::new(DnsCache::new(cfg.max_cache_entries));
    let ks = Arc::new(KillSwitch::new());
    let transport = Arc::new(MockDohTransport {
        calls: AtomicUsize::new(0),
        fail: false,
        answer_ip: Ipv4Addr::new(127, 0, 0, 1),
    });

    struct SharedMock(Arc<MockDohTransport>);
    impl DohTransport for SharedMock {
        fn exchange<'a>(
            &'a self,
            endpoint: &'a DohEndpoint,
            wire_query: &'a [u8],
            timeout: Duration,
        ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
            self.0.exchange(endpoint, wire_query, timeout)
        }
    }

    let resolver = Arc::new(DohResolver::with_transport(
        cfg.doh_endpoints.clone(),
        cfg.doh_timeout,
        cfg.trip_kill_switch_on_dns_failure,
        Arc::clone(&cache),
        Arc::clone(&ks),
        SharedMock(Arc::clone(&transport)),
    ));

    let server = ProxyServer::start_with_components(cfg, resolver, Arc::clone(&cache), ks)
        .await
        .unwrap();

    // First HTTP CONNECT triggers DoH lookup
    for _ in 0..2 {
        let mut client = TcpStream::connect(server.local_addr()).await.unwrap();
        let req = format!(
            "CONNECT echo.butterbuster.test:{} HTTP/1.1\r\nHost: echo.butterbuster.test:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut head = vec![0u8; 64];
        let n = client.read(&mut head).await.unwrap();
        let reply = String::from_utf8_lossy(&head[..n]);
        assert!(
            reply.starts_with("HTTP/1.1 200 Connection Established"),
            "got {reply}"
        );

        client.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"ping");
    }

    // Second request must hit the in-memory DNS cache (1 DoH call total)
    assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        cache.get("echo.butterbuster.test"),
        Some(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))])
    );

    server.shutdown().await;
    assert!(cache.is_empty());
}

#[tokio::test]
async fn socks5_connect_domain_and_reject_udp_associate() {
    let echo_addr = spawn_echo_server().await;
    let cfg = test_config();
    let cache = Arc::new(DnsCache::new(cfg.max_cache_entries));
    let ks = Arc::new(KillSwitch::new());
    let resolver = Arc::new(DohResolver::with_transport(
        cfg.doh_endpoints.clone(),
        cfg.doh_timeout,
        cfg.trip_kill_switch_on_dns_failure,
        Arc::clone(&cache),
        Arc::clone(&ks),
        MockDohTransport {
            calls: AtomicUsize::new(0),
            fail: false,
            answer_ip: Ipv4Addr::new(127, 0, 0, 1),
        },
    ));

    let server = ProxyServer::start_with_components(cfg, resolver, cache, ks)
        .await
        .unwrap();

    // 1. SOCKS5 CONNECT domain
    let mut client = TcpStream::connect(server.local_addr()).await.unwrap();
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method_sel = [0u8; 2];
    client.read_exact(&mut method_sel).await.unwrap();
    assert_eq!(method_sel, [0x05, 0x00]);

    let domain = b"socks.butterbuster.test";
    let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    req.extend_from_slice(domain);
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    client.write_all(&req).await.unwrap();

    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[0..2], [0x05, 0x00]);

    client.write_all(b"socks-ok").await.unwrap();
    let mut buf = [0u8; 8];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"socks-ok");

    // 2. SOCKS5 UDP ASSOCIATE (CMD=0x03) must be rejected (REP=0x07)
    let mut udp_client = TcpStream::connect(server.local_addr()).await.unwrap();
    udp_client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    udp_client.read_exact(&mut method_sel).await.unwrap();
    udp_client
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    udp_client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[0..2], [0x05, 0x07]);

    server.shutdown().await;
}

#[tokio::test]
async fn fail_closed_kill_switch_blocks_all_traffic_on_doh_failure() {
    let echo_addr = spawn_echo_server().await;
    let cfg = test_config();
    let cache = Arc::new(DnsCache::new(cfg.max_cache_entries));
    let ks = Arc::new(KillSwitch::new());
    let resolver = Arc::new(DohResolver::with_transport(
        cfg.doh_endpoints.clone(),
        cfg.doh_timeout,
        true,
        Arc::clone(&cache),
        Arc::clone(&ks),
        MockDohTransport {
            calls: AtomicUsize::new(0),
            fail: true,
            answer_ip: Ipv4Addr::new(127, 0, 0, 1),
        },
    ));

    let server = ProxyServer::start_with_components(cfg, resolver, cache, Arc::clone(&ks))
        .await
        .unwrap();

    // Domain CONNECT fails DoH -> must fail closed and trip kill switch (never OS DNS)
    let mut client = TcpStream::connect(server.local_addr()).await.unwrap();
    let req = format!(
        "CONNECT blocked.example.com:{} HTTP/1.1\r\nHost: blocked.example.com:{}\r\n\r\n",
        echo_addr.port(),
        echo_addr.port()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = vec![0u8; 256];
    let n = client.read(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp[..n]);
    assert!(
        text.starts_with("HTTP/1.1 502"),
        "expected 502 on DoH fail, got {text}"
    );
    assert!(ks.is_engaged(), "kill switch must trip on DoH failure");

    // Subsequent request even to literal 127.0.0.1 must be blocked with 503
    let mut literal_client = TcpStream::connect(server.local_addr()).await.unwrap();
    let lit_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        echo_addr.port(),
        echo_addr.port()
    );
    literal_client.write_all(lit_req.as_bytes()).await.unwrap();
    let n2 = literal_client.read(&mut resp).await.unwrap();
    let text2 = String::from_utf8_lossy(&resp[..n2]);
    assert!(
        text2.starts_with("HTTP/1.1 503"),
        "expected 503 while kill switch engaged, got {text2}"
    );
    assert!(ks.stats().blocked_requests >= 1);

    // Non-CONNECT HTTP method also rejected cleanly when kill switch reset
    ks.reset();
    let mut get_client = TcpStream::connect(server.local_addr()).await.unwrap();
    get_client
        .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let n3 = get_client.read(&mut resp).await.unwrap();
    let text3 = String::from_utf8_lossy(&resp[..n3]);
    assert!(
        text3.starts_with("HTTP/1.1 405"),
        "expected 405 on GET, got {text3}"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn proxy_blocks_tracker_before_doh_and_exposes_shared_shield_js() {
    let echo_addr = spawn_echo_server().await;
    let cfg = test_config();
    let cache = Arc::new(DnsCache::new(cfg.max_cache_entries));
    let ks = Arc::new(KillSwitch::new());
    let blocker = Arc::new(DomainBlocker::starter().unwrap());
    let transport = Arc::new(MockDohTransport {
        calls: AtomicUsize::new(0),
        fail: false,
        answer_ip: Ipv4Addr::new(127, 0, 0, 1),
    });

    struct SharedMock(Arc<MockDohTransport>);
    impl DohTransport for SharedMock {
        fn exchange<'a>(
            &'a self,
            endpoint: &'a DohEndpoint,
            wire_query: &'a [u8],
            timeout: Duration,
        ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
            self.0.exchange(endpoint, wire_query, timeout)
        }
    }

    let resolver = Arc::new(DohResolver::with_transport(
        cfg.doh_endpoints.clone(),
        cfg.doh_timeout,
        true,
        Arc::clone(&cache),
        Arc::clone(&ks),
        SharedMock(Arc::clone(&transport)),
    ));

    let server = ProxyServer::start_with_all(cfg, resolver, cache, ks, Arc::clone(&blocker))
        .await
        .unwrap();

    // HTTP CONNECT to blocked tracker subdomain must return 403 and make 0 DoH calls
    let mut client = TcpStream::connect(server.local_addr()).await.unwrap();
    let req = format!(
        "CONNECT ad.doubleclick.net:{} HTTP/1.1\r\nHost: ad.doubleclick.net:{}\r\n\r\n",
        echo_addr.port(),
        echo_addr.port()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = vec![0u8; 256];
    let n = client.read(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp[..n]);
    assert!(text.starts_with("HTTP/1.1 403"), "expected 403, got {text}");

    // SOCKS5 CONNECT to blocked tracker must return REP_NOT_ALLOWED (0x02)
    let mut socks = TcpStream::connect(server.local_addr()).await.unwrap();
    socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    socks.read_exact(&mut method).await.unwrap();
    let domain = b"google-analytics.com";
    let mut sreq = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    sreq.extend_from_slice(domain);
    sreq.extend_from_slice(&echo_addr.port().to_be_bytes());
    socks.write_all(&sreq).await.unwrap();
    let mut srep = [0u8; 10];
    socks.read_exact(&mut srep).await.unwrap();
    assert_eq!(srep[0..2], [0x05, 0x02]);

    assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
    assert_eq!(blocker.stats().total_blocked, 2);
    assert!(PRIVACY_SHIELD_JS.contains("RTCPeerConnection"));
    assert!(PRIVACY_SHIELD_JS.contains("getBattery"));

    server.shutdown().await;
}
