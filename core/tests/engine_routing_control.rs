use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use butterbuster_core::dns::doh::BoxFuture;
use butterbuster_core::routing::BoxedStream;
use butterbuster_core::{
    BridgeConfig, ButterBusterEngine, ControlServer, CoreError, DnsCache, DohEndpoint, DohResolver,
    DohTransport, DomainBlocker, KillSwitch, MultiHopConnector, PluggableTransport, ProxyConfig,
    RelayProtocol, RelayTarget, RoutingController, RoutingMode, RoutingModeKind,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct StubDoh;
impl DohTransport for StubDoh {
    fn exchange<'a>(
        &'a self,
        _endpoint: &'a DohEndpoint,
        wire_query: &'a [u8],
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        Box::pin(async move {
            let q = &wire_query[12..];
            let mut resp = Vec::with_capacity(12 + q.len() + 16);
            resp.extend_from_slice(&[0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
            resp.extend_from_slice(q);
            resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            Ok(resp)
        })
    }
}

async fn spawn_echo() -> SocketAddr {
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

fn build_test_engine() -> Arc<ButterBusterEngine> {
    let cfg = ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        doh_endpoints: vec![DohEndpoint::new(
            "127.0.0.1:443".parse().unwrap(),
            "stub.doh",
            "/dns-query",
        )],
        ..ProxyConfig::default()
    };
    let cache = Arc::new(DnsCache::new(64));
    let ks = Arc::new(KillSwitch::new());
    let blocker = Arc::new(DomainBlocker::starter().unwrap());
    let resolver = Arc::new(DohResolver::with_transport(
        cfg.doh_endpoints.clone(),
        cfg.doh_timeout,
        true,
        Arc::clone(&cache),
        Arc::clone(&ks),
        StubDoh,
    ));
    Arc::new(ButterBusterEngine::with_components(
        cfg, resolver, cache, ks, blocker,
    ))
}

#[tokio::test]
async fn engine_tracks_runtime_stats_rotates_and_shreds() {
    let echo_addr = spawn_echo().await;
    let engine = build_test_engine();
    let proxy = engine.start_proxy().await.unwrap();

    // Send authenticated session + tunnel payload through proxy
    engine
        .set_account_session("1234567890123456", "tok_live_session")
        .unwrap();

    {
        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "CONNECT echo.engine.test:{} HTTP/1.1\r\nHost: echo.engine.test:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut head = [0u8; 64];
        let n = client.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));

        // While connection is open, active_connections >= 1
        assert!(engine.stats().active_connections >= 1);

        client.write_all(b"butterbuster").await.unwrap();
        let mut out = [0u8; 12];
        client.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"butterbuster");
    }

    // Give copy_bidirectional task a moment to finish & drop ActiveConnectionGuard
    tokio::time::sleep(Duration::from_millis(50)).await;
    let stats = engine.stats();
    assert_eq!(stats.active_connections, 0);
    assert_eq!(stats.bytes_in, 12);
    assert_eq!(stats.bytes_out, 12);
    assert_eq!(stats.routing_mode, RoutingModeKind::FastEncrypted);
    assert!(!engine.dns_cache().is_empty());

    // Switch mode + rotate circuit
    let bridge = BridgeConfig::new(
        "obfs4 192.0.2.10:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        PluggableTransport::Obfs4 {
            transport_bin: None,
        },
    )
    .unwrap();
    engine
        .set_routing_mode(RoutingMode::StealthOnion {
            bridge: Some(bridge),
        })
        .unwrap();
    assert_eq!(engine.routing_mode_kind(), RoutingModeKind::StealthOnion);

    let epoch = engine.rotate_circuit();
    assert!(epoch >= 3);
    assert!(engine.dns_cache().is_empty());

    // Shred state wipes cache, auth, byte counters, and resets mode
    engine.shred_state();
    assert!(!engine.is_authenticated());
    assert!(engine.dns_cache().is_empty());
    let post_shred = engine.stats();
    assert_eq!(post_shred.bytes_in, 0);
    assert_eq!(post_shred.bytes_out, 0);
    assert_eq!(post_shred.routing_mode, RoutingModeKind::FastEncrypted);

    proxy.shutdown().await;
}

#[tokio::test]
async fn multihop_connector_and_control_api_enforce_auth() {
    let echo_addr = spawn_echo().await;
    let engine = build_test_engine();
    let ctrl = ControlServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&engine))
        .await
        .unwrap();

    // 1. Unauthenticated GET /stats must fail with 401
    let mut unauth = TcpStream::connect(ctrl.local_addr()).await.unwrap();
    unauth
        .write_all(b"GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 512];
    let n = unauth.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 401"));

    // 2. Authenticated GET /stats exposes active_connections, bytes_in, bytes_out
    let mut auth_req = TcpStream::connect(ctrl.local_addr()).await.unwrap();
    let req = format!(
        "GET /stats HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\n\r\n",
        ctrl.bearer_token()
    );
    auth_req.write_all(req.as_bytes()).await.unwrap();
    let n2 = auth_req.read(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf[..n2]);
    assert!(text.starts_with("HTTP/1.1 200"));
    assert!(text.contains("\"active_connections\":0"));
    assert!(text.contains("\"bytes_in\":0"));
    assert!(text.contains("\"bytes_out\":0"));

    // 3. Authenticated POST /rotate & POST /shred
    let mut rot_req = TcpStream::connect(ctrl.local_addr()).await.unwrap();
    let rreq = format!(
        "POST /rotate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\n\r\n",
        ctrl.bearer_token()
    );
    rot_req.write_all(rreq.as_bytes()).await.unwrap();
    let n3 = rot_req.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n3]).contains("\"circuit_epoch\":2"));

    // 4. MultiHopConnector trait routes cleanly when selected
    struct MockRelayConnector(SocketAddr, AtomicUsize);
    impl MultiHopConnector for MockRelayConnector {
        fn connect_via_relay<'a>(
            &'a self,
            _target: RelayTarget<'a>,
        ) -> BoxFuture<'a, Result<BoxedStream, CoreError>> {
            Box::pin(async move {
                self.1.fetch_add(1, Ordering::SeqCst);
                let tcp = TcpStream::connect(self.0).await?;
                let boxed: BoxedStream = Box::new(tcp);
                Ok(boxed)
            })
        }
    }

    let relay_conn = Arc::new(MockRelayConnector(echo_addr, AtomicUsize::new(0)));
    let routing = RoutingController::with_connector(
        RoutingMode::MultiHopPro {
            entry_relay: SocketAddr::from((Ipv4Addr::LOCALHOST, 8443)),
            entry_sni: "relay.butterbuster.net".into(),
            protocol: RelayProtocol::Socks5OverTls,
        },
        Arc::clone(engine.kill_switch()),
        Arc::clone(engine.counters()),
        Arc::clone(engine.auth()),
        Arc::clone(&relay_conn) as Arc<dyn MultiHopConnector>,
    );
    let resolver = DohResolver::with_transport(
        vec![],
        Duration::from_secs(1),
        true,
        Arc::clone(engine.dns_cache()),
        Arc::clone(engine.kill_switch()),
        StubDoh,
    );
    let mut s = routing
        .connect(&resolver, "target.onion.test", 443, Duration::from_secs(2))
        .await
        .unwrap();
    s.write_all(b"hop").await.unwrap();
    let mut got = [0u8; 3];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"hop");
    assert_eq!(relay_conn.1.load(Ordering::SeqCst), 1);

    ctrl.shutdown().await;
}

#[tokio::test]
async fn control_api_handles_vault_settings_and_blocklist_update() {
    use butterbuster_core::{SearchEngine, UpdateTransport};

    struct MockListTransport;
    impl UpdateTransport for MockListTransport {
        fn fetch_https<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
            _path: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<String, CoreError>> {
            Box::pin(async { Ok("0.0.0.0 fresh-ad.test\n0.0.0.0 fresh-tracker.test\n".into()) })
        }
    }

    let engine = build_test_engine();
    let tmp_vault = std::env::temp_dir().join(format!("bb-ctrl-vault-{}.bbv1", std::process::id()));
    let _ = std::fs::remove_file(&tmp_vault);
    engine.set_vault_path(Some(tmp_vault.clone()));
    engine.set_update_transport(Arc::new(MockListTransport));

    let ctrl = ControlServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&engine))
        .await
        .unwrap();
    let tok = ctrl.bearer_token().to_string();

    async fn send_http(
        addr: SocketAddr,
        tok: &str,
        method: &str,
        path: &str,
        body: &str,
    ) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).to_string()
    }

    // 1. Vault seal & open via ControlServer (passphrase = "pin123", data = "[]")
    // "pin123" -> base64 "cGluMTIz"; "[{\"t\":\"ok\"}]" -> base64 "W3sidCI6Im9rIn1d"
    let seal_resp = send_http(
        ctrl.local_addr(),
        &tok,
        "POST",
        "/vault/seal",
        r#"{"passphrase_b64":"cGluMTIz","data_b64":"W3sidCI6Im9rIn1d"}"#,
    )
    .await;
    assert!(seal_resp.starts_with("HTTP/1.1 200"));
    assert!(seal_resp.contains("\"saved\":true"));
    assert!(tmp_vault.is_file());

    // Wrong passphrase ("bad" -> "YmFk") must fail with 403
    let bad_open = send_http(
        ctrl.local_addr(),
        &tok,
        "POST",
        "/vault/open",
        r#"{"passphrase_b64":"YmFk"}"#,
    )
    .await;
    assert!(bad_open.starts_with("HTTP/1.1 403"));

    // Correct passphrase returns original base64 payload
    let good_open = send_http(
        ctrl.local_addr(),
        &tok,
        "POST",
        "/vault/open",
        r#"{"passphrase_b64":"cGluMTIz"}"#,
    )
    .await;
    assert!(good_open.starts_with("HTTP/1.1 200"));
    assert!(good_open.contains("W3sidCI6Im9rIn1d"));

    // 2. Settings update (SearchEngine + literal-IP custom DoH + Letterboxing + ClearOnExit)
    let set_resp = send_http(
        ctrl.local_addr(),
        &tok,
        "POST",
        "/settings",
        r#"{"search_engine":"startpage","https_only":"strict","doh_url":"https://9.9.9.9/dns-query","letterboxing":true,"clear_downloads":true}"#,
    )
    .await;
    assert!(set_resp.starts_with("HTTP/1.1 200"));
    assert_eq!(engine.settings().search_engine, SearchEngine::Startpage);
    assert!(engine.settings().letterboxing);

    // 3. Blocklist Update Now
    let upd_resp = send_http(
        ctrl.local_addr(),
        &tok,
        "POST",
        "/blocker/update",
        r#"{"url":"https://lists.butterbuster.test/hosts.txt"}"#,
    )
    .await;
    assert!(upd_resp.starts_with("HTTP/1.1 200"));
    assert!(upd_resp.contains("\"updated_domains\":2"));

    let _ = std::fs::remove_file(&tmp_vault);
    ctrl.shutdown().await;
}

#[tokio::test]
async fn control_api_creates_lists_and_destroys_cloud_sandbox() {
    let engine = build_test_engine();
    let ctrl = ControlServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&engine))
        .await
        .unwrap();
    let tok = ctrl.bearer_token().to_string();

    async fn send_http(
        addr: SocketAddr,
        tok: &str,
        method: &str,
        path: &str,
        body: &str,
    ) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).to_string()
    }

    let create = send_http(
        ctrl.local_addr(),
        &tok,
        "POST",
        "/sandbox/create",
        r#"{"url":"https://untrusted.example/article","mode":"mock"}"#,
    )
    .await;
    assert!(create.starts_with("HTTP/1.1 200"), "{create}");
    assert!(create.contains("\"backend\":\"mock\""));
    assert!(create.contains("\"ws_url\":\"ws://127.0.0.1:"));

    let listed = send_http(ctrl.local_addr(), &tok, "GET", "/sandbox/list", "").await;
    let id = engine.list_sandboxes()[0].session_id.clone();
    assert!(
        listed.contains(&format!("\"session_id\":\"{id}\"")),
        "{listed}"
    );
    let destroy = send_http(
        ctrl.local_addr(),
        &tok,
        "POST",
        "/sandbox/destroy",
        &format!("{{\"session_id\":\"{id}\"}}"),
    )
    .await;
    assert!(destroy.contains("\"destroyed\":true"), "{destroy}");
    assert!(engine.list_sandboxes().is_empty());

    // Shred Session also wipes active sandboxes
    let create2 = send_http(
        ctrl.local_addr(),
        &tok,
        "POST",
        "/sandbox/create",
        r#"{"url":"https://second.example","mode":"mock"}"#,
    )
    .await;
    assert!(create2.starts_with("HTTP/1.1 200"));
    assert_eq!(engine.list_sandboxes().len(), 1);
    let _ = send_http(ctrl.local_addr(), &tok, "POST", "/shred", "").await;
    assert!(engine.list_sandboxes().is_empty());

    ctrl.shutdown().await;
}
