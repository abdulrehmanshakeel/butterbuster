use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use butterbuster_core::{
    ButterBusterEngine, CoreError, DnsCache, DohEndpoint, DohResolver, DohTransport, DomainBlocker,
    KillSwitch, ProxyConfig, PRIVACY_SHIELD_JS,
};
use butterbuster_desktop::{ui_bundle_size_bytes, DesktopConfig, DesktopSession};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct MockDoh(Arc<AtomicUsize>);
impl DohTransport for MockDoh {
    fn exchange<'a>(
        &'a self,
        _endpoint: &'a DohEndpoint,
        wire_query: &'a [u8],
        _timeout: Duration,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, CoreError>> + Send + 'a>> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::SeqCst);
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

#[tokio::test]
async fn desktop_session_routes_via_core_blocks_trackers_and_cleans_up_on_shutdown() {
    let echo_addr = spawn_echo().await;
    let doh_calls = Arc::new(AtomicUsize::new(0));

    let cfg = ProxyConfig {
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        doh_endpoints: vec![DohEndpoint::new(
            "127.0.0.1:443".parse().unwrap(),
            "mock.doh",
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
        MockDoh(Arc::clone(&doh_calls)),
    ));
    let engine = Arc::new(ButterBusterEngine::with_components(
        cfg.clone(),
        resolver,
        cache,
        ks,
        blocker,
    ));

    let desktop_cfg = DesktopConfig {
        proxy_config: cfg,
        enable_control_api: true,
        runtime_binary: None,
        start_url: None,
    };
    let session = DesktopSession::start_with_engine(Arc::clone(&engine), desktop_cfg)
        .await
        .unwrap();

    let proxy_addr = session.proxy_addr().unwrap();
    let profile_path = session.profile_dir().to_path_buf();
    assert!(profile_path.exists());

    // Confirm shared PRIVACY_SHIELD_JS from core/assets is present verbatim in ephemeral profile
    let js = std::fs::read_to_string(
        profile_path.join("extensions/shield@butterbuster.local/privacy_shield.js"),
    )
    .unwrap();
    assert_eq!(js, PRIVACY_SHIELD_JS);
    assert!(js.contains("getTimezoneOffset"));
    assert!(js.contains("hardwareConcurrency"));
    assert!(js.contains("deviceMemory"));
    assert!(js.contains("__bbLetterbox"));
    assert!(!std::path::Path::new("ui/extension/privacy_shield.js").exists());

    // 1. Allowed traffic flows through butterbuster-core and updates stats
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT desktop.butterbuster.test:{} HTTP/1.1\r\nHost: desktop.butterbuster.test:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut head = [0u8; 64];
        let n = client.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));
        client.write_all(b"hello-core").await.unwrap();
        let mut echo = [0u8; 10];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello-core");
    }

    // 2. Tracker traffic is blocked by butterbuster-core before DoH
    {
        let mut blocked = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT ad.doubleclick.net:{} HTTP/1.1\r\nHost: ad.doubleclick.net:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        );
        blocked.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 128];
        let n = blocked.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 403"));
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    let stats = session.stats();
    assert_eq!(doh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(stats.bytes_in, 10);
    assert_eq!(stats.bytes_out, 10);
    assert_eq!(stats.total_blocked, 1);
    assert!(ui_bundle_size_bytes() < 100 * 1024);

    // 3. ControlServer handles CORS preflight, blocker toggle, and recent_blocked stats
    let ctrl_addr = session.control_addr().unwrap();
    let token = session.control_token().unwrap().to_string();
    {
        let mut opt = TcpStream::connect(ctrl_addr).await.unwrap();
        opt.write_all(
            b"OPTIONS /stats HTTP/1.1\r\nHost: localhost\r\nOrigin: moz-extension://bb\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r = [0u8; 512];
        let n = opt.read(&mut r).await.unwrap();
        let txt = String::from_utf8_lossy(&r[..n]);
        assert!(txt.starts_with("HTTP/1.1 204"));
        assert!(txt.contains("Access-Control-Allow-Origin: moz-extension://bb"));
    }
    {
        let mut stat_req = TcpStream::connect(ctrl_addr).await.unwrap();
        let sreq = format!(
            "GET /stats HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        stat_req.write_all(sreq.as_bytes()).await.unwrap();
        let mut r = [0u8; 1024];
        let n = stat_req.read(&mut r).await.unwrap();
        let txt = String::from_utf8_lossy(&r[..n]);
        assert!(txt.contains("\"blocker_enabled\":true"));
        assert!(txt.contains("ad.doubleclick.net"));
    }
    {
        let mut tog_req = TcpStream::connect(ctrl_addr).await.unwrap();
        let treq = format!(
            "POST /blocker/toggle HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\n\r\n"
        );
        tog_req.write_all(treq.as_bytes()).await.unwrap();
        let mut r = [0u8; 512];
        let n = tog_req.read(&mut r).await.unwrap();
        assert!(String::from_utf8_lossy(&r[..n]).contains("\"blocker_enabled\":false"));
        assert!(!engine.is_blocker_enabled());
    }

    // 4. Simulate transient profile artifacts (to ensure zero leftover disk files after shred)
    std::fs::write(profile_path.join("places.sqlite"), b"dummy").unwrap();
    std::fs::write(profile_path.join("favicons.sqlite"), b"dummy").unwrap();
    std::fs::write(profile_path.join("cookies.sqlite"), b"dummy").unwrap();
    std::fs::write(profile_path.join("formhistory.sqlite"), b"dummy").unwrap();

    // Verify per-tab container isolation hooks exist in extension background worker
    let bg_js = std::fs::read_to_string(
        profile_path.join("extensions/shield@butterbuster.local/background.js"),
    )
    .unwrap();
    assert!(bg_js.contains("contextualIdentities.create"));
    assert!(bg_js.contains("contextualIdentities.remove"));
    assert!(bg_js.contains("tabs.onRemoved"));
    assert!(bg_js.contains("browsingData.remove"));
    assert!(bg_js.contains("serviceWorkers: true"));
    assert!(bg_js.contains("indexedDB: true"));
    assert!(bg_js.contains("Open Link in Cloud Sandbox (Pro)"));
    assert!(bg_js.contains("/sandbox/create"));
    assert!(bg_js.contains("/sandbox/destroy"));
    assert!(profile_path
        .join("extensions/shield@butterbuster.local/sandbox.html")
        .is_file());
    assert!(profile_path
        .join("extensions/shield@butterbuster.local/sandbox.js")
        .is_file());

    // 4b. Cloud Sandbox create -> list -> destroy through DesktopSession ControlServer
    {
        let mut sbx_create = TcpStream::connect(ctrl_addr).await.unwrap();
        let body = r#"{"url":"https://untrusted.butterbuster.test/page","mode":"mock"}"#;
        let creq = format!(
            "POST /sandbox/create HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        sbx_create.write_all(creq.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        sbx_create.read_to_end(&mut resp).await.unwrap();
        let txt = String::from_utf8_lossy(&resp);
        assert!(txt.starts_with("HTTP/1.1 200"), "{txt}");
        assert!(txt.contains("\"backend\":\"mock\""));
        assert_eq!(engine.list_sandboxes().len(), 1);
        let sid = engine.list_sandboxes()[0].session_id.clone();

        let mut sbx_del = TcpStream::connect(ctrl_addr).await.unwrap();
        let dbody = format!("{{\"session_id\":\"{sid}\"}}");
        let dreq = format!(
            "POST /sandbox/destroy HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{dbody}",
            dbody.len()
        );
        sbx_del.write_all(dreq.as_bytes()).await.unwrap();
        let mut dresp = Vec::new();
        sbx_del.read_to_end(&mut dresp).await.unwrap();
        assert!(String::from_utf8_lossy(&dresp).contains("\"destroyed\":true"));
        assert!(engine.list_sandboxes().is_empty());
    }

    // shred_and_relaunch wipes old profile + RAM state and creates a fresh profile
    let mut session = session;
    session.shred_and_relaunch().await.unwrap();
    let new_profile_path = session.profile_dir().to_path_buf();
    assert!(!profile_path.exists());
    assert!(new_profile_path.exists());
    assert!(!new_profile_path.join("places.sqlite").exists());
    assert!(!new_profile_path.join("favicons.sqlite").exists());
    assert!(!new_profile_path.join("cookies.sqlite").exists());
    assert!(!new_profile_path.join("formhistory.sqlite").exists());
    assert!(engine.dns_cache().is_empty());
    assert!(engine.recent_blocked().is_empty());

    // 5. Shutdown shreds new profile dir + RAM DNS cache
    session.shutdown().await;
    assert!(!new_profile_path.exists());
    assert!(engine.dns_cache().is_empty());

    // 6. Verify zero duplicated crypto inside desktop/ui/ or desktop/src/
    for path in [
        "src/profile.rs",
        "src/lifecycle.rs",
        "ui/extension/vault.js",
        "ui/extension/popup.js",
        "ui/extension/options.js",
        "ui/extension/background.js",
        "ui/extension/sandbox.js",
    ] {
        let content = std::fs::read_to_string(path).unwrap();
        assert!(!content.contains("crypto.subtle"));
        assert!(!content.contains("SubtleCrypto"));
        assert!(!content.contains("argon2::"));
        assert!(!content.contains("aes_gcm::"));
        assert!(!content.contains("Aes256Gcm::"));
    }
}
