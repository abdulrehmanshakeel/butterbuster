use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use butterbuster_core::{ButterBusterEngine, ProxyConfig, PRIVACY_SHIELD_JS};
use butterbuster_desktop::{ui_bundle_size_bytes, DesktopConfig, DesktopSession, EphemeralProfile};

#[tokio::test]
async fn zero_disk_persistence_per_tab_isolation_and_webrtc_disable_enforced() {
    let scratch_root = std::env::temp_dir().join(format!("bb-sec-reg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch_root);
    fs::create_dir_all(&scratch_root).unwrap();

    // 1. Validate hardened EphemeralProfile settings directly on disk while session is open
    let proxy_addr: SocketAddr = SocketAddr::from((Ipv4Addr::LOCALHOST, 49152));
    let prof_path;
    {
        let prof = EphemeralProfile::create_in(&scratch_root, proxy_addr).unwrap();
        prof_path = prof.path().to_path_buf();

        let user_js = fs::read_to_string(prof_path.join("user.js")).unwrap();
        // Per-tab container isolation + RAM-only cookie partitioning
        for required_pref in [
            r#"user_pref("privacy.userContext.enabled", true);"#,
            r#"user_pref("privacy.firstparty.isolate", true);"#,
            r#"user_pref("privacy.partition.network_state", true);"#,
            r#"user_pref("network.cookie.cookieBehavior", 5);"#,
            r#"user_pref("network.cookie.lifetimePolicy", 2);"#,
            // Zero-disk persistence
            r#"user_pref("places.history.enabled", false);"#,
            r#"user_pref("browser.chrome.site_icons", false);"#,
            r#"user_pref("browser.chrome.favicons", false);"#,
            r#"user_pref("browser.formfill.enable", false);"#,
            r#"user_pref("signon.rememberSignons", false);"#,
            r#"user_pref("browser.cache.disk.enable", false);"#,
            r#"user_pref("browser.cache.disk.capacity", 0);"#,
            r#"user_pref("privacy.sanitize.sanitizeOnShutdown", true);"#,
            // WebRTC + telemetry + DoH + fingerprint leak prevention
            r#"user_pref("media.peerconnection.enabled", false);"#,
            r#"user_pref("media.peerconnection.ice.no_host", true);"#,
            r#"user_pref("media.peerconnection.ice.relay_only", true);"#,
            r#"user_pref("media.peerconnection.turn.disable", true);"#,
            r#"user_pref("geo.enabled", false);"#,
            r#"user_pref("media.webspeech.synth.enabled", false);"#,
            r#"user_pref("network.proxy.socks_remote_dns", true);"#,
            r#"user_pref("network.proxy.no_proxies_on", "127.0.0.1");"#,
            r#"user_pref("network.http.http3.enable", false);"#,
            r#"user_pref("network.captive-portal-service.enabled", false);"#,
            r#"user_pref("network.trr.mode", 5);"#,
            r#"user_pref("extensions.autoDisableScopes", 0);"#,
            r#"user_pref("webgl.enable-debug-renderer-info", false);"#,
            r#"user_pref("layout.css.font-visibility.resistFingerprinting", 1);"#,
            r#"user_pref("privacy.trackingprotection.enabled", true);"#,
            r#"user_pref("toolkit.telemetry.enabled", false);"#,
            r#"user_pref("beacon.enabled", false);"#,
        ] {
            assert!(
                user_js.contains(required_pref),
                "missing hardening pref: {required_pref}"
            );
        }

        // Simulate browser runtime files written mid-session
        fs::write(prof_path.join("places.sqlite"), b"history-bytes").unwrap();
        fs::write(prof_path.join("cookies.sqlite"), b"cookie-bytes").unwrap();
        fs::write(prof_path.join("favicons.sqlite"), b"icon-bytes").unwrap();
        fs::write(prof.downloads_dir().join("payload.bin"), b"dl-bytes").unwrap();
    }

    // Exiting / dropping EphemeralProfile must leave ZERO files or directories behind
    assert!(!prof_path.exists());
    assert_eq!(fs::read_dir(&scratch_root).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&scratch_root);

    // 2. Full DesktopSession shred & shutdown sweeps both profile artifacts and core RAM caches
    let cfg = ProxyConfig {
        listen_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        ..ProxyConfig::default()
    };
    let engine = Arc::new(ButterBusterEngine::new(cfg.clone()).unwrap());
    let mut session = DesktopSession::start_with_engine(
        Arc::clone(&engine),
        DesktopConfig {
            proxy_config: cfg,
            enable_control_api: true,
            runtime_binary: None,
            start_url: None,
        },
    )
    .await
    .unwrap();

    let p1 = session.profile_dir().to_path_buf();
    let injected =
        fs::read_to_string(p1.join("extensions/shield@butterbuster.local/privacy_shield.js"))
            .unwrap();
    assert_eq!(injected, PRIVACY_SHIELD_JS);

    session.shred_and_relaunch().await.unwrap();
    let p2 = session.profile_dir().to_path_buf();
    assert!(!p1.exists());
    assert!(p2.exists());

    session.shutdown().await;
    assert!(!p2.exists());
    assert!(engine.dns_cache().is_empty());
    assert!(engine.list_sandboxes().is_empty());
}

#[test]
fn desktop_enforces_ui_size_budget_release_profile_and_zero_bloat() {
    assert!(
        ui_bundle_size_bytes() <= 100 * 1024,
        "desktop UI bundle exceeded 100 KB ({} bytes)",
        ui_bundle_size_bytes()
    );

    let manifest = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("read desktop Cargo.toml");
    assert!(manifest.contains("opt-level = \"z\""));
    assert!(manifest.contains("lto = true"));
    assert!(manifest.contains("codegen-units = 1"));
    assert!(manifest.contains("strip = true"));
    assert!(manifest.contains("panic = \"abort\""));

    assert!(!manifest.contains("openssl"));
    assert!(!manifest.contains("native-tls"));
    assert!(!manifest.contains("electron"));
    assert!(!manifest.contains("\"full\""));
}
