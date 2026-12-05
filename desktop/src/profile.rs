use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use butterbuster_core::PRIVACY_SHIELD_JS;

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);
const SESSION_PREFIX: &str = "butterbuster-session-";

/// Ephemeral hardened browser session profile directory (shredded on drop/exit).
///
/// Injects `butterbuster_core::PRIVACY_SHIELD_JS` verbatim from `assets/js/privacy_shield.js`
/// and configures Gecko to route 100% of traffic and DNS through `butterbuster-core`.
pub struct EphemeralProfile {
    root_dir: PathBuf,
    proxy_addr: SocketAddr,
}

impl EphemeralProfile {
    /// Sweeps any orphaned `butterbuster-session-*` directories left by prior crashes.
    pub fn sweep_stale_sessions_in(base_dir: &Path) -> usize {
        let mut removed = 0usize;
        let current_pid_prefix = format!("{SESSION_PREFIX}{}-", std::process::id());
        let Ok(entries) = fs::read_dir(base_dir) else {
            return 0;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with(SESSION_PREFIX)
                && !name_str.starts_with(&current_pid_prefix)
                && entry.path().is_dir()
                && fs::remove_dir_all(entry.path()).is_ok()
            {
                removed += 1;
            }
        }
        removed
    }

    /// Creates a hardened ephemeral profile in `std::env::temp_dir()`.
    pub fn create(proxy_addr: SocketAddr) -> io::Result<Self> {
        let base = std::env::temp_dir();
        let _ = Self::sweep_stale_sessions_in(&base);
        Self::create_in(&base, proxy_addr)
    }

    /// Creates a hardened ephemeral profile under `base_dir` pointing strictly at `proxy_addr`.
    pub fn create_in(base_dir: &Path, proxy_addr: SocketAddr) -> io::Result<Self> {
        let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir_name = format!("{SESSION_PREFIX}{}-{seq}", std::process::id());
        let root_dir = base_dir.join(dir_name);

        let dist_dir = root_dir.join("distribution");
        let ext_dir = root_dir
            .join("extensions")
            .join("shield@butterbuster.local");
        fs::create_dir_all(&dist_dir)?;
        fs::create_dir_all(&ext_dir)?;

        fs::write(root_dir.join("user.js"), render_user_js(proxy_addr))?;
        fs::write(
            dist_dir.join("policies.json"),
            render_policies_json(proxy_addr),
        )?;
        fs::write(ext_dir.join("manifest.json"), EXTENSION_MANIFEST)?;
        // Reuse the single source of truth from core/ -> assets/js/privacy_shield.js
        fs::write(ext_dir.join("privacy_shield.js"), PRIVACY_SHIELD_JS)?;

        Ok(Self {
            root_dir,
            proxy_addr,
        })
    }

    pub fn path(&self) -> &Path {
        &self.root_dir
    }

    pub fn proxy_addr(&self) -> SocketAddr {
        self.proxy_addr
    }

    /// Explicitly removes the ephemeral profile directory and all session artifacts.
    pub fn shred(&self) {
        if self.root_dir.exists() {
            let _ = fs::remove_dir_all(&self.root_dir);
        }
    }
}

impl Drop for EphemeralProfile {
    fn drop(&mut self) {
        self.shred();
    }
}

const EXTENSION_MANIFEST: &str = r#"{
  "manifest_version": 3,
  "name": "ButterBuster Privacy Shield",
  "version": "0.1.0",
  "browser_specific_settings": {
    "gecko": {
      "id": "shield@butterbuster.local"
    }
  },
  "content_scripts": [
    {
      "matches": ["<all_urls>"],
      "js": ["privacy_shield.js"],
      "run_at": "document_start",
      "all_frames": true,
      "world": "MAIN"
    }
  ]
}
"#;

fn render_user_js(proxy: SocketAddr) -> String {
    let ip = proxy.ip();
    let port = proxy.port();
    format!(
        r#"// ButterBuster ephemeral hardened profile — generated per session, shredded on exit.
user_pref("network.proxy.type", 1);
user_pref("network.proxy.socks", "{ip}");
user_pref("network.proxy.socks_port", {port});
user_pref("network.proxy.socks_version", 5);
user_pref("network.proxy.socks_remote_dns", true);
user_pref("network.proxy.http", "{ip}");
user_pref("network.proxy.http_port", {port});
user_pref("network.proxy.ssl", "{ip}");
user_pref("network.proxy.ssl_port", {port});
user_pref("network.proxy.no_proxies_on", "");
user_pref("network.trr.mode", 5);
user_pref("network.dns.disablePrefetch", true);
user_pref("network.predictor.enabled", false);
user_pref("network.prefetch-next", false);

// WebRTC disabled at engine level (SECURITY_SPEC.md)
user_pref("media.peerconnection.enabled", false);
user_pref("media.peerconnection.ice.default_address_only", true);
user_pref("media.navigator.enabled", false);

// Zero disk persistence after tab/app close
user_pref("browser.privatebrowsing.autostart", true);
user_pref("places.history.enabled", false);
user_pref("browser.cache.disk.enable", false);
user_pref("browser.cache.offline.enable", false);
user_pref("browser.sessionstore.resume_from_crash", false);
user_pref("network.cookie.lifetimePolicy", 2);

// Zero telemetry & anti-fingerprinting hardening
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("toolkit.telemetry.unified", false);
user_pref("app.shield.optoutstudies.enabled", false);
user_pref("browser.ping-centre.telemetry", false);
user_pref("beacon.enabled", false);
user_pref("dom.battery.enabled", false);
user_pref("dom.gamepad.enabled", false);
user_pref("privacy.resistFingerprinting", true);
"#
    )
}

fn render_policies_json(proxy: SocketAddr) -> String {
    let host_port = format!("{}:{}", proxy.ip(), proxy.port());
    format!(
        r#"{{
  "policies": {{
    "DisableTelemetry": true,
    "DisableFirefoxStudies": true,
    "DisablePocket": true,
    "DontCheckDefaultBrowser": true,
    "SanitizeOnShutdown": true,
    "Proxy": {{
      "Mode": "manual",
      "Locked": true,
      "HTTPProxy": "{host_port}",
      "SSLProxy": "{host_port}",
      "SOCKSProxy": "{host_port}",
      "SOCKSVersion": 5,
      "UseProxyForDNS": true
    }}
  }}
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_locked_profile_with_shared_js_and_shreds_on_drop() {
        let sandbox = std::env::temp_dir().join(format!("bb-profile-test-{}", std::process::id()));
        fs::create_dir_all(&sandbox).unwrap();

        let proxy: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let profile_path;
        {
            let profile = EphemeralProfile::create_in(&sandbox, proxy).unwrap();
            profile_path = profile.path().to_path_buf();

            let user_js = fs::read_to_string(profile_path.join("user.js")).unwrap();
            assert!(user_js.contains(r#"user_pref("network.proxy.socks_port", 41234);"#));
            assert!(user_js.contains(r#"user_pref("network.proxy.socks_remote_dns", true);"#));
            assert!(user_js.contains(r#"user_pref("media.peerconnection.enabled", false);"#));
            assert!(user_js.contains(r#"user_pref("toolkit.telemetry.enabled", false);"#));

            let policies =
                fs::read_to_string(profile_path.join("distribution/policies.json")).unwrap();
            assert!(policies.contains("127.0.0.1:41234"));
            assert!(policies.contains(r#""UseProxyForDNS": true"#));

            let injected = fs::read_to_string(
                profile_path.join("extensions/shield@butterbuster.local/privacy_shield.js"),
            )
            .unwrap();
            assert_eq!(injected, PRIVACY_SHIELD_JS);
        }

        // Ephemeral profile must be completely removed on Drop
        assert!(!profile_path.exists());
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn sweeps_stale_crash_session_directories() {
        let sandbox = std::env::temp_dir().join(format!("bb-sweep-test-{}", std::process::id()));
        let stale = sandbox.join("butterbuster-session-999999-1");
        fs::create_dir_all(&stale).unwrap();

        let swept = EphemeralProfile::sweep_stale_sessions_in(&sandbox);
        assert_eq!(swept, 1);
        assert!(!stale.exists());
        let _ = fs::remove_dir_all(&sandbox);
    }
}
