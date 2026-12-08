use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use butterbuster_core::{HttpsOnlyLevel, RuntimeSettings, PRIVACY_SHIELD_JS};

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);
const SESSION_PREFIX: &str = "butterbuster-session-";

const USER_CHROME_CSS: &str = include_str!("../ui/chrome/userChrome.css");
const USER_CONTENT_CSS: &str = include_str!("../ui/chrome/userContent.css");
const POPUP_HTML: &str = include_str!("../ui/extension/popup.html");
const POPUP_CSS: &str = include_str!("../ui/extension/popup.css");
const POPUP_JS: &str = include_str!("../ui/extension/popup.js");
const BACKGROUND_JS: &str = include_str!("../ui/extension/background.js");
const VAULT_HTML: &str = include_str!("../ui/extension/vault.html");
const VAULT_JS: &str = include_str!("../ui/extension/vault.js");
const OPTIONS_HTML: &str = include_str!("../ui/extension/options.html");
const OPTIONS_JS: &str = include_str!("../ui/extension/options.js");
const SANDBOX_HTML: &str = include_str!("../ui/extension/sandbox.html");
const SANDBOX_JS: &str = include_str!("../ui/extension/sandbox.js");
const BRAND_LOGO_SVG: &str = include_str!("../../assets/branding/butterbuster-logo.svg");

/// Total byte size of all embedded ButterBuster Desktop UI & hardening assets.
pub fn ui_bundle_size_bytes() -> usize {
    USER_CHROME_CSS.len()
        + USER_CONTENT_CSS.len()
        + POPUP_HTML.len()
        + POPUP_CSS.len()
        + POPUP_JS.len()
        + BACKGROUND_JS.len()
        + VAULT_HTML.len()
        + VAULT_JS.len()
        + OPTIONS_HTML.len()
        + OPTIONS_JS.len()
        + SANDBOX_HTML.len()
        + SANDBOX_JS.len()
        + BRAND_LOGO_SVG.len()
        + PRIVACY_SHIELD_JS.len()
        + EXTENSION_MANIFEST.len()
}

/// Ephemeral hardened browser session profile directory (shredded on drop/exit).
///
/// Injects `butterbuster_core::PRIVACY_SHIELD_JS` verbatim from `assets/js/privacy_shield.js`,
/// applies ButterBuster's dark Gecko theme (`userChrome.css` / `userContent.css`), isolates
/// per-session downloads into `<profile>/downloads`, and mounts the ButterShield/Vault/Settings
/// extension talking to `ControlServer` over authenticated loopback HTTP.
pub struct EphemeralProfile {
    root_dir: PathBuf,
    downloads_dir: PathBuf,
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
        Self::create_with_control(proxy_addr, None)
    }

    /// Creates a hardened ephemeral profile wired to both `proxy_addr` and `control` API.
    pub fn create_with_control(
        proxy_addr: SocketAddr,
        control: Option<(SocketAddr, &str)>,
    ) -> io::Result<Self> {
        Self::create_with_settings(proxy_addr, control, &RuntimeSettings::default())
    }

    /// Creates a hardened ephemeral profile wired to `proxy_addr`, `control`, and `settings`.
    pub fn create_with_settings(
        proxy_addr: SocketAddr,
        control: Option<(SocketAddr, &str)>,
        settings: &RuntimeSettings,
    ) -> io::Result<Self> {
        let base = std::env::temp_dir();
        let _ = Self::sweep_stale_sessions_in(&base);
        Self::create_in_with_settings(&base, proxy_addr, control, settings)
    }

    /// Creates a hardened ephemeral profile under `base_dir` pointing strictly at `proxy_addr`.
    pub fn create_in(base_dir: &Path, proxy_addr: SocketAddr) -> io::Result<Self> {
        Self::create_in_with_control(base_dir, proxy_addr, None)
    }

    /// Creates a hardened ephemeral profile under `base_dir` with optional control credentials.
    pub fn create_in_with_control(
        base_dir: &Path,
        proxy_addr: SocketAddr,
        control: Option<(SocketAddr, &str)>,
    ) -> io::Result<Self> {
        Self::create_in_with_settings(base_dir, proxy_addr, control, &RuntimeSettings::default())
    }

    /// Creates a hardened ephemeral profile under `base_dir` with full `RuntimeSettings`.
    pub fn create_in_with_settings(
        base_dir: &Path,
        proxy_addr: SocketAddr,
        control: Option<(SocketAddr, &str)>,
        settings: &RuntimeSettings,
    ) -> io::Result<Self> {
        let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir_name = format!("{SESSION_PREFIX}{}-{seq}", std::process::id());
        let root_dir = base_dir.join(dir_name);

        let chrome_dir = root_dir.join("chrome");
        let dist_dir = root_dir.join("distribution");
        let downloads_dir = root_dir.join("downloads");
        let ext_dir = root_dir
            .join("extensions")
            .join("shield@butterbuster.local");
        fs::create_dir_all(&chrome_dir)?;
        fs::create_dir_all(&dist_dir)?;
        fs::create_dir_all(&downloads_dir)?;
        fs::create_dir_all(&ext_dir)?;

        fs::write(
            root_dir.join("user.js"),
            render_user_js(proxy_addr, &downloads_dir, settings),
        )?;
        fs::write(chrome_dir.join("userChrome.css"), USER_CHROME_CSS)?;
        fs::write(chrome_dir.join("userContent.css"), USER_CONTENT_CSS)?;
        fs::write(
            dist_dir.join("policies.json"),
            render_policies_json(proxy_addr, settings),
        )?;

        fs::write(ext_dir.join("manifest.json"), EXTENSION_MANIFEST)?;
        fs::write(ext_dir.join("popup.html"), POPUP_HTML)?;
        fs::write(ext_dir.join("popup.css"), POPUP_CSS)?;
        fs::write(ext_dir.join("popup.js"), POPUP_JS)?;
        fs::write(ext_dir.join("background.js"), BACKGROUND_JS)?;
        fs::write(ext_dir.join("vault.html"), VAULT_HTML)?;
        fs::write(ext_dir.join("vault.js"), VAULT_JS)?;
        fs::write(ext_dir.join("options.html"), OPTIONS_HTML)?;
        fs::write(ext_dir.join("options.js"), OPTIONS_JS)?;
        fs::write(ext_dir.join("sandbox.html"), SANDBOX_HTML)?;
        fs::write(ext_dir.join("sandbox.js"), SANDBOX_JS)?;
        // Single sources of truth from assets/ and core/
        fs::write(ext_dir.join("logo.svg"), BRAND_LOGO_SVG)?;
        fs::write(ext_dir.join("privacy_shield.js"), PRIVACY_SHIELD_JS)?;
        fs::write(
            ext_dir.join("control_config.json"),
            render_control_config(control),
        )?;

        Ok(Self {
            root_dir,
            downloads_dir,
            proxy_addr,
        })
    }

    pub fn path(&self) -> &Path {
        &self.root_dir
    }

    pub fn downloads_dir(&self) -> &Path {
        &self.downloads_dir
    }

    pub fn proxy_addr(&self) -> SocketAddr {
        self.proxy_addr
    }

    /// Explicitly removes the ephemeral profile directory, downloads, and all session artifacts.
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
  "name": "ButterShield",
  "version": "0.1.0",
  "browser_specific_settings": {
    "gecko": {
      "id": "shield@butterbuster.local"
    }
  },
  "permissions": ["tabs", "downloads", "contextualIdentities", "cookies", "browsingData", "contextMenus"],
  "host_permissions": ["http://127.0.0.1/*"],
  "action": {
    "default_title": "ButterShield",
    "default_popup": "popup.html",
    "default_icon": "logo.svg"
  },
  "options_ui": {
    "page": "options.html",
    "open_in_tab": true
  },
  "commands": {
    "shred-session": {
      "suggested_key": {
        "default": "Ctrl+Shift+Delete"
      },
      "description": "Shred ButterBuster session immediately"
    }
  },
  "background": {
    "scripts": ["background.js"]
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

fn render_control_config(control: Option<(SocketAddr, &str)>) -> String {
    match control {
        Some((addr, token)) => {
            format!("{{\"control_url\":\"http://{addr}\",\"token\":\"{token}\"}}")
        }
        None => "{}".to_string(),
    }
}

fn render_user_js(proxy: SocketAddr, downloads_dir: &Path, settings: &RuntimeSettings) -> String {
    let ip = proxy.ip();
    let port = proxy.port();
    let dl_escaped = downloads_dir.to_string_lossy().replace('\\', "\\\\");
    let (https_all, https_pbm) = match settings.https_only {
        HttpsOnlyLevel::Strict => (true, true),
        HttpsOnlyLevel::Relaxed => (false, true),
        HttpsOnlyLevel::Off => (false, false),
    };
    let clr = &settings.clear_on_exit;

    format!(
        r#"// ButterBuster ephemeral hardened profile — generated per session, shredded on exit.
// Route 100% of external TCP + DNS through butterbuster-core SOCKS5 (remote DNS);
// permit literal 127.0.0.1 loopback only for the authenticated ButterShield ControlServer.
user_pref("network.proxy.type", 1);
user_pref("network.proxy.socks", "{ip}");
user_pref("network.proxy.socks_port", {port});
user_pref("network.proxy.socks_version", 5);
user_pref("network.proxy.socks_remote_dns", true);
user_pref("network.proxy.http", "");
user_pref("network.proxy.http_port", 0);
user_pref("network.proxy.ssl", "");
user_pref("network.proxy.ssl_port", 0);
user_pref("network.proxy.share_proxy_settings", false);
user_pref("network.proxy.no_proxies_on", "127.0.0.1");
user_pref("network.proxy.allow_hijacking_localhost", false);
user_pref("network.trr.mode", 5);
user_pref("network.http.http3.enable", false);
user_pref("network.dns.disablePrefetch", true);
user_pref("network.dns.disablePrefetchFromHTTPS", true);
user_pref("network.predictor.enabled", false);
user_pref("network.prefetch-next", false);
user_pref("network.http.speculative-parallel-limit", 0);
user_pref("browser.urlbar.speculativeConnect.enabled", false);
user_pref("browser.places.speculativeConnect.enabled", false);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);

// Auto-enable bundled ButterShield extension (privacy_shield.js + container isolation)
user_pref("xpinstall.signatures.required", false);
user_pref("extensions.autoDisableScopes", 0);
user_pref("extensions.enabledScopes", 15);

// HTTPS-Only enforcement (zero background HTTP probe)
user_pref("dom.security.https_only_mode", {https_all});
user_pref("dom.security.https_only_mode_pbm", {https_pbm});
user_pref("dom.security.https_only_mode_ever_enabled", {https_all});
user_pref("dom.security.https_only_mode_send_http_background_request", false);

// WebRTC disabled at engine level (SECURITY_SPEC.md)
user_pref("media.peerconnection.enabled", false);
user_pref("media.peerconnection.ice.default_address_only", true);
user_pref("media.peerconnection.ice.no_host", true);
user_pref("media.peerconnection.ice.proxy_only_if_behind_proxy", true);
user_pref("media.peerconnection.ice.relay_only", true);
user_pref("media.peerconnection.turn.disable", true);
user_pref("media.navigator.enabled", false);
user_pref("media.getusermedia.screensharing.enabled", false);
user_pref("geo.enabled", false);
user_pref("media.webspeech.synth.enabled", false);

// Safe isolated download folder & zero OS Recent Docs leakage
user_pref("browser.download.folderList", 2);
user_pref("browser.download.dir", "{dl_escaped}");
user_pref("browser.download.useDownloadDir", false);
user_pref("browser.download.manager.addToRecentDocs", false);
user_pref("browser.helperApps.deleteTempFileOnExit", true);

// Per-tab container isolation, Enhanced Tracking Protection & RAM-only partitioning
user_pref("privacy.userContext.enabled", true);
user_pref("privacy.userContext.ui.enabled", true);
user_pref("privacy.userContext.new_tab_container_on_left_click", false);
user_pref("privacy.firstparty.isolate", true);
user_pref("privacy.partition.network_state", true);
user_pref("network.cookie.cookieBehavior", 5);
user_pref("network.cookie.lifetimePolicy", 2);
user_pref("network.http.referer.XOriginTrimmingPolicy", 2);
user_pref("privacy.trackingprotection.enabled", true);
user_pref("privacy.trackingprotection.pbmode.enabled", true);
user_pref("privacy.trackingprotection.socialtracking.enabled", true);
user_pref("privacy.trackingprotection.cryptomining.enabled", true);
user_pref("privacy.trackingprotection.fingerprinting.enabled", true);
user_pref("privacy.query_stripping.enabled", true);
user_pref("privacy.query_stripping.enabled.pbmode", true);

// Zero disk persistence (no history, favicons, disk cache, or form autofill)
user_pref("browser.privatebrowsing.autostart", false);
user_pref("places.history.enabled", false);
user_pref("browser.chrome.site_icons", false);
user_pref("browser.chrome.favicons", false);
user_pref("browser.formfill.enable", false);
user_pref("signon.rememberSignons", false);
user_pref("extensions.formautofill.addresses.enabled", false);
user_pref("extensions.formautofill.creditCards.enabled", false);
user_pref("browser.cache.disk.enable", false);
user_pref("browser.cache.disk.capacity", 0);
user_pref("browser.cache.memory.enable", true);
user_pref("browser.cache.offline.enable", false);
user_pref("browser.sessionstore.resume_from_crash", false);
user_pref("privacy.sanitize.sanitizeOnShutdown", true);
user_pref("privacy.clearOnShutdown.history", {clr_hist});
user_pref("privacy.clearOnShutdown.cookies", {clr_cookies});
user_pref("privacy.clearOnShutdown.cache", {clr_cache});
user_pref("privacy.clearOnShutdown.downloads", {clr_dl});
user_pref("privacy.clearOnShutdown.offlineApps", true);
user_pref("privacy.clearOnShutdown.siteSettings", true);
user_pref("privacy.clearOnShutdown.sessions", true);
user_pref("privacy.clearOnShutdown.formdata", true);

// Minimalist dark UI, zero telemetry & strict anti-fingerprinting (WebGL, Fonts, Locale)
user_pref("toolkit.legacyUserProfileCustomizations.stylesheets", true);
user_pref("ui.systemUsesDarkTheme", 1);
user_pref("browser.theme.content-theme", 0);
user_pref("browser.theme.toolbar-theme", 0);
user_pref("browser.urlbar.suggest.searches", false);
user_pref("browser.newtabpage.activity-stream.showSponsored", false);
user_pref("browser.newtabpage.activity-stream.showSponsoredTopSites", false);
user_pref("browser.safebrowsing.malware.enabled", false);
user_pref("browser.safebrowsing.phishing.enabled", false);
user_pref("browser.safebrowsing.downloads.enabled", false);
user_pref("browser.send_pings", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("toolkit.telemetry.unified", false);
user_pref("app.shield.optoutstudies.enabled", false);
user_pref("app.normandy.enabled", false);
user_pref("app.update.auto", false);
user_pref("browser.ping-centre.telemetry", false);
user_pref("beacon.enabled", false);
user_pref("dom.battery.enabled", false);
user_pref("dom.gamepad.enabled", false);
user_pref("webgl.enable-debug-renderer-info", false);
user_pref("webgl.min_capability_mode", true);
user_pref("layout.css.font-visibility.resistFingerprinting", 1);
user_pref("layout.css.font-visibility.standard", 1);
user_pref("layout.css.font-visibility.private", 1);
user_pref("layout.css.font-visibility.trackingprotection", 1);
user_pref("intl.accept_languages", "en-US, en");
user_pref("javascript.use_us_english_locale", true);
user_pref("privacy.resistFingerprinting", true);
user_pref("privacy.resistFingerprinting.letterboxing", {letterbox});
user_pref("privacy.resistFingerprinting.letterboxing.dimensions", "1200x800, 1280x720, 1400x900");
"#,
        letterbox = settings.letterboxing,
        clr_hist = clr.clear_history,
        clr_cookies = clr.clear_cookies,
        clr_cache = clr.clear_cache,
        clr_dl = clr.clear_downloads
    )
}

fn render_policies_json(proxy: SocketAddr, settings: &RuntimeSettings) -> String {
    let host_port = format!("{}:{}", proxy.ip(), proxy.port());
    let search_name = settings.search_engine.policy_name();
    format!(
        r#"{{
  "policies": {{
    "DisableTelemetry": true,
    "DisableFirefoxStudies": true,
    "DisablePocket": true,
    "DontCheckDefaultBrowser": true,
    "SanitizeOnShutdown": true,
    "SearchEngines": {{
      "Default": "{search_name}"
    }},
    "Proxy": {{
      "Mode": "manual",
      "Locked": true,
      "SOCKSProxy": "{host_port}",
      "SOCKSVersion": 5,
      "UseProxyForDNS": true,
      "Passthrough": "127.0.0.1"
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
    fn ui_bundle_stays_well_under_100_kb() {
        let size = ui_bundle_size_bytes();
        assert!(size < 100 * 1024, "UI bundle exceeded 100 KB: {size} bytes");
    }

    #[test]
    fn generates_locked_profile_with_dark_ui_downloads_and_shreds_on_drop() {
        let sandbox = std::env::temp_dir().join(format!("bb-profile-test-{}", std::process::id()));
        fs::create_dir_all(&sandbox).unwrap();

        let proxy: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let ctrl: SocketAddr = "127.0.0.1:41235".parse().unwrap();
        let profile_path;
        {
            let profile =
                EphemeralProfile::create_in_with_control(&sandbox, proxy, Some((ctrl, "tok123")))
                    .unwrap();
            profile_path = profile.path().to_path_buf();
            assert!(profile.downloads_dir().is_dir());

            let user_js = fs::read_to_string(profile_path.join("user.js")).unwrap();
            assert!(user_js.contains(r#"user_pref("network.proxy.socks_port", 41234);"#));
            assert!(user_js.contains(r#"user_pref("network.proxy.socks_remote_dns", true);"#));
            assert!(user_js.contains(r#"user_pref("media.peerconnection.enabled", false);"#));
            assert!(user_js.contains(r#"user_pref("media.peerconnection.ice.no_host", true);"#));
            assert!(user_js.contains(r#"user_pref("media.peerconnection.turn.disable", true);"#));
            assert!(user_js.contains(r#"user_pref("dom.security.https_only_mode", true);"#));
            assert!(user_js.contains(
                r#"user_pref("dom.security.https_only_mode_send_http_background_request", false);"#
            ));
            assert!(user_js
                .contains(r#"user_pref("privacy.resistFingerprinting.letterboxing", false);"#));
            assert!(user_js.contains(r#"user_pref("browser.download.folderList", 2);"#));
            assert!(user_js
                .contains(r#"user_pref("browser.download.manager.addToRecentDocs", false);"#));
            assert!(user_js.contains(r#"user_pref("privacy.userContext.enabled", true);"#));
            assert!(user_js.contains(r#"user_pref("privacy.firstparty.isolate", true);"#));
            assert!(user_js.contains(r#"user_pref("network.cookie.cookieBehavior", 5);"#));
            assert!(user_js.contains(r#"user_pref("places.history.enabled", false);"#));
            assert!(user_js.contains(r#"user_pref("browser.chrome.site_icons", false);"#));
            assert!(user_js.contains(r#"user_pref("browser.chrome.favicons", false);"#));
            assert!(user_js.contains(r#"user_pref("browser.formfill.enable", false);"#));
            assert!(user_js.contains(r#"user_pref("browser.cache.disk.enable", false);"#));
            assert!(user_js.contains(r#"user_pref("browser.cache.disk.capacity", 0);"#));

            let manifest = fs::read_to_string(
                profile_path.join("extensions/shield@butterbuster.local/manifest.json"),
            )
            .unwrap();
            assert!(manifest.contains(r#""downloads""#));
            assert!(manifest.contains(r#""contextualIdentities""#));
            assert!(manifest.contains(r#""cookies""#));
            assert!(manifest.contains(r#""browsingData""#));
            assert!(manifest.contains(r#""contextMenus""#));
            assert!(manifest.contains("Ctrl+Shift+Delete"));

            assert!(profile_path
                .join("extensions/shield@butterbuster.local/sandbox.html")
                .is_file());
            assert!(profile_path
                .join("extensions/shield@butterbuster.local/sandbox.js")
                .is_file());
            let bg = fs::read_to_string(
                profile_path.join("extensions/shield@butterbuster.local/background.js"),
            )
            .unwrap();
            assert!(bg.contains("Open Link in Cloud Sandbox (Pro)"));

            let chrome = fs::read_to_string(profile_path.join("chrome/userChrome.css")).unwrap();
            assert!(chrome.contains("#0B1220"));
            assert!(chrome.contains("#F59E0B"));

            let policies =
                fs::read_to_string(profile_path.join("distribution/policies.json")).unwrap();
            assert!(policies.contains("DuckDuckGo"));
            assert!(policies.contains(r#""UseProxyForDNS": true"#));

            let injected = fs::read_to_string(
                profile_path.join("extensions/shield@butterbuster.local/privacy_shield.js"),
            )
            .unwrap();
            assert_eq!(injected, PRIVACY_SHIELD_JS);
        }

        // Ephemeral profile & isolated downloads folder must be removed on Drop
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
