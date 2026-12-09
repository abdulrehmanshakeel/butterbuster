# ButterBuster — Google Play Store Listing & Release AAB Guide

## 1. Release Signing & `.aab` Build
1. Generate an upload keystore (never commit `.jks` or `keystore.properties`):
   ```bash
   keytool -genkeypair -v -keystore android/release-upload.jks -alias butterbuster-upload -keyalg RSA -keysize 2048 -validity 10000
   ```
2. Copy [`android/keystore.properties.example`](../android/keystore.properties.example) to `android/keystore.properties` and fill credentials.
3. Build stripped `.so` libraries + signed R8-shrunk `.aab`:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\build_android.ps1 -BuildGradle
   ```
   Output: `android/app/build/outputs/bundle/release/app-release.aab` (with Play App Signing enabled in Play Console so users download only their single CPU ABI).

---

## 2. ASO-Optimized Store Listing

- **App Title (<= 30 chars):** `ButterBuster: Private Browser`
- **Short Description (<= 80 chars):** `Fast zero-tracker browser with fail-closed DoH, IPv6 guard & one-tap shred.`
- **Full Description:**
  ButterBuster is a lightweight, zero-telemetry privacy browser powered by a shared Rust core (`butterbuster-core`).
  - **Zero Disk Persistence:** Ephemeral private tabs purge cookies, history, and cache on close or one-tap **Shred**.
  - **Fail-Closed DNS & Ad/Tracker Blocker:** Blocks trackers before DNS and routes lookups over DoH (`rustls`).
  - **Local `VpnService` IPv6 & DNS Shield:** Captures IPv6/DNS leaks on-device without external logging.
  - **Optional Pro:** Multi-Hop relays, Cloud Isolated Tab, and 16-digit anonymous 5-device sync.
- **Privacy Policy URL:** `https://butterbuster.net/privacy/` (from [`web/privacy/index.html`](../web/privacy/index.html))

---

## 3. Store Graphics Checklist
- [ ] App Icon (`512x512` PNG, derived from [`assets/branding/butterbuster-logo.svg`](../assets/branding/butterbuster-logo.svg))
- [ ] Feature Graphic (`1024x500` PNG/JPEG, `#0B1220` navy + `#F59E0B` butter gold)
- [ ] Phone Screenshots (min 2, 16:9 or 9:16): Bottom URL bar + ButterShield sheet + Tab Switcher + Shred
