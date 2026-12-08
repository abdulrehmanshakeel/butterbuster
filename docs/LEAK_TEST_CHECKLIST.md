# ButterBuster Desktop — Live Browser Leak Audit & Verification Checklist

This checklist guides live privacy, leak, and anti-fingerprinting testing of **ButterBuster Desktop** (`desktop/` backed by `core/` and `assets/`) against four real-world audit sites:

1. `https://ipleak.net` (IPv4, IPv6, WebRTC, DNS)
2. `https://dnsleaktest.com` (Extended DNS leak test)
3. `https://browserleaks.com` (Canvas, WebGL, Fonts, Timezone, WebRTC)
4. `https://coveryourtracks.eff.org` (Tracking Ads, Invisible Trackers, Fingerprint Protection score)

---

## 1. Windows Runtime Pre-Check & Portable Gecko Setup (No Installer)

### Observed Machine State (2026-12-08)
Checked before launching live browser tests:
- `C:\Program Files\Mozilla Firefox\firefox.exe` — **Not found**
- `C:\Program Files (x86)\Mozilla Firefox\firefox.exe` — **Not found**
- `C:\Program Files\LibreWolf\librewolf.exe` — **Not found**
- `%LOCALAPPDATA%\Mozilla Firefox\firefox.exe` — **Not found**
- `%LOCALAPPDATA%\LibreWolf\librewolf.exe` — **Not found**
- `desktop\runtime\` — **Not found**

### Recommended Portable Gecko Runtime: LibreWolf Portable (`.zip`)
Use **LibreWolf Portable (Windows x64 `.zip`)** instead of a standard Firefox installer because:
- **Zero installer / zero bloat / zero Mozilla telemetry** — extracts cleanly into `desktop/runtime/` (git-ignored).
- **Honors `xpinstall.signatures.required = false` + `extensions.autoDisableScopes = 0`** — ensures ButterBuster's unsigned local `ButterShield` WebExtension (which injects `assets/js/privacy_shield.js` and runs per-tab container isolation) auto-enables in every ephemeral session. *(Standard Mozilla Firefox Release hardcodes extension signature enforcement and blocks unsigned sideloaded extensions.)*
- `desktop/src/runtime.rs` automatically discovers `desktop\runtime\librewolf\librewolf\librewolf.exe` directly (bypassing `LibreWolf-Portable.exe` so `-no-remote -profile <ephemeral_temp_dir>` is strictly enforced with zero disk persistence).

### Exact Download & Extract Steps (PowerShell)

Run from the repository root (`D:\Brixellabs\ButterBuster`):

```powershell
# 1. Create the git-ignored portable runtime directory
New-Item -ItemType Directory -Force -Path desktop\runtime\librewolf | Out-Null

# 2. Fetch the latest official Windows x86_64 portable .zip URL from librewolf.net
$html = (Invoke-WebRequest -UseBasicParsing -Uri 'https://librewolf.net/installation/windows/').Content
$zipUrl = [regex]::Match($html, 'https://[^"''\s]+windows-x86_64-portable\.zip').Value
Write-Host "Downloading: $zipUrl"
# Verified release URL as of 2026-12-08:
# https://dl.librewolf.net/librewolf/161.0.1-1/librewolf-161.0.1-1-windows-x86_64-portable.zip

# 3. Download and extract without any installer
curl.exe -L --fail -o "$env:TEMP\librewolf-portable.zip" $zipUrl
Expand-Archive -Path "$env:TEMP\librewolf-portable.zip" -DestinationPath desktop\runtime\librewolf -Force
Remove-Item "$env:TEMP\librewolf-portable.zip" -Force

# 4. Verify the real Gecko executable exists (auto-detected by butterbuster-desktop)
Test-Path desktop\runtime\librewolf\librewolf\librewolf.exe
```

### Launching ButterBuster Desktop

- **Fast Encrypted Mode (DoH via Cloudflare `1.1.1.1` or Quad9 `9.9.9.9`):**
  ```powershell
  cargo run --manifest-path desktop\Cargo.toml -- --provider cloudflare --url https://ipleak.net
  ```
- **Stealth Onion Mode (Tor IPv4/IPv6 + DNS hiding via `arti-client`):**
  ```powershell
  cargo run --manifest-path desktop\Cargo.toml --features tor -- --url https://ipleak.net
  ```
  Then open the **ButterShield** toolbar popup and click **Onion** (or enable **Viewport Letterboxing** in ButterShield -> **Settings** for maximum fingerprint protection).

> **Important Mode Distinction:**
> - **Fast Encrypted (`fast_encrypted`)** hides **100% of DNS queries** from your ISP (via `rustls` DoH to `1.1.1.1` / `9.9.9.9`), disables WebRTC, blocks trackers/ads, and spoofs fingerprints — but TCP connections still exit from your connection's IPv4/IPv6 (it is not a VPN/Tor tunnel).
> - **Stealth Onion (`stealth_onion`)** or **Multi-Hop Pro (`multi_hop_pro`)** hides **both** your IPv4/IPv6 address and DNS from websites and your ISP.

---

## 2. Pre-Launch Code Audit — Gaps Discovered & Fixed

Before live browser testing, a full security & leak audit of `core/`, `desktop/`, and `assets/` identified and fixed six real gaps:

| # | Area | Discovered Gap | Fix Applied |
|---|---|---|---|
| 1 | **DoH & Kill Switch** (`core/src/dns/wire.rs`, `core/src/dns/mod.rs`) | Healthy DoH `NXDOMAIN` (RCODE=3) and `NODATA` (empty A/AAAA) responses were treated identically to an upstream DoH outage and **tripped the global Kill Switch**, locking out the browser on the first negative DNS probe from `ipleak.net` / `dnsleaktest.com`. | Added `parse_response_outcome` (`Found` / `NxDomain` / `NoData`). Healthy negative DNS answers still fail closed (zero OS DNS fallback) without tripping the global Kill Switch; true DoH outages/SERVFAIL still engage the Kill Switch immediately. |
| 2 | **Gecko Proxy & Control API** (`desktop/src/profile.rs`) | `user.js` set `network.proxy.http` to `127.0.0.1:<proxy>` with `no_proxies_on = ""`. Because `http_connect.rs` only accepts `CONNECT`, plain HTTP requests and ButterShield Control API calls (`http://127.0.0.1:<ctrl>`) would fail with `HTTP 405`. | Switched Gecko `user.js` and `policies.json` to **SOCKS5-only with remote DNS** (`network.proxy.socks_remote_dns = true`, `http/ssl` proxy cleared) and `no_proxies_on = "127.0.0.1"` (`allow_hijacking_localhost = false`) so 100% of external TCP/DNS uses SOCKS5 while ControlServer loopback works cleanly. |
| 3 | **Extension Auto-Enable & Engine Hardening** (`desktop/src/profile.rs`) | Sideloaded `ButterShield` (`privacy_shield.js`) defaulted to disabled on new profiles; HTTP/3 QUIC, captive-portal checks, SafeBrowsing pings, speculative connects, geolocation, SpeechSynthesis, WebGL debug renderer info, font visibility, and Enhanced Tracking Protection prefs were unset. | Added `xpinstall.signatures.required = false`, `extensions.autoDisableScopes = 0`, `extensions.enabledScopes = 15`, `network.http.http3.enable = false`, captive-portal/connectivity/speculative/SafeBrowsing/geo/SpeechSynthesis disables, `webgl.enable-debug-renderer-info = false`, `layout.css.font-visibility.* = 1`, `en-US` locale locks, and strict Tracking Protection prefs. |
| 4 | **Anti-Fingerprinting JS** (`assets/js/privacy_shield.js`) | `toDataURL`/`toBlob` skipped WebGL canvases (`getContext("2d") === null`), could lose noise on transparent `(0,0)` corners, did not spoof standard `gl.VENDOR`/`gl.RENDERER` (`7936`/`7937`), did not normalize `Date.prototype.toString`/`toTimeString` to UTC, and did not stub `speechSynthesis.getVoices` or `navigator.sendBeacon`. | Updated single-source `assets/js/privacy_shield.js` (5,162 bytes) to noise both 2D & WebGL canvas exports on opaque pixels, spoof both masked & unmasked WebGL vendor/renderer, normalize `Date.prototype.toString`/`toTimeString` to `GMT+0000 (Coordinated Universal Time)`, return `[]` for `speechSynthesis.getVoices()`, and return `false` for `navigator.sendBeacon()`. |
| 5 | **EFF Tracker Blocking** (`scripts/build_blocklist.py`, `assets/blocklists/starter.bbbl`) | EFF Cover Your Tracks simulation domains (`trackersimulator.org`, `eviltracker.net`) were not in `starter.bbbl`. | Added `trackersimulator.org` (`ad`) and `eviltracker.net` (`tracker`) to `scripts/build_blocklist.py` and rebuilt `assets/blocklists/starter.bbbl` (1,247 bytes, 167 entries), leaving `do-not-tracker.org` unblocked. |
| 6 | **Portable Runtime Discovery & Tor Feature** (`desktop/src/runtime.rs`, `desktop/Cargo.toml`, `.gitignore`) | `locate_runtime_binary()` did not scan `desktop/runtime/` relative to the working directory or LibreWolf's portable nested binary; `desktop/Cargo.toml` did not expose optional `tor` feature; `desktop/runtime/` was not git-ignored. | Added CWD + `desktop/runtime/` discovery for LibreWolf/Firefox portable layouts, added optional `tor = ["butterbuster-core/tor"]` in `desktop/Cargo.toml`, and added `desktop/runtime/` to `.gitignore`. |

---

## 3. Automated & Live Engine Verification Results (2026-12-08)

Executed directly on this Windows machine (`butterbuster-desktop --engine-only --provider cloudflare` + test suites):

| Verification Check | Command / Probe | Observed Result | Status |
|---|---|---|---|
| Rust Core Formatting, Lint & Tests | `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (`core/`) | 40 passed, 0 failed, 0 warnings (incl. `healthy_doh_nxdomain_and_nodata_do_not_falsely_trip_kill_switch` & EFF blocker test) | **PASS** |
| Rust Desktop Formatting, Lint & Tests | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` (`desktop/`) | 9 passed, 0 failed, 0 warnings; UI bundle = 56,545 bytes (< 102,400 budget) | **PASS** |
| Shared JS Shield Runtime Check | `node --check` + Node execution on UTC+05:00 Windows host | `tzOffset=0`, `GMT+0000 (Coordinated Universal Time)`, `Intl=UTC`, `voices=0`, `RTCPeerConnection` blocked (`NotAllowedError`) | **PASS** |
| Live SOCKS5 + `rustls` DoH Reachability | `curl.exe --socks5-hostname 127.0.0.1:<port>` | `ipleak.net/json/` **200**, `dnsleaktest.com` **200**, `browserleaks.com` **200**, `coveryourtracks.eff.org` **200** | **PASS** |
| Live EFF Tracker Blocking (Pre-DNS) | `curl.exe --socks5-hostname` to `trackersimulator.org`, `eviltracker.net`, `doubleclick.net` | All 3 rejected with `SOCKS5 REP_NOT_ALLOWED (2)`; Control `/stats` recorded `blocked_ads: 2, blocked_trackers: 1` | **PASS** |
| Live NXDOMAIN Resilience | `curl.exe --socks5-hostname` to `nxdomain-probe.butterbuster.invalid` followed by `browserleaks.com` | NXDOMAIN returned `SOCKS5 REP_HOST_UNREACHABLE (4)`; `kill_switch_engaged: false`; next HTTPS request returned **200** | **PASS** |
| Ephemeral Profile Disk Shredding | Shutdown `butterbuster-desktop --engine-only` and check `%TEMP%\butterbuster-session-*` | `Profile exists after shutdown: False` (zero disk residue) | **PASS** |

---

## 4. Live Browser Walkthrough & Results Table

Once LibreWolf Portable is extracted to `desktop\runtime\librewolf\`, launch ButterBuster Desktop and walk through all 4 sites below. Record observed values in the **Result** column.

### Test 1 — `https://ipleak.net` (IPv4, IPv6, WebRTC, DNS)

1. Open `https://ipleak.net` in ButterBuster Desktop and wait ~15 seconds for all sections to complete.
2. Verify:
   - **Your IP addresses (IPv4 / IPv6):**
     - In `FastEncrypted`: shows your connection IP (expected; DoH mode hides DNS, not IP). Confirm IPv6 does not bypass proxy.
     - In `StealthOnion` (`--features tor` -> ButterShield **Onion**): shows **Tor Exit IP only**; **zero** real ISP IPv4 or IPv6.
   - **WebRTC detection:** MUST show **"No leak"** / WebRTC unavailable / zero local (`192.168.x.x`, `10.x.x.x`) and zero public WebRTC IPs.
   - **DNS Address detection:** MUST show **only** Cloudflare (`1.1.1.1` / Cloudflare AS13335) or Quad9 (`9.9.9.9`) in `FastEncrypted`, or Tor Exit DNS in `StealthOnion`. **Zero ISP DNS servers.**
   - **ButterShield Popup:** Click the ButterShield icon -> verify live status pill is **Protected** and blocked host counter increments cleanly (confirming loopback Control API works).

| Check | Mode Tested | Expected | Observed Result | Status |
|---|---|---|---|---|
| IPv4 | FastEncrypted / StealthOnion | Connection IP (Fast) / Tor Exit IP (Onion) | _Pending live Gecko run_ | `[ ]` |
| IPv6 | FastEncrypted / StealthOnion | No proxy bypass (Fast) / No ISP IPv6 (Onion) | _Pending live Gecko run_ | `[ ]` |
| WebRTC Detection | Both | Zero local/public IP leak (`RTCPeerConnection` disabled) | _Pending live Gecko run_ | `[ ]` |
| DNS Detection | Both | Only DoH provider (Cloudflare/Quad9) or Tor Exit; 0 ISP DNS | _Pending live Gecko run_ | `[ ]` |

---

### Test 2 — `https://dnsleaktest.com` (Extended DNS Leak Test)

1. Open `https://dnsleaktest.com` in a fresh tab (each tab gets its own isolated container!).
2. Click **Extended test** (runs 6 rounds of randomized subdomain queries).
3. Verify:
   - Every listed server belongs strictly to your configured DoH provider (**Cloudflare** for `1.1.1.1` or **WoodyNet / Quad9** for `9.9.9.9`), or your Tor exit resolver in `StealthOnion`.
   - **Zero** ISP resolvers appear across all 6 rounds.
   - The Kill Switch does **not** trip mid-test.

| Check | Expected | Observed Result | Status |
|---|---|---|---|
| Extended Test (6 rounds) | Only Cloudflare / Quad9 / Tor Exit resolvers; 0 ISP DNS | _Pending live Gecko run_ | `[ ]` |
| Kill Switch Stability | Remains disarmed (`Protected`) throughout all 6 rounds | _Pending live Gecko run_ | `[ ]` |

---

### Test 3 — `https://browserleaks.com` (Canvas, WebGL, Fonts, Timezone, WebRTC)

Open each sub-page in ButterBuster Desktop and check:

1. **`https://browserleaks.com/webrtc`**
   - `RTCPeerConnection`: **False / Not Supported**; Local IP & Public IP Detection: **n/a / none**.
2. **`https://browserleaks.com/canvas`**
   - Refresh the page twice (`F5`): Canvas **Signature / Hash** should **change on reload** (randomized per-read noise from `privacy_shield.js` + Gecko RFP).
3. **`https://browserleaks.com/webgl`**
   - `Unmasked Vendor` & `Unmasked Renderer` (and standard `Vendor` / `Renderer`): MUST NOT reveal real NVIDIA / AMD / Intel GPU model (should report `Generic GPU` / `Generic Renderer` or RFP generic Mozilla/ANGLE stub).
   - WebGL Image Hash should vary on reload.
4. **`https://browserleaks.com/fonts`**
   - Installed font count should be restricted to minimal base OS fonts (`layout.css.font-visibility.* = 1` + RFP), not custom user-installed Windows fonts.
5. **`https://browserleaks.com/javascript`** (Timezone & Navigator)
   - `Time Zone`: **UTC** (`Etc/UTC` / `GMT+0000`), `getTimezoneOffset()`: **0** (no local timezone offset leak).
   - `Date.prototype.toString()`: contains **`GMT+0000`**.
   - `hardwareConcurrency`: **4** (or RFP fixed value), `deviceMemory`: **4**, `SpeechSynthesis Voices`: **0**, `Geolocation`: **Disabled**.

| Sub-Test | Expected | Observed Result | Status |
|---|---|---|---|
| `/webrtc` | Disabled / zero IP leak | _Pending live Gecko run_ | `[ ]` |
| `/canvas` | Randomized signature across reloads | _Pending live Gecko run_ | `[ ]` |
| `/webgl` | Generic vendor/renderer (no real GPU leak) | _Pending live Gecko run_ | `[ ]` |
| `/fonts` | Restricted to base system fonts only | _Pending live Gecko run_ | `[ ]` |
| `/javascript` (Timezone & HW) | UTC (`offset = 0`, `GMT+0000`), generic HW, 0 voices | _Pending live Gecko run_ | `[ ]` |

---

### Test 4 — `https://coveryourtracks.eff.org` (Tracker & Fingerprint Protection Score)

1. Open `https://coveryourtracks.eff.org` and click **Test Your Browser** (wait for the full test to finish).
2. *(Optional for strongest fingerprint score)*: Enable **Viewport Letterboxing** in ButterShield -> **Settings** (or run in **Onion** mode, which enables letterboxing automatically) before testing.
3. Verify the EFF summary scorecard:
   - **Blocking tracking ads?** -> **Yes** (`trackersimulator.org` blocked at `core/` SOCKS5 layer + Gecko ETP)
   - **Blocking invisible trackers?** -> **Yes** (`eviltracker.net` blocked at `core/` SOCKS5 layer + Gecko ETP)
   - **Protecting you from fingerprinting?** -> **Strong protection** ("Your browser has a randomized fingerprint" or non-unique RFP fingerprint)

| EFF Metric | Expected | Observed Result | Status |
|---|---|---|---|
| Blocking tracking ads | **Yes** | _Pending live Gecko run_ | `[ ]` |
| Blocking invisible trackers | **Yes** | _Pending live Gecko run_ | `[ ]` |
| Protecting from fingerprinting | **Strong protection** (randomized fingerprint) | _Pending live Gecko run_ | `[ ]` |

---

## 5. Post-Session Zero-Disk & Zero-Orphan Audit

After closing the ButterBuster Desktop browser window (or pressing `Ctrl+Shift+Delete` to shred), verify zero leftover files or processes remain on Windows:

```powershell
# 1. Confirm ZERO ephemeral session profiles remain in %TEMP%
Get-ChildItem "$env:TEMP\butterbuster-session-*" -ErrorAction SilentlyContinue

# 2. Confirm ZERO orphaned Gecko processes survived Win32 JobGuard teardown
Get-Process librewolf, firefox -ErrorAction SilentlyContinue
```

Both commands MUST return empty output.

---

## 6. Quick Troubleshooting During Live Tests

- **ButterShield icon not visible / `privacy_shield.js` not active:**
  Confirm you are running **LibreWolf Portable** (not standard Mozilla Firefox Release, which ignores `xpinstall.signatures.required = false`). Open `about:addons` inside ButterBuster Desktop to confirm **ButterShield** is listed and **Enabled**.
- **ButterShield popup says `Control API unavailable`:**
  Open `about:config` and verify `network.proxy.no_proxies_on` is `127.0.0.1` and `network.proxy.http` is empty (`""`).
- **Pages fail with proxy connection refused after an upstream network drop:**
  That is the **fail-closed Kill Switch** working as designed (`SECURITY_SPEC.md` §2.4). Open ButterShield popup -> verify network -> reset or relaunch session.
