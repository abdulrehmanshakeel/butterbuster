# ButterBuster Desktop Engine Evaluation & Footprint Trade-Off

This document records the Windows desktop browser engine selection for `desktop/` (`butterbuster-desktop`), balancing **non-negotiable privacy invariants** (`docs/SECURITY_SPEC.md`) against **binary and installer size budgets** (`docs/ARCHITECTURE.md`).

---

## 1. Candidate Comparison (Windows x64)

| Architecture | Controller / Runtime Footprint | WebRTC & Telemetry Control | Disk & Process Isolation | Decision |
|---|---|---|---|---|
| **Electron + Node.js** | ~180–250 MB installer, ~300 MB+ unpacked; bundles full Node.js + V8 + Chromium | Requires fragile Chromium CLI flags; large attack surface | Heavy multi-process Node + Chromium tree | **Rejected** (banned by size & zero-Electron rules) |
| **Microsoft Edge WebView2** | ~2 MB controller binary (relies on OS-installed Edge runtime) | Coupled to OS Edge policies; Microsoft telemetry/update hooks; harder to enforce strict process-local SOCKS5 remote DNS + WebRTC off across Edge versions | Shares OS EdgeWebView2 runtime lifecycle and system WebView caches | **Rejected for web browsing** |
| **Stripped / Minimal CEF (`libcef`)** | ~120–150 MB unpacked (`libcef.dll`, `icudtl.dat`, `v8_context_snapshot.bin`), ~50–65 MB compressed; + C++/CMake build complexity | Requires stripping Google Safe Browsing / Variations / component updaters and tracking Chromium flag drift | Custom C++/Rust CEF subprocess host (`butterbuster_helper.exe`) | **Deferred / Fallback** |
| **Native Rust Shell + Hardened Portable Gecko Runtime (Selected)** | **~1.2–1.5 MB** stripped Rust controller (`butterbuster-desktop.exe`) embedding `butterbuster-core` in-process; portable stripped Gecko runtime (~55–75 MB compressed when bundled in Phase 5) | Native engine-level prefs (`media.peerconnection.enabled = false`, `network.proxy.socks_remote_dns = true`, `network.trr.mode = 5`, zero telemetry prefs + `policies.json`) | Isolated per-session ephemeral profile dir + Windows kernel **Job Object** (`KILL_ON_JOB_CLOSE`) | **Selected** |

---

## 2. Why Native Rust + Hardened Portable Gecko Wins for ButterBuster

1. **Zero Logic Duplication:** `butterbuster-desktop.exe` links `butterbuster-core` directly as a Rust crate (`core/`), reusing DoH, `arti-client` Tor, `MultiHopPro`, the `BBBL` domain blocker, URL sanitization, `Argon2id` + `AES-256-GCM` vault crypto, and `PRIVACY_SHIELD_JS` (`assets/js/privacy_shield.js`) with zero C++/TS reimplementation.
2. **Engine-Level Privacy Guarantees:** Gecko exposes deterministic preference and enterprise policy locks (`user.js` + `distribution/policies.json`) that truly disable WebRTC (`media.peerconnection.enabled = false`), disable browser-internal DoH (`network.trr.mode = 5`), force all DNS resolution through `butterbuster-core` (`network.proxy.socks_remote_dns = true`), and keep history/cookies/caches strictly in RAM (`browser.privatebrowsing.autostart = true`, `browser.cache.disk.enable = false`).
3. **Zero System-Wide Proxy Pollution:** Unlike WinINET / WebView2 system-proxy approaches, proxy settings live strictly inside the ephemeral session profile pointing to `127.0.0.1:<port>`, leaving Windows Registry `HKCU\...\Internet Settings` untouched.
4. **Kernel-Guaranteed Process Cleanup:** `desktop/` assigns spawned child runtime processes to a Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Even if `butterbuster-desktop.exe` crashes or is killed forcefully (`panic = "abort"` / Task Manager), Windows immediately terminates all child processes with zero orphans.
5. **Minimal Rust Build & CI Overhead:** Avoids downloading 300+ MB CEF SDKs or maintaining C++/CMake FFI glue during Phase 2–4 development while keeping the Rust controller binary around ~1.3 MB.

---

## 3. Shared Asset & IPC Contract

- **Proxy & DNS:** Gecko routes 100% of HTTP/HTTPS/SOCKS5 and DNS traffic exclusively to `butterbuster-core`'s bound `127.0.0.1:<port>` listener.
- **Control Plane:** Desktop UI/shell actions call `ButterBusterEngine` in-process (or `ControlServer` over `127.0.0.1` authenticated with a per-session CSPRNG bearer token).
- **Anti-Fingerprinting JS:** `desktop/` writes the session WebExtension payload verbatim from `butterbuster_core::PRIVACY_SHIELD_JS` (sourced from `assets/js/privacy_shield.js`).
