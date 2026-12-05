# ButterBuster Security Specification & Threat Model

## 1. Threat Model

### 1.1 Protected Assets
- User browsing destinations, DNS queries, and timing metadata
- User origin IP address and network identity
- Local encrypted vault secrets (if enabled by the user)
- Browser runtime memory and ephemeral tab state

### 1.2 Adversary Model
- **Passive & Active Network Observers** (ISPs, local Wi-Fi operators, transit routers attempting DNS snooping or traffic correlation)
- **Tracking & Ad-Tech Ecosystems** (third-party trackers, CNAME cloaking, URL tracking parameters, browser fingerprinting scripts)
- **Local Post-Session Forensics** (inspection of disk caches, SQLite history files, cookie jars, swap/temp files after a tab or the browser closes)
- **Supply-Chain & Regression Risks** (accidental fallback to clearnet, bloated dependencies expanding CVE surface, telemetry SDKs)

---

## 2. Mandatory Security Invariants

### 2.1 Zero Telemetry
- ButterBuster MUST emit **zero** analytics, crash telemetry, usage beacons, A/B testing pings, or device/install identifiers.
- No third-party telemetry, crash-reporting, or metrics SDKs are permitted in `core/`, `desktop/`, `android/`, or `web/`.
- All outbound network requests must originate either from explicit user navigation or from user-configured privacy transports (DoH, Arti/Tor, Multi-Hop relay).

### 2.2 Zero Disk History or Cookies After Tab/App Close
- Browsing history, cookies, `localStorage`, `sessionStorage`, `IndexedDB`, HTTP caches, favicons, form autofill, and DNS caches MUST remain strictly **in-memory** (ephemeral).
- Closing a tab MUST purge all tab-scoped state.
- Closing the application MUST leave **zero** browsing history, cookies, session tokens, or unencrypted browsing artifacts on disk.
- Sensitive cryptographic keys and plaintext buffers inside `core/` MUST be zeroized on drop (e.g., via `zeroize`).
- The ONLY persistent user-data artifact allowed on disk is the explicitly user-created encrypted Vault, sealed with **Argon2id + AES-256-GCM**.

### 2.3 WebRTC Disabled
- WebRTC MUST be completely disabled in both `desktop/` and `android/` browser engine configurations (`RTCPeerConnection`, `RTCDataChannel`, `getUserMedia` ICE/STUN/TURN IP-discovery paths) to prevent local and public IP address leaks.
- Shared anti-fingerprinting rules in `assets/js/` reinforce engine-level disabling where applicable.

### 2.4 Fail-Closed Kill Switch
- Every privacy routing mode (DoH, Arti/Tor, Pro Relay, Multi-Hop) MUST enforce a **fail-closed kill switch**.
- If the tunnel, circuit, relay, or DoH resolver fails to connect, drops mid-session, or fails certificate/integrity verification:
  - Outbound traffic MUST be blocked immediately.
  - The client MUST **never** silently fall back to direct clearnet connections or the OS/ISP default DNS resolver.

### 2.5 URL Sanitization & Request Filtering (`core/`)
- Every navigation and subresource URL MUST pass through `core/` URL sanitization (stripping tracking query parameters and unwrapping known redirect trackers) and blocklist evaluation (`assets/blocklists/`) **before** any network socket or DNS lookup occurs.

### 2.6 Cryptography Standards (`core/`)
- **Password / Key Derivation**: `Argon2id` with safe memory/time parameters.
- **Authenticated Encryption**: `AES-256-GCM` with unique CSPRNG nonces per encryption operation (never reuse nonce + key).
- **TLS**: Pure-Rust `rustls` with modern TLS 1.2/1.3 cipher suites and strict certificate verification (never disable cert validation in production paths).
- **No Homegrown Primitives**: Use audited RustCrypto / standard crates; never implement custom block ciphers, PRNGs, or key derivation functions.

### 2.7 Anti-Fingerprinting (`assets/js/`)
- Shared anti-fingerprinting mitigations live exclusively in `assets/js/` and are injected uniformly across `desktop/` and `android/` before page scripts execute.

---

## 3. Code Review & Verification Checklist

Before any PR or phase milestone is considered complete:

- [ ] No networking, crypto, blocklist, URL-sanitization, or anti-fingerprinting logic duplicated outside `core/` or `assets/`.
- [ ] No banned dependencies (`openssl`, `tokio` `full`, Electron, telemetry SDKs).
- [ ] `[profile.release]` in `core/Cargo.toml` retains `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"`.
- [ ] Kill switch tested under simulated disconnect/resolver failure: zero clearnet/OS-DNS packets leak.
- [ ] WebRTC leak surface verified disabled.
- [ ] Post-close disk audit confirms zero unencrypted history, cookies, cache, or session files remain on disk.
- [ ] `cargo fmt --check`, `cargo clippy -- -D warnings`, and `cargo test` pass cleanly.
