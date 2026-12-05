---
trigger: always_on
description: Enforce ButterBuster single-source code reuse, strict binary/app size budgets, and zero-telemetry/fail-closed security invariants.
---

# ButterBuster Security, Reuse & Binary-Size Rules

These rules apply to every code change across `core/`, `desktop/`, `android/`, `server/`, `web/`, `assets/`, and `scripts/`. See `docs/ARCHITECTURE.md` and `docs/SECURITY_SPEC.md` for full specifications.

## 1. Maximum Code Reuse (Single Source of Truth)

- Implement **ALL** networking (proxy routing, DoH, Arti/Tor, Multi-Hop), ad/tracker blocking, URL sanitization, vault cryptography (Argon2id + AES-256-GCM), and anonymous account/token logic **once** in `core/` (`butterbuster-core`).
- Store **ALL** shared icons, compressed blocklists, and anti-fingerprinting JS snippets **once** in `assets/` (`assets/icons/`, `assets/blocklists/`, `assets/js/`).
- **NEVER** duplicate any of the above logic in `desktop/` (C++/TS) or `android/` (Kotlin). Platform apps must remain thin UI/engine shells calling `core/` over FFI/JNI and loading shared payloads from `assets/`.

## 2. Strict Binary & App Size Rules

- **Cargo release profile**: `core/Cargo.toml` MUST enforce:
  ```toml
  [profile.release]
  opt-level = "z"
  lto = true
  codegen-units = 1
  strip = true
  panic = "abort"
  ```
- **Banned / avoided bloat**:
  - **NEVER** add `openssl` / `openssl-sys` / `native-tls` (use `rustls` with minimal features).
  - **NEVER** enable `tokio` `features = ["full"]` (enable only minimal required features).
  - **NEVER** introduce Electron or heavy multi-megabyte icon/UI packs.
  - Prefer tiny, single-purpose crates with minimal transitive dependencies.
- **Compressed assets**: Keep blocklists in compact binary formats (`assets/blocklists/`), icons as optimized SVG/WebP (`assets/icons/`), and JS snippets minimal (`assets/js/`).

## 3. Non-Negotiable Security Invariants

- **Zero Telemetry**: No analytics, crash beacons, tracking pings, or device identifiers anywhere in the repo.
- **Zero Disk Persistence After Tab/App Close**: History, cookies, web storage, caches, and DNS caches MUST stay in memory only and be purged on tab/app close. Only explicitly user-enabled Vault data encrypted with **Argon2id + AES-256-GCM** may persist on disk. Zeroize secret buffers on drop.
- **WebRTC Disabled**: Keep WebRTC disabled at the browser/engine configuration level on both `desktop/` and `android/` to prevent IP leaks.
- **Fail-Closed Kill Switch**: If Tor/Arti, DoH, Relay, or Multi-Hop fails or disconnects, block traffic immediately. **NEVER** fall back silently to direct clearnet or OS/ISP DNS.

## 4. Verification Gate

Before marking any `core/` change complete, run `cargo fmt --check`, `cargo clippy -- -D warnings`, and `cargo test`, and ensure no size or security regression was introduced.
