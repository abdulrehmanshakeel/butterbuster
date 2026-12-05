# ButterBuster Architecture

## 1. Design Principles

ButterBuster is built around three strict architectural constraints:

1. **Single-Source Code Reuse**: Core privacy, networking, cryptography, and filtering logic is implemented **once** in Rust (`core/`) and shared assets live **once** in `assets/`. Platform apps (`desktop/` and `android/`) are thin UI/shell wrappers.
2. **Small Binary & App Size**: Dependencies, Cargo profiles, and assets are tightly constrained to minimize executable footprint, memory usage, and attack surface.
3. **Security & Ephemerality by Default**: Privacy protections fail closed and leave zero unencrypted browsing artifacts on disk.

---

## 2. Monorepo Layout & Ownership

| Path | Role | Allowed Responsibilities |
|---|---|---|
| `core/` | Shared Rust engine (`butterbuster-core`) | Networking (proxy, DoH, Arti/Tor, Multi-Hop), ad/tracker blocking, URL sanitization, vault crypto (Argon2id + AES-256-GCM), anonymous account/token logic, FFI/JNI exports |
| `assets/` | Shared cross-platform assets | Icons (`assets/icons/`), compact binary blocklists (`assets/blocklists/`), shared anti-fingerprinting JS snippets (`assets/js/`) |
| `desktop/` | Windows desktop browser shell | Native windowing, browser engine hosting, UI rendering, FFI bridge calls to `core/` |
| `android/` | Android Play Store shell (Phase 6) | Kotlin UI, Android WebView/engine lifecycle, JNI/UniFFI bridge calls to `core/` |
| `server/` | Server infrastructure (Phase 7) | Pro relay & Cloud Isolation Docker infrastructure |
| `web/` | Web presence (Phase 8) | Landing page and privacy policy static site |
| `scripts/` | Tooling | Build, asset compression, icon generation, and CI helper scripts |
| `docs/` | Documentation | Architecture, security specification, and verification checklists |

---

## 3. Maximum Code Reuse Boundary

ALL core capabilities MUST live in `core/` or `assets/` and NEVER be reimplemented in `desktop/` (C++/TypeScript/JS) or `android/` (Kotlin/Java):

| Capability | Single Source of Truth | Forbidden Duplication |
|---|---|---|
| Proxy routing, DoH, Arti/Tor, Multi-Hop | `core/` | Platform HTTP/DNS/Tor clients in `desktop/` or `android/` |
| Ad, tracker & telemetry blocking | `core/` + `assets/blocklists/` | Separate regex/filter engines in C++, TS, or Kotlin |
| URL sanitization (param stripping, tracking unwrap) | `core/` | Duplicate URL-cleaning logic in UI layers |
| Vault cryptography (Argon2id + AES-256-GCM) | `core/` | Custom C++/WebCrypto/Java crypto wrappers for vault data |
| Anonymous account & token logic | `core/` | Separate token/auth state machines in `desktop/` or `android/` |
| Anti-fingerprinting JS payloads | `assets/js/` | Divergent inline JS snippets in `desktop/` vs `android/` |
| App icons & shared vector/compressed graphics | `assets/icons/` | Duplicate uncompressed icon sets inside `desktop/` or `android/` |

Platform shells (`desktop/` and `android/`) may ONLY handle:
- UI presentation, tab/window lifecycle, and OS integration
- Invoking `core/` over a thin FFI / JNI boundary
- Injecting shared scripts loaded from `assets/js/` and configuring browser engine flags (e.g., disabling WebRTC and disk caches)

---

## 4. Binary & App Size Rules

### 4.1 Mandatory Cargo Release Profile (`core/Cargo.toml`)

Every Rust workspace/crate in `core/` MUST enforce size-optimized release settings:

```toml
[profile.release]
opt-level = "z"
lto = true
codegen-units = 1
strip = true
panic = "abort"
```

### 4.2 Dependency Discipline

- **TLS**: Use `rustls` (with minimal crypto provider). **Never** depend on `openssl` / `openssl-sys` or native-tls wrappers that pull in OpenSSL.
- **Async Runtime**: Never enable `tokio` with `features = ["full"]`. Enable only the exact minimal features needed (or prefer synchronous/lightweight primitives when async is unnecessary).
- **UI / Desktop**: Never use Electron or heavy web-bundler runtimes for the core browser shell.
- **Crates & Icons**: Avoid bloated icon packs, monolithic frameworks, or transitive dependencies that duplicate functionality already in `std` or existing crates. Audit `Cargo.lock` size impact for every new crate.

### 4.3 Asset Compression

- Store blocklists in `assets/blocklists/` using compact, pre-compiled binary formats rather than raw multi-megabyte plain-text filter lists bundled verbatim into binaries.
- Use optimized `SVG` or compressed `WebP` in `assets/icons/`. Do not commit uncompressed `.bmp`, `.tiff`, or redundant multi-resolution raster packs where vector assets suffice.
- Keep `assets/js/` scripts concise and free of external runtime libraries.

### 4.4 Continuous Size Monitoring

CI (`.github/workflows/ci.yml`) builds `core/` in `--release` mode and prints artifact sizes in bytes and human-readable units to detect regressions early.
