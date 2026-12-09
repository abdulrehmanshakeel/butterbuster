# ButterBuster Pre-Launch Security, Reusability & Size Audit Report

**Audit Date:** 2026-12-09  
**Scope:** `core/`, `desktop/`, `android/`, `server/`, `web/`, `assets/`

---

## 1. Static Analysis & Linting
| Target | Check | Result |
|---|---|---|
| `core/` (`butterbuster-core` + `butterbuster-ffi`) | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (0 warnings) |
| `desktop/` (`butterbuster-desktop`) | `cargo clippy --all-targets -- -D warnings` | **PASS** (0 warnings) |
| `server/api/` (`butterbuster-api`) | `cargo clippy --all-targets -- -D warnings` | **PASS** (0 warnings) |
| `cargo-audit` | Advisory DB scan | **Not run on host** (`cargo-audit` not installed; run `cargo install cargo-audit && cargo audit` in CI/local) |
| `android/` | `./gradlew lint` | **Not run on host** (`JDK 17` + `Android SDK` not installed locally) |

---

## 2. Code Reuse & Zero-Duplication Audit
- **Regex scan** across `desktop/src/*.rs`, `desktop/ui/extension/*.js`, and `android/app/src/main/java/com/butterbuster/browser/*.kt` for `crypto.subtle`, `SubtleCrypto`, `openssl`, `native-tls`, `reqwest`, `aes_gcm::`, `argon2::`: **`0` matches (`DUP_MATCHES=0`)**.
- **Single Sources of Truth**:
  - Networking, DoH (`rustls`), Tor (`arti-client` optional), `BBBL` blocker, URL sanitizer, Argon2id+AES-256-GCM vault, Ed25519+SHA-256 updater, and 16-digit account validation live exclusively in `core/`.
  - Anti-fingerprinting JS lives once in `assets/js/privacy_shield.js` and is injected verbatim by both `desktop/` and `android/`.

---

## 3. Release Artifact Size Audit
| Artifact | Observed Size | Budget |
|---|---|---|
| `butterbuster-core.exe` | **1,508,352 bytes (~1.44 MB)** | <= 5 MB |
| `butterbuster_ffi.dll` | **1,511,424 bytes (~1.44 MB)** | <= 5 MB |
| `butterbuster-desktop.exe` | **1,641,472 bytes (~1.57 MB)** | <= 5 MB |
| `ButterBuster-Setup-1.0.0-x64.exe` (shell + policies) | **2,802,742 bytes (~2.67 MB)** | Minimal LZMA2/ultra64 |
| `web/` static site | **10,625 bytes (~10.4 KB)** | < 100 KB |

---

## 4. Security & Permissions Checklist
- **Hardcoded Secrets / Plaintext Logs:** None found; `server/api/` hashes account codes with `SHA-256` and `server/relays/` sets `logging: driver: "none"` and `output = /dev/null`.
- **Android Manifest Permissions:** Scoped strictly to `INTERNET`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`, and `BIND_VPN_SERVICE` (zero location, camera, microphone, or storage permissions).
