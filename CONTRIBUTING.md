# Contributing to ButterBuster

Thank you for helping keep ButterBuster fast, tiny, and privacy-first.

## Architecture & Reuse Rules
- **Single Source of Truth**: Implement all networking, DoH, Tor, Multi-Hop, ad/tracker blocking, URL sanitization, vault cryptography, and account validation **once** in `core/` (`butterbuster-core`).
- **Shared Assets**: Keep shared icons, blocklists (`assets/blocklists/`), and anti-fingerprinting JS (`assets/js/privacy_shield.js`) in `assets/`.
- **Zero Telemetry / Zero Bloat**: Never introduce analytics, crash beacons, Electron, OpenSSL, or `tokio` `"full"` features.

## Pull Request Checklist
1. `cd core && cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
2. `cd desktop && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
3. `cd server/api && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
