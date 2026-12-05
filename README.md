# ButterBuster

Privacy-focused browser and security suite monorepo.

## Repository Layout

| Path | Purpose |
|---|---|
| `core/` | Shared Rust engine (`butterbuster-core`) powering filtering, privacy rules, and core logic |
| `desktop/` | Windows desktop browser application |
| `android/` | Android Play Store application (Phase 6) |
| `server/` | Pro relay and Cloud Isolation Docker infrastructure (Phase 7) |
| `web/` | Landing page and privacy policy website (Phase 8) |
| `assets/` | Shared assets across Desktop and Android (`icons/`, compressed `blocklists/`, anti-fingerprinting `js/` rules) |
| `scripts/` | Build, icon generation, and CI helper scripts |
| `docs/` | Architecture diagrams, security specifications, and checklists |

## Continuous Integration

GitHub Actions (`.github/workflows/ci.yml`) runs formatting (`cargo fmt --check`), linting (`cargo clippy -- -D warnings`), unit tests (`cargo test`), and a release binary size report for `core/` on pushes and pull requests to `main`.
