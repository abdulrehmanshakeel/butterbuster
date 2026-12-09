# Security Policy

## Reporting a Vulnerability
If you discover a security or privacy leak (DNS leak, IPv6 leak, WebRTC leak, kill-switch bypass, or vault crypto issue):
- **Do not** open a public GitHub issue with exploit details.
- Report privately via GitHub Security Advisories (`https://github.com/abdulrehmanshakeel/butterbuster/security/advisories/new`).

## Security Invariants
- Zero telemetry or device identifiers.
- Zero disk persistence for browsing history, cookies, or DNS caches after tab/app close.
- Fail-closed Kill Switch across DoH, Tor, Multi-Hop, and Cloud Sandbox.
- Release binaries built with `opt-level = "z"`, `lto = true`, `strip = true`, `panic = "abort"`.
