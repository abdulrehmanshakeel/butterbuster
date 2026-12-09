# ButterBuster Open-Source & First 1,000 Users Launch Kit

## 1. Reproducible Build & Size Verification
Anyone can verify ButterBuster's binary size and zero-bloat claims from source:
```bash
# Core + FFI
cd core && cargo build --workspace --release --locked
# Desktop (Windows x64)
cd desktop && cargo build --release --locked
# Windows Installer (Inno Setup LZMA2/ultra64)
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
```
Compare output hashes against `.sha256` release checksums.

---

## 2. Public Launch Checklist
- **GitHub Repository**:
  - [x] `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md`
  - [x] CI badges & binary-size budget gates (`.github/workflows/ci.yml`)
  - [ ] Publish first tagged release (`v1.0.0`) with `ButterBuster-Setup-1.0.0-x64.exe` + `.sha256`
- **Website & Store**:
  - [ ] Deploy `web/` (`~10.4 KB`) to Cloudflare Pages / GitHub Pages
  - [ ] Upload signed `app-release.aab` to Google Play Internal -> Closed -> Production
- **Community & First 1,000 Beta Users**:
  - [ ] **Product Hunt**: Launch with 60s demo video (Shred Session + Cloud Sandbox + 1.5 MB core)
  - [ ] **Reddit**: Share reproducible build & leak-test results on `r/privacy`, `r/opensource`, `r/androidapps`
  - [ ] **Cybersecurity Reviewers & YouTubers**: Send `docs/SELF_AUDIT_REPORT.md` + `docs/LEAK_TEST_CHECKLIST.md` + test account codes
