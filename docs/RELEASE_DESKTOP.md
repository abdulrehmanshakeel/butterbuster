# ButterBuster Desktop Release, Size-Stripping & Authenticode Signing Guide

This guide covers building the stripped Windows x64 installer ([`dist/ButterBuster-Setup-1.0.0-x64.exe`](../dist/ButterBuster-Setup-1.0.0-x64.exe)), trimming LibreWolf Portable bloat, and signing binaries cleanly for Windows SmartScreen.

---

## 1. Prerequisites

- **Rust Toolchain**: `stable-x86_64-pc-windows-msvc` (`rustup show`)
- **Windows Resource Compiler**: `rc.exe` (Windows 10/11 SDK) or `llvm-rc.exe` (used automatically by [`desktop/build.rs`](../desktop/build.rs) to embed [`assets/branding/butterbuster.ico`](../assets/branding/butterbuster.ico) and `VS_VERSION_INFO`)
- **Inno Setup 6** (`ISCC.exe`):
  ```powershell
  winget install JRSoftware.InnoSetup
  ```
- **Windows SDK Signing Tool (`signtool.exe`)** *(for production releases)*: Installed with Windows 10/11 SDK under `C:\Program Files (x86)\Windows Kits\10\bin\<version>\x64\signtool.exe`.

---

## 2. Building the Size-Stripped Windows Installer

[`scripts/build_windows.ps1`](../scripts/build_windows.ps1) runs all Core & Desktop unit/integration tests, compiles a stripped LTO release binary (`opt-level = "z"`, `lto = true`, `strip = true`, `panic = "abort"`), strips portable browser bloat, enforces zero `.pdb` shipping, and compresses the staging tree with Inno Setup `LZMA2/ultra64` solid compression:

```powershell
# 1. Recommended production build fetching, verifying SHA-256, and trimming LibreWolf Portable:
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1 -DownloadRuntime

# 2. Using a pre-extracted LibreWolf / hardened Gecko portable folder:
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1 `
  -RuntimeDir "C:\builds\librewolf-portable" `
  -KeepLocales @("en-US", "en")

# 3. Shell-only smoke build (without bundling LibreWolf Portable):
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
```

### Runtime Bloat Stripped Automatically
Before Inno Setup compresses `dist/staging/`, [`scripts/build_windows.ps1`](../scripts/build_windows.ps1) deletes:
- `crashreporter.exe`, `crashreporter.ini`, `minidump-analyzer.exe`, `pingsender.exe`
- `updater.exe`, `updater.ini`, `update-settings.ini`, `maintenanceservice*.exe`, `defaultagent*`
- `uninstall/`, `updated/`, `*.pdb`, `*.d`, `*.map`, test harnesses
- Unused `dictionaries/`, `hyphenation/`, `langpacks/`, `localization/`, and non-selected locale packs outside `-KeepLocales`

It also writes baseline enterprise privacy policies (`DisableAppUpdate`, `DisableTelemetry`, `DisablePocket`, `DisableFirefoxStudies`, `DontCheckDefaultBrowser`, `SanitizeOnShutdown`) into `distribution/policies.json`.

---

## 3. Authenticode Code Signing & Windows SmartScreen

Unsigned Windows installers trigger *"Windows protected your PC"* (SmartScreen). For production distribution:

### Choosing a Signing Method
1. **Microsoft Trusted Signing (Recommended / Cloud-HSM)** or **Hardware EV Code Signing Certificate (USB Token / Cloud KMS)**: Establishes immediate or rapid SmartScreen trust without distributing raw `.pfx` files.
2. **Standard OV Certificate**: Works with Authenticode, though SmartScreen builds reputation over download volume and can be accelerated by submitting the signed binary to Microsoft Defender Security Intelligence (`WDSI` software developer submission).

### Signing Inner Binary, Uninstaller & Outer Installer
Always sign:
1. `butterbuster-desktop.exe` (inner application executable)
2. Inno Setup uninstaller stub (`SignedUninstaller=yes` in [`desktop/installer/butterbuster.iss`](../desktop/installer/butterbuster.iss))
3. `dist\ButterBuster-Setup-1.0.0-x64.exe` (outer installer executable)

#### Manual `signtool.exe` Commands (Hardware / Certificate Store Thumbprint)
```powershell
$thumbprint = "<YOUR_CERT_SHA1_THUMBPRINT>"
$ts = "http://timestamp.digicert.com"

# 1. Sign inner shell binary before packaging
signtool.exe sign /fd SHA256 /sha1 $thumbprint /tr $ts /td SHA256 `
  /d "ButterBuster Desktop" `
  dist\staging\butterbuster-desktop.exe

# 2. Sign final LZMA2 installer (or pass -SignCertThumbprint to build_windows.ps1)
signtool.exe sign /fd SHA256 /sha1 $thumbprint /tr $ts /td SHA256 `
  /d "ButterBuster Installer" `
  dist\ButterBuster-Setup-1.0.0-x64.exe
```

#### Automated Dual Signing via `scripts\build_windows.ps1`
```powershell
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1 `
  -DownloadRuntime `
  -SignCertThumbprint "<YOUR_CERT_SHA1_THUMBPRINT>" `
  -TimestampUrl "http://timestamp.digicert.com"
```
Passing `-SignCertThumbprint` (or `-SignPfxPath` + `-SignPfxPassword` for CI secrets) signs `butterbuster-desktop.exe`, configures Inno Setup `/Ssigntool=...` + `SignedUninstaller=yes`, and signs `ButterBuster-Setup-1.0.0-x64.exe`.

#### Using Microsoft Trusted Signing (`TrustedSigningCli` / `azuresigntool`)
When signing in GitHub Actions or on Windows with Microsoft Trusted Signing, sign the staged `butterbuster-desktop.exe` first, build via `scripts\build_windows.ps1 -SkipTests`, and then run `Invoke-TrustedSigning` against `dist\ButterBuster-Setup-1.0.0-x64.exe`.

---

## 4. Verification Before Publishing

```powershell
# 1. Verify Authenticode chain & RFC 3161 timestamp
signtool.exe verify /pa /all dist\ButterBuster-Setup-1.0.0-x64.exe
Get-AuthenticodeSignature dist\ButterBuster-Setup-1.0.0-x64.exe

# 2. Publish SHA-256 alongside release asset
Get-FileHash -Algorithm SHA256 dist\ButterBuster-Setup-1.0.0-x64.exe

# 3. Clean silent install -> smoke launch -> silent uninstall test
$smokeDir = Join-Path $env:TEMP "butterbuster-install-smoke"
.\dist\ButterBuster-Setup-1.0.0-x64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART "/DIR=$smokeDir"
& (Join-Path $smokeDir "butterbuster-desktop.exe") --help
& (Join-Path $smokeDir "unins000.exe") /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

---

## 5. Cross-Platform Prep: macOS (`.dmg`) & Linux (`.AppImage` / `.deb`)

[`desktop/`](../desktop) already gates Win32 Job Object APIs behind `#[cfg(windows)]` ([`desktop/src/job.rs`](../desktop/src/job.rs)), allowing clean release builds on macOS and Linux using the exact same `butterbuster-core` + `rustls` + Ed25519 auto-updater stack.

### macOS Universal / Apple Silicon (`.dmg`)
```bash
# Build stripped release binaries for Apple Silicon & Intel
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release --manifest-path desktop/Cargo.toml --target aarch64-apple-darwin
cargo build --release --manifest-path desktop/Cargo.toml --target x86_64-apple-darwin

# Combine into universal Mach-O binary & package .dmg
lipo -create \
  desktop/target/aarch64-apple-darwin/release/butterbuster-desktop \
  desktop/target/x86_64-apple-darwin/release/butterbuster-desktop \
  -output dist/ButterBuster.app/Contents/MacOS/butterbuster-desktop
hdiutil create -volname "ButterBuster" -srcfolder dist/ButterBuster.app \
  -ov -format UDZO dist/ButterBuster-1.0.0-universal.dmg
```

### Linux (`.deb` / `.AppImage`)
```bash
# Build stripped release binary (x86_64-unknown-linux-gnu)
cargo build --release --manifest-path desktop/Cargo.toml --target x86_64-unknown-linux-gnu

# Option A: Debian package (.deb)
cargo deb --manifest-path desktop/Cargo.toml --no-build

# Option B: Portable AppImage
ARCH=x86_64 appimagetool dist/ButterBuster.AppDir dist/ButterBuster-1.0.0-x86_64.AppImage
```
