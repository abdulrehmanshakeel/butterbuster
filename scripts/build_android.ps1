<#
.SYNOPSIS
    Compiles core/butterbuster-ffi for Android ABIs via cargo-ndk (opt-level="z", LTO, stripped),
    verifies each .so stays under 5 MB, and optionally builds the release APK/AAB via Gradle.
#>
[CmdletBinding()]
param(
    [switch]$BuildGradle,
    [int64]$MaxSoBytes = 5242880
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$FfiDir = Join-Path $RepoRoot "core\butterbuster-ffi"
$AndroidDir = Join-Path $RepoRoot "android"
$JniLibsDir = Join-Path $AndroidDir "app\src\main\jniLibs"

foreach ($tool in @("cargo", "cargo-ndk")) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "Missing '$tool'. Install cargo-ndk via: cargo install cargo-ndk"
    }
}

$installedTargets = & rustup target list --installed
foreach ($target in @("aarch64-linux-android", "armv7-linux-androideabi", "x86_64-linux-android")) {
    if ($installedTargets -notcontains $target) {
        Write-Host "Installing Rust target $target..."
        & rustup target add $target
    }
}

New-Item -ItemType Directory -Path $JniLibsDir -Force | Out-Null
Write-Host "Building stripped release .so libraries via cargo-ndk..."
Push-Location $FfiDir
try {
    & cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o $JniLibsDir build --release
    if ($LASTEXITCODE -ne 0) { throw "cargo ndk build failed" }
} finally { Pop-Location }

Get-ChildItem -Path $JniLibsDir -Recurse -Filter "*.so" | ForEach-Object {
    $mb = [math]::Round($_.Length / 1MB, 2)
    Write-Host ("ABI {0}: {1:N0} bytes ({2:N2} MB)" -f $_.Directory.Name, $_.Length, $mb)
    if ($_.Length -gt $MaxSoBytes) {
        throw "$($_.FullName) exceeded $MaxSoBytes byte budget ($($_.Length) bytes)"
    }
}

if ($BuildGradle) {
    Push-Location $AndroidDir
    try {
        if (Test-Path ".\gradlew.bat") {
            & .\gradlew.bat bundleRelease assembleRelease
        } elseif (Get-Command gradle -ErrorAction SilentlyContinue) {
            & gradle bundleRelease assembleRelease
        } else {
            throw "Neither gradlew.bat nor gradle found. Open android/ in Android Studio or install Gradle + JDK 17."
        }
        Get-ChildItem -Path "app\build\outputs" -Recurse -Include "*.apk","*.aab" -File -ErrorAction SilentlyContinue | ForEach-Object {
            Write-Host ("Artifact {0}: {1:N2} MB ({2:N0} bytes)" -f $_.Name, ($_.Length / 1MB), $_.Length)
        }
    } finally { Pop-Location }
}
