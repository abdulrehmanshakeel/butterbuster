<#
.SYNOPSIS
    Builds stripped ButterBuster Desktop release binaries, trims portable Gecko/LibreWolf runtime bloat,
    and packages dist/ButterBuster-Setup-<Version>-x64.exe via Inno Setup 6 (LZMA2/ultra64).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
    powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1 -DownloadRuntime -KeepLocales @("en-US","en")
    powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1 -RuntimeDir C:\path\to\librewolf-portable -SignCertThumbprint "<SHA1>"
#>
[CmdletBinding()]
param(
    [string]$Version = "1.0.0",
    [string]$RuntimeDir = "",
    [switch]$DownloadRuntime,
    [string]$RuntimeSha256 = "",
    [string[]]$KeepLocales = @("en-US", "en"),
    [switch]$SkipTests,
    [switch]$RequireRuntime,
    [switch]$InstallInnoSetup,
    [string]$SignCertThumbprint = "",
    [string]$SignPfxPath = "",
    [string]$SignPfxPassword = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [string]$StagingRoot = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$CoreDir = Join-Path $RepoRoot "core"
$DesktopDir = Join-Path $RepoRoot "desktop"
$DistDir = Join-Path $RepoRoot "dist"
if ([string]::IsNullOrWhiteSpace($StagingRoot)) {
    $StagingDir = Join-Path $DistDir "staging"
} else {
    $StagingDir = $StagingRoot
}
$IssPath = Join-Path $DesktopDir "installer\butterbuster.iss"

function Get-DirBytes([string]$Path) {
    if (-not (Test-Path $Path)) { return [int64]0 }
    $sum = (Get-ChildItem -Path $Path -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    if ($null -eq $sum) { return [int64]0 }
    return [int64]$sum
}

function Find-ISCC {
    $cmd = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($candidate in @(
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"),
        (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe")
    )) {
        if ($candidate -and (Test-Path $candidate)) { return $candidate }
    }
    return $null
}

function Find-SignTool {
    $cmd = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($base in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if (-not $base) { continue }
        $kits = Join-Path $base "Windows Kits\10\bin"
        if (Test-Path $kits) {
            $found = Get-ChildItem -Path $kits -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match "\\x64\\signtool\.exe$" } |
                Sort-Object FullName -Descending |
                Select-Object -First 1
            if ($found) { return $found.FullName }
        }
    }
    return $null
}

function Test-KeepLocaleName([string]$Name, [string[]]$Allowed) {
    $norm = $Name -replace '\.(dic|aff|pak|ftl|xpi|properties)$', ''
    $norm = $norm -replace '_', '-'
    foreach ($loc in $Allowed) {
        $l = ($loc -replace '_', '-').Trim()
        if ($norm -ieq $l -or $norm -like "$l-*") { return $true }
        if ($norm -ieq "en" -or $norm -like "en-*" -or $norm -like "*-en-US*") {
            if ($Allowed -contains "en" -or $Allowed -contains "en-US") { return $true }
        }
    }
    return $false
}

function Invoke-StripRuntimeBloat([string]$TargetRuntimeDir, [string[]]$AllowedLocales) {
    $beforeBytes = Get-DirBytes $TargetRuntimeDir

    # 1. Remove crash reporter, updater, maintenance service, telemetry senders, and debug/symbol artifacts
    $exactJunkNames = @(
        "crashreporter.exe",
        "crashreporter.ini",
        "minidump-analyzer.exe",
        "pingsender.exe",
        "updater.exe",
        "updater.ini",
        "update-settings.ini",
        "maintenanceservice.exe",
        "maintenanceservice_installer.exe",
        "default-browser-agent.exe",
        "defaultagent.exe",
        "defaultagent_localized.dll"
    )
    $junkDirs = @("uninstall", "updated", "crashreporter.app")

    Get-ChildItem -Path $TargetRuntimeDir -Recurse -Directory -ErrorAction SilentlyContinue |
        Where-Object { $junkDirs -contains $_.Name.ToLowerInvariant() } |
        ForEach-Object { Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }

    Get-ChildItem -Path $TargetRuntimeDir -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
        $lower = $_.Name.ToLowerInvariant()
        if (($exactJunkNames -contains $lower) -or
            ($_.Extension -in @(".pdb", ".d", ".map", ".bak")) -or
            ($lower -like "*xpcshell*") -or
            ($lower -like "*-tests*")) {
            Remove-Item -Path $_.FullName -Force -ErrorAction SilentlyContinue
        }
    }

    # 2. Prune unused dictionaries, hyphenation, langpacks, and locale .pak/.ftl packs outside KeepLocales
    foreach ($sub in @("dictionaries", "hyphenation", "langpacks", "localization")) {
        Get-ChildItem -Path $TargetRuntimeDir -Recurse -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ieq $sub } |
            ForEach-Object {
                $container = $_.FullName
                Get-ChildItem -Path $container -ErrorAction SilentlyContinue | ForEach-Object {
                    if (-not (Test-KeepLocaleName $_.Name $AllowedLocales)) {
                        Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
                    }
                }
            }
    }

    # Prune Chromium/CEF-style locales/*.pak if a CEF/WebEngine runtime is trimmed instead of Gecko
    Get-ChildItem -Path $TargetRuntimeDir -Recurse -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -ieq "locales" } |
        ForEach-Object {
            Get-ChildItem -Path $_.FullName -Filter "*.pak" -File -ErrorAction SilentlyContinue | ForEach-Object {
                if (-not (Test-KeepLocaleName $_.Name $AllowedLocales)) {
                    Remove-Item -Path $_.FullName -Force -ErrorAction SilentlyContinue
                }
            }
        }

    $afterBytes = Get-DirBytes $TargetRuntimeDir
    $savedBytes = $beforeBytes - $afterBytes
    Write-Host ("Runtime trimmed: {0:N2} MB -> {1:N2} MB (removed {2:N2} MB)" -f ($beforeBytes / 1MB), ($afterBytes / 1MB), ($savedBytes / 1MB))
}

function Write-BaselinePoliciesJson([string]$DestDir) {
    $distPolicyDir = Join-Path $DestDir "distribution"
    New-Item -ItemType Directory -Path $distPolicyDir -Force | Out-Null
    $policies = @'
{
  "policies": {
    "DisableAppUpdate": true,
    "DisableTelemetry": true,
    "DisableFirefoxStudies": true,
    "DisablePocket": true,
    "DontCheckDefaultBrowser": true,
    "SanitizeOnShutdown": true,
    "ExtensionSettings": {
      "*": {
        "blocked_install_message": "Extensions locked by ButterBuster privacy policy."
      }
    }
  }
}
'@
    Set-Content -Path (Join-Path $distPolicyDir "policies.json") -Value $policies -Encoding UTF8
}

function Resolve-DownloadLibreWolf([string]$DownloadCacheDir, [string]$ExpectedSha256) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Write-Host "Querying official LibreWolf GitLab releases for latest Windows x86_64 portable archive..."
    $releases = Invoke-RestMethod -Uri "https://gitlab.com/api/v4/projects/44042130/releases" -Headers @{ "User-Agent" = "ButterBuster-Builder/1.0" }
    $zipAsset = $null
    $shaAsset = $null
    foreach ($rel in $releases) {
        $links = $rel.assets.links
        $zipCandidate = $links | Where-Object { $_.url -match "windows-x86_64-portable\.zip$" -or $_.name -match "windows-x86_64-portable\.zip$" } | Select-Object -First 1
        if ($zipCandidate) {
            $zipAsset = $zipCandidate
            $shaAsset = $links | Where-Object { $_.url -match "windows-x86_64-portable\.zip\.sha256sum$" -or $_.name -match "sha256" } | Select-Object -First 1
            break
        }
    }
    if (-not $zipAsset) {
        throw "Could not find LibreWolf windows-x86_64-portable.zip in GitLab releases."
    }

    New-Item -ItemType Directory -Path $DownloadCacheDir -Force | Out-Null
    $zipPath = Join-Path $DownloadCacheDir "librewolf-portable.zip"
    Write-Host "Downloading $($zipAsset.url) ..."
    Invoke-WebRequest -Uri $zipAsset.url -OutFile $zipPath

    $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
        if ($actualHash -ne $ExpectedSha256.Trim().ToLowerInvariant()) {
            throw "SHA-256 mismatch for LibreWolf archive! Expected $ExpectedSha256, got $actualHash"
        }
        Write-Host "Verified pinned SHA-256: $actualHash"
    } elseif ($shaAsset) {
        $rawContent = (Invoke-WebRequest -Uri $shaAsset.url -UseBasicParsing).Content
        $shaText = if ($rawContent -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($rawContent) } else { [string]$rawContent }
        if ($shaText -notmatch $actualHash) {
            throw "SHA-256 mismatch against release .sha256sum! Got $actualHash"
        }
        Write-Host "Verified release SHA-256: $actualHash"
    } else {
        Write-Warning "No expected SHA-256 checksum supplied; computed SHA-256 = $actualHash"
    }

    $extractDir = Join-Path $DownloadCacheDir "extracted"
    if (Test-Path $extractDir) { Remove-Item -Path $extractDir -Recurse -Force }
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

    $exe = Get-ChildItem -Path $extractDir -Filter "librewolf.exe" -Recurse -File | Select-Object -First 1
    if (-not $exe) { throw "librewolf.exe not found inside extracted archive." }
    return $exe.Directory.FullName
}

function Invoke-SignFile([string]$SignToolExe, [string]$FilePath) {
    $args = @("sign", "/fd", "SHA256", "/tr", $TimestampUrl, "/td", "SHA256")
    if (-not [string]::IsNullOrWhiteSpace($SignCertThumbprint)) {
        $args += @("/sha1", $SignCertThumbprint)
    } elseif (-not [string]::IsNullOrWhiteSpace($SignPfxPath)) {
        $args += @("/f", $SignPfxPath)
        if (-not [string]::IsNullOrWhiteSpace($SignPfxPassword)) {
            $args += @("/p", $SignPfxPassword)
        }
    } else {
        return
    }
    $args += $FilePath
    & $SignToolExe @args
    if ($LASTEXITCODE -ne 0) {
        throw "signtool.exe failed on $FilePath with exit code $LASTEXITCODE"
    }
}

# --- 1. Pre-package test gate ---
if (-not $SkipTests) {
    Write-Host "[1/5] Running Core workspace tests..."
    Push-Location $CoreDir
    try {
        & cargo test --workspace
        if ($LASTEXITCODE -ne 0) { throw "core cargo test failed" }
    } finally { Pop-Location }

    Write-Host "[1/5] Running Desktop tests..."
    Push-Location $DesktopDir
    try {
        & cargo test
        if ($LASTEXITCODE -ne 0) { throw "desktop cargo test failed" }
    } finally { Pop-Location }
}

# --- 2. Stripped Release Build ---
Write-Host "[2/5] Building stripped release butterbuster-desktop.exe (embedded icon + release profile)..."
Push-Location $DesktopDir
try {
    & cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }
} finally { Pop-Location }

$ReleaseExe = Join-Path $DesktopDir "target\release\butterbuster-desktop.exe"
if (-not (Test-Path $ReleaseExe)) { throw "Missing release binary at $ReleaseExe" }
$exeBytes = (Get-Item $ReleaseExe).Length
if ($exeBytes -gt 5242880) {
    throw "butterbuster-desktop.exe exceeded 5 MB budget ($exeBytes bytes)"
}
Write-Host ("Built butterbuster-desktop.exe: {0:N0} bytes ({1:N2} MB)" -f $exeBytes, ($exeBytes / 1MB))

# --- 3. Stage clean files + strip runtime bloat ---
Write-Host "[3/5] Preparing clean staging directory ($StagingDir)..."
if (Test-Path $StagingDir) { Remove-Item -Path $StagingDir -Recurse -Force }
New-Item -ItemType Directory -Path $StagingDir -Force | Out-Null

$StagedExe = Join-Path $StagingDir "butterbuster-desktop.exe"
Copy-Item -Path $ReleaseExe -Destination $StagedExe -Force
Write-BaselinePoliciesJson $StagingDir

$ResolvedRuntime = ""
if (-not [string]::IsNullOrWhiteSpace($RuntimeDir)) {
    if (-not (Test-Path $RuntimeDir)) { throw "Provided -RuntimeDir not found: $RuntimeDir" }
    $ResolvedRuntime = (Resolve-Path $RuntimeDir).Path
} elseif (Test-Path (Join-Path $DesktopDir "runtime\librewolf\librewolf.exe")) {
    $ResolvedRuntime = Join-Path $DesktopDir "runtime\librewolf"
} elseif (Test-Path (Join-Path $DesktopDir "runtime\firefox\firefox.exe")) {
    $ResolvedRuntime = Join-Path $DesktopDir "runtime\firefox"
} elseif ($DownloadRuntime) {
    $ResolvedRuntime = Resolve-DownloadLibreWolf (Join-Path $DistDir "cache") $RuntimeSha256
} elseif ($RequireRuntime) {
    throw "No portable LibreWolf/Firefox runtime found. Pass -RuntimeDir <path> or -DownloadRuntime."
} else {
    Write-Warning "No portable LibreWolf runtime found in desktop/runtime/; packaging shell + policies only. Pass -DownloadRuntime or -RuntimeDir to bundle LibreWolf Portable."
}

if (-not [string]::IsNullOrWhiteSpace($ResolvedRuntime)) {
    $StagedRuntime = Join-Path $StagingDir "runtime\librewolf"
    Write-Host "Copying & stripping portable runtime from $ResolvedRuntime ..."
    New-Item -ItemType Directory -Path $StagedRuntime -Force | Out-Null
    Copy-Item -Path (Join-Path $ResolvedRuntime "*") -Destination $StagedRuntime -Recurse -Force
    Invoke-StripRuntimeBloat -TargetRuntimeDir $StagedRuntime -AllowedLocales $KeepLocales
    Write-BaselinePoliciesJson $StagedRuntime
}

# Verify zero .pdb files exist anywhere in staging
$leakedPdb = Get-ChildItem -Path $StagingDir -Recurse -Filter "*.pdb" -File -ErrorAction SilentlyContinue
if ($leakedPdb) {
    throw "Debug .pdb files found in staging directory: $($leakedPdb.FullName -join ', ')"
}

# --- Optional Authenticode signing of inner binary ---
$SignToolExe = $null
$HasSignConfig = (-not [string]::IsNullOrWhiteSpace($SignCertThumbprint)) -or (-not [string]::IsNullOrWhiteSpace($SignPfxPath))
if ($HasSignConfig) {
    $SignToolExe = Find-SignTool
    if (-not $SignToolExe) { throw "signtool.exe not found; install Windows 10/11 SDK." }
    Write-Host "Signing inner binary butterbuster-desktop.exe..."
    Invoke-SignFile -SignToolExe $SignToolExe -FilePath $StagedExe
}

# --- 4. Compile Inno Setup LZMA2/ultra64 Installer ---
Write-Host "[4/5] Compiling Inno Setup installer (LZMA2/ultra64)..."
$Iscc = Find-ISCC
if (-not $Iscc) {
    if ($InstallInnoSetup) {
        Write-Host "Installing Inno Setup 6 via winget..."
        & winget install --id JRSoftware.InnoSetup -e --accept-source-agreements --accept-package-agreements
        $Iscc = Find-ISCC
    }
    if (-not $Iscc) {
        throw "Inno Setup 6 (ISCC.exe) not found. Install via: winget install JRSoftware.InnoSetup"
    }
}

$IsccArgs = @(
    "/DAppVersion=$Version",
    "/DStagingDir=$StagingDir",
    "/DOutputDir=$DistDir"
)
if ($HasSignConfig) {
    $SignCmd = "sign /fd SHA256 /tr $TimestampUrl /td SHA256"
    if (-not [string]::IsNullOrWhiteSpace($SignCertThumbprint)) {
        $SignCmd += " /sha1 $SignCertThumbprint"
    } elseif (-not [string]::IsNullOrWhiteSpace($SignPfxPath)) {
        $SignCmd += " /f `"$SignPfxPath`""
        if (-not [string]::IsNullOrWhiteSpace($SignPfxPassword)) {
            $SignCmd += " /p `"$SignPfxPassword`""
        }
    }
    $IsccArgs += "/Ssigntool=`"$SignToolExe`" $SignCmd `$f"
    $IsccArgs += "/DSignToolCmd=1"
}
$IsccArgs += $IssPath

& $Iscc @IsccArgs
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed with exit code $LASTEXITCODE"
}

# --- 5. Final Output Summary & Checksum ---
$InstallerPath = Join-Path $DistDir "ButterBuster-Setup-$Version-x64.exe"
if (-not (Test-Path $InstallerPath)) {
    throw "Expected installer was not produced at $InstallerPath"
}

if ($HasSignConfig -and $SignToolExe) {
    Write-Host "Signing outer installer $InstallerPath..."
    Invoke-SignFile -SignToolExe $SignToolExe -FilePath $InstallerPath
}

$InstallerBytes = (Get-Item $InstallerPath).Length
$InstallerMB = [math]::Round($InstallerBytes / 1MB, 2)
$Hash = (Get-FileHash -Path $InstallerPath -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -Path "$InstallerPath.sha256" -Value "$Hash *$(Split-Path $InstallerPath -Leaf)" -Encoding ASCII

Write-Host "[5/5] Packaging complete!"
Write-Host ("Installer Path : {0}" -f $InstallerPath)
Write-Host ("Installer Size : {0:N2} MB ({1:N0} bytes)" -f $InstallerMB, $InstallerBytes)
Write-Host ("SHA-256        : {0}" -f $Hash)
