#Requires -Version 5.1
<#
.SYNOPSIS
    Builds, tests, publishes, packages (Inno Setup 6), and optionally Ed25519-signs CoreGuard for Windows.
#>
param(
    [string]$Version = "1.0.0",
    [int]$BuildNumber = 1,
    [ValidateSet("win-x64", "win-arm64", "win-x86")]
    [string]$Runtime = "win-x64",
    [string]$SigningPrivateKeyBase64 = $env:COREGUARD_RELEASE_ED25519_KEY,
    [string]$KeyFile = "",
    [string]$SigningKeyId = "blockerguy-release-2026-v1",
    [switch]$RequireInstaller
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($SigningPrivateKeyBase64) -and -not [string]::IsNullOrWhiteSpace($KeyFile) -and (Test-Path $KeyFile)) {
    $SigningPrivateKeyBase64 = (Get-Content -Path $KeyFile -Raw).Trim()
}

function Invoke-Checked([string]$Label, [scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE."
    }
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$DistRoot = Join-Path $RepoRoot "dist"
$PublishRoot = Join-Path $DistRoot "publish"

Write-Host "==> Running CoreGuard.Core unit tests..." -ForegroundColor Cyan
Invoke-Checked "dotnet test" {
    dotnet test (Join-Path $RepoRoot "tests\CoreGuard.Core.Tests\CoreGuard.Core.Tests.csproj") -c Release --nologo
}

if (Test-Path $PublishRoot) {
    Remove-Item -Recurse -Force $PublishRoot
}
New-Item -ItemType Directory -Force -Path $DistRoot, $PublishRoot | Out-Null

# Clean stale release artifacts for this RID so SHA256SUMS.txt only includes current outputs.
Get-ChildItem -Path $DistRoot -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match "^CoreGuard-Windows-$Runtime-Setup-.*\.exe$|^ReleaseManifest\.json$|^ReleaseSignature\.json$|^SHA256SUMS\.txt$" } |
    Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host "==> Publishing self-contained $Runtime binaries (without PDB debug bloat)..." -ForegroundColor Cyan
foreach ($proj in @(
    @{ Name = "Service"; Path = "src\CoreGuard.Service\CoreGuard.Service.csproj" },
    @{ Name = "Agent";   Path = "src\CoreGuard.Agent\CoreGuard.Agent.csproj" },
    @{ Name = "App";     Path = "src\CoreGuard.App\CoreGuard.App.csproj" }
)) {
    Invoke-Checked "dotnet publish $($proj.Name)" {
        dotnet publish (Join-Path $RepoRoot $proj.Path) -c Release -r $Runtime --self-contained true `
            -p:Version=$Version -p:DebugType=none -p:DebugSymbols=false `
            -o (Join-Path $PublishRoot $proj.Name)
    }
}

$Iscc = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
if (-not $Iscc) {
    foreach ($candidate in @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe")) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path $candidate)) {
            $Iscc = Get-Item $candidate
            break
        }
    }
}

$InstallerPath = $null
if ($Iscc) {
    Write-Host "==> Building Inno Setup 6 GUI installer ($Runtime)..." -ForegroundColor Cyan
    $IssPath = Join-Path $RepoRoot "installer\CoreGuard.iss"
    Invoke-Checked "ISCC.exe" {
        & $Iscc.FullName "/DMyAppVersion=$Version" "/DMyAppRid=$Runtime" "/O$DistRoot" $IssPath
    }
    $InstallerPath = Join-Path $DistRoot "CoreGuard-Windows-$Runtime-Setup-$Version.exe"
} elseif ($RequireInstaller) {
    throw "ISCC.exe (Inno Setup 6) not found on this machine and -RequireInstaller was specified."
} else {
    Write-Warning "ISCC.exe (Inno Setup 6) not found; skipping .exe installer build. Published binaries are in $PublishRoot."
}

$AppExe = Join-Path $PublishRoot "App\CoreGuard.App.exe"
$SvcExe = Join-Path $PublishRoot "Service\CoreGuard.Service.exe"
$AgentExe = Join-Path $PublishRoot "Agent\CoreGuard.Agent.exe"

$ManifestPath = Join-Path $DistRoot "ReleaseManifest.json"
$ManifestObj = [ordered]@{
    version             = $Version
    buildNumber         = $BuildNumber
    appBinarySha256     = (Get-FileHash -Path $AppExe -Algorithm SHA256).Hash.ToLowerInvariant()
    serviceBinarySha256 = (Get-FileHash -Path $SvcExe -Algorithm SHA256).Hash.ToLowerInvariant()
    agentBinarySha256   = (Get-FileHash -Path $AgentExe -Algorithm SHA256).Hash.ToLowerInvariant()
    publishedAtIso8601  = (Get-Date).ToUniversalTime().ToString("o")
    gitlabProject       = "blockerlab/coreguard-windows"
}
if ($InstallerPath -and (Test-Path $InstallerPath)) {
    $ManifestObj["installerSha256"] = (Get-FileHash -Path $InstallerPath -Algorithm SHA256).Hash.ToLowerInvariant()
}
$ManifestJson = $ManifestObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($ManifestPath, $ManifestJson, [System.Text.UTF8Encoding]::new($false))

if (-not [string]::IsNullOrWhiteSpace($SigningPrivateKeyBase64) -or (-not [string]::IsNullOrWhiteSpace($KeyFile) -and (Test-Path $KeyFile))) {
    Write-Host "==> Signing ReleaseManifest.json with Ed25519 key ($SigningKeyId)..." -ForegroundColor Cyan
    $SigOutPath = Join-Path $DistRoot "ReleaseSignature.json"
    $TempKeyCreated = $false
    $EffectiveKeyFile = $KeyFile
    try {
        if ([string]::IsNullOrWhiteSpace($EffectiveKeyFile) -or -not (Test-Path $EffectiveKeyFile)) {
            $EffectiveKeyFile = Join-Path ([System.IO.Path]::GetTempPath()) ("cg-release-key-" + [Guid]::NewGuid().ToString("N") + ".txt")
            [System.IO.File]::WriteAllText($EffectiveKeyFile, $SigningPrivateKeyBase64.Trim(), [System.Text.UTF8Encoding]::new($false))
            $TempKeyCreated = $true
        }

        Invoke-Checked "CoreGuard.ReleaseSigner" {
            dotnet run --project (Join-Path $RepoRoot "tools\CoreGuard.ReleaseSigner\CoreGuard.ReleaseSigner.csproj") -c Release -- `
                --sign-manifest $ManifestPath --key-file $EffectiveKeyFile --out $SigOutPath --key-id $SigningKeyId
        }
    } finally {
        if ($TempKeyCreated -and (Test-Path $EffectiveKeyFile)) {
            Remove-Item -Force -ErrorAction SilentlyContinue $EffectiveKeyFile
        }
    }
}

$Artifacts = Get-ChildItem -Path $DistRoot -File | Where-Object { $_.Extension -in ".exe", ".json" }
if ($Artifacts) {
    $ChecksumLines = foreach ($f in $Artifacts) {
        $hash = (Get-FileHash -Path $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $($f.Name)"
    }
    Set-Content -Path (Join-Path $DistRoot "SHA256SUMS.txt") -Value $ChecksumLines -Encoding ASCII
}

Write-Host "==> Packaging complete: $DistRoot" -ForegroundColor Green
