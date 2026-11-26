param(
    [string]$Version = "0.1.0",
    [int]$BuildNumber = 1,
    [string]$Runtime = "win-x64",
    [string]$KeyFile = $env:COREGUARD_RELEASE_KEY_FILE
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $RepoRoot

Write-Host "==> Running CoreGuard.Core unit tests..."
dotnet test tests\CoreGuard.Core.Tests\CoreGuard.Core.Tests.csproj -c Release --nologo

$DistDir = Join-Path $RepoRoot "dist"
$PublishRoot = Join-Path $DistDir "publish"
if (Test-Path $PublishRoot) { Remove-Item -Recurse -Force $PublishRoot }

Write-Host "==> Publishing self-contained binaries ($Runtime)..."
dotnet publish src\CoreGuard.Service\CoreGuard.Service.csproj -c Release -r $Runtime --self-contained true -p:PublishSingleFile=true -p:Version=$Version -o (Join-Path $PublishRoot "Service")
dotnet publish src\CoreGuard.Agent\CoreGuard.Agent.csproj     -c Release -r $Runtime --self-contained true -p:PublishSingleFile=true -p:Version=$Version -o (Join-Path $PublishRoot "Agent")
dotnet publish src\CoreGuard.App\CoreGuard.App.csproj         -c Release -r $Runtime --self-contained true -p:PublishSingleFile=true -p:Version=$Version -o (Join-Path $PublishRoot "App")

$ServiceSha = (Get-FileHash (Join-Path $PublishRoot "Service\CoreGuard.Service.exe") -Algorithm SHA256).Hash.ToLowerInvariant()
$AgentSha   = (Get-FileHash (Join-Path $PublishRoot "Agent\CoreGuard.Agent.exe")     -Algorithm SHA256).Hash.ToLowerInvariant()
$AppSha     = (Get-FileHash (Join-Path $PublishRoot "App\CoreGuard.App.exe")         -Algorithm SHA256).Hash.ToLowerInvariant()

$Manifest = [ordered]@{
    version             = $Version
    buildNumber         = $BuildNumber
    appBinarySha256     = $AppSha
    serviceBinarySha256 = $ServiceSha
    agentBinarySha256   = $AgentSha
    publishedAtIso8601  = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    gitlabProject       = "blockerguy/coreguard-windows"
}

$ManifestPath = Join-Path $DistDir "ReleaseManifest.json"
$Manifest | ConvertTo-Json -Depth 4 | Set-Content -Path $ManifestPath -Encoding UTF8

# Sign ReleaseSignature.json via cross-platform Ed25519 CoreGuard.ReleaseSigner when a private key is provided
if (-not [string]::IsNullOrWhiteSpace($KeyFile) -and (Test-Path $KeyFile)) {
    Write-Host "==> Signing ReleaseSignature.json with Ed25519 key..."
    $SigPath = Join-Path $DistDir "ReleaseSignature.json"
    dotnet run --project tools\CoreGuard.ReleaseSigner\CoreGuard.ReleaseSigner.csproj -c Release -- `
        --sign-manifest $ManifestPath `
        --key-file $KeyFile `
        --out $SigPath
} else {
    Write-Host "==> Skipping Ed25519 signing (set COREGUARD_RELEASE_KEY_FILE or -KeyFile to sign)."
}

# Compile 1-click GUI installer if Inno Setup 6 ISCC.exe is installed
$Iscc = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
if (-not $Iscc) {
    $DefaultIscc = "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
    if (Test-Path $DefaultIscc) { $Iscc = Get-Item $DefaultIscc }
}

if ($Iscc) {
    Write-Host "==> Compiling Inno Setup installer..."
    & $Iscc.FullName "/DMyAppVersion=$Version" (Join-Path $RepoRoot "installer\CoreGuard.iss")
    $SetupExe = Join-Path $RepoRoot "installer\Output\CoreGuard-Windows-Setup-$Version.exe"
    if (Test-Path $SetupExe) {
        Copy-Item $SetupExe (Join-Path $DistDir "CoreGuard-Windows-Setup-$Version.exe") -Force
    }
} else {
    Write-Warning "Inno Setup 6 (ISCC.exe) not found; skipping .exe installer compilation."
}

$Sums = @()
Get-ChildItem $DistDir -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | ForEach-Object {
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $Sums += "$h  $($_.Name)"
}
$Sums | Set-Content -Path (Join-Path $DistDir "SHA256SUMS.txt") -Encoding UTF8

Write-Host "==> Release artifacts staged in $DistDir"
Get-Content (Join-Path $DistDir "SHA256SUMS.txt")
