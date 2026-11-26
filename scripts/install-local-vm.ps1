#Requires -RunAsAdministrator
<#
.SYNOPSIS
    1-click CoreGuard installer for a snapshotted Windows 11 VM (no Inno Setup or .NET SDK needed).
.DESCRIPTION
    Run from the mounted UTM Shared Directory (e.g. Z:\install-local-vm.ps1).
    Uses <45 MB .zip packages when present (to bypass Windows WebDAV 50 MB cap and 1,000-file drops),
    copies self-contained Service, Agent, and App binaries to C:\Program Files\CoreGuard,
    registers CoreGuardService with crash recovery + SYSTEM watchdog Scheduled Task, starts the service,
    and launches the CoreGuard Fluent UI.
#>
$ErrorActionPreference = "Stop"
$SourceRoot = $PSScriptRoot
$InstallRoot = "C:\Program Files\CoreGuard"
$ServiceName = "CoreGuardService"
$WatchdogTask = "CoreGuardServiceWatchdog"

Write-Host "==> Installing CoreGuard from $SourceRoot to $InstallRoot..." -ForegroundColor Cyan

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Write-Host "Stopping existing $ServiceName..."
    sc.exe stop $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

New-Item -ItemType Directory -Force -Path "$InstallRoot\App", "$InstallRoot\Agent", "$InstallRoot\Service" | Out-Null

$StageDir = Join-Path $env:TEMP ("CoreGuardStage_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

try {
    function Install-Component([string]$Name, [string]$DestDir) {
        $Zips = Get-ChildItem -Path $SourceRoot -Filter "$Name*.zip" -File | Sort-Object Name
        if ($Zips.Count -gt 0) {
            foreach ($z in $Zips) {
                $localZip = Join-Path $StageDir $z.Name
                Write-Host "  Copying $($z.Name) ($([math]::Round($z.Length / 1MB, 1)) MB)..."
                Copy-Item -Force -Path $z.FullName -Destination $localZip
                Expand-Archive -Path $localZip -DestinationPath $DestDir -Force
            }
        } else {
            Write-Host "  Copying $Name directory..."
            Copy-Item -Force -Recurse "$SourceRoot\$Name\*" "$DestDir\"
        }
    }

    Install-Component "App" "$InstallRoot\App"
    Install-Component "Agent" "$InstallRoot\Agent"
    Install-Component "Service" "$InstallRoot\Service"

    if (Test-Path "$SourceRoot\verify-vm.ps1") {
        Copy-Item -Force "$SourceRoot\verify-vm.ps1" "$InstallRoot\verify-vm.ps1"
    }
} finally {
    if (Test-Path $StageDir) {
        Remove-Item -Recurse -Force $StageDir -ErrorAction SilentlyContinue
    }
}

$ServiceExe = "$InstallRoot\Service\CoreGuard.Service.exe"
if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
    sc.exe create $ServiceName binPath= "`"$ServiceExe`"" start= auto DisplayName= "CoreGuard Protection Service" | Out-Null
} else {
    sc.exe config $ServiceName binPath= "`"$ServiceExe`"" start= auto | Out-Null
}

sc.exe description $ServiceName "CoreGuard kernel-level WFP firewall, DNS, browser policy, and cooldown enforcement service." | Out-Null
sc.exe failure $ServiceName reset= 86400 actions= restart/1000/restart/1000/restart/5000 | Out-Null
sc.exe start $ServiceName | Out-Null

schtasks.exe /Create /F /RU SYSTEM /SC MINUTE /MO 5 /TN $WatchdogTask /TR "sc start $ServiceName" | Out-Null

Write-Host "==> CoreGuardService started. Launching CoreGuard.App..." -ForegroundColor Green
Start-Process "$InstallRoot\App\CoreGuard.App.exe"

Write-Host ""
Write-Host "Installed to $InstallRoot. Next: run .\verify-vm.ps1 (or `"$InstallRoot\verify-vm.ps1`")." -ForegroundColor Cyan
