#Requires -RunAsAdministrator
<#
.SYNOPSIS
    1-click CoreGuard installer for a snapshotted Windows 11 VM (no Inno Setup or .NET SDK needed).
.DESCRIPTION
    Run from the mounted UTM Shared Directory (e.g. Z:\install-local-vm.ps1).
    Copies self-contained Service, Agent, and App binaries to C:\Program Files\CoreGuard,
    registers CoreGuardService with crash recovery + SYSTEM watchdog Scheduled Task, starts the service,
    and launches the CoreGuard Fluent UI.
#>
$ErrorActionPreference = "Stop"
$SourceRoot = $PSScriptRoot
$InstallRoot = "C:\Program Files\CoreGuard"
$ServiceName = "CoreGuardService"
$WatchdogTask = "CoreGuardServiceWatchdog"

Write-Host "==> Installing CoreGuard from $SourceRoot to $InstallRoot..." -ForegroundColor Cyan

# Stop existing service if upgrading cleanly (when not hardened)
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Write-Host "Stopping existing $ServiceName..."
    sc.exe stop $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

New-Item -ItemType Directory -Force -Path "$InstallRoot\App", "$InstallRoot\Agent", "$InstallRoot\Service" | Out-Null
Copy-Item -Force -Recurse "$SourceRoot\App\*"     "$InstallRoot\App\"
Copy-Item -Force -Recurse "$SourceRoot\Agent\*"   "$InstallRoot\Agent\"
Copy-Item -Force -Recurse "$SourceRoot\Service\*" "$InstallRoot\Service\"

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
Write-Host "Next: run .\verify-vm.ps1 to execute automated live checks." -ForegroundColor Cyan
