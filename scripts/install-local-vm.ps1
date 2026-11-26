#Requires -RunAsAdministrator
<#
.SYNOPSIS
    1-click CoreGuard installer/upgrader for a snapshotted Windows 11 VM (no Inno Setup or .NET SDK needed).
.DESCRIPTION
    Run from the mounted UTM Shared Directory (e.g. Z:\install-local-vm.ps1).
    Stops running CoreGuard processes/service cleanly, extracts <45 MB .zip packages (to bypass Windows WebDAV
    50 MB cap and 1,000-file drops) into C:\Program Files\CoreGuard, registers CoreGuardService + watchdog task,
    waits until CoreGuardService reaches Running, and launches the CoreGuard Fluent UI.
#>
$ErrorActionPreference = "Stop"
$SourceRoot = $PSScriptRoot
$InstallRoot = "C:\Program Files\CoreGuard"
$ServiceName = "CoreGuardService"
$WatchdogTask = "CoreGuardServiceWatchdog"

Write-Host "==> Installing CoreGuard from $SourceRoot to $InstallRoot..." -ForegroundColor Cyan

# Close running UI/Agent processes so binary updates never hit file-in-use locks.
foreach ($procName in @("CoreGuard.App", "CoreGuard.Agent")) {
    $running = Get-Process -Name $procName -ErrorAction SilentlyContinue
    if ($running) {
        Write-Host "Closing running $procName..."
        $running | Stop-Process -Force -ErrorAction SilentlyContinue
    }
}

$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc -and $existingSvc.Status -ne "Stopped") {
    Write-Host "Stopping existing $ServiceName..."
    sc.exe stop $ServiceName | Out-Null
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        $st = (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue).Status
        if ($st -eq "Stopped") { break }
        Start-Sleep -Milliseconds 500
    }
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

    foreach ($helper in @("verify-vm.ps1", "audit-live-vm.ps1")) {
        if (Test-Path "$SourceRoot\$helper") {
            Copy-Item -Force "$SourceRoot\$helper" "$InstallRoot\$helper"
        }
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

Write-Host "Waiting for $ServiceName to reach Running..." -ForegroundColor Gray
$startDeadline = (Get-Date).AddSeconds(30)
$isRunning = $false
while ((Get-Date) -lt $startDeadline) {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq "Running") {
        $isRunning = $true
        break
    }
    Start-Sleep -Milliseconds 500
}

schtasks.exe /Create /F /RU SYSTEM /SC MINUTE /MO 5 /TN $WatchdogTask /TR "sc start $ServiceName" | Out-Null

if ($isRunning) {
    Write-Host "==> CoreGuardService is Running. Launching CoreGuard.App..." -ForegroundColor Green
} else {
    Write-Host "==> Warning: CoreGuardService did not reach Running within 30s (still starting). Launching CoreGuard.App..." -ForegroundColor Yellow
}
Start-Process "$InstallRoot\App\CoreGuard.App.exe"

Write-Host ""
Write-Host "Installed to $InstallRoot. Next: run .\verify-vm.ps1 (or `"$InstallRoot\verify-vm.ps1`")." -ForegroundColor Cyan
