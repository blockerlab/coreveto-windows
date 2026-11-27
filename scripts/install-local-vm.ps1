#Requires -RunAsAdministrator
<#
.SYNOPSIS
    1-click CoreGuard installer/upgrader for a snapshotted Windows 11 VM (no Inno Setup or .NET SDK needed).
.DESCRIPTION
    Run from the mounted UTM Shared Directory (e.g. Z:\install-local-vm.ps1).
    Cleanly stops running CoreGuard processes/service (disabling auto-restart during upgrade so DLLs are never locked),
    extracts <45 MB .zip packages (to bypass Windows WebDAV 50 MB cap and 1,000-file drops) into C:\Program Files\CoreGuard,
    registers CoreGuardService with crash recovery + SYSTEM watchdog task, waits until Running, and launches CoreGuard.App.
#>
$ErrorActionPreference = "Stop"
$SourceRoot = $PSScriptRoot
$InstallRoot = "C:\Program Files\CoreGuard"
$ServiceName = "CoreGuardService"
$WatchdogTask = "CoreGuardServiceWatchdog"

Write-Host "==> Installing CoreGuard from $SourceRoot to $InstallRoot..." -ForegroundColor Cyan

# Temporarily disable watchdog task & SCM failure auto-restart while replacing binaries.
if (Get-ScheduledTask -TaskName $WatchdogTask -ErrorAction SilentlyContinue) {
    Disable-ScheduledTask -TaskName $WatchdogTask -ErrorAction SilentlyContinue | Out-Null
}

# Close running UI/Agent processes so binary updates never hit file-in-use locks.
foreach ($procName in @("CoreGuard.App", "CoreGuard.Agent")) {
    $running = Get-Process -Name $procName -ErrorAction SilentlyContinue
    if ($running) {
        Write-Host "Closing running $procName..."
        $running | Stop-Process -Force -ErrorAction SilentlyContinue
    }
}

$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc) {
    sc.exe failure $ServiceName reset= 0 actions= "" 2>&1 | Out-Null
    if ($existingSvc.Status -ne "Stopped") {
        Write-Host "Stopping existing $ServiceName..."
        try {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        } catch {
            Write-Host "  Stop-Service notice: $($_.Exception.Message)" -ForegroundColor Yellow
        }
        $deadline = (Get-Date).AddSeconds(10)
        while ((Get-Date) -lt $deadline) {
            $svcNow = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
            $procNow = Get-Process -Name "CoreGuard.Service" -ErrorAction SilentlyContinue
            if (($null -eq $svcNow -or $svcNow.Status -eq "Stopped") -and $null -eq $procNow) { break }
            Start-Sleep -Milliseconds 400
        }
    }
}

# Ensure CoreGuard.Service.exe process handle is completely released before extracting DLLs.
$straySvc = Get-Process -Name "CoreGuard.Service" -ErrorAction SilentlyContinue
if ($straySvc) {
    Write-Host "Force-terminating lingering CoreGuard.Service process (PID $($straySvc.Id -join ', '))..." -ForegroundColor Yellow
    $straySvc | Stop-Process -Force -ErrorAction SilentlyContinue
    $killDeadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $killDeadline) {
        if (-not (Get-Process -Name "CoreGuard.Service" -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 300
    }
    Start-Sleep -Milliseconds 500
}

New-Item -ItemType Directory -Force -Path "$InstallRoot\App", "$InstallRoot\Agent", "$InstallRoot\Service" | Out-Null

$StageDir = Join-Path $env:TEMP ("CoreGuardStage_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

try {
    function Install-Component([string]$Name, [string]$DestDir) {
        Remove-Item -Force -ErrorAction SilentlyContinue "$DestDir\*.pdb"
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
