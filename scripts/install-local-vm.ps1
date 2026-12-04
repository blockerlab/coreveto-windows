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
$BaseProgramFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$InstallRoot = Join-Path $BaseProgramFiles "CoreGuard"
$ServiceName = "CoreGuardService"
$WatchdogTask = "CoreGuardServiceWatchdog"

Write-Host "==> Installing CoreGuard from $SourceRoot to $InstallRoot..." -ForegroundColor Cyan

$StageDir = Join-Path $env:TEMP ("CoreGuardStage_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path "$StageDir\App", "$StageDir\Agent", "$StageDir\Service" | Out-Null

function Get-PeMachine([string]$ExePath) {
    $fs = [System.IO.File]::OpenRead($ExePath)
    try {
        $br = New-Object System.IO.BinaryReader($fs)
        if ($br.ReadUInt16() -ne 0x5A4D) { throw "Invalid PE header in $ExePath" }
        $fs.Seek(0x3C, [System.IO.SeekOrigin]::Begin) | Out-Null
        $peOffset = $br.ReadInt32()
        $fs.Seek($peOffset, [System.IO.SeekOrigin]::Begin) | Out-Null
        if ($br.ReadUInt32() -ne 0x00004550) { throw "Invalid PE signature in $ExePath" }
        return $br.ReadUInt16()
    } finally {
        $fs.Dispose()
    }
}

try {
    function Stage-Component([string]$Name, [string]$StageTarget) {
        $Zips = Get-ChildItem -Path $SourceRoot -Filter "$Name*.zip" -File | Sort-Object Name
        if ($Zips.Count -gt 0) {
            foreach ($z in $Zips) {
                $localZip = Join-Path $StageDir $z.Name
                Write-Host "  Staging $($z.Name) ($([math]::Round($z.Length / 1MB, 1)) MB)..."
                Copy-Item -Force -Path $z.FullName -Destination $localZip
                Expand-Archive -Path $localZip -DestinationPath $StageTarget -Force
            }
        } elseif (Test-Path "$SourceRoot\$Name") {
            Write-Host "  Staging $Name directory..."
            Copy-Item -Force -Recurse "$SourceRoot\$Name\*" "$StageTarget\"
        } else {
            throw "Missing component '$Name' packages or directory under $SourceRoot."
        }
        Remove-Item -Force -ErrorAction SilentlyContinue "$StageTarget\*.pdb"
    }

    Stage-Component "App" "$StageDir\App"
    Stage-Component "Agent" "$StageDir\Agent"
    Stage-Component "Service" "$StageDir\Service"

    $stagedServiceExe = "$StageDir\Service\CoreGuard.Service.exe"
    if (-not (Test-Path $stagedServiceExe)) {
        throw "Staged CoreGuard.Service.exe missing from $StageDir\Service."
    }

    $peMachine = Get-PeMachine $stagedServiceExe
    $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    $expectedMachine = switch ($osArch.ToString()) {
        "Arm64" { 0xAA64 }
        "X64"   { 0x8664 }
        "X86"   { 0x014C }
        default { 0 }
    }
    if ($expectedMachine -ne 0 -and $peMachine -ne $expectedMachine) {
        $foundArch = switch ($peMachine) {
            0xAA64 { "win-arm64" }
            0x8664 { "win-x64" }
            0x014C { "win-x86" }
            default { "0x{0:X4}" -f $peMachine }
        }
        throw "Architecture mismatch: OS is $osArch but staged CoreGuard.Service.exe is $foundArch. Aborting before modifying installation."
    }

    # Temporarily disable watchdog task & SCM failure auto-restart while replacing binaries.
    $hadWatchdog = $false
    if (Get-ScheduledTask -TaskName $WatchdogTask -ErrorAction SilentlyContinue) {
        $hadWatchdog = $true
        Disable-ScheduledTask -TaskName $WatchdogTask -ErrorAction SilentlyContinue | Out-Null
    }

    foreach ($procName in @("CoreGuard.App", "CoreGuard.Agent")) {
        $running = Get-Process -Name $procName -ErrorAction SilentlyContinue
        if ($running) {
            Write-Host "Closing running $procName..."
            $running | Stop-Process -Force -ErrorAction SilentlyContinue
        }
    }

    $existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($existingSvc) {
        $failOut = & "$env:SystemRoot\System32\sc.exe" failure $ServiceName reset= 0 actions= "" 2>&1
        if ($existingSvc.Status -ne "Stopped") {
            Write-Host "Stopping existing $ServiceName..."
            $stopOut = & "$env:SystemRoot\System32\sc.exe" stop $ServiceName 2>&1
            $stopText = ($stopOut | Out-String)
            if ($LASTEXITCODE -ne 0 -and $stopText -match "Access is denied") {
                if ($hadWatchdog) { Enable-ScheduledTask -TaskName $WatchdogTask -ErrorAction SilentlyContinue | Out-Null }
                throw "Cannot stop $ServiceName (Access is denied — Service DACL lock is active). Authorize upgrade/uninstall first or restore a clean VM snapshot."
            }
            $deadline = (Get-Date).AddSeconds(12)
            while ((Get-Date) -lt $deadline) {
                $svcNow = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
                $procNow = Get-Process -Name "CoreGuard.Service" -ErrorAction SilentlyContinue
                if (($null -eq $svcNow -or $svcNow.Status -eq "Stopped") -and $null -eq $procNow) { break }
                Start-Sleep -Milliseconds 400
            }
        }
    }

    $straySvc = Get-Process -Name "CoreGuard.Service" -ErrorAction SilentlyContinue
    if ($straySvc) {
        Write-Host "Waiting on lingering CoreGuard.Service process (PID $($straySvc.Id -join ', '))..." -ForegroundColor Yellow
        $straySvc | Stop-Process -Force -ErrorAction SilentlyContinue
        $killDeadline = (Get-Date).AddSeconds(6)
        while ((Get-Date) -lt $killDeadline) {
            if (-not (Get-Process -Name "CoreGuard.Service" -ErrorAction SilentlyContinue)) { break }
            Start-Sleep -Milliseconds 300
        }
        if (Get-Process -Name "CoreGuard.Service" -ErrorAction SilentlyContinue) {
            if ($hadWatchdog) { Enable-ScheduledTask -TaskName $WatchdogTask -ErrorAction SilentlyContinue | Out-Null }
            throw "CoreGuard.Service could not be terminated (locked by kernel/anti-tamper). Aborting without modifying installed files."
        }
    }

    foreach ($sub in @("App", "Agent", "Service")) {
        $dest = Join-Path $InstallRoot $sub
        if (Test-Path $dest) {
            Get-ChildItem -Path $dest -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
        } else {
            New-Item -ItemType Directory -Force -Path $dest | Out-Null
        }
        Copy-Item -Force -Recurse "$StageDir\$sub\*" "$dest\"
    }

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
    & "$env:SystemRoot\System32\sc.exe" create $ServiceName binPath= "`"$ServiceExe`"" start= auto DisplayName= "CoreGuard Protection Service" | Out-Null
} else {
    & "$env:SystemRoot\System32\sc.exe" config $ServiceName binPath= "`"$ServiceExe`"" start= auto | Out-Null
}

& "$env:SystemRoot\System32\sc.exe" description $ServiceName "CoreGuard kernel-level WFP firewall, DNS, browser policy, and cooldown enforcement service." | Out-Null
& "$env:SystemRoot\System32\sc.exe" failure $ServiceName reset= 86400 actions= restart/1000/restart/1000/restart/5000 | Out-Null
& "$env:SystemRoot\System32\sc.exe" start $ServiceName | Out-Null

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

$watchdogPs = "if ((Get-Service '$ServiceName' -ErrorAction SilentlyContinue).Status -ne 'Running') { & '$env:SystemRoot\System32\sc.exe' start '$ServiceName' | Out-Null }"
$watchdogAction = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -Command `"$watchdogPs`""
$watchdogTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
$watchdogPrincipal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$watchdogSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $WatchdogTask -Action $watchdogAction -Trigger $watchdogTrigger -Principal $watchdogPrincipal -Settings $watchdogSettings -Force | Out-Null

if ($isRunning) {
    Write-Host "==> CoreGuardService is Running. Launching CoreGuard.App..." -ForegroundColor Green
} else {
    Write-Host "==> Warning: CoreGuardService did not reach Running within 30s (still starting). Launching CoreGuard.App..." -ForegroundColor Yellow
}
Start-Process "$InstallRoot\App\CoreGuard.App.exe"

Write-Host ""
Write-Host "Installed to $InstallRoot. Next: run .\verify-vm.ps1 (or `"$InstallRoot\verify-vm.ps1`")." -ForegroundColor Cyan
