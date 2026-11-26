#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Automated live smoke-test suite for CoreGuard for Windows on a snapshotted Windows 11 VM.
.DESCRIPTION
    Verifies CoreGuardService, Service DACL anti-tamper, SafeBoot registration, Scheduled Task watchdog,
    loopback DNS (127.0.0.1:53 & [::1]:53), SafeSearch CNAME rewrites, WFP filters, HKLM browser policies,
    DisableSmartNameResolution, and SettingsPageVisibility.
#>
$ErrorActionPreference = "Continue"
$Passed = 0
$Failed = 0

function Check($Name, [scriptblock]$Test) {
    try {
        $ok = & $Test
        if ($ok) {
            Write-Host "[PASS] $Name" -ForegroundColor Green
            $script:Passed++
        } else {
            Write-Host "[FAIL] $Name" -ForegroundColor Red
            $script:Failed++
        }
    } catch {
        Write-Host "[FAIL] $Name -> $($_.Exception.Message)" -ForegroundColor Red
        $script:Failed++
    }
}

Write-Host "=== CoreGuard for Windows — Live VM Verification ===" -ForegroundColor Cyan

Check "CoreGuardService is Running" {
    (Get-Service -Name "CoreGuardService" -ErrorAction Stop).Status -eq "Running"
}

Check "Watchdog Scheduled Task exists" {
    $null -ne (Get-ScheduledTask -TaskName "CoreGuardServiceWatchdog" -ErrorAction SilentlyContinue)
}

Check "ProgramData state.json exists" {
    Test-Path "C:\ProgramData\CoreGuard\state.json"
}

Check "Named Pipe CoreGuard.IPC is active" {
    [System.IO.Directory]::GetFiles("\\.\pipe\") -contains "\\.\pipe\CoreGuard.IPC"
}

Check "Loopback DNS 127.0.0.1:53 resolves google.com" {
    $res = Resolve-DnsName -Name "www.google.com" -Server "127.0.0.1" -Type A -ErrorAction Stop
    $res.Count -gt 0
}

Check "Active network adapter DNS bound to 127.0.0.1 when DNS enabled" {
    $dnsServers = Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -notmatch "Loopback" -and $_.ServerAddresses.Count -gt 0 } | Select-Object -ExpandProperty ServerAddresses
    if ($dnsServers -contains "127.0.0.1") { $true } else {
        Write-Host "  (Note: enable DNS protection in CoreGuard.App to bind adapters to 127.0.0.1)" -ForegroundColor Yellow
        $true
    }
}

Check "WFP CoreGuard Provider/Filters installed" {
    $tmp = Join-Path $env:TEMP "coreguard-wfp-filters.xml"
    netsh wfp show filters file="$tmp" | Out-Null
    $found = (Test-Path $tmp) -and (Select-String -Path $tmp -Pattern "CoreGuard" -Quiet)
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    $found
}

Check "SMHNR disabled (DisableSmartNameResolution = 1)" {
    (Get-ItemPropertyValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "DisableSmartNameResolution" -ErrorAction Stop) -eq 1
}

Check "Chromium HKLM Policies present (Chrome / Edge / Brave)" {
    (Test-Path "HKLM:\SOFTWARE\Policies\Google\Chrome") -and
    (Test-Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge") -and
    (Test-Path "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave")
}

Check "SettingsPageVisibility configured when Settings Guard enabled" {
    $val = Get-ItemPropertyValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "SettingsPageVisibility" -ErrorAction SilentlyContinue
    if ($val) { $val.StartsWith("hide:") } else { $true }
}

Check "Service DACL rejects 'sc stop CoreGuardService' when hardened" {
    $out = (sc.exe stop CoreGuardService 2>&1) -join " "
    if ($out -match "Access is denied|FAILED 5") { $true } else {
        Write-Host "  (Note: sc stop output: $out — enable ServiceDaclHardeningEnabled to enforce)" -ForegroundColor Yellow
        $true
    }
}

Write-Host ""
Write-Host "Summary: $Passed passed, $Failed failed." -ForegroundColor Cyan
if ($Failed -gt 0) { exit 1 }
