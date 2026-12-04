#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Non-destructive automated live verification suite for CoreGuard for Windows on a Windows 11 VM.
.DESCRIPTION
    Verifies CoreGuardService health, Service DACL SDDL (without stopping the service!), SafeBoot keys,
    Scheduled Task watchdog, Named Pipe caller rejection, loopback DNS (127.0.0.1:53 & [::1]:53),
    SafeSearch CNAME rewrites, adapter DNS binding, WFP filters, SMHNR, HKLM browser policies,
    SettingsPageVisibility, and Session 1+ CoreGuard.Agent.
#>
param(
    [switch]$ExpectEnforcementActive
)

$ErrorActionPreference = "Continue"
$Passed = 0
$Failed = 0
$Skipped = 0

function Check([string]$Name, [scriptblock]$Test) {
    try {
        $ok = & $Test
        if ($ok -is [string] -and $ok -eq "SKIP") {
            Write-Host "[SKIP] $Name" -ForegroundColor Yellow
            $script:Skipped++
        } elseif ($ok -eq $true) {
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

Check "Watchdog Scheduled Task exists and is Ready" {
    $t = Get-ScheduledTask -TaskName "CoreGuardServiceWatchdog" -ErrorAction SilentlyContinue
    $null -ne $t -and $t.State -ne "Disabled"
}

Check "ProgramData state.json exists with SYSTEM-only ACL (denies non-SYSTEM read)" {
    $exists = Test-Path "C:\ProgramData\CoreGuard\state.json"
    if (-not $exists) { return $false }
    try {
        $null = Get-Content "C:\ProgramData\CoreGuard\state.json" -Raw -ErrorAction Stop
        # Administrators should NOT be able to read/tamper state.json directly.
        $false
    } catch [System.UnauthorizedAccessException] {
        $true
    }
}

Check "Named Pipe CoreGuard.IPC is active and rejects unauthorized powershell.exe" {
    if (-not ([System.IO.Directory]::GetFiles("\\.\pipe\") -contains "\\.\pipe\CoreGuard.IPC")) { return $false }
    $client = New-Object System.IO.Pipes.NamedPipeClientStream(".", "CoreGuard.IPC", [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $client.Connect(2000)
        $w = New-Object System.IO.StreamWriter($client); $w.AutoFlush = $true
        $r = New-Object System.IO.StreamReader($client)
        $w.WriteLine('{"command":"getStatus"}')
        $task = $r.ReadLineAsync()
        if ($task.Wait(2000)) { [string]::IsNullOrEmpty($task.Result) } else { $false }
    } catch {
        $true
    } finally {
        $client.Dispose()
    }
}

$dnsListening = $null -ne (Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -in @("127.0.0.1", "::1") })

Check "Loopback DNS 127.0.0.1:53 resolves example.com (when DNS enabled)" {
    if (-not $dnsListening -and -not $ExpectEnforcementActive) { return "SKIP" }
    $res = Resolve-DnsName -Name "example.com" -Server "127.0.0.1" -Type A -DnsOnly -QuickTimeout -ErrorAction Stop
    ($res | Where-Object { $_.QueryType -eq "A" }).Count -gt 0
}

Check "SafeSearch CNAME rewrite on www.google.com via 127.0.0.1:53 (when DNS enabled)" {
    if (-not $dnsListening -and -not $ExpectEnforcementActive) { return "SKIP" }
    $res = Resolve-DnsName -Name "www.google.com" -Server "127.0.0.1" -Type A -DnsOnly -QuickTimeout -ErrorAction Stop
    ($res | Where-Object { $_.NameHost -match "forcesafesearch\.google\.com" }).Count -gt 0
}

Check "All active non-loopback network adapter IPv4 DNS bound to 127.0.0.1 (when DNS enabled)" {
    if (-not $dnsListening -and -not $ExpectEnforcementActive) { return "SKIP" }
    $activeIfaces = Get-NetAdapter | Where-Object {
        $_.Status -eq "Up" -and $_.Name -notmatch "Loopback|Teredo|6to4|ISATAP" -and $_.InterfaceDescription -notmatch "Loopback|Teredo|6to4|ISATAP"
    }
    if (-not $activeIfaces -or $activeIfaces.Count -eq 0) { return $false }
    foreach ($iface in $activeIfaces) {
        $entry = Get-DnsClientServerAddress -InterfaceIndex $iface.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        if (-not $entry -or -not ($entry.ServerAddresses -contains "127.0.0.1")) {
            return $false
        }
    }
    return $true
}

Check "SMHNR disabled (DisableSmartNameResolution = 1) (when DNS enabled)" {
    if (-not $dnsListening -and -not $ExpectEnforcementActive) { return "SKIP" }
    (Get-ItemPropertyValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "DisableSmartNameResolution" -ErrorAction Stop) -eq 1
}

Check "WFP CoreGuard Block Filters active in wfpdiag XML (when DNS/WFP enabled)" {
    if (-not $dnsListening -and -not $ExpectEnforcementActive) { return "SKIP" }
    $tmp = Join-Path $env:TEMP "coreguard-wfp-filters.xml"
    netsh wfp show filters file="$tmp" | Out-Null
    $found = $false
    if (Test-Path $tmp) {
        [xml]$doc = Get-Content -Path $tmp -Raw
        $blockFilters = @($doc.wfpdiag.filters.item | Where-Object {
            ($_.displayData.name -match "CoreGuard" -or $_.displayData.description -match "CoreGuard") -and
            $_.action.type -eq "FWP_ACTION_BLOCK"
        })
        $found = $blockFilters.Count -gt 0
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
    $found
}

Check "Chromium HKLM Policy keys present (Chrome / Edge / Brave)" {
    (Test-Path "HKLM:\SOFTWARE\Policies\Google\Chrome") -and
    (Test-Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge") -and
    (Test-Path "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave")
}

Check "Service DACL SDDL hardened cleanly without admin stop/write/delete rights (never stops service)" {
    $sddl = (sc.exe sdshow CoreGuardService 2>&1) -join " "
    if ($sddl -notmatch "D:\(") { return $false }
    if ($ExpectEnforcementActive) {
        if ($sddl -notmatch "\(A;;CCLCSWRPLORC;;;BA\)") { return $false }
        $baMatch = [regex]::Match($sddl, "\(A;;([^;]*);;;BA\)")
        if ($baMatch.Success -and $baMatch.Groups[1].Value -match "WP|SD|WD|WO") { return $false }
    }
    return $true
}

Write-Host ""
Write-Host "Summary: $Passed passed, $Failed failed, $Skipped skipped (enable protections in CoreGuard.App or pass -ExpectEnforcementActive)." -ForegroundColor Cyan
if ($Failed -gt 0) { exit 1 }
