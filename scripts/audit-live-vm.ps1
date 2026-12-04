#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Non-destructive live diagnostic & visual audit of a running CoreGuard installation in a Windows VM.
.DESCRIPTION
    Collects service state, processes, Windows Event Log errors, state.json (redacted), Named Pipe IPC security,
    loopback DNS (127.0.0.1 / ::1), adapter DNS bindings, WFP filters, browser/OS registry policies, hosts markers,
    and optionally captures a DPI-aware screenshot of the running CoreGuard.App window.
    Writes vm-audit-report.txt (and vm-app-screenshot.png) next to this script (e.g. Z:\) and to %TEMP%.
#>
$ErrorActionPreference = "Continue"
$sb = New-Object System.Text.StringBuilder

function Add-Line([string]$Text = "") {
    [void]$sb.AppendLine($Text)
}

function Add-Section([string]$Title) {
    Add-Line ""
    Add-Line ("=" * 78)
    Add-Line "SECTION: $Title"
    Add-Line ("=" * 78)
}

function Safe-Run([string]$Label, [scriptblock]$Block) {
    try {
        $out = & $Block 2>&1 | Out-String
        if ([string]::IsNullOrWhiteSpace($out)) {
            Add-Line "[$Label] (empty)"
        } else {
            Add-Line "[$Label]"
            Add-Line $out.TrimEnd()
        }
    } catch {
        Add-Line "[$Label] ERROR: $($_.Exception.Message)"
    }
}

Write-Host "=== CoreGuard Live VM Audit ===" -ForegroundColor Cyan
Write-Host "Collecting diagnostics (non-destructive)..." -ForegroundColor Gray

Add-Line "CoreGuard for Windows — Live VM Audit Report"
Add-Line "Timestamp (UTC):   $((Get-Date).ToUniversalTime().ToString('o'))"
Add-Line "Timestamp (Local): $((Get-Date).ToString('o'))"
Add-Line "Script Root:       $PSScriptRoot"

# 1. OS & Identity
Add-Section "1. OS, Architecture, User & Privilege Context"
Safe-Run "OS Info" {
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue
    [PSCustomObject]@{
        Caption          = $os.Caption
        Version          = $os.Version
        BuildNumber      = $os.BuildNumber
        UBR              = $cv.UBR
        DisplayVersion   = $cv.DisplayVersion
        EditionID        = $cv.EditionID
        ArchEnv          = $env:PROCESSOR_ARCHITECTURE
        OSArchitecture   = $os.OSArchitecture
        CurrentUser      = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        IsElevatedAdmin  = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } | Format-List
}

Safe-Run "Administrators Group (SID S-1-5-32-544)" {
    $sid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
    $groupName = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    Write-Output "Resolved Group Name: $groupName"
    Get-LocalGroupMember -Name $groupName | Select-Object Name, ObjectClass, PrincipalSource, SID | Format-Table -AutoSize
}

Safe-Run "UAC / Admin Approval Policy" {
    Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue |
        Select-Object EnableLUA, ConsentPromptBehaviorAdmin, TypeOfAdminApprovalMode | Format-List
}

# 2. Installed Binaries & ACLs
Add-Section "2. Installed Files & Directory ACLs"
Safe-Run "C:\Program Files\CoreGuard Binaries" {
    @("Service\CoreGuard.Service.exe", "Agent\CoreGuard.Agent.exe", "App\CoreGuard.App.exe") | ForEach-Object {
        $p = Join-Path "C:\Program Files\CoreGuard" $_
        if (Test-Path $p) {
            $item = Get-Item $p
            $dirCount = (Get-ChildItem (Split-Path $p) -File -Recurse -ErrorAction SilentlyContinue).Count
            [PSCustomObject]@{
                Path      = $p
                SizeMB    = [math]::Round($item.Length / 1MB, 2)
                Modified  = $item.LastWriteTime.ToString("s")
                DirFiles  = $dirCount
            }
        } else {
            [PSCustomObject]@{ Path = $p; SizeMB = -1; Modified = "MISSING"; DirFiles = 0 }
        }
    } | Format-Table -AutoSize
}

Safe-Run "ProgramData Directory Listing & ACLs" {
    if (Test-Path "C:\ProgramData\CoreGuard") {
        Get-ChildItem "C:\ProgramData\CoreGuard" -Force | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
        icacls "C:\ProgramData\CoreGuard"
    } else {
        Write-Output "C:\ProgramData\CoreGuard DOES NOT EXIST"
    }
}

# 3. Running CoreGuard Processes & Window State
Add-Section "3. Running CoreGuard Processes"
Safe-Run "CoreGuard Processes" {
    $procs = Get-Process -Name "CoreGuard*" -ErrorAction SilentlyContinue
    if (-not $procs) {
        Write-Output "NO CoreGuard* processes currently running!"
    } else {
        $wmiMap = @{}
        Get-CimInstance Win32_Process -Filter "Name LIKE 'CoreGuard%'" -ErrorAction SilentlyContinue | ForEach-Object {
            $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
            $ownerStr = "?"
            if ($owner) { $ownerStr = "$($owner.Domain)\$($owner.User)" }
            $wmiMap[[int]$_.ProcessId] = [PSCustomObject]@{
                User        = $ownerStr
                CommandLine = $_.CommandLine
                ExePath     = $_.ExecutablePath
            }
        }
        $procs | ForEach-Object {
            $meta = $wmiMap[$_.Id]
            $startStr = "?"
            try { $startStr = $_.StartTime.ToString("s") } catch { $startStr = "?" }
            $userVal = if ($meta) { $meta.User } else { "?" }
            $exeVal = if ($meta) { $meta.ExePath } else { "?" }
            [PSCustomObject]@{
                Name         = $_.ProcessName
                PID          = $_.Id
                SessionId    = $_.SessionId
                User         = $userVal
                Responding   = $_.Responding
                WindowTitle  = $_.MainWindowTitle
                WindowHandle = $_.MainWindowHandle
                WorkingSetMB = [math]::Round($_.WorkingSet64 / 1MB, 1)
                StartTime    = $startStr
                ExePath      = $exeVal
            }
        } | Format-List
    }
}

# 4. Windows Service, Watchdog & Persistence
Add-Section "4. CoreGuardService, Watchdog & SafeBoot"
Safe-Run "Service Status & Config" {
    Get-Service -Name "CoreGuardService" -ErrorAction SilentlyContinue | Format-List Name, Status, StartType, DisplayName
    sc.exe qc CoreGuardService
    sc.exe qfailure CoreGuardService
    Write-Output "--- DACL (sdshow) ---"
    sc.exe sdshow CoreGuardService
}

Safe-Run "Watchdog Scheduled Task" {
    $t = Get-ScheduledTask -TaskName "CoreGuardServiceWatchdog" -ErrorAction SilentlyContinue
    if ($t) {
        $info = Get-ScheduledTaskInfo -TaskName "CoreGuardServiceWatchdog" -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            State          = $t.State
            LastRunTime    = $info.LastRunTime
            LastTaskResult = ("0x{0:X}" -f $info.LastTaskResult)
            NextRunTime    = $info.NextRunTime
            Actions        = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join "; "
        } | Format-List
    } else {
        Write-Output "CoreGuardServiceWatchdog NOT FOUND"
    }
}

Safe-Run "SafeBoot Keys & AppIDSvc" {
    foreach ($k in @(
        "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\CoreGuardService",
        "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\CoreGuardService"
    )) {
        if (Test-Path $k) {
            Write-Output "$k = $((Get-ItemProperty $k).'(default)')"
        } else {
            Write-Output "$k = (not present)"
        }
    }
    Get-Service -Name "AppIDSvc" -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType -AutoSize
}

# 5. Windows Event Logs (Last 90 minutes)
Add-Section "5. Recent Windows Event Logs (CoreGuard / .NET / AppError / SCM)"
$since = (Get-Date).AddMinutes(-90)

Safe-Run "Application Log (CoreGuard, .NET Runtime, Application Error)" {
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $since } -ErrorAction SilentlyContinue |
        Where-Object {
            $_.ProviderName -match 'CoreGuard|\.NET Runtime|Application Error|Windows Error Reporting' -or
            $_.Message -match 'CoreGuard'
        } | Select-Object -First 40
    if (-not $events) {
        Write-Output "(No matching Application events in last 90 minutes)"
    } else {
        foreach ($e in $events) {
            $msg = ($e.Message -replace '\r?\n', ' | ')
            if ($msg.Length -gt 700) { $msg = $msg.Substring(0, 700) + "..." }
            Write-Output "[$($e.TimeCreated.ToString('HH:mm:ss'))] [$($e.LevelDisplayName)] [$($e.ProviderName) #$($e.Id)] $msg"
        }
    }
}

Safe-Run "System Log (CoreGuard / SCM / AppLocker)" {
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $since } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match 'CoreGuard|AppIDSvc' } | Select-Object -First 25
    if (-not $events) {
        Write-Output "(No matching System events in last 90 minutes)"
    } else {
        foreach ($e in $events) {
            $msg = ($e.Message -replace '\r?\n', ' | ')
            if ($msg.Length -gt 500) { $msg = $msg.Substring(0, 500) + "..." }
            Write-Output "[$($e.TimeCreated.ToString('HH:mm:ss'))] [$($e.LevelDisplayName)] [$($e.ProviderName) #$($e.Id)] $msg"
        }
    }
}

# 6. StateStore JSON (Sanitized)
Add-Section "6. StateStore (C:\ProgramData\CoreGuard\state.json — Redacted)"
Safe-Run "state.json" {
    $statePath = "C:\ProgramData\CoreGuard\state.json"
    if (Test-Path $statePath) {
        $raw = Get-Content -Path $statePath -Raw -ErrorAction Stop
        # Redact password/passcode digest or recovery secrets if present
        $redacted = [regex]::Replace($raw, '("(?i)(passcode|digest|hash|salt|secret|key)[^"]*"\s*:\s*)"[^"]*"', '$1"<REDACTED>"')
        if ($redacted.Length -gt 12000) {
            Write-Output ($redacted.Substring(0, 12000) + "`n... [TRUNCATED at 12000 chars, total $($redacted.Length)]")
        } else {
            Write-Output $redacted
        }
    } else {
        Write-Output "state.json NOT FOUND"
    }
}

# 7. Named Pipe & IPC Caller Authorization Check
Add-Section "7. Named Pipe CoreGuard.IPC"
Safe-Run "Pipe Presence & Unauthorized Caller Rejection Test" {
    $pipes = [System.IO.Directory]::GetFiles("\\.\pipe\") | Where-Object { $_ -match "CoreGuard" }
    Write-Output "Matching pipes: $(if ($pipes) { $pipes -join ', ' } else { 'NONE' })"

    if ($pipes -contains "\\.\pipe\CoreGuard.IPC") {
        $client = New-Object System.IO.Pipes.NamedPipeClientStream(".", "CoreGuard.IPC", [System.IO.Pipes.PipeDirection]::InOut)
        try {
            $client.Connect(2000)
            $writer = New-Object System.IO.StreamWriter($client)
            $writer.AutoFlush = $true
            $reader = New-Object System.IO.StreamReader($client)
            $writer.WriteLine('{"action":"GetStatus"}')
            $readTask = $reader.ReadLineAsync()
            if ($readTask.Wait(2000)) {
                $resp = $readTask.Result
                if ([string]::IsNullOrEmpty($resp)) {
                    Write-Output "PowerShell IPC test: Server closed connection cleanly (EXPECTED: powershell.exe rejected by TryAuthorizeClient)."
                } else {
                    Write-Output "WARNING — PowerShell IPC test received response: $resp"
                }
            } else {
                Write-Output "PowerShell IPC test: Read timed out after 2000ms (server may be blocked or hung)."
            }
        } catch {
            Write-Output "PowerShell IPC test exception (often expected on reject): $($_.Exception.GetType().Name): $($_.Exception.Message)"
        } finally {
            $client.Dispose()
        }
    }
}

# 8. DNS, Network Adapters, Live Resolution & WFP Filters
Add-Section "8. Local DNS, Network Adapters & WFP Filters"
Safe-Run "Port 53 Listeners (UDP & TCP)" {
    Write-Output "--- UDP 53 ---"
    Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | ForEach-Object {
        $pName = try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { "?" }
        [PSCustomObject]@{ LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; PID = $_.OwningProcess; Process = $pName }
    } | Format-Table -AutoSize
    Write-Output "--- TCP 53 ---"
    Get-NetTCPConnection -LocalPort 53 -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
        $pName = try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { "?" }
        [PSCustomObject]@{ LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; PID = $_.OwningProcess; Process = $pName }
    } | Format-Table -AutoSize
}

Safe-Run "Active Network Adapters & DNS Client Servers" {
    Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object Name, InterfaceIndex, InterfaceDescription, Status, LinkSpeed | Format-Table -AutoSize
    Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses.Count -gt 0 } |
        Select-Object InterfaceAlias, InterfaceIndex, AddressFamily, @{N='Servers';E={$_.ServerAddresses -join ', '}} | Format-Table -AutoSize
}

Safe-Run "Live DNS Queries" {
    $dnsLockActive = $null -ne (Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -in @("127.0.0.1", "::1") })
    foreach ($q in @(
        @{ Name = "www.google.com"; Server = "127.0.0.1"; Type = "A"; Expectation = "Resolve" },
        @{ Name = "www.google.com"; Server = "::1";       Type = "A"; Expectation = "Resolve" },
        @{ Name = "example.com";    Server = "1.1.1.1";   Type = "A"; Expectation = if ($dnsLockActive) { "BlockedTimeout" } else { "Resolve" } },
        @{ Name = "doh.cleanbrowsing.org"; Server = "127.0.0.1"; Type = "A"; Expectation = if ($dnsLockActive) { "NxDomain" } else { "Resolve" } }
    )) {
        try {
            $r = Resolve-DnsName -Name $q.Name -Server $q.Server -Type $q.Type -DnsOnly -QuickTimeout -ErrorAction Stop
            $ans = ($r | ForEach-Object { "$($_.QueryType):$($_.IPAddress)$($_.NameHost)" }) -join ", "
            if ($q.Expectation -eq "NxDomain") {
                Write-Output "WARN [$($q.Server)] $($q.Name) unexpectedly resolved -> $ans"
            } elseif ($q.Expectation -eq "BlockedTimeout") {
                Write-Output "INFO [$($q.Server)] $($q.Name) resolved directly (StrictAntiBypass WFP port 53 block may be off) -> $ans"
            } else {
                Write-Output "PASS [$($q.Server)] $($q.Name) -> $ans"
            }
        } catch {
            $msg = $_.Exception.Message
            if ($q.Expectation -eq "NxDomain" -and $msg -match "DNS name does not exist|Non-Existent Domain|NXDOMAIN") {
                Write-Output "PASS [$($q.Server)] $($q.Name) -> Blocked with NXDOMAIN as expected"
            } elseif ($q.Expectation -eq "BlockedTimeout" -and $msg -match "timeout|timed out|blocked|refused") {
                Write-Output "PASS [$($q.Server)] $($q.Name) -> Direct external port 53 blocked as expected ($msg)"
            } else {
                Write-Output "FAIL [$($q.Server)] $($q.Name) -> $msg"
            }
        }
    }
}

Safe-Run "WFP CoreGuard Filters (netsh wfp show filters)" {
    $tmpXml = Join-Path $env:TEMP "cg-audit-wfp.xml"
    netsh wfp show filters file="$tmpXml" | Out-Null
    if (Test-Path $tmpXml) {
        [xml]$doc = Get-Content -Path $tmpXml -Raw
        $cgFilters = @($doc.wfpdiag.filters.item | Where-Object { $_.displayData.name -match 'CoreGuard' -or $_.displayData.description -match 'CoreGuard' })
        Write-Output "Total CoreGuard WFP filters: $($cgFilters.Count)"
        $cgFilters | Select-Object -First 40 | ForEach-Object {
            [PSCustomObject]@{
                Name   = $_.displayData.name
                Layer  = $_.layerKey
                Action = $_.action.type
                Flags  = ($_.flags.item -join ",")
            }
        } | Format-Table -AutoSize -Wrap
        Remove-Item $tmpXml -Force -ErrorAction SilentlyContinue
    } else {
        Write-Output "Failed to export WFP filters XML."
    }
}

# 9. Registry Policies, Browsers & Hosts
Add-Section "9. Registry Policies, Browsers, Settings Guard & Hosts"
Safe-Run "SMHNR & Settings Guard & OS Tamper Policies" {
    $paths = @(
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System",
        "HKCU:\Software\Policies\Microsoft\Windows\System",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
    )
    foreach ($p in $paths) {
        if (Test-Path $p) {
            Write-Output "--- $p ---"
            Get-ItemProperty $p | Format-List
        } else {
            Write-Output "--- $p --- (not present)"
        }
    }
}

Safe-Run "Browser HKLM Policies (Chrome / Edge / Brave) & Firefox" {
    foreach ($p in @(
        "HKLM:\SOFTWARE\Policies\Google\Chrome",
        "HKLM:\SOFTWARE\Policies\Google\Chrome\URLBlocklist",
        "HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
        "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
        "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave"
    )) {
        if (Test-Path $p) {
            Write-Output "--- $p ---"
            Get-ItemProperty $p | Format-List
        } else {
            Write-Output "--- $p --- (not present)"
        }
    }
    foreach ($ff in @(
        "C:\Program Files\Mozilla Firefox\distribution\policies.json",
        "C:\Program Files (x86)\Mozilla Firefox\distribution\policies.json"
    )) {
        if (Test-Path $ff) {
            Write-Output "--- $ff ---"
            Get-Content $ff -Raw
        }
    }
}

Safe-Run "Hosts File CoreGuard Section" {
    $hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
    if (Test-Path $hostsPath) {
        $lines = Get-Content $hostsPath
        $cgLines = @($lines | Where-Object { $_ -match 'CoreGuard|0\.0\.0\.0' })
        Write-Output "Total lines: $($lines.Count), CoreGuard/0.0.0.0 lines: $($cgLines.Count)"
        $cgLines | Select-Object -First 20
    }
}

Safe-Run "AppLocker Policy (Local)" {
    try {
        $pol = Get-AppLockerPolicy -Local -ErrorAction Stop
        Write-Output "RuleCollections: $($pol.RuleCollections.Count)"
        foreach ($rc in $pol.RuleCollections) {
            Write-Output "  $($rc.RuleCollectionType): EnforcementMode=$($rc.EnforcementMode), Rules=$($rc.Count)"
        }
    } catch {
        Write-Output "Get-AppLockerPolicy unavailable or empty: $($_.Exception.Message)"
    }
}

# 10. Optional Visual Capture of CoreGuard.App Window
Add-Section "10. Visual Capture of CoreGuard.App"
$shotLocal = Join-Path $env:TEMP "vm-app-screenshot.png"
$shotShare = Join-Path $PSScriptRoot "vm-app-screenshot.png"
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing -ErrorAction Stop
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class CgWin32Capture2 {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
}
"@ -ErrorAction SilentlyContinue
    [CgWin32Capture2]::SetProcessDPIAware() | Out-Null

    $appProc = Get-Process -Name "CoreGuard.App" -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne [IntPtr]::Zero } | Select-Object -First 1
    $captured = $false
    $captureSource = "PrimaryScreen"
    if ($appProc -and -not [CgWin32Capture2]::IsIconic($appProc.MainWindowHandle)) {
        $rect = New-Object CgWin32Capture2+RECT
        if ([CgWin32Capture2]::GetWindowRect($appProc.MainWindowHandle, [ref]$rect)) {
            $w = $rect.Right - $rect.Left
            $h = $rect.Bottom - $rect.Top
            if ($w -gt 100 -and $h -gt 100) {
                $bmp = New-Object System.Drawing.Bitmap($w, $h)
                $gfx = [System.Drawing.Graphics]::FromImage($bmp)
                $hdc = $gfx.GetHdc()
                try {
                    # PW_RENDERFULLCONTENT = 2 captures WPF/DirectComposition windows even when occluded by PowerShell
                    $ok = [CgWin32Capture2]::PrintWindow($appProc.MainWindowHandle, $hdc, 2)
                } finally {
                    $gfx.ReleaseHdc($hdc)
                }
                if ($ok) {
                    $bmp.Save($shotLocal, [System.Drawing.Imaging.ImageFormat]::Png)
                    $captured = $true
                    $captureSource = "CoreGuard.App PrintWindow ($($w)x$($h))"
                }
                $gfx.Dispose()
                $bmp.Dispose()
            }
        }
    }
    if (-not $captured) {
        if (-not [Environment]::UserInteractive) {
            throw "Non-interactive SSH session without desktop window handle; skipping CopyFromScreen."
        }
        $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
        $captureSource = "PrimaryScreen ($($bounds.Width)x$($bounds.Height))"
        $bmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
        $gfx = [System.Drawing.Graphics]::FromImage($bmp)
        try {
            $gfx.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
            $bmp.Save($shotLocal, [System.Drawing.Imaging.ImageFormat]::Png)
            $captured = $true
        } finally {
            $gfx.Dispose()
            $bmp.Dispose()
        }
    }
    if ($captured) {
        Copy-Item -Path $shotLocal -Destination $shotShare -Force -ErrorAction SilentlyContinue
        Add-Line "Screenshot captured: $captureSource -> $shotShare"
    }
} catch [System.ComponentModel.Win32Exception] {
    Add-Line "Screenshot capture skipped (desktop handle unavailable in current session): $($_.Exception.Message)"
} catch {
    Add-Line "Screenshot capture skipped: $($_.Exception.Message)"
}

# Write report locally + to share folder atomically
$reportText = $sb.ToString()
$reportLocal = Join-Path $env:TEMP "vm-audit-report.txt"
$reportShare = Join-Path $PSScriptRoot "vm-audit-report.txt"

Set-Content -Path $reportLocal -Value $reportText -Encoding UTF8 -Force
try {
    Set-Content -Path $reportShare -Value $reportText -Encoding UTF8 -Force -ErrorAction Stop
    Write-Host ""
    Write-Host "[OK] Audit report saved to: $reportShare" -ForegroundColor Green
    if (Test-Path $shotShare) {
        Write-Host "[OK] App screenshot saved to: $shotShare" -ForegroundColor Green
    }
} catch {
    Write-Host "[WARN] Could not write to $reportShare ($($_.Exception.Message))." -ForegroundColor Yellow
    Write-Host "[OK] Saved locally to: $reportLocal" -ForegroundColor Green
}
Write-Host "Done! Tell your assistant on macOS that the audit finished." -ForegroundColor Cyan
