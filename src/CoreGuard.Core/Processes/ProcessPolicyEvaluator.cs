using CoreGuard.Core.Models;

namespace CoreGuard.Core.Processes;

public sealed record ProcessInspectionInfo(
    int ProcessId,
    string ProcessName,
    string? ExecutablePath,
    string? FileDescription = null,
    string? ProductName = null,
    string? OriginalFileName = null,
    string? CompanyName = null,
    bool? AuthenticodeValid = null,
    string? AuthenticodeSigner = null,
    string? AuthenticodeThumbprint = null,
    string? PackageFamilyName = null,
    bool HasEmbeddedBrowserEngine = false,
    bool HasWebView2Engine = false,
    string? Sha256Hash = null,
    string? CommandLine = null)
{
    public IReadOnlyList<string> CandidateTokens()
    {
        var tokens = new List<string>(8);
        void AddIfPresent(string? s)
        {
            if (!string.IsNullOrWhiteSpace(s))
            {
                tokens.Add(s.Trim());
            }
        }

        AddIfPresent(ProcessName);
        if (!string.IsNullOrWhiteSpace(ExecutablePath))
        {
            var trimmedPath = ExecutablePath.Trim();
            var lastSep = trimmedPath.LastIndexOfAny(['\\', '/']);
            var fileName = lastSep >= 0 ? trimmedPath[(lastSep + 1)..] : trimmedPath;
            AddIfPresent(fileName);
            AddIfPresent(Path.GetFileNameWithoutExtension(fileName));
        }

        AddIfPresent(OriginalFileName);
        AddIfPresent(ProductName);
        AddIfPresent(FileDescription);
        AddIfPresent(PackageFamilyName);
        AddIfPresent(AuthenticodeSigner);
        return tokens;
    }
}

public sealed record ProcessEnforcementDecision(
    bool ShouldTerminate,
    string? Reason,
    BlockedEventKind EventKind = BlockedEventKind.ProcessTerminated,
    bool ShouldQueuePendingApproval = false);

/// <summary>
/// Pure policy evaluator deciding whether a running Windows process should be terminated.
/// Inspects both executable path/name and PE VersionInfo metadata (OriginalFileName, ProductName, FileDescription)
/// so renaming a blocked browser, shell, or VPN .exe cannot bypass enforcement — while validating authentic
/// system/CoreGuard paths before honoring protected-process exemptions (defeating spoofed explorer.exe bypasses).
/// </summary>
public static class ProcessPolicyEvaluator
{
    private static readonly HashSet<string> AdminAndShellTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "pwsh", "windowsterminal", "wt", "regedit", "regedt32", "reg",
        "sc", "taskkill", "bcdedit", "wbadmin", "takeown", "icacls",
        "taskmgr", "mmc", "procexp", "procexp64", "procmon", "procmon64",
        "processhacker", "systeminformer", "wireshark", "fiddler", "charles", "proxyman", "mitmproxy",
        "windowspowershell", "registryeditor", "taskmanager"
    };

    private static readonly HashSet<string> VpnAndProxyTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "nordvpn", "expressvpn", "protonvpn", "mullvadvpn", "mullvad", "surfshark",
        "piaclient", "privateinternetaccess", "cyberghost", "windscribe", "openvpn",
        "openconnect", "wireguard", "tailscale", "tailscaled", "cloudflarewarp", "warpcli",
        "psiphon", "psiphon3", "orbot", "tor", "lantern", "clash", "v2ray", "xray",
        "shadowsocks", "singbox", "hiddify", "nekoray", "ultrasurf", "hotspotshield",
        "yogadns", "yogadnsservice", "yogadnsconsole", "dnscryptproxy", "stubby",
        "unbound", "adguardhome", "nextdns", "simplednscrypt", "controld"
    };

    private static readonly HashSet<string> VirtualizationAndWslTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "wsl", "wslhost", "wslservice", "windowssandbox", "windowssandboxclient",
        "virtualbox", "virtualboxvm", "vboxheadless", "vmware", "vmwarevmx",
        "qemusystemx8664", "qemusystemaarch64", "qemusystemi386", "qemu",
        "vmconnect", "virtmgmt", "vmcreate",
        "dockerdesktop", "comdockerbackend", "podmandesktop", "rancherdesktop", "utm",
        "bluestacks", "hdplayer", "nox", "ldplayer", "dnplayer", "memu", "genymotion",
        "sandboxie", "sandman", "sbiecontrol"
    };

    private static readonly HashSet<string> UsbBootAndDiskToolTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "rufus", "balenaetcher", "etcher", "ventoy2disk", "ventoyplugson",
        "unetbootin", "mediacreationtool", "easybcd", "easyuefi",
        "diskpart", "bcdedit", "reagentc", "bootrec", "diskmgmt",
        "aomeipartition", "minitoolpartition", "win32diskimager", "poweriso", "ultraiso"
    };

    private static readonly HashSet<string> RecoveryEscapeToolTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "reagentc", "bcdedit", "msconfig", "rstrui", "bootrec", "easybcd", "easyuefi", "wbadmin"
    };

    private static readonly HashSet<string> StrictCliInterpreterTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "python", "pythonw", "py", "node", "deno", "bun", "perl", "ruby",
        "cscript", "wscript", "mshta", "bash", "sh", "mintty", "gitbash",
        "certutil", "bitsadmin"
    };

    private static readonly Dictionary<ManagedBrowserKind, string[]> ManagedBrowserTokens = new()
    {
        [ManagedBrowserKind.Chrome] = ["chrome", "googlechrome"],
        [ManagedBrowserKind.Edge] = ["msedge", "microsoftedge"],
        [ManagedBrowserKind.Brave] = ["brave", "bravebrowser"],
        [ManagedBrowserKind.Firefox] = ["firefox", "mozillafirefox"]
    };

    private static readonly char OsSystemDriveLetter = ResolveOsSystemDriveLetter();

    private static char ResolveOsSystemDriveLetter()
    {
        if (OperatingSystem.IsWindows())
        {
            var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (winDir.Length >= 2 && winDir[1] == ':' && char.IsAsciiLetter(winDir[0]))
            {
                return char.ToUpperInvariant(winDir[0]);
            }
        }

        return 'C';
    }

    private static readonly HashSet<string> MegaPublisherMarkers = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft", "google", "adobe", "valve", "meta platforms", "apple inc",
        "mozilla", "nvidia", "intel", "advanced micro devices", "oracle", "jetbrains"
    };

    private static readonly HashSet<string> CommandLineTamperEligibleTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "pwsh", "wt", "windowsterminal", "shutdown",
        "bcdedit", "reagentc", "w32tm", "tzutil", "reg", "sc", "net", "net1",
        "takeown", "icacls", "netsh", "control", "rundll32", "powershellise",
        "wmic", "fltmc", "pnputil",
        "cscript", "wscript", "mshta", "python", "python3", "py", "node", "ruby", "bash", "wsl",
        "schtasks", "wevtutil", "diskpart"
    };

    private static readonly string[] UnmanagedPathIndicators =
    [
        @"\tor browser\", @"\torbrowser\", @"\librewolf\", @"\waterfox\", @"\floorp\",
        @"\zen browser\", @"\thorium\", @"\ungoogled-chromium\", @"\mullvad browser\",
        @"\opera\", @"\opera gx\", @"\vivaldi\", @"\yandexbrowser\",
        @"\duckduckgo\", @"\arc\", @"\palemoon\", @"\seamonkey\", @"\maxthon\",
        @"\epic\", @"\chromium\", @"\falkon\", @"\qutebrowser\", @"\portableapps\"
    ];

    public static ProcessEnforcementDecision Evaluate(
        ProcessInspectionInfo proc,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens = null)
    {
        var rawCandidates = proc.CandidateTokens();
        if (rawCandidates.Count == 0)
        {
            return new ProcessEnforcementDecision(false, null);
        }

        // Authentic safety wall: ONLY exempt real OS system executables (inside C:\Windows\ outside Temp/Tasks)
        // or CoreGuard binaries — NEVER allow a user-space binary with spoofed name/PE metadata to evade blocking.
        if (IsAuthenticallyProtectedProcess(proc))
        {
            return new ProcessEnforcementDecision(false, null);
        }

        var canonicalTokens = rawCandidates
            .Select(PolicyConfiguration.CanonicalAppToken)
            .Where(t => !string.IsNullOrEmpty(t))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // 1. Shields: Admin tools / Shells when locked or hardened (respecting user-configured allowed developer tools & additions).
        var shieldsLocked = config.AppBlocker.IsLocked(localNow) || config.Shields.ServiceDaclHardeningEnabled;
        var isAllowedDevTool = config.Shields.OsTamperLocks.ExemptShellAndAdminTokens.Count > 0 &&
            MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.Shields.OsTamperLocks.ExemptShellAndAdminTokens, isAllowlist: true) is not null;

        if (config.Shields.BlockShellsAndAdminToolsWhenLocked && shieldsLocked && !isAllowedDevTool)
        {
            var effectiveShellTokens = new HashSet<string>(AdminAndShellTokens, StringComparer.OrdinalIgnoreCase);
            if (config.Shields.CliSelfProtectionLevel == CliSelfProtectionLevel.Strict)
            {
                effectiveShellTokens.UnionWith(StrictCliInterpreterTokens);
            }

            var shellHit = canonicalTokens.FirstOrDefault(effectiveShellTokens.Contains) ??
                           MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.Shields.OsTamperLocks.CustomBlockedProcessTokens, isAllowlist: false);
            if (shellHit is not null)
            {
                return new ProcessEnforcementDecision(
                    true,
                    $"Blocked admin/shell tool while locked ({shellHit}).",
                    BlockedEventKind.TamperAttempt);
            }
        }

        // 1a. Command-line CLI self-protection & recovery escape prevention (works even when everyday terminals are allowed).
        if (EvaluateCommandLineTamper(proc, canonicalTokens, config, shieldsLocked, isAllowedDevTool) is { } cliDecision)
        {
            return cliDecision;
        }

        // 1b. Shields: Virtualization, Windows Sandbox, WSL & emulators when locked.
        if (config.Shields.BlockVirtualizationAndWslWhenLocked && shieldsLocked)
        {
            var virtHit = canonicalTokens.FirstOrDefault(VirtualizationAndWslTokens.Contains);
            if (virtHit is not null)
            {
                return new ProcessEnforcementDecision(
                    true,
                    $"Blocked virtualization/WSL tool while locked ({virtHit}).",
                    BlockedEventKind.TamperAttempt);
            }
        }

        // 1c. Shields: USB Boot-Creator & Disk/Partition Tools when locked.
        if (config.Shields.BlockUsbBootAndDiskToolsWhenLocked && shieldsLocked)
        {
            var usbBootHit = canonicalTokens.FirstOrDefault(UsbBootAndDiskToolTokens.Contains);
            if (usbBootHit is not null)
            {
                return new ProcessEnforcementDecision(
                    true,
                    $"Blocked USB boot/disk tool while locked ({usbBootHit}).",
                    BlockedEventKind.TamperAttempt);
            }
        }

        // 1d. Shields: Recovery & Boot-Entry Escape Tools when locked (protects WinRE/SafeBoot safely without disabling OS recovery).
        if (config.Shields.ProtectRecoveryAndBootEntryWhenLocked && shieldsLocked)
        {
            var recHit = canonicalTokens.FirstOrDefault(RecoveryEscapeToolTokens.Contains);
            if (recHit is not null)
            {
                return new ProcessEnforcementDecision(
                    true,
                    $"Blocked recovery/boot-entry modification tool while locked ({recHit}).",
                    BlockedEventKind.TamperAttempt);
            }
        }

        // 2. Shields: VPN & Proxy circumvention clients.
        if (config.Shields.BlockVpnAndProxyAppsWhenLocked &&
            (shieldsLocked || config.Dns.Enabled))
        {
            var vpnHit = canonicalTokens.FirstOrDefault(VpnAndProxyTokens.Contains);
            if (vpnHit is not null)
            {
                return new ProcessEnforcementDecision(
                    true,
                    $"Blocked VPN/proxy circumvention client ({vpnHit}).",
                    BlockedEventKind.TamperAttempt);
            }
        }

        // 3. Browser Hardening: Single-Browser Mode & Unmanaged Browsers (check Tor/fork path BEFORE allowing Firefox/Chrome).
        if (config.BrowserHardening.BlockUnmanagedBrowsers)
        {
            var normalizedPath = (proc.ExecutablePath ?? string.Empty).Replace('/', '\\');
            var pathIndicatorHit = UnmanagedPathIndicators.FirstOrDefault(ind =>
                normalizedPath.Contains(ind, StringComparison.OrdinalIgnoreCase));
            if (pathIndicatorHit is not null)
            {
                return new ProcessEnforcementDecision(
                    true,
                    $"Blocked unmanaged browser fork detected via path ({pathIndicatorHit.Trim('\\')}).");
            }

            var unmanagedCanonical = config.BrowserHardening.BlockedBrowserNames
                .Select(PolicyConfiguration.CanonicalAppToken)
                .Where(t => !string.IsNullOrEmpty(t))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            if (remoteUnmanagedBrowserTokens is not null)
            {
                foreach (var rt in remoteUnmanagedBrowserTokens)
                {
                    var c = PolicyConfiguration.CanonicalAppToken(rt);
                    if (!string.IsNullOrEmpty(c))
                    {
                        unmanagedCanonical.Add(c);
                    }
                }
            }

            var explicitUnmanagedHit = canonicalTokens.FirstOrDefault(unmanagedCanonical.Contains);
            var isAllowedManaged = IsAuthenticManagedBrowserProcess(proc, config.BrowserHardening.AllowedManagedBrowsers, canonicalTokens);

            // If a process matches an unmanaged browser token (e.g. Tor Browser / Waterfox / Opera), block it even if it also carries firefox/chrome metadata!
            if (explicitUnmanagedHit is not null && (!isAllowedManaged || !ManagedBrowserTokens.Values.SelectMany(v => v).Contains(explicitUnmanagedHit, StringComparer.OrdinalIgnoreCase)))
            {
                return new ProcessEnforcementDecision(
                    true,
                    $"Blocked unmanaged browser ({explicitUnmanagedHit}).");
            }

            if (config.BrowserHardening.AutoDetectHeuristicBrowsers &&
                proc.HasEmbeddedBrowserEngine &&
                !isAllowedManaged &&
                !IsWindowsSystemExecutablePath(proc.ExecutablePath) &&
                !(config.WebFilter.AutoTrustSafeWindowsApps && IsSafeMicrosoftInboxWebViewApp(proc, canonicalTokens)) &&
                MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.AppBlocker.ApprovedAppIdentifiers, isAllowlist: true) is null)
            {
                return new ProcessEnforcementDecision(
                    true,
                    $"Blocked disguised/embedded Chromium or Gecko browser ({proc.ProcessName}).");
            }
        }

        if (config.BrowserHardening.BlockEmbeddedWebViewApps &&
            (proc.HasWebView2Engine || proc.HasEmbeddedBrowserEngine) &&
            !IsWindowsSystemExecutablePath(proc.ExecutablePath))
        {
            var isAllowedManaged = IsAuthenticManagedBrowserProcess(proc, config.BrowserHardening.AllowedManagedBrowsers, canonicalTokens);
            var isApproved = MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.AppBlocker.ApprovedAppIdentifiers, isAllowlist: true) is not null;
            var isSafeMicrosoftInboxWebView =
                config.WebFilter.AutoTrustSafeWindowsApps &&
                IsSafeMicrosoftInboxWebViewApp(proc, canonicalTokens);

            if (!isAllowedManaged && !isApproved && !isSafeMicrosoftInboxWebView)
            {
                return new ProcessEnforcementDecision(
                    true,
                    $"Blocked embedded WebView app ({proc.ProcessName}).");
            }
        }

        if (config.BrowserHardening.ManagedBrowsersEnabled &&
            !IsAuthenticEdgeWebView2(proc, canonicalTokens))
        {
            foreach (var (kind, tokens) in ManagedBrowserTokens)
            {
                if (!config.BrowserHardening.AllowedManagedBrowsers.Contains(kind) &&
                    tokens.Any(canonicalTokens.Contains))
                {
                    return new ProcessEnforcementDecision(
                        true,
                        $"Blocked disallowed managed browser ({kind} not in AllowedManagedBrowsers).");
                }
            }
        }

        // 4. Daily Allowance Exemption (applies ONLY to distraction App Blocker & Smart Quarantine rules — NEVER skips Step 8 signature checks!).
        var allowanceActive = config.AppBlocker.IsAllowanceTemporarilyActive(rawCandidates, localNow) &&
                              proc.AuthenticodeValid != false;

        if (!allowanceActive)
        {
            // 5. App Blocker: 24/7 Always-Blocked executables.
            if (MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.AppBlocker.AlwaysBlockedAppIdentifiers) is { } alwaysHit)
            {
                return new ProcessEnforcementDecision(true, $"Blocked by 24/7 App Blocker ({alwaysHit}).");
            }

            // 6. Mixed Services (AppAndWeb / AppOnly) — enforced 24/7.
            foreach (var mixed in config.WebFilter.MixedServiceBlocks)
            {
                if (!mixed.BlocksApp)
                {
                    continue;
                }

                var serviceTokens = MixedServiceCatalog.GetAppTokens(mixed.Service);
                if (MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, serviceTokens) is not null)
                {
                    return new ProcessEnforcementDecision(true, $"Blocked Mixed Service app ({mixed.Service}).");
                }
            }

            // 7. Focus Mode / Scheduled App Blocker & Category Pack default apps.
            var focusActive = config.AppBlocker.FocusModeEnabled ||
                              config.AppBlocker.IsLocked(localNow) ||
                              (config.AppBlocker.DailySchedule.IsActive(localNow) &&
                               config.AppBlocker.DailySchedule.EnforcesFocusAppsAndWeb);

            if (focusActive)
            {
                if (MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.AppBlocker.BlockedAppIdentifiers) is { } focusHit)
                {
                    return new ProcessEnforcementDecision(true, $"Blocked by Focus/Scheduled App Blocker ({focusHit}).");
                }

                foreach (var pack in config.WebFilter.EnabledCategoryPacks)
                {
                    var packApps = BlocklistCategoryPackCatalog.GetDefaultAppNames(pack);
                    if (packApps.Count > 0 && MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, packApps) is not null)
                    {
                        return new ProcessEnforcementDecision(true, $"Blocked by Category Pack app rule ({pack}).");
                    }
                }
            }
        }

        // 8. Anti-tamper signature check: blocks unsigned or tampered user-space executables when enabled (always runs even during Daily Allowance).
        if (config.AppBlocker.BlockUnsignedOrTamperedApps &&
            proc.AuthenticodeValid == false &&
            !IsWindowsSystemExecutablePath(proc.ExecutablePath) &&
            !(config.WebFilter.AutoTrustSafeWindowsApps && IsSafeMicrosoftInboxWebViewApp(proc, canonicalTokens)) &&
            !IsTrustedVmOrClipboardAgentPath(proc.ExecutablePath, canonicalTokens) &&
            MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.AppBlocker.ApprovedAppIdentifiers, isAllowlist: true) is null)
        {
            return new ProcessEnforcementDecision(
                true,
                $"Blocked unsigned or tampered executable ({proc.ProcessName}).",
                BlockedEventKind.TamperAttempt);
        }

        // 9. Smart Quarantine (New App Guard): blocks non-OS user-space apps outside approved baseline.
        if (!allowanceActive &&
            config.AppBlocker.NewAppGuard != NewAppGuardMode.Off &&
            !IsWindowsSystemExecutablePath(proc.ExecutablePath) &&
            !(config.WebFilter.AutoTrustSafeWindowsApps && IsSafeMicrosoftInboxWebViewApp(proc, canonicalTokens)) &&
            !IsTrustedVmOrClipboardAgentPath(proc.ExecutablePath, canonicalTokens))
        {
            var isApproved = MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.AppBlocker.ApprovedAppIdentifiers, isAllowlist: true) is not null;
            var isAllowedManagedBrowser = IsAuthenticManagedBrowserProcess(proc, config.BrowserHardening.AllowedManagedBrowsers, canonicalTokens);

            if (!isApproved && !isAllowedManagedBrowser)
            {
                return new ProcessEnforcementDecision(
                    true,
                    $"Blocked by Smart Quarantine ({config.AppBlocker.NewAppGuard}): unapproved app {proc.ProcessName}.",
                    BlockedEventKind.ProcessTerminated,
                    ShouldQueuePendingApproval: config.AppBlocker.NewAppGuard == NewAppGuardMode.DelayBeforeLaunch);
            }
        }

        return new ProcessEnforcementDecision(false, null);
    }

    private static bool IsAuthenticManagedBrowserProcess(
        ProcessInspectionInfo proc,
        IReadOnlySet<ManagedBrowserKind> allowedBrowsers,
        IReadOnlySet<string> canonicalTokens)
    {
        var matchesToken = allowedBrowsers
            .SelectMany(k => ManagedBrowserTokens.TryGetValue(k, out var t) ? t : [])
            .Any(canonicalTokens.Contains);
        if (!matchesToken)
        {
            return false;
        }

        if (proc.AuthenticodeValid == false)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(proc.ExecutablePath))
        {
            // Unit-test or in-memory stubs without ExecutablePath match token unless tampered.
            return proc.AuthenticodeValid != false;
        }

        var norm = proc.ExecutablePath.Trim().Replace('/', '\\');
        if (norm.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
            norm.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
            norm.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase) ||
            norm.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var inProgramFiles =
            IsDrivePrefix(norm, @":\Program Files\") ||
            IsDrivePrefix(norm, @":\Program Files (x86)\") ||
            IsDrivePrefix(norm, @":\Program Files\WindowsApps\");
        if (inProgramFiles)
        {
            return true;
        }

        // Per-user Chrome/Brave/EdgeWebView installs are allowed only if Authenticode verified.
        return proc.AuthenticodeValid == true;
    }

    private static bool IsDrivePrefix(string normalizedPath, string suffix)
    {
        var p = normalizedPath.StartsWith(@"\\?\", StringComparison.Ordinal)
            ? normalizedPath[4..]
            : normalizedPath;
        return p.Length > suffix.Length + 1 &&
               char.ToUpperInvariant(p[0]) == OsSystemDriveLetter &&
               p[1] == ':' &&
               p[2..].StartsWith(suffix[1..], StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsSharedOrBroadDirectory(string? directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return true;
        }

        var norm = directoryPath.Trim().Replace('/', '\\');
        if (norm.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            norm = norm[4..];
        }

        norm = norm.TrimEnd('\\');
        if (norm.Length <= 2 || (norm.Length == 2 && norm[1] == ':'))
        {
            return true;
        }

        var rel = norm.Length >= 2 && norm[1] == ':' ? norm[2..] : norm;
        if (string.IsNullOrEmpty(rel))
        {
            return true;
        }

        if (rel.Equals(@"\Windows", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Windows\System32", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Windows\SysWOW64", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Windows\Temp", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Temp", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Program Files", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Program Files (x86)", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Program Files\Common Files", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Program Files (x86)\Common Files", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\ProgramData", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Users", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Users\Public", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Users\Public\Desktop", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Users\Public\Downloads", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (rel.StartsWith(@"\Users\", StringComparison.OrdinalIgnoreCase))
        {
            var userRel = rel[@"\Users\".Length..];
            var parts = userRel.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length <= 1)
            {
                return true; // C:\Users\<user>
            }

            if (parts.Length == 2 &&
                parts[1] is var sub &&
                (sub.Equals("Downloads", StringComparison.OrdinalIgnoreCase) ||
                 sub.Equals("Desktop", StringComparison.OrdinalIgnoreCase) ||
                 sub.Equals("Documents", StringComparison.OrdinalIgnoreCase) ||
                 sub.Equals("AppData", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            if (parts.Length == 3 &&
                parts[1].Equals("AppData", StringComparison.OrdinalIgnoreCase) &&
                (parts[2].Equals("Local", StringComparison.OrdinalIgnoreCase) ||
                 parts[2].Equals("Roaming", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            if (parts.Length == 4 &&
                parts[1].Equals("AppData", StringComparison.OrdinalIgnoreCase) &&
                parts[2].Equals("Local", StringComparison.OrdinalIgnoreCase) &&
                parts[3].Equals("Temp", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsAuthenticallyProtectedProcess(ProcessInspectionInfo proc)
    {
        var procToken = PolicyConfiguration.CanonicalAppToken(proc.ProcessName);
        if (!PolicyConfiguration.IsProtectedFromBlocking(procToken))
        {
            return false;
        }

        // Never trust bare ProcessName when ExecutablePath is missing unless ProcessId <= 4 (System/Idle)
        // or no path check applies in unit tests without paths; on Windows user-mode binaries with missing paths
        // (e.g. >1024 char path spoofed as explorer.exe) must NOT receive blanket immunity.
        if (string.IsNullOrWhiteSpace(proc.ExecutablePath))
        {
            return proc.ProcessId is > 0 and <= 4;
        }

        // CoreGuard's own binaries are ONLY protected inside Program Files\CoreGuard or the running application's install folder.
        // Never match arbitrary user directories containing "\CoreGuard\" (prevents trivial folder-name spoofing).
        if (procToken.StartsWith("coreguard", StringComparison.OrdinalIgnoreCase))
        {
            var norm = proc.ExecutablePath.Trim().Replace('/', '\\');
            var appDir = AppContext.BaseDirectory?.Trim().Replace('/', '\\').TrimEnd('\\');
            return IsDrivePrefix(norm, @":\Program Files\CoreGuard\") ||
                   IsDrivePrefix(norm, @":\Program Files (x86)\CoreGuard\") ||
                   (!string.IsNullOrEmpty(appDir) && norm.StartsWith(appDir + @"\", StringComparison.OrdinalIgnoreCase));
        }

        // Windows OS critical binaries (explorer, svchost, lsass, etc.) are ONLY protected inside %SystemRoot% (excluding Temp/Tasks).
        return IsWindowsSystemExecutablePath(proc.ExecutablePath);
    }

    public static bool NeedsSha256Hashing(PolicyConfiguration config) =>
        config.AppBlocker.AlwaysBlockedAppIdentifiers.Any(IsSha256Rule) ||
        config.AppBlocker.BlockedAppIdentifiers.Any(IsSha256Rule) ||
        config.AppBlocker.ApprovedAppIdentifiers.Any(IsSha256Rule) ||
        config.Shields.OsTamperLocks.ExemptShellAndAdminTokens.Any(IsSha256Rule) ||
        config.Shields.OsTamperLocks.CustomBlockedProcessTokens.Any(IsSha256Rule);

    private static bool IsSha256Rule(string entry)
    {
        var t = entry.Trim();
        return t.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase) ||
               (t.StartsWith("auto:", StringComparison.OrdinalIgnoreCase) &&
                t.Contains("sha256=", StringComparison.OrdinalIgnoreCase));
    }

    private static string? MatchesConfiguredApps(
        IReadOnlyList<string> rawCandidates,
        HashSet<string> canonicalTokens,
        IEnumerable<string> configured) =>
        MatchesConfiguredApps(proc: null, rawCandidates, canonicalTokens, configured);

    private static string? MatchesConfiguredApps(
        ProcessInspectionInfo? proc,
        IReadOnlyList<string> rawCandidates,
        HashSet<string> canonicalTokens,
        IEnumerable<string> configured,
        bool isAllowlist = false)
    {
        foreach (var entry in configured)
        {
            var trimmed = entry.Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
                continue;
            }

            if (trimmed.StartsWith("auto:", StringComparison.OrdinalIgnoreCase))
            {
                if (MatchesAutoIdentityToken(proc, rawCandidates, canonicalTokens, trimmed["auto:".Length..], isAllowlist))
                {
                    return trimmed;
                }

                continue;
            }

            if (trimmed.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
            {
                var targetHash = trimmed["sha256:".Length..].Trim();
                if (!string.IsNullOrEmpty(targetHash) &&
                    !string.IsNullOrWhiteSpace(proc?.Sha256Hash) &&
                    string.Equals(proc.Sha256Hash.Trim(), targetHash, StringComparison.OrdinalIgnoreCase))
                {
                    return trimmed;
                }

                continue;
            }

            if (trimmed.StartsWith("thumbprint:", StringComparison.OrdinalIgnoreCase))
            {
                var targetThumb = trimmed["thumbprint:".Length..].Trim();
                if (!string.IsNullOrEmpty(targetThumb) &&
                    !string.IsNullOrWhiteSpace(proc?.AuthenticodeThumbprint) &&
                    string.Equals(proc.AuthenticodeThumbprint.Trim(), targetThumb, StringComparison.OrdinalIgnoreCase))
                {
                    return trimmed;
                }

                continue;
            }

            if (trimmed.StartsWith("signer:", StringComparison.OrdinalIgnoreCase))
            {
                var targetSigner = trimmed["signer:".Length..].Trim();
                if (!string.IsNullOrEmpty(targetSigner) &&
                    proc?.AuthenticodeValid != false &&
                    !string.IsNullOrWhiteSpace(proc?.AuthenticodeSigner) &&
                    proc.AuthenticodeSigner.Contains(targetSigner, StringComparison.OrdinalIgnoreCase))
                {
                    return trimmed;
                }

                continue;
            }

            if (trimmed.StartsWith("path:", StringComparison.OrdinalIgnoreCase))
            {
                var pattern = trimmed["path:".Length..].Trim().Replace('/', '\\');
                var exePath = proc?.ExecutablePath?.Trim().Replace('/', '\\');
                if (!string.IsNullOrEmpty(pattern) &&
                    !string.IsNullOrEmpty(exePath) &&
                    MatchesWildcardPath(exePath, pattern))
                {
                    return trimmed;
                }

                continue;
            }

            if (rawCandidates.Any(c => string.Equals(c, trimmed, StringComparison.OrdinalIgnoreCase)))
            {
                return trimmed;
            }

            var canonical = PolicyConfiguration.CanonicalAppToken(trimmed);
            if (!string.IsNullOrEmpty(canonical) && canonicalTokens.Contains(canonical))
            {
                return trimmed;
            }
        }

        return null;
    }

    private static bool MatchesAutoIdentityToken(
        ProcessInspectionInfo? proc,
        IReadOnlyList<string> rawCandidates,
        HashSet<string> canonicalTokens,
        string autoBody,
        bool isAllowlist)
    {
        string? signer = null;
        string? sha256 = null;
        string? pathPattern = null;
        string? nameToken = null;
        string? productToken = null;

        foreach (var part in autoBody.Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = part.IndexOf('=');
            if (eq <= 0 || eq >= part.Length - 1)
            {
                continue;
            }

            var key = part[..eq].Trim().ToLowerInvariant();
            var val = part[(eq + 1)..].Trim();
            if (string.IsNullOrEmpty(val))
            {
                continue;
            }

            switch (key)
            {
                case "signer": signer = val; break;
                case "sha256": sha256 = val; break;
                case "path": pathPattern = val.Replace('/', '\\'); break;
                case "name": nameToken = val; break;
                case "product": productToken = val; break;
            }
        }

        var hashMatch = !string.IsNullOrEmpty(sha256) &&
                        !string.IsNullOrWhiteSpace(proc?.Sha256Hash) &&
                        string.Equals(proc.Sha256Hash.Trim(), sha256, StringComparison.OrdinalIgnoreCase);
        var signerMatch = !string.IsNullOrEmpty(signer) &&
                          proc?.AuthenticodeValid != false &&
                          !string.IsNullOrWhiteSpace(proc?.AuthenticodeSigner) &&
                          proc.AuthenticodeSigner.Contains(signer, StringComparison.OrdinalIgnoreCase);
        var exePath = proc?.ExecutablePath?.Trim().Replace('/', '\\');
        var pathMatch = !string.IsNullOrEmpty(pathPattern) &&
                        !string.IsNullOrEmpty(exePath) &&
                        MatchesWildcardPath(exePath, pathPattern);
        var productMatch = !string.IsNullOrEmpty(productToken) &&
                           !string.IsNullOrWhiteSpace(proc?.ProductName) &&
                           string.Equals(proc.ProductName.Trim(), productToken, StringComparison.OrdinalIgnoreCase);
        var nameMatch = !string.IsNullOrEmpty(nameToken) &&
                        (rawCandidates.Any(c => string.Equals(c, nameToken, StringComparison.OrdinalIgnoreCase)) ||
                         (PolicyConfiguration.CanonicalAppToken(nameToken) is { Length: > 0 } cTok && canonicalTokens.Contains(cTok)));
        var isMegaPublisher = !string.IsNullOrEmpty(signer) &&
                              MegaPublisherMarkers.Any(m => signer.Contains(m, StringComparison.OrdinalIgnoreCase));

        if (isAllowlist)
        {
            if (!string.IsNullOrEmpty(signer) || !string.IsNullOrEmpty(sha256))
            {
                if (hashMatch)
                {
                    return true;
                }

                if (signerMatch)
                {
                    return isMegaPublisher ? (productMatch || pathMatch || nameMatch) : true;
                }

                return false;
            }

            if (string.IsNullOrEmpty(pathPattern) && !string.IsNullOrEmpty(nameToken))
            {
                return nameMatch;
            }
        }
        else
        {
            if (hashMatch)
            {
                return true;
            }

            if (signerMatch)
            {
                if (!isMegaPublisher || productMatch || pathMatch || nameMatch)
                {
                    return true;
                }

                return false;
            }
        }

        if (pathMatch)
        {
            return true;
        }

        if (!isAllowlist && nameMatch)
        {
            return true;
        }

        return false;
    }

    private static bool MatchesWildcardPath(string value, string pattern)
    {
        if (!pattern.Contains('*') && !pattern.Contains('?'))
        {
            if (pattern.StartsWith('\\') && !pattern.StartsWith(@"\\", StringComparison.Ordinal))
            {
                return value.EndsWith(pattern, StringComparison.OrdinalIgnoreCase);
            }

            return string.Equals(value, pattern, StringComparison.OrdinalIgnoreCase);
        }

        var regexPattern = "^" + System.Text.RegularExpressions.Regex.Escape(pattern)
            .Replace("\\*", ".*")
            .Replace("\\?", ".") + "$";
        return System.Text.RegularExpressions.Regex.IsMatch(
            value,
            regexPattern,
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    }

    private static ProcessEnforcementDecision? EvaluateCommandLineTamper(
        ProcessInspectionInfo proc,
        HashSet<string> canonicalTokens,
        PolicyConfiguration config,
        bool shieldsLocked,
        bool isAllowedDevTool)
    {
        var cmd = proc.CommandLine?.Trim() ?? string.Empty;

        // Protect Windows Recovery / WinRE advanced boot menu (shutdown /r /o) when Safe Recovery is active.
        if (config.Shields.ProtectRecoveryAndBootEntryWhenLocked &&
            shieldsLocked &&
            canonicalTokens.Contains("shutdown") &&
            (System.Text.RegularExpressions.Regex.IsMatch(cmd, @"(?:^|\s)[/-]o(?:\s|$)", System.Text.RegularExpressions.RegexOptions.IgnoreCase)))
        {
            return new ProcessEnforcementDecision(
                true,
                "Blocked WinRE Advanced Startup reboot (shutdown /o) while Safe Recovery is locked.",
                BlockedEventKind.TamperAttempt);
        }

        var cliLevel = config.Shields.CliSelfProtectionLevel;
        if (!config.HasActiveRestrictions)
        {
            return null;
        }

        var isStrictLolBin = canonicalTokens.Any(t => t is "powershellise" or "wmic" or "fltmc" or "pnputil");
        if (cliLevel == CliSelfProtectionLevel.Strict && shieldsLocked && isStrictLolBin && !isAllowedDevTool)
        {
            return new ProcessEnforcementDecision(
                true,
                $"Blocked strict administrative tool ({proc.ProcessName}).",
                BlockedEventKind.TamperAttempt);
        }

        if (string.IsNullOrEmpty(cmd))
        {
            return null;
        }

        if (!canonicalTokens.Any(CommandLineTamperEligibleTools.Contains))
        {
            return null;
        }

        var lowerCmd = cmd.ToLowerInvariant();
        if (lowerCmd.Contains("coreguard", StringComparison.Ordinal) &&
            (lowerCmd.Contains("stop", StringComparison.Ordinal) ||
             lowerCmd.Contains("delete", StringComparison.Ordinal) ||
             lowerCmd.Contains("config", StringComparison.Ordinal) ||
             lowerCmd.Contains("sdset", StringComparison.Ordinal) ||
             lowerCmd.Contains("disable", StringComparison.Ordinal) ||
             lowerCmd.Contains("failure", StringComparison.Ordinal) ||
             lowerCmd.Contains("remove-service", StringComparison.Ordinal) ||
             lowerCmd.Contains("set-service", StringComparison.Ordinal) ||
             lowerCmd.Contains("takeown", StringComparison.Ordinal) ||
             lowerCmd.Contains("icacls", StringComparison.Ordinal)))
        {
            return new ProcessEnforcementDecision(
                true,
                $"Blocked CLI tamper attempt targeting CoreGuard ({proc.ProcessName}).",
                BlockedEventKind.TamperAttempt);
        }

        var isW32TmTamper =
            lowerCmd.Contains("w32tm", StringComparison.Ordinal) &&
            (lowerCmd.Contains("/unregister", StringComparison.Ordinal) ||
             lowerCmd.Contains("-unregister", StringComparison.Ordinal) ||
             lowerCmd.Contains("/config", StringComparison.Ordinal) ||
             lowerCmd.Contains("-config", StringComparison.Ordinal) ||
             lowerCmd.Contains("/disable", StringComparison.Ordinal) ||
             lowerCmd.Contains("-disable", StringComparison.Ordinal) ||
             lowerCmd.Contains("syncfromflags:no", StringComparison.Ordinal) ||
             lowerCmd.Contains("/manualpeerlist", StringComparison.Ordinal));

        if (config.Shields.SystemTimeAndAuthProtectionEnabled &&
            (isW32TmTamper ||
             lowerCmd.Contains("tzutil", StringComparison.Ordinal) ||
             lowerCmd.Contains("set-timezone", StringComparison.Ordinal) ||
             lowerCmd.Contains("timedate.cpl", StringComparison.Ordinal) ||
             lowerCmd.Contains("set-date", StringComparison.Ordinal)))
        {
            return new ProcessEnforcementDecision(
                true,
                $"Blocked CLI system clock change ({proc.ProcessName}).",
                BlockedEventKind.TamperAttempt);
        }

        if (config.Shields.ProtectRecoveryAndBootEntryWhenLocked &&
            shieldsLocked &&
            (lowerCmd.Contains("bcdedit", StringComparison.Ordinal) ||
             lowerCmd.Contains("reagentc", StringComparison.Ordinal)))
        {
            return new ProcessEnforcementDecision(
                true,
                $"Blocked CLI boot/recovery modification ({proc.ProcessName}).",
                BlockedEventKind.TamperAttempt);
        }

        if (lowerCmd.Contains("settingspagevisibility", StringComparison.Ordinal) ||
            lowerCmd.Contains(@"drivers\etc\hosts", StringComparison.Ordinal) ||
            lowerCmd.Contains(@"policies\google\chrome", StringComparison.Ordinal) ||
            lowerCmd.Contains(@"policies\microsoft\edge", StringComparison.Ordinal) ||
            lowerCmd.Contains(@"policies\bravesoftware", StringComparison.Ordinal) ||
            lowerCmd.Contains("set-dnsclientserveraddress", StringComparison.Ordinal) ||
            (lowerCmd.Contains("netsh", StringComparison.Ordinal) && lowerCmd.Contains("set dns", StringComparison.Ordinal)))
        {
            return new ProcessEnforcementDecision(
                true,
                $"Blocked CLI tamper attempt against protected DNS/browser/hosts settings ({proc.ProcessName}).",
                BlockedEventKind.TamperAttempt);
        }

        if (cliLevel == CliSelfProtectionLevel.Strict &&
            shieldsLocked &&
            !isAllowedDevTool &&
            (canonicalTokens.Contains("powershell") || canonicalTokens.Contains("pwsh")) &&
            System.Text.RegularExpressions.Regex.IsMatch(lowerCmd, @"(?:^|\s)-(?:e|en|enc|encodedcommand)\b"))
        {
            return new ProcessEnforcementDecision(
                true,
                "Blocked obfuscated encoded PowerShell command in Strict CLI protection.",
                BlockedEventKind.TamperAttempt);
        }

        return null;
    }

    private static bool IsWindowsSystemExecutablePath(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        var normalized = executablePath.Trim().Replace('/', '\\');
        var winDir = OperatingSystem.IsWindows()
            ? (Environment.GetEnvironmentVariable("SystemRoot") ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows))
            : @"C:\Windows";
        if (string.IsNullOrWhiteSpace(winDir))
        {
            winDir = @"C:\Windows";
        }

        winDir = winDir.TrimEnd('\\');
        var matchesWinDir = normalized.StartsWith(winDir + @"\", StringComparison.OrdinalIgnoreCase) ||
                            IsDrivePrefix(normalized, @":\Windows\");
        if (!matchesWinDir)
        {
            return false;
        }

        var winRel = normalized.StartsWith(winDir + @"\", StringComparison.OrdinalIgnoreCase)
            ? normalized[(winDir.Length)..]
            : normalized[10..]; // after "X:\Windows"

        // World-writable / user-writable folders inside %SystemRoot% must NEVER be trusted as OS system paths.
        if (winRel.StartsWith(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
            winRel.StartsWith(@"\Tasks\", StringComparison.OrdinalIgnoreCase) ||
            winRel.StartsWith(@"\Tracing\", StringComparison.OrdinalIgnoreCase) ||
            winRel.StartsWith(@"\Debug\", StringComparison.OrdinalIgnoreCase) ||
            winRel.StartsWith(@"\System32\Tasks\", StringComparison.OrdinalIgnoreCase) ||
            winRel.StartsWith(@"\System32\spool\drivers\color\", StringComparison.OrdinalIgnoreCase) ||
            winRel.StartsWith(@"\Registration\CRMLog\", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    private static bool IsAuthenticEdgeWebView2(ProcessInspectionInfo proc, IReadOnlySet<string> canonicalTokens)
    {
        if (string.IsNullOrWhiteSpace(proc.ExecutablePath) ||
            proc.AuthenticodeValid == false ||
            !canonicalTokens.Contains("msedgewebview2"))
        {
            return false;
        }

        var normalized = proc.ExecutablePath.Trim().Replace('/', '\\');
        return (IsDrivePrefix(normalized, @":\Program Files\Microsoft\") ||
                IsDrivePrefix(normalized, @":\Program Files (x86)\Microsoft\")) &&
               normalized.Contains(@"\Microsoft\EdgeWebView\", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsSafeMicrosoftInboxWebViewApp(
        ProcessInspectionInfo proc,
        IReadOnlySet<string> canonicalTokens)
    {
        if (string.IsNullOrWhiteSpace(proc.ExecutablePath))
        {
            return false;
        }

        // Authentic Edge WebView2 runtime under Program Files can carry ProductName = "Microsoft Edge"
        // (matching ManagedBrowserTokens); exempt it before checking isKnownBrowser so Single-Browser Mode doesn't kill it.
        if (IsAuthenticEdgeWebView2(proc, canonicalTokens))
        {
            return true;
        }

        var isKnownBrowser = ManagedBrowserTokens.Values
            .SelectMany(v => v)
            .Any(canonicalTokens.Contains);
        if (isKnownBrowser)
        {
            return false;
        }

        var normalized = proc.ExecutablePath.Trim().Replace('/', '\\');
        const string windowsAppsPrefixSuffix = @":\Program Files\WindowsApps\";
        var inWindowsApps = IsDrivePrefix(normalized, windowsAppsPrefixSuffix);
        var inMicrosoftProgramFiles =
            IsDrivePrefix(normalized, @":\Program Files\Microsoft\") ||
            IsDrivePrefix(normalized, @":\Program Files (x86)\Microsoft\");
        var inLocalMicrosoftOneDrive =
            normalized.Contains(@"\AppData\Local\Microsoft\OneDrive\", StringComparison.OrdinalIgnoreCase);

        // Windows 10/11 C:\Windows\SystemApps\ (SearchHost, StartMenuExperienceHost, ShellHost, LockApp, etc.)
        if (IsWindowsSystemExecutablePath(normalized) &&
            normalized.Contains(@"\SystemApps\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Authentic Microsoft Edge WebView2 runtime under Program Files (used by Start Menu, Widgets, Lock Screen, Office)
        if (inMicrosoftProgramFiles &&
            normalized.Contains(@"\Microsoft\EdgeWebView\", StringComparison.OrdinalIgnoreCase) &&
            canonicalTokens.Contains("msedgewebview2") &&
            proc.AuthenticodeValid != false)
        {
            return true;
        }

        if (!inWindowsApps && !inMicrosoftProgramFiles && !inLocalMicrosoftOneDrive)
        {
            return false;
        }

        if (proc.AuthenticodeValid == true &&
            !string.IsNullOrWhiteSpace(proc.AuthenticodeSigner) &&
            (proc.AuthenticodeSigner.Contains("Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
             proc.AuthenticodeSigner.Contains("Microsoft Windows", StringComparison.OrdinalIgnoreCase)))
        {
            if (!inLocalMicrosoftOneDrive ||
                canonicalTokens.Overlaps(["onedrive", "onedrivesyncservice", "onedrivestandaloneupdater", "filecoauth"]))
            {
                return true;
            }
        }

        if (inWindowsApps)
        {
            var idx = normalized.IndexOf(windowsAppsPrefixSuffix, StringComparison.OrdinalIgnoreCase);
            var remainder = idx >= 0
                ? normalized[(idx + windowsAppsPrefixSuffix.Length)..]
                : normalized;
            var slashIdx = remainder.IndexOf('\\');
            var packageFolder = slashIdx > 0 ? remainder[..slashIdx] : remainder;
            var familyOrFolder = !string.IsNullOrWhiteSpace(proc.PackageFamilyName)
                ? proc.PackageFamilyName.Trim()
                : packageFolder;

            var isMicrosoftPackage =
                familyOrFolder.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase) ||
                familyOrFolder.StartsWith("MicrosoftWindows.", StringComparison.OrdinalIgnoreCase) ||
                familyOrFolder.StartsWith("MicrosoftCorporationII.", StringComparison.OrdinalIgnoreCase);
            var hasMicrosoftPublisherHash =
                familyOrFolder.Contains("_8wekyb3d8bbwe", StringComparison.OrdinalIgnoreCase) ||
                familyOrFolder.Contains("_cw5n1h2txyewy", StringComparison.OrdinalIgnoreCase);

            if (isMicrosoftPackage && hasMicrosoftPublisherHash)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsTrustedVmOrClipboardAgentPath(
        string? executablePath,
        IReadOnlySet<string> canonicalTokens)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        var normalized = executablePath.Trim().Replace('/', '\\');
        var underAdminProgramFiles =
            ((IsDrivePrefix(normalized, @":\Program Files\SPICE Guest Tools\") ||
              IsDrivePrefix(normalized, @":\Program Files (x86)\SPICE Guest Tools\") ||
              IsDrivePrefix(normalized, @":\Program Files\UTM Guest Tools\") ||
              IsDrivePrefix(normalized, @":\Program Files (x86)\UTM Guest Tools\")) &&
             canonicalTokens.Overlaps(["vdagent", "vdservice"])) ||
            ((IsDrivePrefix(normalized, @":\Program Files\SPICE webdavd\") ||
              IsDrivePrefix(normalized, @":\Program Files (x86)\SPICE webdavd\")) &&
             canonicalTokens.Overlaps(["spice-webdavd", "spicewebdavd"])) ||
            ((IsDrivePrefix(normalized, @":\Program Files\Virtio-Win\") ||
              IsDrivePrefix(normalized, @":\Program Files\Qemu-ga\")) &&
             canonicalTokens.Overlaps(["qemu-ga", "qemuga", "vdagent", "vdservice"])) ||
            (IsDrivePrefix(normalized, @":\Program Files\VMware\VMware Tools\") &&
             canonicalTokens.Contains("vmtoolsd")) ||
            (IsDrivePrefix(normalized, @":\Program Files\Oracle\VirtualBox Guest Additions\") &&
             canonicalTokens.Overlaps(["vboxtray", "vboxservice"])) ||
            (IsDrivePrefix(normalized, @":\Program Files\Parallels\Parallels Tools\") &&
             canonicalTokens.Overlaps(["prl_cc", "prl_tools", "prlcc", "prltools"]));

        return underAdminProgramFiles;
    }
}
