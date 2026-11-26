using CoreGuard.Core.Models;

namespace CoreGuard.Core.Processes;

public sealed record ProcessInspectionInfo(
    int ProcessId,
    string ProcessName,
    string? ExecutablePath,
    string? FileDescription = null,
    string? ProductName = null,
    string? OriginalFileName = null,
    string? CompanyName = null)
{
    public IReadOnlyList<string> CandidateTokens()
    {
        var tokens = new List<string>(6);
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
        return tokens;
    }
}

public sealed record ProcessEnforcementDecision(
    bool ShouldTerminate,
    string? Reason,
    BlockedEventKind EventKind = BlockedEventKind.ProcessTerminated);

/// <summary>
/// Pure policy evaluator deciding whether a running Windows process should be terminated.
/// Inspects both executable name and PE VersionInfo metadata (OriginalFileName, ProductName, FileDescription)
/// so renaming a blocked browser, shell, or VPN .exe cannot bypass enforcement.
/// </summary>
public static class ProcessPolicyEvaluator
{
    private static readonly HashSet<string> AdminAndShellTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "pwsh", "windowsterminal", "wt", "regedit", "regedt32",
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
        "shadowsocks", "singbox", "hiddify", "nekoray", "ultrasurf", "hotspotshield"
    };

    private static readonly Dictionary<ManagedBrowserKind, string[]> ManagedBrowserTokens = new()
    {
        [ManagedBrowserKind.Chrome] = ["chrome", "googlechrome"],
        [ManagedBrowserKind.Edge] = ["msedge", "microsoftedge"],
        [ManagedBrowserKind.Brave] = ["brave", "bravebrowser"],
        [ManagedBrowserKind.Firefox] = ["firefox", "mozillafirefox"]
    };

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

        // Absolute safety wall: NEVER terminate Windows OS critical processes or CoreGuard binaries.
        foreach (var raw in rawCandidates)
        {
            if (PolicyConfiguration.IsProtectedFromBlocking(raw))
            {
                return new ProcessEnforcementDecision(false, null);
            }
        }

        var canonicalTokens = rawCandidates
            .Select(PolicyConfiguration.CanonicalAppToken)
            .Where(t => !string.IsNullOrEmpty(t))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // 1. Shields: Admin tools / Shells when locked or hardened (respecting user-configured exemptions & additions).
        var shieldsLocked = config.AppBlocker.IsLocked(localNow) || config.Shields.ServiceDaclHardeningEnabled;
        if (config.Shields.BlockShellsAndAdminToolsWhenLocked && shieldsLocked)
        {
            var exempt = config.Shields.OsTamperLocks.ExemptShellAndAdminTokens
                .Select(PolicyConfiguration.CanonicalAppToken)
                .Where(t => !string.IsNullOrEmpty(t))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            var customShells = config.Shields.OsTamperLocks.CustomBlockedProcessTokens
                .Select(PolicyConfiguration.CanonicalAppToken)
                .Where(t => !string.IsNullOrEmpty(t));

            var effectiveShellTokens = new HashSet<string>(AdminAndShellTokens, StringComparer.OrdinalIgnoreCase);
            effectiveShellTokens.UnionWith(customShells);
            effectiveShellTokens.ExceptWith(exempt);

            var shellHit = canonicalTokens.FirstOrDefault(effectiveShellTokens.Contains);
            if (shellHit is not null)
            {
                return new ProcessEnforcementDecision(
                    true,
                    $"Blocked admin/shell tool while locked ({shellHit}).",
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

        // 3. Browser Hardening: Single-Browser Mode & Unmanaged Browsers.
        if (config.BrowserHardening.ManagedBrowsersEnabled)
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

        if (config.BrowserHardening.BlockUnmanagedBrowsers)
        {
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

            // Never misclassify an allowed managed browser as unmanaged.
            var isAllowedManaged = config.BrowserHardening.AllowedManagedBrowsers
                .SelectMany(k => ManagedBrowserTokens.TryGetValue(k, out var t) ? t : [])
                .Any(canonicalTokens.Contains);

            if (!isAllowedManaged)
            {
                var browserHit = canonicalTokens.FirstOrDefault(unmanagedCanonical.Contains);
                if (browserHit is not null)
                {
                    return new ProcessEnforcementDecision(
                        true,
                        $"Blocked unmanaged browser ({browserHit}).");
                }
            }
        }

        // 4. Daily Allowance Exemption (applies to App Blocker rules, never to Anti-Tamper Shields or Unmanaged Browsers).
        if (config.AppBlocker.IsAllowanceTemporarilyActive(rawCandidates, localNow))
        {
            return new ProcessEnforcementDecision(false, null);
        }

        // 5. App Blocker: 24/7 Always-Blocked executables.
        if (MatchesConfiguredApps(rawCandidates, canonicalTokens, config.AppBlocker.AlwaysBlockedAppIdentifiers) is { } alwaysHit)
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
            if (MatchesConfiguredApps(rawCandidates, canonicalTokens, serviceTokens) is not null)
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
            if (MatchesConfiguredApps(rawCandidates, canonicalTokens, config.AppBlocker.BlockedAppIdentifiers) is { } focusHit)
            {
                return new ProcessEnforcementDecision(true, $"Blocked by Focus/Scheduled App Blocker ({focusHit}).");
            }

            foreach (var pack in config.WebFilter.EnabledCategoryPacks)
            {
                var packApps = BlocklistCategoryPackCatalog.GetDefaultAppNames(pack);
                if (packApps.Count > 0 && MatchesConfiguredApps(rawCandidates, canonicalTokens, packApps) is not null)
                {
                    return new ProcessEnforcementDecision(true, $"Blocked by Category Pack app rule ({pack}).");
                }
            }
        }

        // 8. Smart Quarantine (New App Guard): blocks non-OS user-space apps outside approved baseline.
        if (config.AppBlocker.NewAppGuard != NewAppGuardMode.Off &&
            !IsWindowsSystemExecutablePath(proc.ExecutablePath))
        {
            var isApproved = MatchesConfiguredApps(rawCandidates, canonicalTokens, config.AppBlocker.ApprovedAppIdentifiers) is not null;
            var isAllowedManagedBrowser = config.BrowserHardening.AllowedManagedBrowsers
                .SelectMany(k => ManagedBrowserTokens.TryGetValue(k, out var t) ? t : [])
                .Any(canonicalTokens.Contains);

            if (!isApproved && !isAllowedManagedBrowser)
            {
                return new ProcessEnforcementDecision(
                    true,
                    $"Blocked by Smart Quarantine ({config.AppBlocker.NewAppGuard}): unapproved app {proc.ProcessName}.");
            }
        }

        return new ProcessEnforcementDecision(false, null);
    }

    private static string? MatchesConfiguredApps(
        IReadOnlyList<string> rawCandidates,
        HashSet<string> canonicalTokens,
        IEnumerable<string> configured)
    {
        foreach (var entry in configured)
        {
            var trimmed = entry.Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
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

    private static bool IsWindowsSystemExecutablePath(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return true;
        }

        var normalized = executablePath.Trim().Replace('/', '\\');
        return normalized.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase);
    }
}
