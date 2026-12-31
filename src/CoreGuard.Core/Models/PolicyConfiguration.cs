using System.Text.Json.Serialization;
using CoreGuard.Core.Processes;

namespace CoreGuard.Core.Models;

public enum FirewallMode
{
    Standard = 0,
    StrictAntiBypass = 1,
    AllowlistOnly = 2,
    InternetBlackout = 3
}

public enum YouTubeRestrictionMode
{
    Unrestricted = 0,
    Moderate = 1,
    Strict = 2
}

public enum KeywordBlockingScope
{
    BrowsersOnly = 0,
    BrowsersAndApps = 1,
    BrowsersAndWindowContent = 2
}

public enum RemoteSearchEngineFeedMode
{
    Off = 0,
    HighPriorityOnly = 1,
    AllDomains = 2
}

public enum ManagedBrowserKind
{
    Chrome,
    Edge,
    Brave,
    Firefox
}

public enum NewAppGuardMode
{
    Off = 0,
    DelayBeforeLaunch = 1,
    LockCompletely = 2
}

public enum MixedServiceScope
{
    Off = 0,
    AppAndWeb = 1,
    AppOnly = 2,
    WebOnly = 3
}

public enum CliSelfProtectionLevel
{
    Balanced = 0,
    Strict = 1
}

public enum BlockNotificationMode
{
    Off = 0,
    Compact = 1,
    Detailed = 2
}

public enum SettingsControlLockMode
{
    Block,
    LockOn,
    LockOff,
    LockValue,
    TrapClose
}

public enum FolderProtectionMode
{
    PreventFolderDeleteAllowAppWrites = 0,
    PreserveContentsAppendFriendly = 1,
    StrictImmutableVault = 2
}

public enum CommandPromptLockMode
{
    Off = 0,
    BlockInteractiveAllowScripts = 2,
    BlockAll = 1
}

public enum AppLockerEnforcementMode
{
    Off = 0,
    AuditOnly = 1,
    Enforce = 2
}

public enum DnsOverrideKind
{
    Cname = 0,
    StaticIp = 1
}

public sealed record CustomDnsOverrideRule
{
    public required string DomainPattern { get; init; }
    public DnsOverrideKind Kind { get; init; } = DnsOverrideKind.Cname;
    public required string Target { get; init; }
    public bool MirrorToHosts { get; init; } = true;
    public string? Note { get; init; }
}

public sealed record PendingAppApproval
{
    public required string Token { get; init; }
    public required string DisplayName { get; init; }
    public required string ExecutablePath { get; init; }
    public DateTimeOffset FirstSeenUtc { get; init; }
    public DateTimeOffset ReadyAtUtc { get; init; }
    public TimeSpan TentativeForwardShift { get; init; }
}

public sealed record AppLockerHashRule(
    string Sha256Hex,
    string SourceFileName,
    long SourceFileLength);

public sealed record AppLockerOptions
{
    public AppLockerEnforcementMode Mode { get; init; } = AppLockerEnforcementMode.Off;
    public bool BlockUnmanagedBrowsers { get; init; } = true;
    public bool BlockAlwaysBlockedApps { get; init; } = true;
    public bool BlockShellsAndAdminTools { get; init; }
    public bool QuarantineUserDirectories { get; init; }
    public HashSet<string> CustomDenyPaths { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> CustomAllowPaths { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public List<AppLockerHashRule> CustomDenyHashes { get; init; } = [];
    public HashSet<string> CustomAllowPublisherNames { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    public bool IsEnabled => Mode != AppLockerEnforcementMode.Off;

    public bool Equals(AppLockerOptions? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return Mode == other.Mode &&
               BlockUnmanagedBrowsers == other.BlockUnmanagedBrowsers &&
               BlockAlwaysBlockedApps == other.BlockAlwaysBlockedApps &&
               BlockShellsAndAdminTools == other.BlockShellsAndAdminTools &&
               QuarantineUserDirectories == other.QuarantineUserDirectories &&
               CustomDenyPaths.SetEquals(other.CustomDenyPaths) &&
               CustomAllowPaths.SetEquals(other.CustomAllowPaths) &&
               CustomDenyHashes.SequenceEqual(other.CustomDenyHashes) &&
               CustomAllowPublisherNames.SetEquals(other.CustomAllowPublisherNames);
    }

    public override int GetHashCode() => HashCode.Combine(Mode, BlockUnmanagedBrowsers, BlockAlwaysBlockedApps, BlockShellsAndAdminTools, QuarantineUserDirectories);
}

public sealed record OsTamperLockOptions
{
    public bool DisableTaskManager { get; init; }
    public bool DisableRegistryTools { get; init; }
    public CommandPromptLockMode CommandPromptLock { get; init; } = CommandPromptLockMode.Off;
    public bool HideRunDialog { get; init; }
    public bool DisableControlPanelAndSettings { get; init; }
    public HashSet<string> ExemptShellAndAdminTokens { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> CustomBlockedProcessTokens { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    public bool HasAnyLock =>
        DisableTaskManager ||
        DisableRegistryTools ||
        CommandPromptLock != CommandPromptLockMode.Off ||
        HideRunDialog ||
        DisableControlPanelAndSettings ||
        CustomBlockedProcessTokens.Count > 0;

    public bool Equals(OsTamperLockOptions? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return DisableTaskManager == other.DisableTaskManager &&
               DisableRegistryTools == other.DisableRegistryTools &&
               CommandPromptLock == other.CommandPromptLock &&
               HideRunDialog == other.HideRunDialog &&
               DisableControlPanelAndSettings == other.DisableControlPanelAndSettings &&
               ExemptShellAndAdminTokens.SetEquals(other.ExemptShellAndAdminTokens) &&
               CustomBlockedProcessTokens.SetEquals(other.CustomBlockedProcessTokens);
    }

    public override int GetHashCode() => HashCode.Combine(DisableTaskManager, DisableRegistryTools, CommandPromptLock, HideRunDialog, DisableControlPanelAndSettings);
}

public sealed record DnsPolicy
{
    public bool Enabled { get; init; }
    public DnsProvider Provider { get; init; } = DnsProvider.CleanBrowsingFamily;
    public bool AutoBindInterfaceDns { get; init; } = true;
    public bool WfpPortBlockEnabled { get; init; }
    public bool CaptivePortalBypassAllowed { get; init; } = true;
    public FirewallMode FirewallMode { get; init; } = FirewallMode.Standard;
    public bool BlockQuicAndDohBypassIps { get; init; }
    public bool AllowQuicCompatibilityOptOut { get; init; }
    public bool BlockVpnTunnelPorts { get; init; }
    public bool DisableSmartMultiHomedNameResolution { get; init; } = true;
    public bool EnforceSafeSearchAtDns { get; init; } = true;
    public HashSet<string> AllowedDomains { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public List<CustomDnsOverrideRule> CustomOverrides { get; init; } = [];
    public HashSet<string> NetworkBlockedAppPaths { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    [JsonIgnore]
    public bool IsEmergencyLockdownActive =>
        FirewallMode is FirewallMode.AllowlistOnly or FirewallMode.InternetBlackout;

    [JsonIgnore]
    public bool IsFullAntiBypassActive =>
        Enabled &&
        WfpPortBlockEnabled &&
        BlockQuicAndDohBypassIps &&
        FirewallMode >= FirewallMode.StrictAntiBypass &&
        !AllowQuicCompatibilityOptOut;

    public bool HasActiveRestrictions =>
        Enabled ||
        WfpPortBlockEnabled ||
        FirewallMode != FirewallMode.Standard ||
        BlockQuicAndDohBypassIps ||
        BlockVpnTunnelPorts ||
        CustomOverrides.Count > 0 ||
        NetworkBlockedAppPaths.Count > 0;

    public bool Equals(DnsPolicy? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return Enabled == other.Enabled &&
               Equals(Provider, other.Provider) &&
               AutoBindInterfaceDns == other.AutoBindInterfaceDns &&
               WfpPortBlockEnabled == other.WfpPortBlockEnabled &&
               CaptivePortalBypassAllowed == other.CaptivePortalBypassAllowed &&
               FirewallMode == other.FirewallMode &&
               BlockQuicAndDohBypassIps == other.BlockQuicAndDohBypassIps &&
               AllowQuicCompatibilityOptOut == other.AllowQuicCompatibilityOptOut &&
               BlockVpnTunnelPorts == other.BlockVpnTunnelPorts &&
               DisableSmartMultiHomedNameResolution == other.DisableSmartMultiHomedNameResolution &&
               EnforceSafeSearchAtDns == other.EnforceSafeSearchAtDns &&
               AllowedDomains.SetEquals(other.AllowedDomains) &&
               CustomOverrides.SequenceEqual(other.CustomOverrides) &&
               NetworkBlockedAppPaths.SetEquals(other.NetworkBlockedAppPaths);
    }

    public override int GetHashCode() => HashCode.Combine(
        Enabled, Provider, AutoBindInterfaceDns, WfpPortBlockEnabled,
        FirewallMode, BlockQuicAndDohBypassIps, AllowQuicCompatibilityOptOut, BlockVpnTunnelPorts);
}

public sealed record WebFilterPolicy
{
    public HashSet<string> BlockedDomains { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> AllowedWebPatterns { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> BlockedKeywords { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> IgnoredKeywords { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public bool ContextBrainEnabled { get; init; } = true;
    public HashSet<string> BrainStrictTopics { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> BrainAllowedContextNotes { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public bool AllowlistExemptsKeywords { get; init; } = true;
    public bool AutoTrustSafeWindowsApps { get; init; } = true;
    public bool ScanTypedTextFields { get; init; } = true;
    public HashSet<string> TrustedScannerAppIdentifiers { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public bool SafeSearchEnforced { get; init; }
    public bool HostsProtectionEnabled { get; init; }
    public HashSet<BlocklistCategoryPack> EnabledCategoryPacks { get; init; } = [];
    public KeywordBlockingScope KeywordScope { get; init; } = KeywordBlockingScope.BrowsersOnly;
    public SearchEngineEnforcementMode SearchEngineMode { get; init; } = SearchEngineEnforcementMode.Unrestricted;
    public HashSet<string> ApprovedSearchEngineIds { get; init; } =
        new(SearchEngineCatalog.DefaultApprovedEngineIds, StringComparer.OrdinalIgnoreCase);
    public List<MixedServiceBlock> MixedServiceBlocks { get; init; } = [];

    public bool HasActiveRestrictions =>
        BlockedDomains.Count > 0 ||
        BlockedKeywords.Count > 0 ||
        SafeSearchEnforced ||
        HostsProtectionEnabled ||
        EnabledCategoryPacks.Count > 0 ||
        SearchEngineMode != SearchEngineEnforcementMode.Unrestricted ||
        MixedServiceBlocks.Any(b => b.Scope != MixedServiceScope.Off);

    public HashSet<string> EffectiveBlockedDomains()
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in BlockedDomains)
        {
            if (string.IsNullOrWhiteSpace(d))
            {
                continue;
            }

            var cleaned = d.Trim().ToLowerInvariant();
            if (!string.IsNullOrEmpty(cleaned))
            {
                result.Add(cleaned);
            }
        }

        foreach (var pack in EnabledCategoryPacks)
        {
            result.UnionWith(BlocklistCategoryPackCatalog.GetDomains(pack));
        }

        foreach (var block in MixedServiceBlocks)
        {
            if (block.BlocksWeb)
            {
                result.UnionWith(MixedServiceCatalog.GetDomains(block.Service));
            }
        }

        result.UnionWith(SearchEngineCatalog.BlockedSearchDomains(SearchEngineMode, ApprovedSearchEngineIds));
        return result;
    }

    /// <summary>
    /// Computes hosts-file enforceable domains while sparing domains that have a sub-path Website Exception
    /// (e.g., reddit.com/r/dotnet spares reddit.com from hosts so browser URLAllowlist handles it).
    /// </summary>
    public HashSet<string> EffectiveHostBlockedDomains()
    {
        var exceptionHosts = AllowedWebPatterns
            .Select(ExtractHost)
            .Where(h => !string.IsNullOrEmpty(h))
            .Select(h => h!)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in EffectiveBlockedDomains())
        {
            var cleaned = raw.Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(cleaned) ||
                cleaned == "*" ||
                cleaned.Contains('/') ||
                cleaned.Contains('*'))
            {
                continue;
            }

            if (IsHostSparedByExceptions(cleaned, exceptionHosts))
            {
                continue;
            }

            result.Add(cleaned);
        }

        return result;
    }

    public static bool IsHostSparedByExceptions(string domain, IReadOnlySet<string> exceptionHosts)
    {
        if (exceptionHosts.Contains(domain))
        {
            return true;
        }

        foreach (var ex in exceptionHosts)
        {
            if (domain.EndsWith("." + ex, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static string NormalizeWebPattern(string raw)
    {
        var s = raw.Trim().ToLowerInvariant();
        if (s.StartsWith("https://", StringComparison.Ordinal))
        {
            s = s["https://".Length..];
        }
        else if (s.StartsWith("http://", StringComparison.Ordinal))
        {
            s = s["http://".Length..];
        }

        if (s.StartsWith("*.", StringComparison.Ordinal))
        {
            s = s[2..];
        }

        while (s.Length > 1 && s.EndsWith('/'))
        {
            s = s[..^1];
        }

        return s;
    }

    public static string? ExtractHost(string rawPattern)
    {
        var normalized = NormalizeWebPattern(rawPattern);
        if (string.IsNullOrEmpty(normalized))
        {
            return null;
        }

        var slashIdx = normalized.IndexOf('/');
        if (slashIdx >= 0)
        {
            normalized = normalized[..slashIdx];
        }

        var colonIdx = normalized.IndexOf(':');
        if (colonIdx >= 0)
        {
            normalized = normalized[..colonIdx];
        }

        return string.IsNullOrWhiteSpace(normalized) ? null : normalized;
    }

    private static readonly HashSet<string> ScannerNeverExemptBrowserTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "brave", "firefox", "opera", "vivaldi",
        "arc", "zen", "waterfox", "librewolf", "iexplore", "copilot", "copilotapp"
    };

    public static bool IsTrustedScannerProcess(
        string processName,
        string? executablePath,
        WebFilterPolicy webFilter,
        bool? hasValidSignature = null,
        bool? isMicrosoftSigned = null,
        bool? isCanonicalNonReparsePath = null)
    {
        var token = PolicyConfiguration.CanonicalAppToken(processName);
        if (string.IsNullOrWhiteSpace(token) && string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        // Browsers are NEVER exempted from UI Keyword Scanner or safe-app rules regardless of path or list entries.
        if (!string.IsNullOrEmpty(token) && ScannerNeverExemptBrowserTokens.Contains(token))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(executablePath) &&
            executablePath.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        if (webFilter.AutoTrustSafeWindowsApps && !string.IsNullOrWhiteSpace(executablePath))
        {
            var norm = executablePath.Trim().Replace('/', '\\');
            var winRoot = OperatingSystem.IsWindows()
                ? (Environment.GetEnvironmentVariable("SystemRoot") ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows))
                : @"C:\Windows";
            if (string.IsNullOrWhiteSpace(winRoot))
            {
                winRoot = @"C:\Windows";
            }

            winRoot = winRoot.TrimEnd('\\');
            var isTemp = norm.StartsWith($@"{winRoot}\Temp\", StringComparison.OrdinalIgnoreCase) ||
                         norm.StartsWith($@"{winRoot}\Tasks\", StringComparison.OrdinalIgnoreCase) ||
                         norm.StartsWith($@"{winRoot}\Tracing\", StringComparison.OrdinalIgnoreCase) ||
                         norm.StartsWith($@"{winRoot}\Debug\", StringComparison.OrdinalIgnoreCase);
            var isSafeWin = !isTemp &&
                (norm.StartsWith($@"{winRoot}\System32\", StringComparison.OrdinalIgnoreCase) ||
                 norm.StartsWith($@"{winRoot}\SystemApps\", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(norm, $@"{winRoot}\explorer.exe", StringComparison.OrdinalIgnoreCase));
            if (isSafeWin)
            {
                var sigOk = isMicrosoftSigned ?? true;
                var pathOk = isCanonicalNonReparsePath ?? true;
                if (sigOk && pathOk)
                {
                    return true;
                }
            }
        }

        if (webFilter.TrustedScannerAppIdentifiers.Count == 0)
        {
            return false;
        }

        var fileName = string.IsNullOrWhiteSpace(executablePath)
            ? string.Empty
            : AppGroupKeyBuilder.ExtractWindowsFileName(executablePath.Trim());
        var lastDot = fileName.LastIndexOf('.');
        var fileStem = lastDot > 0 ? fileName[..lastDot] : fileName;

        var fileToken = string.IsNullOrEmpty(fileStem) ? string.Empty : PolicyConfiguration.CanonicalAppToken(fileStem);
        if (!string.IsNullOrEmpty(fileToken) && ScannerNeverExemptBrowserTokens.Contains(fileToken))
        {
            return false;
        }

        var cryptoTrustSatisfied = (hasValidSignature ?? true) && (isCanonicalNonReparsePath ?? true);
        if (!cryptoTrustSatisfied)
        {
            return false;
        }

        foreach (var raw in webFilter.TrustedScannerAppIdentifiers)
        {
            var trimmed = raw.Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
                continue;
            }

            if (string.Equals(processName, trimmed, StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrEmpty(fileName) && string.Equals(fileName, trimmed, StringComparison.OrdinalIgnoreCase)) ||
                (!string.IsNullOrEmpty(fileStem) && string.Equals(fileStem, trimmed, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            var trustedCanon = PolicyConfiguration.CanonicalAppToken(trimmed);
            if (!string.IsNullOrEmpty(trustedCanon) &&
                (string.Equals(token, trustedCanon, StringComparison.OrdinalIgnoreCase) ||
                 (!string.IsNullOrEmpty(fileToken) &&
                  string.Equals(fileToken, trustedCanon, StringComparison.OrdinalIgnoreCase))))
            {
                return true;
            }
        }

        return false;
    }

    public bool Equals(WebFilterPolicy? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return BlockedDomains.SetEquals(other.BlockedDomains) &&
               AllowedWebPatterns.SetEquals(other.AllowedWebPatterns) &&
               BlockedKeywords.SetEquals(other.BlockedKeywords) &&
               IgnoredKeywords.SetEquals(other.IgnoredKeywords) &&
               ContextBrainEnabled == other.ContextBrainEnabled &&
               BrainStrictTopics.SetEquals(other.BrainStrictTopics) &&
               BrainAllowedContextNotes.SetEquals(other.BrainAllowedContextNotes) &&
               AllowlistExemptsKeywords == other.AllowlistExemptsKeywords &&
               AutoTrustSafeWindowsApps == other.AutoTrustSafeWindowsApps &&
               ScanTypedTextFields == other.ScanTypedTextFields &&
               TrustedScannerAppIdentifiers.SetEquals(other.TrustedScannerAppIdentifiers) &&
               SafeSearchEnforced == other.SafeSearchEnforced &&
               HostsProtectionEnabled == other.HostsProtectionEnabled &&
               EnabledCategoryPacks.SetEquals(other.EnabledCategoryPacks) &&
               KeywordScope == other.KeywordScope &&
               SearchEngineMode == other.SearchEngineMode &&
               ApprovedSearchEngineIds.SetEquals(other.ApprovedSearchEngineIds) &&
               MixedServiceBlocks.SequenceEqual(other.MixedServiceBlocks);
    }

    public override int GetHashCode() => HashCode.Combine(
        SafeSearchEnforced, HostsProtectionEnabled, KeywordScope, SearchEngineMode, AllowlistExemptsKeywords, AutoTrustSafeWindowsApps, ScanTypedTextFields, ContextBrainEnabled);
}

public sealed record RemoteBlocklistsPolicy
{
    public bool Enabled { get; init; }
    public string BaseUrl { get; init; } = CoreGuardConstants.DefaultRemoteListsBaseUrl;
    public bool AutoSyncEnabled { get; init; } = true;
    public int AutoSyncIntervalHours { get; init; } = 6;
    public bool SyncAdultFeeds { get; init; } = true;
    public bool SyncProxyFeeds { get; init; } = true;
    public bool SyncAiNsfwFeeds { get; init; } = true;
    public bool SyncAnonViewerFeeds { get; init; } = true;
    public RemoteSearchEngineFeedMode SearchEngineFeedMode { get; init; } = RemoteSearchEngineFeedMode.HighPriorityOnly;
    public bool SyncUnmanagedProxyBrowsers { get; init; } = true;
    public bool SyncHageziDohBypassIps { get; init; } = true;
    public bool SyncHageziMultiPro { get; init; }
    public bool SyncHageziGambling { get; init; }
    public bool SyncHageziThreatIntel { get; init; }
    public bool SyncOisdBig { get; init; }

    public bool HasActiveCommunityDnsFeeds =>
        SyncHageziMultiPro || SyncHageziGambling || SyncHageziThreatIntel || SyncOisdBig;

    public bool HasActiveRestrictions =>
        HasActiveCommunityDnsFeeds ||
        (Enabled && (SyncAdultFeeds || SyncProxyFeeds || SyncAiNsfwFeeds || SyncAnonViewerFeeds ||
                     SearchEngineFeedMode != RemoteSearchEngineFeedMode.Off || SyncUnmanagedProxyBrowsers));

    public RemoteBlocklistsPolicy Normalized() => this with
    {
        BaseUrl = string.IsNullOrWhiteSpace(BaseUrl) ? CoreGuardConstants.DefaultRemoteListsBaseUrl : BaseUrl.Trim().TrimEnd('/'),
        AutoSyncIntervalHours = Math.Clamp(AutoSyncIntervalHours, 1, 168)
    };
}

public sealed record BrowserHardeningPolicy
{
    public static IReadOnlySet<string> DefaultUnmanagedBrowsers { get; } = new HashSet<string>(
        [
            "opera", "opera gx", "operagx", "vivaldi", "tor", "tor browser", "yandex", "yandex browser",
            "zen", "zen browser", "arc", "duckduckgo", "librewolf", "mullvad browser", "waterfox",
            "floorp", "thorium", "ungoogled-chromium", "chromium", "pale moon", "basilisk",
            "seamonkey", "maxthon", "uc browser", "qq browser", "360 browser", "cent browser",
            "slimjet", "iron", "srware iron", "comodo dragon", "icedragon", "epic privacy browser",
            "whale", "naver whale", "midori", "falkon", "qutebrowser", "min", "beaker", "sidekick",
            "wavebox", "shift", "station", "rambox", "ferdium", "ghost browser", "avast secure browser",
            "avg secure browser"
        ],
        StringComparer.OrdinalIgnoreCase);

    public bool ManagedBrowsersEnabled { get; init; }
    public bool DisableIncognito { get; init; }
    public bool DisableHistoryDeletion { get; init; }
    public bool DisableGuestAndProfileCreation { get; init; }
    public bool DisableDeveloperTools { get; init; }
    public bool TextOnlyNoImagesMode { get; init; }
    public HashSet<string> ForcedExtensions { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> AllowedExtensions { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public bool ForceBrowserDoH { get; init; }
    public bool BlockUnmanagedBrowsers { get; init; }
    public bool AutoDetectHeuristicBrowsers { get; init; }
    public bool BlockEmbeddedWebViewApps { get; init; }
    public HashSet<string> BlockedBrowserNames { get; init; } =
        new(DefaultUnmanagedBrowsers, StringComparer.OrdinalIgnoreCase);
    public bool BlockInternalBrowserEscapeRoutes { get; init; }
    public bool BlockInstallerDownloads { get; init; }
    public YouTubeRestrictionMode YouTubeMode { get; init; } = YouTubeRestrictionMode.Unrestricted;
    public bool LockSafeSearchUrlParameters { get; init; }
    public HashSet<ManagedBrowserKind> AllowedManagedBrowsers { get; init; } =
    [
        ManagedBrowserKind.Chrome,
        ManagedBrowserKind.Edge,
        ManagedBrowserKind.Brave,
        ManagedBrowserKind.Firefox
    ];
    public bool BlockUnapprovedExtensions { get; init; }
    public bool ProtectForcedExtensionSettingsOnDisk { get; init; }
    public bool LockBrowserProxyDirect { get; init; }
    public HashSet<DistractionRemovalPreset> DistractionRemovalPresets { get; init; } = [];
    public List<BrowserMediaRule> MediaRules { get; init; } = [];
    public BrowserBlockPageStyle BlockPageStyle { get; init; } = BrowserBlockPageStyle.Standard;
    public string? CompanionExtensionId { get; init; }
    public Dictionary<string, DateTimeOffset> ForcedExtensionAddedAtUtc { get; init; } =
        new(StringComparer.OrdinalIgnoreCase);

    public bool HasActiveRestrictions =>
        ManagedBrowsersEnabled || DisableIncognito || DisableHistoryDeletion ||
        DisableGuestAndProfileCreation || DisableDeveloperTools || TextOnlyNoImagesMode ||
        ForcedExtensions.Count > 0 || AllowedExtensions.Count > 0 || ForceBrowserDoH || BlockUnmanagedBrowsers ||
        AutoDetectHeuristicBrowsers || BlockEmbeddedWebViewApps || BlockInternalBrowserEscapeRoutes ||
        BlockInstallerDownloads || YouTubeMode != YouTubeRestrictionMode.Unrestricted ||
        LockSafeSearchUrlParameters || BlockUnapprovedExtensions || LockBrowserProxyDirect ||
        DistractionRemovalPresets.Count > 0 ||
        MediaRules.Any(r => r.Action.IsBlocking()) ||
        AllowedManagedBrowsers.Count < 4;

    public bool Equals(BrowserHardeningPolicy? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return ManagedBrowsersEnabled == other.ManagedBrowsersEnabled &&
               DisableIncognito == other.DisableIncognito &&
               DisableHistoryDeletion == other.DisableHistoryDeletion &&
               DisableGuestAndProfileCreation == other.DisableGuestAndProfileCreation &&
               DisableDeveloperTools == other.DisableDeveloperTools &&
               TextOnlyNoImagesMode == other.TextOnlyNoImagesMode &&
               ForcedExtensions.SetEquals(other.ForcedExtensions) &&
               AllowedExtensions.SetEquals(other.AllowedExtensions) &&
               ForceBrowserDoH == other.ForceBrowserDoH &&
               BlockUnmanagedBrowsers == other.BlockUnmanagedBrowsers &&
               AutoDetectHeuristicBrowsers == other.AutoDetectHeuristicBrowsers &&
               BlockEmbeddedWebViewApps == other.BlockEmbeddedWebViewApps &&
               BlockedBrowserNames.SetEquals(other.BlockedBrowserNames) &&
               BlockInternalBrowserEscapeRoutes == other.BlockInternalBrowserEscapeRoutes &&
               BlockInstallerDownloads == other.BlockInstallerDownloads &&
               YouTubeMode == other.YouTubeMode &&
               LockSafeSearchUrlParameters == other.LockSafeSearchUrlParameters &&
               AllowedManagedBrowsers.SetEquals(other.AllowedManagedBrowsers) &&
               BlockUnapprovedExtensions == other.BlockUnapprovedExtensions &&
               ProtectForcedExtensionSettingsOnDisk == other.ProtectForcedExtensionSettingsOnDisk &&
               LockBrowserProxyDirect == other.LockBrowserProxyDirect &&
               DistractionRemovalPresets.SetEquals(other.DistractionRemovalPresets) &&
               MediaRules.SequenceEqual(other.MediaRules) &&
               BlockPageStyle == other.BlockPageStyle &&
               string.Equals(CompanionExtensionId, other.CompanionExtensionId, StringComparison.OrdinalIgnoreCase);
    }

    public override int GetHashCode() => HashCode.Combine(
        ManagedBrowsersEnabled, DisableIncognito, BlockUnmanagedBrowsers, BlockEmbeddedWebViewApps, YouTubeMode, LockSafeSearchUrlParameters);
}

public sealed record AppBlockerPolicy
{
    public bool FocusModeEnabled { get; init; }
    public HashSet<string> AlwaysBlockedAppIdentifiers { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> BlockedAppIdentifiers { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public DateTimeOffset? LockedUntil { get; init; }
    public DailyScheduleWindow DailySchedule { get; init; } = new();
    public NewAppGuardMode NewAppGuard { get; init; } = NewAppGuardMode.Off;
    public bool BlockUnsignedOrTamperedApps { get; init; }
    public GuardEnforcementMode UnsignedGuardMode { get; init; } = GuardEnforcementMode.Off;
    public UnsignedEnforcementScope UnsignedScope { get; init; } = UnsignedEnforcementScope.HighRiskAndMotwOnly;
    public GuardEnforcementMode NewAppGuardEnforcementMode { get; init; } = GuardEnforcementMode.Off;
    public AuditLearningWindowPreset LearningWindowPreset { get; init; } = AuditLearningWindowPreset.Hours24;
    public DateTimeOffset? UnsignedLearningEndsUtc { get; init; }
    public DateTimeOffset? NewAppLearningEndsUtc { get; init; }
    public AppProtectionMode? ProtectionMode { get; init; }
    public UnknownSignedAppHandling? UnknownSignedAppBehavior { get; init; }
    public InstallWindowState ActiveInstallWindow { get; init; } = new();
    public List<DeveloperWorkspaceEntry> DeveloperWorkspaces { get; init; } = [];
    public StrictAutoLearnState StrictAutoLearn { get; init; } = new();
    public List<VolumeUsnWatermark> VolumeWatermarks { get; init; } = [];
    public HashSet<string> ApprovedAppIdentifiers { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public List<AppTrustRule> AppTrustRules { get; init; } = [];
    public List<PendingAppApproval> PendingNewAppApprovals { get; init; } = [];
    public List<BlockedOrQuarantinedAppEntry> BlockedAndQuarantinedApps { get; init; } = [];
    public DailyAllowanceConfig DailyAllowance { get; init; } = new();
    public TemporaryAllowanceLease ActiveAllowanceLease { get; init; } = new();
    public SmartQuarantineScope SmartQuarantineScope { get; init; } = SmartQuarantineScope.AllNewApps;
    public List<IndependentBlockSet> IndependentBlockSets { get; init; } = [];
    public DateTimeOffset? FrozenScreenLockedUntilUtc { get; init; }
    public DateTimeOffset? FrozenScreenScheduleOverrideUntilUtc { get; init; }

    /// <summary>
    /// Unified v1.2.0 App Protection Mode (Off / SmartProtection / StrictLockdown).
    /// When ProtectionMode is null (pre-v1.2.0 state.json), derives cleanly from legacy flags without weakening protection.
    /// </summary>
    public AppProtectionMode EffectiveProtectionMode
    {
        get
        {
            if (ProtectionMode is { } explicitMode)
            {
                return explicitMode;
            }

            if (EffectiveNewAppGuardEnforcementMode == GuardEnforcementMode.Enforce &&
                NewAppGuard == NewAppGuardMode.LockCompletely)
            {
                return AppProtectionMode.StrictLockdown;
            }

            if (EffectiveNewAppGuardEnforcementMode != GuardEnforcementMode.Off ||
                EffectiveUnsignedGuardMode != GuardEnforcementMode.Off)
            {
                return AppProtectionMode.SmartProtection;
            }

            return AppProtectionMode.Off;
        }
    }

    /// <summary>
    /// Effective handling for eligible unknown validly signed non-elevated apps in Smart Protection:
    /// StrictLockdown always enforces BlockCompletely; SmartProtection defaults to KeepOffline on new installs
    /// while preserving BlockCompletely on upgrades from prior versions.
    /// </summary>
    public UnknownSignedAppHandling EffectiveUnknownSignedAppBehavior =>
        EffectiveProtectionMode == AppProtectionMode.StrictLockdown
            ? UnknownSignedAppHandling.BlockCompletely
            : (UnknownSignedAppBehavior ?? UnknownSignedAppHandling.BlockCompletely);

    /// <summary>
    /// Backward-compatible effective enforcement mode for Block Unsigned / Tampered protection.
    /// Legacy v1.0.6 configs with BlockUnsignedOrTamperedApps = true and UnsignedGuardMode = Off migrate to Enforce.
    /// </summary>
    public GuardEnforcementMode EffectiveUnsignedGuardMode =>
        ProtectionMode is AppProtectionMode.SmartProtection or AppProtectionMode.StrictLockdown
            ? GuardEnforcementMode.Enforce
            : (UnsignedGuardMode != GuardEnforcementMode.Off
                ? UnsignedGuardMode
                : (BlockUnsignedOrTamperedApps ? GuardEnforcementMode.Enforce : GuardEnforcementMode.Off));

    /// <summary>
    /// Backward-compatible effective enforcement mode for Smart Quarantine (New App Guard).
    /// Legacy v1.0.6 configs with NewAppGuard != Off and NewAppGuardEnforcementMode = Off migrate to Enforce.
    /// </summary>
    public GuardEnforcementMode EffectiveNewAppGuardEnforcementMode =>
        ProtectionMode is AppProtectionMode.SmartProtection or AppProtectionMode.StrictLockdown
            ? GuardEnforcementMode.Enforce
            : (NewAppGuard == NewAppGuardMode.Off
                ? GuardEnforcementMode.Off
                : (NewAppGuardEnforcementMode != GuardEnforcementMode.Off
                    ? NewAppGuardEnforcementMode
                    : GuardEnforcementMode.Enforce));

    public bool IsLocked(DateTimeOffset now) => LockedUntil is { } until && now < until;

    public bool IsAllowanceTemporarilyActive(IEnumerable<string> candidateIdentifiers, DateTimeOffset now)
    {
        if (!DailyAllowance.Enabled || !ActiveAllowanceLease.IsActive(now) || IsLocked(now))
        {
            return false;
        }

        var canonicalEligible = DailyAllowance.EligibleAppIdentifiers
            .Select(PolicyConfiguration.CanonicalAppToken)
            .Where(t => !string.IsNullOrEmpty(t))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        return candidateIdentifiers.Any(c =>
            DailyAllowance.EligibleAppIdentifiers.Contains(c) ||
            canonicalEligible.Contains(PolicyConfiguration.CanonicalAppToken(c)));
    }

    public bool HasActiveRestrictions =>
        FocusModeEnabled || AlwaysBlockedAppIdentifiers.Count > 0 || BlockedAppIdentifiers.Count > 0 ||
        LockedUntil is not null || DailySchedule.Enabled || EffectiveNewAppGuardEnforcementMode != GuardEnforcementMode.Off ||
        EffectiveUnsignedGuardMode != GuardEnforcementMode.Off || EffectiveProtectionMode != AppProtectionMode.Off ||
        IndependentBlockSets.Any(bs => bs.Enabled) || FrozenScreenLockedUntilUtc is not null;

    public bool Equals(AppBlockerPolicy? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return FocusModeEnabled == other.FocusModeEnabled &&
               AlwaysBlockedAppIdentifiers.SetEquals(other.AlwaysBlockedAppIdentifiers) &&
               BlockedAppIdentifiers.SetEquals(other.BlockedAppIdentifiers) &&
               LockedUntil == other.LockedUntil &&
               Equals(DailySchedule, other.DailySchedule) &&
               NewAppGuard == other.NewAppGuard &&
               BlockUnsignedOrTamperedApps == other.BlockUnsignedOrTamperedApps &&
               UnsignedGuardMode == other.UnsignedGuardMode &&
               UnsignedScope == other.UnsignedScope &&
               NewAppGuardEnforcementMode == other.NewAppGuardEnforcementMode &&
               LearningWindowPreset == other.LearningWindowPreset &&
               UnsignedLearningEndsUtc == other.UnsignedLearningEndsUtc &&
               NewAppLearningEndsUtc == other.NewAppLearningEndsUtc &&
               ProtectionMode == other.ProtectionMode &&
               UnknownSignedAppBehavior == other.UnknownSignedAppBehavior &&
               Equals(ActiveInstallWindow, other.ActiveInstallWindow) &&
               DeveloperWorkspaces.SequenceEqual(other.DeveloperWorkspaces) &&
               Equals(StrictAutoLearn, other.StrictAutoLearn) &&
               VolumeWatermarks.SequenceEqual(other.VolumeWatermarks) &&
               ApprovedAppIdentifiers.SetEquals(other.ApprovedAppIdentifiers) &&
               AppTrustRules.SequenceEqual(other.AppTrustRules) &&
               PendingNewAppApprovals.SequenceEqual(other.PendingNewAppApprovals) &&
               BlockedAndQuarantinedApps.SequenceEqual(other.BlockedAndQuarantinedApps) &&
               Equals(DailyAllowance, other.DailyAllowance) &&
               Equals(ActiveAllowanceLease, other.ActiveAllowanceLease) &&
               IndependentBlockSets.SequenceEqual(other.IndependentBlockSets) &&
               FrozenScreenLockedUntilUtc == other.FrozenScreenLockedUntilUtc &&
               FrozenScreenScheduleOverrideUntilUtc == other.FrozenScreenScheduleOverrideUntilUtc;
    }

    public override int GetHashCode() => HashCode.Combine(
        FocusModeEnabled, LockedUntil, DailySchedule, NewAppGuard, EffectiveUnsignedGuardMode, UnsignedScope, EffectiveProtectionMode, EffectiveUnknownSignedAppBehavior);
}

public enum TamperProtectionTier
{
    Off = 0,
    Standard = 1,
    Strict = 2
}

public sealed record ShieldProtectionPolicy
{
    public static IReadOnlySet<string> DefaultBlockedSettingsItems { get; } = new HashSet<string>(
        [
            "lock_on:set time automatically",
            "date & time",
            "proxy",
            "vpn",
            "other users",
            "recovery"
        ],
        StringComparer.OrdinalIgnoreCase);

    public bool ServiceDaclHardeningEnabled { get; init; }
    public bool SafeModeRegistrationEnabled { get; init; }
    public bool SystemTimeAndAuthProtectionEnabled { get; init; }
    public CliSelfProtectionLevel CliSelfProtectionLevel { get; init; } = CliSelfProtectionLevel.Balanced;
    public bool BlockShellsAndAdminToolsWhenLocked { get; init; }
    public bool LockEnforcementFilesImmutable { get; init; }
    public bool BlockVpnAndProxyAppsWhenLocked { get; init; }
    public bool ProtectSensitiveSettingsPanesWhenLocked { get; init; }
    public bool DemoteAdminWhileLocked { get; init; }
    public bool BlockVirtualizationAndWslWhenLocked { get; init; }
    public bool BlockRemoteDesktopWhenLocked { get; init; }
    public bool BlockSshTunnelsWhenLocked { get; init; }
    public bool BlockUsbBootAndDiskToolsWhenLocked { get; init; }
    public bool BlockRemovableUsbStorageWhenLocked { get; init; }
    public bool ProtectRecoveryAndBootEntryWhenLocked { get; init; }
    public OsTamperLockOptions OsTamperLocks { get; init; } = new();
    public AppLockerOptions AppLocker { get; init; } = new();
    public TimeSpan? AdminPrivilegeCustomDelay { get; init; }
    public DateTimeOffset? TemporaryAdminWindowUntil { get; init; }
    public HashSet<string> BlockedSettingsItems { get; init; } =
        new(DefaultBlockedSettingsItems, StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, TimeSpan> SettingsRuleCustomDelays { get; init; } =
        new(StringComparer.OrdinalIgnoreCase);

    [JsonIgnore]
    public TamperProtectionTier? EffectiveTamperProtectionTier
    {
        get
        {
            var anyCore = ServiceDaclHardeningEnabled ||
                          SafeModeRegistrationEnabled ||
                          SystemTimeAndAuthProtectionEnabled ||
                          LockEnforcementFilesImmutable ||
                          BlockShellsAndAdminToolsWhenLocked ||
                          ProtectRecoveryAndBootEntryWhenLocked;
            if (!anyCore)
            {
                return TamperProtectionTier.Off;
            }

            var standardCore = ServiceDaclHardeningEnabled &&
                               SafeModeRegistrationEnabled &&
                               SystemTimeAndAuthProtectionEnabled &&
                               LockEnforcementFilesImmutable;
            if (standardCore &&
                BlockShellsAndAdminToolsWhenLocked &&
                CliSelfProtectionLevel == CliSelfProtectionLevel.Strict &&
                ProtectRecoveryAndBootEntryWhenLocked)
            {
                return TamperProtectionTier.Strict;
            }

            if (standardCore &&
                !BlockShellsAndAdminToolsWhenLocked &&
                !ProtectRecoveryAndBootEntryWhenLocked &&
                CliSelfProtectionLevel == CliSelfProtectionLevel.Balanced)
            {
                return TamperProtectionTier.Standard;
            }

            return null;
        }
    }

    public bool HasActiveRestrictions =>
        ServiceDaclHardeningEnabled || SafeModeRegistrationEnabled || SystemTimeAndAuthProtectionEnabled ||
        BlockShellsAndAdminToolsWhenLocked || LockEnforcementFilesImmutable ||
        BlockVpnAndProxyAppsWhenLocked || ProtectSensitiveSettingsPanesWhenLocked || DemoteAdminWhileLocked ||
        BlockVirtualizationAndWslWhenLocked || BlockUsbBootAndDiskToolsWhenLocked ||
        BlockRemovableUsbStorageWhenLocked || ProtectRecoveryAndBootEntryWhenLocked ||
        OsTamperLocks.HasAnyLock || AppLocker.IsEnabled;

    public TimeSpan EffectiveMinimumDelayForSettingsRule(string ruleKey, TimeSpan baseCriticalDelay)
    {
        var effective = baseCriticalDelay;
        if (SettingsRuleCustomDelays.TryGetValue(ruleKey, out var custom) && custom > effective)
        {
            effective = custom;
        }

        return CooldownSettings.Clamp(effective);
    }

    public TimeSpan MaximumActiveSettingsRuleCustomDelay()
    {
        if (SettingsRuleCustomDelays.Count == 0)
        {
            return TimeSpan.Zero;
        }

        return CooldownSettings.Clamp(SettingsRuleCustomDelays.Values.Max());
    }

    public bool Equals(ShieldProtectionPolicy? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return ServiceDaclHardeningEnabled == other.ServiceDaclHardeningEnabled &&
               SafeModeRegistrationEnabled == other.SafeModeRegistrationEnabled &&
               SystemTimeAndAuthProtectionEnabled == other.SystemTimeAndAuthProtectionEnabled &&
               CliSelfProtectionLevel == other.CliSelfProtectionLevel &&
               BlockShellsAndAdminToolsWhenLocked == other.BlockShellsAndAdminToolsWhenLocked &&
               LockEnforcementFilesImmutable == other.LockEnforcementFilesImmutable &&
               BlockVpnAndProxyAppsWhenLocked == other.BlockVpnAndProxyAppsWhenLocked &&
               ProtectSensitiveSettingsPanesWhenLocked == other.ProtectSensitiveSettingsPanesWhenLocked &&
               DemoteAdminWhileLocked == other.DemoteAdminWhileLocked &&
               BlockVirtualizationAndWslWhenLocked == other.BlockVirtualizationAndWslWhenLocked &&
               BlockUsbBootAndDiskToolsWhenLocked == other.BlockUsbBootAndDiskToolsWhenLocked &&
               BlockRemovableUsbStorageWhenLocked == other.BlockRemovableUsbStorageWhenLocked &&
               ProtectRecoveryAndBootEntryWhenLocked == other.ProtectRecoveryAndBootEntryWhenLocked &&
               Equals(OsTamperLocks, other.OsTamperLocks) &&
               Equals(AppLocker, other.AppLocker) &&
               AdminPrivilegeCustomDelay == other.AdminPrivilegeCustomDelay &&
               TemporaryAdminWindowUntil == other.TemporaryAdminWindowUntil &&
               BlockedSettingsItems.SetEquals(other.BlockedSettingsItems) &&
               SettingsRuleCustomDelays.Count == other.SettingsRuleCustomDelays.Count &&
               SettingsRuleCustomDelays.All(kv =>
                   other.SettingsRuleCustomDelays.TryGetValue(kv.Key, out var ov) && kv.Value == ov);
    }

    public override int GetHashCode() => HashCode.Combine(
        ServiceDaclHardeningEnabled, SafeModeRegistrationEnabled, SystemTimeAndAuthProtectionEnabled,
        CliSelfProtectionLevel, BlockShellsAndAdminToolsWhenLocked, LockEnforcementFilesImmutable,
        ProtectSensitiveSettingsPanesWhenLocked, DemoteAdminWhileLocked);
}

public sealed record ProtectedAppEntry
{
    public required string Id { get; init; }
    public required string DisplayName { get; init; }
    public required string ExecutablePath { get; init; }
    public bool ProtectExecutableImmutable { get; init; } = true;
    public DateTimeOffset? UpdateWindowUntil { get; init; }
    public string? PinnedAuthenticodeThumbprint { get; init; }
    public string? PinnedPublisherCn { get; init; }
    public string? LastUpdateVerificationWarning { get; init; }
}

public sealed record ProtectedFolderEntry
{
    public required string Path { get; init; }
    public required string DisplayName { get; init; }
    public FolderProtectionMode Mode { get; init; } = FolderProtectionMode.PreventFolderDeleteAllowAppWrites;
    public DateTimeOffset? UpdateWindowUntil { get; init; }
}

public sealed record ResourceProtectionPolicy
{
    private static readonly HashSet<string> ForbiddenWindowsRoots = new(StringComparer.OrdinalIgnoreCase)
    {
        @"C:\",
        @"C:\Windows",
        @"C:\Windows\System32",
        @"C:\Windows\SysWOW64",
        @"C:\Program Files",
        @"C:\Program Files (x86)",
        @"C:\ProgramData",
        @"C:\Users"
    };

    public List<ProtectedAppEntry> ProtectedApps { get; init; } = [];
    public List<ProtectedFolderEntry> ProtectedFolders { get; init; } = [];

    public bool HasActiveRestrictions => ProtectedApps.Count > 0 || ProtectedFolders.Count > 0;

    public bool Equals(ResourceProtectionPolicy? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return ProtectedApps.SequenceEqual(other.ProtectedApps) &&
               ProtectedFolders.SequenceEqual(other.ProtectedFolders);
    }

    public override int GetHashCode() => HashCode.Combine(ProtectedApps.Count, ProtectedFolders.Count);

    /// <summary>
    /// Rejects critical Windows OS roots, bare drive roots, and bare user profile roots (C:\Users\&lt;name&gt;)
    /// so locking NTFS ACLs can never brick Windows boot or user login.
    /// </summary>
    public static bool IsSafeProtectableFolderPath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return false;
        }

        var trimmed = rawPath.Trim().Replace('/', '\\');
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal) ||
            trimmed.Length < 4 ||
            !char.IsAsciiLetter(trimmed[0]) ||
            trimmed[1] != ':' ||
            trimmed[2] != '\\')
        {
            return false;
        }

        var rawSegments = trimmed.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (rawSegments.Any(s => s is "." or ".."))
        {
            return false;
        }

        string canonical;
        try
        {
            canonical = OperatingSystem.IsWindows()
                ? Path.GetFullPath(trimmed).TrimEnd('\\')
                : trimmed.TrimEnd('\\');
        }
        catch (Exception)
        {
            return false;
        }

        if (canonical.Length <= 2 ||
            canonical.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return false;
        }

        var driveSuffix = canonical[1..]; // e.g. ":\Windows\System32"
        if (driveSuffix.Equals(@":\Windows", StringComparison.OrdinalIgnoreCase) ||
            driveSuffix.StartsWith(@":\Windows\", StringComparison.OrdinalIgnoreCase) ||
            driveSuffix.Equals(@":\Program Files", StringComparison.OrdinalIgnoreCase) ||
            driveSuffix.Equals(@":\Program Files (x86)", StringComparison.OrdinalIgnoreCase) ||
            driveSuffix.Equals(@":\ProgramData", StringComparison.OrdinalIgnoreCase) ||
            driveSuffix.Equals(@":\Users", StringComparison.OrdinalIgnoreCase) ||
            driveSuffix.StartsWith(@":\Program Files\CoreGuard", StringComparison.OrdinalIgnoreCase) ||
            driveSuffix.StartsWith(@":\Program Files (x86)\CoreGuard", StringComparison.OrdinalIgnoreCase) ||
            driveSuffix.StartsWith(@":\ProgramData\CoreGuard", StringComparison.OrdinalIgnoreCase) ||
            driveSuffix.StartsWith(@":\Program Files\CoreVeto", StringComparison.OrdinalIgnoreCase) ||
            driveSuffix.StartsWith(@":\Program Files (x86)\CoreVeto", StringComparison.OrdinalIgnoreCase) ||
            driveSuffix.StartsWith(@":\ProgramData\CoreVeto", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (OperatingSystem.IsWindows())
        {
            var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
            var pfDir = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\');
            var pf86Dir = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).TrimEnd('\\');
            var progDataDir = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData).TrimEnd('\\');

            if ((!string.IsNullOrEmpty(winDir) && (canonical.Equals(winDir, StringComparison.OrdinalIgnoreCase) || canonical.StartsWith(winDir + @"\", StringComparison.OrdinalIgnoreCase))) ||
                (!string.IsNullOrEmpty(pfDir) && (canonical.Equals(pfDir, StringComparison.OrdinalIgnoreCase) || canonical.StartsWith(pfDir + @"\CoreGuard", StringComparison.OrdinalIgnoreCase) || canonical.StartsWith(pfDir + @"\CoreVeto", StringComparison.OrdinalIgnoreCase))) ||
                (!string.IsNullOrEmpty(pf86Dir) && (canonical.Equals(pf86Dir, StringComparison.OrdinalIgnoreCase) || canonical.StartsWith(pf86Dir + @"\CoreGuard", StringComparison.OrdinalIgnoreCase) || canonical.StartsWith(pf86Dir + @"\CoreVeto", StringComparison.OrdinalIgnoreCase))) ||
                (!string.IsNullOrEmpty(progDataDir) && (canonical.Equals(progDataDir, StringComparison.OrdinalIgnoreCase) || canonical.StartsWith(progDataDir + @"\CoreGuard", StringComparison.OrdinalIgnoreCase) || canonical.StartsWith(progDataDir + @"\CoreVeto", StringComparison.OrdinalIgnoreCase))))
            {
                return false;
            }
        }

        // Reject bare <Drive>:\Users\<username>
        var segments = canonical.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 3 &&
            string.Equals(segments[1], "Users", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }
}

public sealed record PolicyConfiguration
{
    private static readonly HashSet<string> CoreProtectedSystemAndSelfTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "coreguard", "coreguardapp", "coreguardservice", "coreguardagent",
        "coreveto", "corevetoapp", "corevetoservice", "corevetoagent",
        "explorer", "csrss", "smss", "wininit", "winlogon", "services", "lsass", "lsaiso",
        "svchost", "dwm", "conhost", "sihost", "ctfmon", "fontdrvhost", "runtimebroker",
        "searchhost", "searchindexer", "startmenuexperiencehost", "shellexperiencehost", "shellhost",
        "lockapp", "logonui", "credentialuibroker", "textinputhost", "applicationframehost",
        "taskhostw", "dllhost", "backgroundtaskhost", "systemsettings", "smartscreen",
        "securityhealthservice", "securityhealthsystray", "sshd", "useroobebroker",
        "ngciso", "bioiso", "audiodg", "spoolsv", "werfault", "rdpclip", "rdpinput",
        "msmpeng", "nissrv", "mpdefendercoreservice", "mpcmdrun",
        "wudfhost", "dashost", "wlanext", "wmiprvse", "trustedinstaller", "tiworker",
        "mousocoreworker", "pickerhost", "comppkgsrv",
        "narrator", "osk", "magnify", "xtacache",
        "chsime", "chxreadingstringime", "imjpuex",
        "tabtip", "officeclicktorun"
    };

    public DnsPolicy Dns { get; init; } = new();
    public WebFilterPolicy WebFilter { get; init; } = new();
    public RemoteBlocklistsPolicy RemoteLists { get; init; } = new();
    public BrowserHardeningPolicy BrowserHardening { get; init; } = new();
    public AppBlockerPolicy AppBlocker { get; init; } = new();
    public ShieldProtectionPolicy Shields { get; init; } = new();
    public ResourceProtectionPolicy ResourceProtection { get; init; } = new();
    public CoreGuard.Core.Security.AccountabilitySettings Accountability { get; init; } = new();
    public BlockNotificationMode BlockNotificationMode { get; init; } = BlockNotificationMode.Compact;

    public bool HasActiveRestrictions =>
        Dns.HasActiveRestrictions ||
        WebFilter.HasActiveRestrictions ||
        RemoteLists.HasActiveRestrictions ||
        BrowserHardening.HasActiveRestrictions ||
        AppBlocker.HasActiveRestrictions ||
        Shields.HasActiveRestrictions ||
        ResourceProtection.HasActiveRestrictions;

    public static string CanonicalAppToken(string candidate)
    {
        var lower = candidate.Trim().ToLowerInvariant();
        if (lower.EndsWith(".exe", StringComparison.Ordinal))
        {
            lower = lower[..^4];
        }
        else if (lower.EndsWith(".app", StringComparison.Ordinal))
        {
            lower = lower[..^4];
        }

        var chars = lower.Where(char.IsLetterOrDigit).ToArray();
        return new string(chars);
    }

    public static bool IsProtectedFromBlocking(string candidate)
    {
        var token = CanonicalAppToken(candidate);
        return !string.IsNullOrEmpty(token) && CoreProtectedSystemAndSelfTokens.Contains(token);
    }
}
