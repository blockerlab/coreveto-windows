using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CoreGuard.App.Services;
using CoreGuard.Core;
using CoreGuard.Core.Dns;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Core.Security;

namespace CoreGuard.App.ViewModels;

public sealed partial class PendingChangeDisplayItem : ObservableObject
{
    public PendingChange Change { get; }
    public Guid Id => Change.Id;
    public string Summary => Change.Summary;
    public PolicyChangeSeverity Severity => Change.Severity;
    public bool IsCritical => Change.Severity == PolicyChangeSeverity.Critical;
    public string TierBadgeText => IsCritical ? "CRITICAL DELAY" : "STANDARD DELAY";
    public DateTimeOffset ReadyAt => Change.ReadyAt;

    [ObservableProperty]
    private string _countdownText = string.Empty;

    public PendingChangeDisplayItem(PendingChange change, DateTimeOffset nowUtc)
    {
        Change = change;
        UpdateCountdown(nowUtc);
    }

    public void UpdateCountdown(DateTimeOffset nowUtc)
    {
        var rem = Change.ReadyAt - nowUtc;
        if (rem <= TimeSpan.Zero)
        {
            CountdownText = Change.AutoApplyWhenReady
                ? "Auto-applying shortly..."
                : "Ready to confirm";
            return;
        }

        var formatted = FormatDuration(rem);
        CountdownText = Change.AutoApplyWhenReady
            ? $"{formatted} • Auto-applies when ready"
            : formatted;
    }

    private static string FormatDuration(TimeSpan ts)
    {
        var totalSecs = Math.Max(1, (int)Math.Ceiling(ts.TotalSeconds));
        var hours = totalSecs / 3600;
        var mins = (totalSecs % 3600) / 60;
        var secs = totalSecs % 60;
        return hours > 0
            ? $"Ready in {hours}h {mins:D2}m {secs:D2}s"
            : $"Ready in {mins}m {secs:D2}s";
    }
}

public sealed record ForcedExtensionDisplayItem(
    string NormalizedRule,
    string DisplayLabel,
    string TargetBrowsers);

public sealed partial class PendingAppApprovalDisplayItem : ObservableObject
{
    public PendingAppApproval Approval { get; }
    public string Token => Approval.Token;
    public string DisplayName => Approval.DisplayName;
    public string ExecutablePath => Approval.ExecutablePath;
    public DateTimeOffset ReadyAtUtc => Approval.ReadyAtUtc;

    [ObservableProperty]
    private string _countdownText = string.Empty;

    public PendingAppApprovalDisplayItem(PendingAppApproval approval, DateTimeOffset nowUtc)
    {
        Approval = approval;
        UpdateCountdown(nowUtc);
    }

    public void UpdateCountdown(DateTimeOffset nowUtc)
    {
        var rem = Approval.ReadyAtUtc - nowUtc;
        if (rem <= TimeSpan.Zero)
        {
            CountdownText = "Ready to approve";
            return;
        }

        var totalSecs = Math.Max(1, (int)Math.Ceiling(rem.TotalSeconds));
        var mins = totalSecs / 60;
        var secs = totalSecs % 60;
        CountdownText = $"Wait {mins}m {secs:D2}s";
    }
}

public sealed partial class InboxAppDisplayItem : ObservableObject
{
    private static readonly ConcurrentDictionary<string, ImageSource?> IconCache = new(StringComparer.OrdinalIgnoreCase);

    public BlockedOrQuarantinedAppEntry Entry { get; private set; }
    public ImageSource? AppIcon { get; private set; }
    public bool HasAppIcon => AppIcon is not null;
    public bool HasNoAppIcon => AppIcon is null;
    public string GroupKey => Entry.GroupKey;
    public string DisplayName => Entry.DisplayName;
    public string RuleBadge => string.IsNullOrWhiteSpace(Entry.RuleBadge) ? Entry.MatchedRule.ToString() : Entry.RuleBadge;
    public string RuleExplanation => Entry.RuleExplanation;
    public string SampleExecutablePath => Entry.SampleExecutablePath;
    public IReadOnlyList<string> HelperExecutablePaths => Entry.HelperExecutablePaths;
    public bool HasHelperExecutables => Entry.HelperExecutablePaths.Count > 0;
    public string HelpersHeaderText => $"Helper executables ({Entry.HelperExecutablePaths.Count})";
    public bool HasParentApp => !string.IsNullOrWhiteSpace(Entry.ParentDisplayName) || !string.IsNullOrWhiteSpace(Entry.ParentAppGroupKey);
    public string ParentAppSummary => !string.IsNullOrWhiteSpace(Entry.ParentDisplayName)
        ? $"Launched by: {Entry.ParentDisplayName}"
        : (!string.IsNullOrWhiteSpace(Entry.ParentAppGroupKey) ? $"Parent group: {Entry.ParentAppGroupKey}" : string.Empty);
    public string HitCountText => Entry.HitCount <= 1 ? "1 hit" : $"{Entry.HitCount} hits";
    public bool WasDryRunAudit => Entry.WasDryRunAudit;
    public bool IsOfflineSandboxed => Entry.IsOfflineSandboxed || Entry.MatchedRule == ProcessRuleId.Tier6OfflineSandbox;
    public bool HasBlockedNetworkDestinations => Entry.BlockedNetworkDestinations.Count > 0;
    public string BlockedNetworkDestinationsSummary => Entry.BlockedNetworkDestinations.Count == 0
        ? string.Empty
        : $"Tried to contact: {string.Join(", ", Entry.BlockedNetworkDestinations.Take(5))}{(Entry.BlockedNetworkDestinations.Count > 5 ? $" (+{Entry.BlockedNetworkDestinations.Count - 5} more)" : string.Empty)}";
    public bool IsTampered => Entry.SignatureStatus == SignatureVerificationStatus.Tampered ||
                              Entry.MatchedRule == ProcessRuleId.Tier4TamperedSignature;
    public bool IsReversibleViaAllow => Entry.IsReversibleViaAllow && !IsTampered;
    public bool IsNonAllowableRule => !IsReversibleViaAllow && !string.IsNullOrWhiteSpace(Entry.DeepLinkSection);
    public bool CanTrustInstallFolder => IsReversibleViaAllow && Entry.CanTrustInstallFolder && !string.IsNullOrWhiteSpace(Entry.InstallFolderRoot);
    public bool CanTrustPublisher => IsReversibleViaAllow &&
                                     Entry.SignatureStatus == SignatureVerificationStatus.Valid &&
                                     !string.IsNullOrWhiteSpace(Entry.SignerCn);
    public bool RequiresMegaPublisherWarning => Entry.RequiresMegaPublisherWarning;
    public string? DeepLinkSection => Entry.DeepLinkSection;
    public string DeepLinkButtonLabel => Entry.DeepLinkSection switch
    {
        "Shields" => "Open System Shields (Cooldown)",
        "BrowserHardening" => "Open Browser Hardening (Cooldown)",
        "FocusSchedules" => "Open Focus & Schedules (Cooldown)",
        "WebFilter" => "Open Web Filter Rules (Cooldown)",
        _ => "Open App Blocker Rules (Cooldown)"
    };
    public string? ShadowedByExplicitRuleWarning => Entry.ShadowedByExplicitRuleWarning;
    public bool HasShadowWarning => !string.IsNullOrWhiteSpace(Entry.ShadowedByExplicitRuleWarning);
    public string LastSeenLocalText => Entry.LastSeenUtc.ToLocalTime().ToString("g", CultureInfo.CurrentCulture);

    public AppTrustScope RecommendedAllowScope
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(Entry.PackageFamilyName))
            {
                return AppTrustScope.MsixPackage;
            }

            if (CanTrustInstallFolder)
            {
                return AppTrustScope.InstallFolder;
            }

            if (Entry.SignatureStatus == SignatureVerificationStatus.Valid &&
                !string.IsNullOrWhiteSpace(Entry.SignerCn) &&
                !string.IsNullOrWhiteSpace(Entry.ProductName) &&
                !AppGroupKeyBuilder.IsGenericProductName(Entry.ProductName))
            {
                return AppTrustScope.PublisherAndProduct;
            }

            return AppTrustScope.ExactBinaryHash;
        }
    }

    public string AllowAppButtonLabel => IsOfflineSandboxed ? "Allow Internet Access" : "Allow App";
    public string KeepBlockedButtonLabel => IsOfflineSandboxed ? "Keep Offline" : "Keep Blocked";

    public bool CanAllowExactBinary => IsReversibleViaAllow &&
                                       !string.IsNullOrWhiteSpace(Entry.Sha256Hash) &&
                                       AppGroupKeyBuilder.IsValidExactBinaryHashValue(Entry.Sha256Hash);

    public string SignatureAndOriginPill
    {
        get
        {
            var sigText = Entry.SignatureStatus switch
            {
                SignatureVerificationStatus.Valid => !string.IsNullOrWhiteSpace(Entry.SignerCn)
                    ? $"Signed by {Entry.SignerCn}"
                    : "Verified Signature",
                SignatureVerificationStatus.Tampered => "TAMPERED SIGNATURE",
                SignatureVerificationStatus.Unsigned => "Unsigned",
                SignatureVerificationStatus.IndeterminateIoError => "Temporarily Locked (Spared)",
                _ => "Unverified"
            };

            if (Entry.MotwZoneId is >= 3)
            {
                var hostPart = !string.IsNullOrWhiteSpace(Entry.MotwHostUrl)
                    ? $" · {Entry.MotwHostUrl}"
                    : string.Empty;
                return $"{sigText} · Downloaded from internet{hostPart}";
            }

            return sigText;
        }
    }



    [ObservableProperty]
    private string _countdownText = string.Empty;

    [ObservableProperty]
    private bool _isReadyToAllow;

    [ObservableProperty]
    private bool _isHelpersExpanded;

    public InboxAppDisplayItem(BlockedOrQuarantinedAppEntry entry, DateTimeOffset nowUtc)
    {
        Entry = entry;
        AppIcon = TryExtractAssociatedAppIcon(entry.SampleExecutablePath);
        UpdateCountdown(nowUtc);
    }

    public void UpdateFrom(BlockedOrQuarantinedAppEntry next, DateTimeOffset nowUtc)
    {
        var pathChanged = !string.Equals(Entry.SampleExecutablePath, next.SampleExecutablePath, StringComparison.OrdinalIgnoreCase);
        var entryChanged = !Entry.Equals(next);
        Entry = next;
        if (pathChanged)
        {
            AppIcon = TryExtractAssociatedAppIcon(next.SampleExecutablePath);
        }

        if (entryChanged)
        {
            // Refresh computed card properties in-place without replacing the item (preserves open Expander state).
            OnPropertyChanged(string.Empty);
        }

        UpdateCountdown(nowUtc);
    }

    public void UpdateCountdown(DateTimeOffset nowUtc)
    {
        if (IsTampered)
        {
            CountdownText = "Cannot allow tampered binary";
            IsReadyToAllow = false;
            return;
        }

        if (!IsReversibleViaAllow)
        {
            CountdownText = "Controlled by Shield / Explicit Rule";
            IsReadyToAllow = false;
            return;
        }

        var rem = Entry.ReadyToAllowAtUtc - nowUtc;
        if (rem > TimeSpan.Zero)
        {
            var totalSecs = Math.Max(1, (int)Math.Ceiling(rem.TotalSeconds));
            var mins = totalSecs / 60;
            var secs = totalSecs % 60;
            CountdownText = WasDryRunAudit
                ? $"Boot Grace · Cooldown wait {mins}m {secs:D2}s"
                : $"Cooldown: wait {mins}m {secs:D2}s";
            IsReadyToAllow = false;
            return;
        }

        CountdownText = WasDryRunAudit
            ? "Learning Mode · Ready to allow"
            : "Cooldown elapsed · Ready to allow";
        IsReadyToAllow = true;
    }

    private static ImageSource? TryExtractAssociatedAppIcon(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return null;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(executablePath);
        if (IconCache.TryGetValue(norm, out var cached))
        {
            return cached;
        }

        ImageSource? extracted = null;
        try
        {
            if (File.Exists(norm))
            {
                using var icon = System.Drawing.Icon.ExtractAssociatedIcon(norm);
                if (icon is not null)
                {
                    var bmp = Imaging.CreateBitmapSourceFromHIcon(
                        icon.Handle,
                        Int32Rect.Empty,
                        BitmapSizeOptions.FromWidthAndHeight(32, 32));
                    bmp.Freeze();
                    extracted = bmp;
                }
            }
        }
        catch
        {
            extracted = null;
        }

        if (IconCache.Count >= 256)
        {
            IconCache.Clear();
        }

        IconCache[norm] = extracted;
        return extracted;
    }

    public override bool Equals(object? obj) =>
        obj is InboxAppDisplayItem other &&
        string.Equals(GroupKey, other.GroupKey, StringComparison.OrdinalIgnoreCase);

    public override int GetHashCode() =>
        StringComparer.OrdinalIgnoreCase.GetHashCode(GroupKey);
}

public sealed partial class BaselineCandidateDisplayItem : ObservableObject
{
    public BaselineAppCandidate Candidate { get; }
    public string GroupKey => Candidate.GroupKey;
    public string DisplayName => Candidate.DisplayName;
    public string SourceCategory => Candidate.SourceCategory;
    public string SampleExecutablePath => Candidate.SampleExecutablePath;
    public bool AlreadyTrusted => Candidate.AlreadyTrusted;
    public string RulePreview => $"{Candidate.SuggestedScope}: {Candidate.Value}";
    public string SignaturePill => Candidate.SignatureStatus switch
    {
        SignatureVerificationStatus.Valid => !string.IsNullOrWhiteSpace(Candidate.SignerCn) ? $"Signed ({Candidate.SignerCn})" : "Valid Signature",
        SignatureVerificationStatus.Unsigned => "Unsigned",
        SignatureVerificationStatus.Tampered => "Tampered (Excluded)",
        _ => "Unknown"
    };

    [ObservableProperty]
    private bool _isSelected;

    public BaselineCandidateDisplayItem(BaselineAppCandidate candidate)
    {
        Candidate = candidate;
        _isSelected = !candidate.AlreadyTrusted && candidate.SignatureStatus != SignatureVerificationStatus.Tampered;
    }
}

public sealed class AppTrustRuleDisplayItem
{
    public AppTrustRule Rule { get; }
    public string Id => Rule.Id;
    public string CanonicalKey => Rule.CanonicalKey;
    public string DisplayName => Rule.DisplayName;
    public string ScopeLabel => Rule.Scope switch
    {
        AppTrustScope.MsixPackage => "MSIX Package",
        AppTrustScope.InstallFolder => "Install Folder",
        AppTrustScope.PublisherAndProduct => "Publisher + Product",
        AppTrustScope.ExactBinaryHash => "Binary SHA-256",
        AppTrustScope.PublisherGlobal => "Global Publisher",
        _ => Rule.Scope.ToString()
    };
    public string Value => Rule.Value;
    public string CoverageSummary
    {
        get
        {
            var parts = new List<string> { "Smart Quarantine" };
            if (Rule.OverridesUnsigned) parts.Add("Unsigned");
            if (Rule.OverridesHeuristicAndWebView) parts.Add("WebView/Heuristic");
            return string.Join(" · ", parts);
        }
    }

    public AppTrustRuleDisplayItem(AppTrustRule rule)
    {
        Rule = rule;
    }

    public override bool Equals(object? obj) =>
        obj is AppTrustRuleDisplayItem other && Rule.Equals(other.Rule);

    public override int GetHashCode() => Rule.GetHashCode();
}

public sealed partial class CategoryPackItem : ObservableObject
{
    public BlocklistCategoryPack Pack { get; }
    public string DisplayName => Pack switch
    {
        BlocklistCategoryPack.SocialMedia => "Social Media",
        BlocklistCategoryPack.VideoStreaming => "Video Streaming",
        BlocklistCategoryPack.GamingAndChat => "Gaming & Chat",
        BlocklistCategoryPack.VpnAndProxies => "VPN & Proxies",
        BlocklistCategoryPack.UnmoderatedAiTools => "Unmoderated AI Tools",
        BlocklistCategoryPack.AdultAndMixed => "Adult & Mixed Content",
        _ => Pack.ToString()
    };

    [ObservableProperty]
    private bool _isEnabled;

    public CategoryPackItem(BlocklistCategoryPack pack, bool isEnabled = false)
    {
        Pack = pack;
        _isEnabled = isEnabled;
    }
}

public sealed partial class MixedServiceItem : ObservableObject
{
    public MixedService Service { get; }
    public string DisplayName => Service switch
    {
        MixedService.XTwitter => "X / Twitter",
        _ => Service.ToString()
    };
    public IReadOnlyList<MixedServiceScope> Scopes { get; } = Enum.GetValues<MixedServiceScope>();

    [ObservableProperty]
    private MixedServiceScope _scope;

    public MixedServiceItem(MixedService service, MixedServiceScope scope = MixedServiceScope.Off)
    {
        Service = service;
        _scope = scope;
    }
}

public sealed record SettingsSearchResult(string Title, int TabIndex, string TabName, string Keywords);

public sealed record StarterSetupSelection(
    bool EnableDns = true,
    bool EnableRemoteLists = true,
    bool EnableBrowserHardening = true,
    bool EnableHostsAndImmutability = true,
    bool EnableSafeModeAndTimeSync = true,
    bool EnableServicePermissionsLock = true,
    QuickSetupDelayPreset DelayPreset = QuickSetupDelayPreset.BalancedRecommended,
    AppProtectionMode ProtectionMode = AppProtectionMode.SmartProtection,
    YouTubeRestrictionMode YouTubeMode = YouTubeRestrictionMode.Moderate,
    bool EnableOsTamperLocks = false);

public sealed partial class MainViewModel : ObservableObject
{
    private static readonly IReadOnlyList<SettingsSearchResult> SearchCatalog =
    [
        new("Quick-Start Wizard, Software Updates & Status", 0, "Dashboard", "wizard setup guide starter recommended status health check for updates install update progress"),
        new("Block Notification Toasts", 7, "Protection & Cooldown", "toast popup notification alert compact detailed off audit"),
        new("Pending Cooldown Changes", 7, "Protection & Cooldown", "cooldown queue pending override passcode confirm cancel auto apply"),
        new("Cooldown Delay & Optional Critical Floor", 7, "Protection & Cooldown", "cooldown delay timer minutes hours tightening"),
        new("Smart Admin Privilege Guard (Standard-User Demotion)", 7, "Protection & Cooldown", "admin demotion uac temporary admin window elevate"),
        new("Emergency Override Passcode", 7, "Protection & Cooldown", "passcode password override recovery"),
        new("Optional OS Locks (Task Manager, Regedit, Win+R, CMD)", 7, "Protection & Cooldown", "task manager regedit registry run dialog control panel settings cmd command prompt disablecmd"),
        new("Enterprise Pre-Launch AppLocker", 7, "Protection & Cooldown", "applocker kernel pre-launch pro enterprise education paths"),
        new("Protect CoreVeto Service Permissions", 7, "Protection & Cooldown", "service permissions lock tamper protect coreguardservice"),
        new("Safe Mode Protection", 7, "Protection & Cooldown", "safeboot safe mode restart reboot"),
        new("System Clock, Auto Time Zone & Defender Tamper Protection", 7, "Protection & Cooldown", "clock time zone timezone auto tz tzutil sync w32tm ntp defender tamper"),
        new("Block Shells & Admin Tools + Allowed Developer Tools", 7, "Protection & Cooldown", "powershell cmd terminal wt shells admin tools developer tools allowed exe signer"),
        new("Block VPN & Proxy Apps", 7, "Protection & Cooldown", "vpn proxy yogadns wireguard nordvpn protonvpn"),
        new("Block Virtualization, WSL & Emulators", 7, "Protection & Cooldown", "vm wsl hyper-v virtualbox vmware docker qemu emulator"),
        new("Block USB Boot Creators & Removable Storage", 7, "Protection & Cooldown", "usb rufus ventoy etcher diskpart flash drive partition"),
        new("Safe Recovery & Boot-Entry Protection", 7, "Protection & Cooldown", "recovery winre bcdedit reagentc boot"),
        new("Lock Hosts & Browser Policy Files", 7, "Protection & Cooldown", "hosts file immutable policies.json"),
        new("Command-Line Self-Protection Strictness", 7, "Protection & Cooldown", "cli powershell strict balanced"),
        new("Hide Windows Settings Pages", 6, "Settings Locks", "hide settings date time proxy vpn other users recovery defender"),
        new("Hardware & Firmware Security Audit", 7, "Protection & Cooldown", "uefi bios secure boot tpm bitlocker hvci"),
        new("Live Screen Picker (F8 / Capture Popup)", 6, "Settings Locks", "element picker screen f8 hotkey lockon lockoff block trapclose toggle"),
        new("Encrypted Filtering DNS (CleanBrowsing, Cloudflare, NextDNS)", 1, "DNS & Firewall", "dns doh cleanbrowsing nextdns cloudflare loopback 127.0.0.1"),
        new("YouTube Filtering (Split-DNS) & Anti-Bypass Options", 1, "DNS & Firewall", "youtube split dns quic smhnr vpn ports captive portal"),
        new("Custom Locked DNS & Hosts Overrides", 1, "DNS & Firewall", "override cname hosts redirect"),
        new("Block Internet for Specific Apps", 1, "DNS & Firewall", "network blocker offline app firewall"),
        new("Remote Blocklist Feeds (14 Live Lists)", 2, "Web & Keywords", "remote lists feeds sync blocklists"),
        new("Web Domains, Category Packs & Mixed Services", 2, "Web & Keywords", "domains url category packs adult social ai mixed services telegram"),
        new("Keyword Filtering & Trusted Scanner Apps", 2, "Web & Keywords", "keyword words scanning scope ignored trusted apps"),
        new("SafeSearch & Search Engine Lock (Google/Bing/DDG/Yandex)", 2, "Web & Keywords", "safesearch search engine yandex google bing duckduckgo"),
        new("Browser Protections, Proxy Lock & Allowed Browsers", 3, "Browsers", "incognito inprivate history devtools guest profile escape about:config allowed browsers proxy proxymode"),
        new("Block Unmanaged Browsers & Embedded WebViews", 3, "Browsers", "unmanaged browser opera vivaldi tor webview2 electron"),
        new("Forced Store Extensions (CoreVeto, uBlock Lite, AdGuard, Blocksi, BlockSite)", 3, "Browsers", "extension chrome web store edge firefox gecko coreveto ublock adguard blocksi blocksite plucky"),
        new("Tamper-Proof App Blocker & Installed App Search", 4, "Apps", "app blocker quarantine auto identity signer sha256 always blocked approved unsigned search installed"),
        new("Focus Mode, Focus-Session Blocked Apps, Commitment Lock & Schedules", 5, "Focus & Schedules", "focus mode focus session blocked apps commitment lock daily schedule bedtime allowance break"),
        new("App & Folder Protector & 15m Update Window", 9, "App & Folder Protector", "folder vault protect app file lock signature update window auto apply"),
        new("Cloud-Synced & Offline Backups, Recovery Card & Release Verification", 10, "Recovery & Backups", "cloud backup onedrive google drive dropbox icloud json import export recovery card verify signature ed25519"),
        new("Smart Content Shield", 2, "Web & Keywords", "smart content shield explicit detection blocked topics safe context exceptions"),
        new("Visual Shield", 3, "Browsers", "visual shield on-device image reel scanner strict mode"),
        new("Telegram Safe Chats", 3, "Browsers", "telegram safe chats allowlist global search mini apps"),
        new("Independent Block Sets", 5, "Focus & Schedules", "independent block sets named app site lock schedules rolling budgets"),
        new("Frozen Screen", 5, "Focus & Schedules", "frozen screen emergency full screen break lock"),
        new("Activity Log & Blocked Events", 8, "Activity Log", "audit log activity events csv json export search")
    ];

    private readonly NamedPipeIpcClient _ipcClient = new();
    private readonly SemaphoreSlim _ipcGate = new(1, 1);
    private readonly HashSet<string> _dirtySections = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<Guid> _seenBlockedEventIds = [];
    private readonly Dictionary<string, string> _extensionNameCache = new(StringComparer.OrdinalIgnoreCase);
    private List<RunningAppOption> _allDiscoveredApps = [];
    private bool _hasInitialBlockedSnapshot;
    private DateTimeOffset _lastToastUtc = DateTimeOffset.MinValue;
    private CancellationTokenSource? _feedbackCts;
    private PolicyEngine _localPolicy = new();
    private bool _isHydratingSnapshot = true;
    private bool _suppressRefreshOverwrite;
    private bool _preserveUnsavedOtherSections;
    private bool _syncingSettingsCheckboxes;
    private AppExecutableIdentity? _lastInspectedApp;

    public MainViewModel()
    {
        foreach (var item in CategoryPackItems)
        {
            item.PropertyChanged += (_, _) => MarkDirtySection("WebFilter");
        }

        foreach (var item in MixedServiceItems)
        {
            item.PropertyChanged += (_, _) => MarkDirtySection("WebFilter");
        }

        SyncSettingsCheckboxesFromInput(_blockedSettingsItemsInput);
        RefreshCloudDrives();
        _ = RefreshRunningAppsAsync();
        _isHydratingSnapshot = false;
    }

    public event Action<BlockedEventRecord, BlockNotificationMode>? NewBlockedEventToast;
    public event Action<TrayFlyoutSummary>? TraySummaryUpdated;
    public event Action<TrayTransitionAlert>? TrayTransitionAlertRaised;

    private ServiceStatusSnapshot? _latestServiceStatus;
    private TrayLockAlertSnapshot? _lastTrayAlertSnapshot;

    public TrayFlyoutSummary CurrentTraySummary { get; private set; } =
        TrayFlyoutSummaryBuilder.Build(null, null, DateTimeOffset.UtcNow);

    public Func<string, string, bool>? ConfirmAction { get; set; }
    public Func<string, int, string, Task<(bool Confirmed, string? Note)>>? RequestUnlockPauseConfirmationAsync { get; set; }
    public Action<string>? CopyTextToClipboardRequested { get; set; }

    public ObservableCollection<string> NavigationTabs { get; } =
    [
        "Dashboard",
        "DNS & Firewall",
        "Web & Keywords",
        "Browsers",
        "Apps",
        "Focus & Schedules",
        "Settings Locks",
        "Protection & Cooldown",
        "Activity Log",
        "App & Folder Protector",
        "Recovery & Backups"
    ];

    public ObservableCollection<string> PrimaryNavigationTabs { get; } =
    [
        "Dashboard",
        "DNS & Firewall",
        "Web & Keywords",
        "Browsers",
        "Apps",
        "Focus & Schedules",
        "Settings Locks",
        "Protection & Cooldown",
        "Activity Log"
    ];

    public ObservableCollection<string> AdvancedNavigationTabs { get; } =
    [
        "App & Folder Protector",
        "Recovery & Backups"
    ];

    public ObservableCollection<PendingChangeDisplayItem> PendingDnsChanges { get; } = [];
    public ObservableCollection<PendingChangeDisplayItem> PendingBrowserChanges { get; } = [];
    public ObservableCollection<PendingChangeDisplayItem> PendingWebFilterChanges { get; } = [];

    public IReadOnlyList<DnsProvider> DnsPresets => DnsProvider.BuiltInPresets;
    public IReadOnlyList<DnsOverrideKind> DnsOverrideKinds { get; } = Enum.GetValues<DnsOverrideKind>();
    public IReadOnlyList<CliSelfProtectionLevel> CliSelfProtectionLevels { get; } = Enum.GetValues<CliSelfProtectionLevel>();
    public IReadOnlyList<string> AuditEventFilterOptions { get; } =
    [
        "All",
        "ProcessTerminated",
        "KeywordMatch",
        "TamperAttempt",
        "DnsBlocked"
    ];
    public IReadOnlyList<int> AdminWindowDurationOptions { get; } = [5, 15, 30, 60];
    public IReadOnlyList<CommandPromptLockMode> CommandPromptLockModes { get; } = Enum.GetValues<CommandPromptLockMode>();
    public IReadOnlyList<AppLockerEnforcementMode> AppLockerModes { get; } = Enum.GetValues<AppLockerEnforcementMode>();
    public IReadOnlyList<FolderProtectionMode> FolderProtectionModes { get; } = Enum.GetValues<FolderProtectionMode>();
    public IReadOnlyList<SearchEngineEnforcementMode> SearchEngineModes { get; } = Enum.GetValues<SearchEngineEnforcementMode>();
    public IReadOnlyList<KeywordBlockingScope> KeywordScopes { get; } = Enum.GetValues<KeywordBlockingScope>();
    public IReadOnlyList<SettingsControlLockMode> ControlLockModes { get; } = Enum.GetValues<SettingsControlLockMode>();
    public IReadOnlyList<AppIdentityRuleMode> AppIdentityModes { get; } = Enum.GetValues<AppIdentityRuleMode>();
    public IReadOnlyList<BlockNotificationMode> BlockNotificationModes { get; } = Enum.GetValues<BlockNotificationMode>();
    public IReadOnlyList<RemoteBlocklistFeed> RemoteFeeds => RemoteBlocklistCatalog.AllFeeds;

    public ObservableCollection<CategoryPackItem> CategoryPackItems { get; } =
        new(Enum.GetValues<BlocklistCategoryPack>().Select(p => new CategoryPackItem(p)));

    public ObservableCollection<MixedServiceItem> MixedServiceItems { get; } =
        new(Enum.GetValues<MixedService>().Select(s => new MixedServiceItem(s)));

    public ObservableCollection<SettingsSearchResult> SettingsSearchResults { get; } = [];
    public ObservableCollection<PendingChangeDisplayItem> PendingChanges { get; } = [];
    public List<PendingChangeDisplayItem> SelectedPendingChangesList { get; } = [];
    public ObservableCollection<AuditEntry> AuditEntries { get; } = [];
    public ObservableCollection<AuditEntry> RecentAuditEntries { get; } = [];
    public ObservableCollection<BlockedEventRecord> RecentBlockedEvents { get; } = [];
    public ObservableCollection<AuditEntry> FilteredAuditEntries { get; } = [];
    public ObservableCollection<BlockedEventRecord> FilteredBlockedEvents { get; } = [];
    public ObservableCollection<ProtectedFolderEntry> ProtectedFolders { get; } = [];
    public ObservableCollection<ProtectedAppEntry> ProtectedApps { get; } = [];
    public ObservableCollection<CustomDnsOverrideRule> CustomDnsOverrides { get; } = [];
    public ObservableCollection<string> NetworkBlockedApps { get; } = [];
    public ObservableCollection<PendingAppApprovalDisplayItem> PendingNewAppApprovals { get; } = [];
    public bool HasPendingNewAppApprovals => PendingNewAppApprovals.Count > 0;
    public ObservableCollection<InboxAppDisplayItem> BlockedAndQuarantinedApps { get; } = [];
    public ObservableCollection<AppTrustRuleDisplayItem> ActiveAppTrustRules { get; } = [];
    public ObservableCollection<BaselineCandidateDisplayItem> BaselineCandidates { get; } = [];
    public ObservableCollection<string> ActiveSettingsGuardRules { get; } = [];
    public ObservableCollection<RunningAppOption> RunningApps { get; } = [];
    public ObservableCollection<RunningAppOption> FilteredFocusApps { get; } = [];
    public ObservableCollection<ForcedExtensionDisplayItem> ForcedExtensionItems { get; } = [];
    public ObservableCollection<CloudDriveLocation> DetectedCloudDrives { get; } = [];

    [ObservableProperty]
    private string _settingsSearchQuery = string.Empty;

    partial void OnSettingsSearchQueryChanged(string value)
    {
        var q = value.Trim();
        SettingsSearchResults.Clear();
        if (string.IsNullOrWhiteSpace(q))
        {
            HasSettingsSearchResults = false;
            return;
        }

        var tokens = q.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var entry in SearchCatalog)
        {
            var searchable = $"{entry.Title} {entry.TabName} {entry.Keywords}";
            if (tokens.All(t => searchable.Contains(t, StringComparison.OrdinalIgnoreCase)))
            {
                SettingsSearchResults.Add(entry);
            }
        }

        var wf = _localPolicy.Configuration.WebFilter;
        foreach (var d in wf.BlockedDomains.OrderBy(s => s, StringComparer.OrdinalIgnoreCase))
        {
            if (tokens.All(t => d.Contains(t, StringComparison.OrdinalIgnoreCase)))
                SettingsSearchResults.Add(new SettingsSearchResult(d, 2, "Blocked domain", d));
        }
        foreach (var p in wf.AllowedWebPatterns.OrderBy(s => s, StringComparer.OrdinalIgnoreCase))
        {
            if (tokens.All(t => p.Contains(t, StringComparison.OrdinalIgnoreCase)))
                SettingsSearchResults.Add(new SettingsSearchResult(p, 2, "Allowed web pattern", p));
        }
        foreach (var kw in wf.BlockedKeywords.OrderBy(s => s, StringComparer.OrdinalIgnoreCase))
        {
            if (tokens.All(t => kw.Contains(t, StringComparison.OrdinalIgnoreCase)))
                SettingsSearchResults.Add(new SettingsSearchResult(kw, 2, "Blocked keyword", kw));
        }
        foreach (var ig in wf.IgnoredKeywords.OrderBy(s => s, StringComparer.OrdinalIgnoreCase))
        {
            if (tokens.All(t => ig.Contains(t, StringComparison.OrdinalIgnoreCase)))
                SettingsSearchResults.Add(new SettingsSearchResult(ig, 2, "Ignored keyword", ig));
        }
        foreach (var st in wf.BrainStrictTopics.OrderBy(s => s, StringComparer.OrdinalIgnoreCase))
        {
            if (tokens.All(t => st.Contains(t, StringComparison.OrdinalIgnoreCase)))
                SettingsSearchResults.Add(new SettingsSearchResult(st, 2, "Smart Shield blocked topic", st));
        }
        foreach (var app in NetworkBlockedApps)
        {
            if (tokens.All(t => app.Contains(t, StringComparison.OrdinalIgnoreCase)))
                SettingsSearchResults.Add(new SettingsSearchResult(app, 4, "Blocked app", app));
        }
        var ab = _localPolicy.Configuration.AppBlocker;
        foreach (var app in ab.AlwaysBlockedAppIdentifiers.Union(ab.BlockedAppIdentifiers).OrderBy(s => s, StringComparer.OrdinalIgnoreCase))
        {
            if (tokens.All(t => app.Contains(t, StringComparison.OrdinalIgnoreCase)))
                SettingsSearchResults.Add(new SettingsSearchResult(app, 4, "Blocked app", app));
        }
        foreach (var app in ab.ApprovedAppIdentifiers.OrderBy(s => s, StringComparer.OrdinalIgnoreCase))
        {
            if (tokens.All(t => app.Contains(t, StringComparison.OrdinalIgnoreCase)))
                SettingsSearchResults.Add(new SettingsSearchResult(app, 4, "Approved app", app));
        }
        foreach (var bs in IndependentBlockSetItems)
        {
            if (tokens.All(t => bs.BlockSet.Name.Contains(t, StringComparison.OrdinalIgnoreCase)))
                SettingsSearchResults.Add(new SettingsSearchResult(bs.BlockSet.Name, 5, "Independent Block Set", bs.BlockSet.Name));
        }
        foreach (var pApp in ProtectedApps)
        {
            var searchable = $"{pApp.DisplayName} {pApp.ExecutablePath} {pApp.Id}";
            if (tokens.All(t => searchable.Contains(t, StringComparison.OrdinalIgnoreCase)))
                SettingsSearchResults.Add(new SettingsSearchResult(pApp.DisplayName, 9, "Protected app", searchable));
        }
        foreach (var pDir in ProtectedFolders)
        {
            var searchable = $"{pDir.DisplayName} {pDir.Path}";
            if (tokens.All(t => searchable.Contains(t, StringComparison.OrdinalIgnoreCase)))
                SettingsSearchResults.Add(new SettingsSearchResult(pDir.DisplayName, 9, "Protected folder", searchable));
        }
        foreach (var ov in CustomDnsOverrides)
        {
            if (tokens.All(t => ov.DomainPattern.Contains(t, StringComparison.OrdinalIgnoreCase)))
                SettingsSearchResults.Add(new SettingsSearchResult(ov.DomainPattern, 1, "DNS override", ov.DomainPattern));
        }

        while (SettingsSearchResults.Count > 24)
        {
            SettingsSearchResults.RemoveAt(SettingsSearchResults.Count - 1);
        }

        HasSettingsSearchResults = SettingsSearchResults.Count > 0;
    }

    [ObservableProperty]
    private bool _hasSettingsSearchResults;

    [ObservableProperty]
    private SettingsSearchResult? _selectedSearchResult;

    partial void OnSelectedSearchResultChanged(SettingsSearchResult? value)
    {
        if (value is null)
        {
            return;
        }

        SelectedTabIndex = value.TabIndex;
        if (value.TabIndex == 6)
        {
            SettingsLockerSubTabIndex = value.Title.Contains("Live Screen Picker", StringComparison.OrdinalIgnoreCase) ? 0 : 1;
        }
        SetFeedback($"Jumped to '{value.Title}' under {value.TabName}.", "Info");
        SettingsSearchQuery = string.Empty;
        SelectedSearchResult = null;
    }

    private bool _syncingSidebarSelection;

    public int NeedsAttentionCount =>
        (ShowDashboardUpdateBanner ? 1 : 0)
        + (HasExtensionTamperAlerts ? 1 : 0)
        + (IsBootCircuitBreakerTripped ? 1 : 0)
        + (IsBootGraceWindowActive ? 1 : 0)
        + (HasInboxApps ? 1 : 0)
        + (HasPendingChanges ? 1 : 0);

    public bool HasNeedsAttention => NeedsAttentionCount > 0;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NeedsAttentionCount), nameof(HasNeedsAttention))]
    private bool _hasPendingChanges;

    [ObservableProperty]
    private bool _hasPendingDnsChanges;

    [ObservableProperty]
    private bool _hasPendingBrowserChanges;

    [ObservableProperty]
    private bool _hasPendingWebFilterChanges;

    [ObservableProperty]
    private int _selectedAdminWindowMinutes = 15;

    [ObservableProperty]
    private int _selectedTabIndex;

    [ObservableProperty]
    private int _selectedPrimaryTabIndex;

    [ObservableProperty]
    private int _selectedAdvancedTabIndex = -1;

    [ObservableProperty]
    private bool _isAdvancedSidebarExpanded;

    [ObservableProperty]
    private int _activeAdvancedToolsCount;

    [ObservableProperty]
    private bool _hasActiveAdvancedTools;

    [ObservableProperty]
    private string _activeAdvancedToolsBadgeText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSettingsElementPickerSubTab))]
    [NotifyPropertyChangedFor(nameof(IsSettingsPresetsSubTab))]
    private int _settingsLockerSubTabIndex = 1;

    public bool IsSettingsElementPickerSubTab => SettingsLockerSubTabIndex == 0;
    public bool IsSettingsPresetsSubTab => SettingsLockerSubTabIndex == 1;

    [ObservableProperty]
    private string _companionExtensionIdInput = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWebFilterSubTab0))]
    [NotifyPropertyChangedFor(nameof(IsWebFilterSubTab1))]
    private int _webFilterSubTabIndex;

    public bool IsWebFilterSubTab0 => WebFilterSubTabIndex == 0;
    public bool IsWebFilterSubTab1 => WebFilterSubTabIndex == 1;

    [RelayCommand]
    private void SetSettingsLockerSubTab(object? parameter)
    {
        if (parameter is int i) SettingsLockerSubTabIndex = i;
        else if (parameter is string s && int.TryParse(s, out var parsed)) SettingsLockerSubTabIndex = parsed;
    }

    [RelayCommand]
    private void SetWebFilterSubTab(object? parameter)
    {
        var next = 0;
        if (parameter is int i) next = i;
        else if (parameter is string s && int.TryParse(s, out var parsed)) next = parsed;
        WebFilterSubTabIndex = Math.Clamp(next, 0, 1);
    }

    partial void OnSelectedPrimaryTabIndexChanged(int value)
    {
        if (_syncingSidebarSelection || value < 0) return;
        _syncingSidebarSelection = true;
        try
        {
            SelectedAdvancedTabIndex = -1;
            SelectedTabIndex = value;
        }
        finally
        {
            _syncingSidebarSelection = false;
        }
    }

    partial void OnSelectedAdvancedTabIndexChanged(int value)
    {
        if (_syncingSidebarSelection || value < 0) return;
        _syncingSidebarSelection = true;
        try
        {
            SelectedPrimaryTabIndex = -1;
            IsAdvancedSidebarExpanded = true;
            SelectedTabIndex = PrimaryNavigationTabs.Count + value;
        }
        finally
        {
            _syncingSidebarSelection = false;
        }
    }

    partial void OnSelectedTabIndexChanged(int value)
    {
        if (!_syncingSidebarSelection)
        {
            _syncingSidebarSelection = true;
            try
            {
                if (value >= 0 && value < PrimaryNavigationTabs.Count)
                {
                    SelectedPrimaryTabIndex = value;
                    SelectedAdvancedTabIndex = -1;
                }
                else if (value >= PrimaryNavigationTabs.Count)
                {
                    SelectedPrimaryTabIndex = -1;
                    SelectedAdvancedTabIndex = value - PrimaryNavigationTabs.Count;
                    IsAdvancedSidebarExpanded = true;
                }
            }
            finally
            {
                _syncingSidebarSelection = false;
            }
        }

        if (!_isHydratingSnapshot && HasUnsavedChanges)
        {
            SetFeedback(
                $"Reminder: {UnsavedChangesBannerText} Click 'Save & Apply Changes' in the bottom bar when ready.",
                "Warning");
        }
    }

    [ObservableProperty]
    private bool _hasUnsavedChanges;

    [ObservableProperty]
    private string _unsavedChangesBannerText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSubmitActions))]
    [NotifyPropertyChangedFor(nameof(CanCheckForUpdates))]
    private bool _isBusy;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSubmitActions))]
    [NotifyPropertyChangedFor(nameof(CanCheckForUpdates))]
    [NotifyPropertyChangedFor(nameof(IsServiceOffline))]
    private bool _isServiceConnected;

    public bool IsServiceOffline => !IsServiceConnected;
    public bool CanSubmitActions => IsServiceConnected && !IsBusy;
    public bool CanCheckForUpdates => CanSubmitActions && !IsUpdateBusy;

    [ObservableProperty]
    private bool _isFeedbackVisible = true;

    [ObservableProperty]
    private string _serviceStatusBadge = "Connecting to service...";

    [ObservableProperty]
    private string _serviceStatusSummary =
        $"Connecting to CoreVeto Service (\\\\.\\pipe\\{CoreGuardConstants.IpcPipeName})";

    [ObservableProperty]
    private string _wfpStatusText = "Inactive";

    [ObservableProperty]
    private string _dnsStatusText = "Off";

    [ObservableProperty]
    private string _agentStatusText = "Standby";

    [ObservableProperty]
    private string _remoteListsStatusText = "Disabled (0 domains)";

    [ObservableProperty]
    private string _step1DnsStatus = "Not active — pick a safe DNS filter & lock DNS";

    [ObservableProperty]
    private string _step2BrowserStatus = "Not active — harden browsers & enforce SafeSearch";

    [ObservableProperty]
    private string _step3ShieldsStatus = "Optional — protect Settings pages & service permissions";

    [ObservableProperty]
    private string _step4PasscodeStatus = "Recommended — set an emergency passcode for recovery";

    [ObservableProperty]
    private string _commitmentLockStatusText = "Unlocked";

    [ObservableProperty]
    private int _totalProcessBlocks;

    [ObservableProperty]
    private int _totalKeywordBlocks;

    [ObservableProperty]
    private int _totalTamperBlocks;

    [ObservableProperty]
    private string _etwStatusText = "Checking...";

    [ObservableProperty]
    private string _appLockerHealthText = "Checking...";

    [ObservableProperty]
    private string _hostsLockStatusText = "Auto-Heal Watcher";

    [ObservableProperty]
    private string _windowsEditionText = "Detecting...";

    [ObservableProperty]
    private string _actionFeedbackMessage = "Ready. Connect or modify any policy below.";

    // "Info", "Success", "Warning", "Error"
    [ObservableProperty]
    private string _feedbackTone = "Info";

    // Cooldown & Anti-Tampering (Tab 1)
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CriticalDelayPreviewText))]
    private string _standardDelayMinutesText = "15";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CriticalDelayPreviewText))]
    private string _criticalDelayMinutesText = "15";


    public string CriticalDelayPreviewText
    {
        get
        {
            if (!double.TryParse(CriticalDelayMinutesText, NumberStyles.Float, CultureInfo.InvariantCulture, out var critMins) ||
                critMins is < 0 or > 2880)
            {
                return "Enter 0–2880 minutes (up to 48 hours)";
            }

            var text = $"= {FormatMinutesPreview(critMins)}";
            if (double.TryParse(StandardDelayMinutesText, NumberStyles.Float, CultureInfo.InvariantCulture, out var stdMins) &&
                stdMins is >= 0 and <= 2880 &&
                critMins < stdMins)
            {
                text += $" • Effective: {FormatMinutesPreview(stdMins)} (never shorter than Standard)";
            }

            return text;
        }
    }

    private static string FormatMinutesPreview(double minutes)
    {
        var rounded = Math.Round(minutes, 2);
        if (rounded <= 0)
        {
            return "0 min (Immediate)";
        }

        if (rounded < 60)
        {
            return $"{rounded:0.##} min";
        }

        var wholeMinutes = (int)Math.Round(rounded);
        var hours = wholeMinutes / 60;
        var remMins = wholeMinutes % 60;
        if (remMins == 0)
        {
            if (hours == 24) return "24 hours (1 day)";
            if (hours == 48) return "48 hours (2 days)";
            return hours == 1 ? "1 hour" : $"{hours} hours";
        }

        return $"{hours}h {remMins}m";
    }

    [ObservableProperty]
    private bool _permitDirectTightening = true;

    [ObservableProperty]
    private bool _demoteAdminWhileLocked;

    [ObservableProperty]
    private string _tempAdminStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasEmergencyPasscode;

    [ObservableProperty]
    private string _passcodeStatusText = "No emergency passcode configured yet";

    [ObservableProperty]
    private bool _disableTaskManager;

    [ObservableProperty]
    private bool _disableRegistryTools;

    [ObservableProperty]
    private CommandPromptLockMode _selectedCommandPromptLock = CommandPromptLockMode.Off;

    [ObservableProperty]
    private bool _hideRunDialog;

    [ObservableProperty]
    private bool _disableControlPanelAndSettings;

    [ObservableProperty]
    private string _exemptShellTokensInput = string.Empty;

    [ObservableProperty]
    private string _customBlockedProcessTokensInput = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAppLockerModeEnabled))]
    private AppLockerEnforcementMode _selectedAppLockerMode = AppLockerEnforcementMode.Off;

    public bool IsAppLockerModeEnabled => SelectedAppLockerMode != AppLockerEnforcementMode.Off;

    [ObservableProperty]
    private bool _appLockerBlockUnmanagedBrowsers = true;

    [ObservableProperty]
    private bool _appLockerBlockAlwaysBlockedApps = true;

    [ObservableProperty]
    private bool _appLockerBlockShells;

    [ObservableProperty]
    private string _appLockerCustomDenyPathsInput = string.Empty;

    [ObservableProperty]
    private string _appLockerCustomAllowPathsInput = string.Empty;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ConfirmSelectedPendingCommand))]
    private PendingChangeDisplayItem? _selectedPendingChange;

    // System Shields & Settings Guard (Tab 2)
    [ObservableProperty]
    private bool _serviceDaclHardeningEnabled;

    [ObservableProperty]
    private bool _safeModeRegistrationEnabled;

    [ObservableProperty]
    private bool _systemTimeAndAuthProtectionEnabled;

    [ObservableProperty]
    private bool _blockShellsAndAdminToolsWhenLocked;

    [ObservableProperty]
    private bool _lockEnforcementFilesImmutable;

    [ObservableProperty]
    private bool _blockVpnAndProxyAppsWhenLocked;

    [ObservableProperty]
    private bool _protectSensitiveSettingsPanesWhenLocked;

    [ObservableProperty]
    private bool _blockVirtualizationAndWslWhenLocked;

    [ObservableProperty]
    private bool _blockRemoteDesktopWhenLocked;

    [ObservableProperty]
    private bool _blockSshTunnelsWhenLocked;

    [ObservableProperty]
    private bool _blockUsbBootAndDiskToolsWhenLocked;

    [ObservableProperty]
    private bool _blockRemovableUsbStorageWhenLocked;

    [ObservableProperty]
    private bool _protectRecoveryAndBootEntryWhenLocked;

    [ObservableProperty]
    private string _hardwareAuditSecureBoot = "Checking...";

    [ObservableProperty]
    private string _hardwareAuditTpm = "Checking...";

    [ObservableProperty]
    private string _hardwareAuditBitLocker = "Checking...";

    [ObservableProperty]
    private string _hardwareAuditSafeBoot = "Checking...";

    [ObservableProperty]
    private string _hardwareAuditWinRe = "Checking...";

    [ObservableProperty]
    private string _hardwareAuditUsbLock = "Off";

    [ObservableProperty]
    private string _hardwareAuditBootMode = "Checking...";

    [ObservableProperty]
    private string _hardwareAuditMemoryIntegrity = "Checking...";

    [ObservableProperty]
    private string _hardwareAuditSafeBootAcl = "Checking...";

    [ObservableProperty]
    private string _hardwareAuditRecommendations = "Click 'Refresh Hardware Audit' to inspect OS and firmware anti-bypass hardening.";

    [ObservableProperty]
    private string _hardwareAuditSummary = "Click 'Refresh Hardware Audit' to inspect UEFI Secure Boot, TPM, BitLocker, WinRE, Boot Mode, HVCI, and SafeBoot readiness.";

    [ObservableProperty]
    private string _activeDnsProviderStatusText = "Currently Active Upstream DNS: CleanBrowsing Family (185.228.168.168)";

    [ObservableProperty]
    private CliSelfProtectionLevel _selectedCliSelfProtectionLevel = CliSelfProtectionLevel.Balanced;

    [ObservableProperty]
    private string _blockedSettingsItemsInput = string.Join(Environment.NewLine, ShieldProtectionPolicy.DefaultBlockedSettingsItems);

    [ObservableProperty]
    private bool _lockSetTimeAutomatically = true;

    [ObservableProperty]
    private bool _hideSettingsDateAndTime = true;

    [ObservableProperty]
    private bool _hideSettingsProxy = true;

    [ObservableProperty]
    private bool _hideSettingsVpn = true;

    [ObservableProperty]
    private bool _hideSettingsWifiAndEthernet;

    [ObservableProperty]
    private bool _hideSettingsOtherUsers = true;

    [ObservableProperty]
    private bool _hideSettingsRecovery = true;

    [ObservableProperty]
    private bool _hideSettingsWindowsUpdate;

    [ObservableProperty]
    private bool _hideSettingsAppsFeatures;

    [ObservableProperty]
    private bool _hideSettingsDefender;

    partial void OnBlockedSettingsItemsInputChanged(string value)
    {
        if (_syncingSettingsCheckboxes) return;
        SyncSettingsCheckboxesFromInput(value);
    }

    partial void OnLockSetTimeAutomaticallyChanged(bool value) => ToggleRawSettingsLine("lock_on:set time automatically", value);
    partial void OnHideSettingsDateAndTimeChanged(bool value) => ToggleBlockedSettingsToken("date & time", value, "dateandtime", "regionformatting");
    partial void OnHideSettingsProxyChanged(bool value) => ToggleBlockedSettingsToken("proxy", value, "network-proxy");
    partial void OnHideSettingsVpnChanged(bool value) => ToggleBlockedSettingsToken("vpn", value, "network-vpn");
    partial void OnHideSettingsWifiAndEthernetChanged(bool value) => ToggleBlockedSettingsToken("wifi & ethernet", value, "network-wifisettings", "network-ethernet");
    partial void OnHideSettingsOtherUsersChanged(bool value) => ToggleBlockedSettingsToken("other users", value, "accounts-otherusers", "accounts-family");
    partial void OnHideSettingsRecoveryChanged(bool value) => ToggleBlockedSettingsToken("recovery", value);
    partial void OnHideSettingsWindowsUpdateChanged(bool value) => ToggleBlockedSettingsToken("windows update", value, "windowsupdate");
    partial void OnHideSettingsAppsFeaturesChanged(bool value) => ToggleBlockedSettingsToken("apps & features", value, "appsfeatures");
    partial void OnHideSettingsDefenderChanged(bool value) => ToggleBlockedSettingsToken("windows defender", value, "windowsdefender");

    // Element Picker / Settings Control Rule Builder (Tab 3)
    [ObservableProperty]
    private bool _isElementPickerActive;

    [ObservableProperty]
    private string _pickerLivePreviewText =
        "Click 'Start Live Screen Picker', hover over any Settings toggle or desktop app button, then press F8 or Ctrl+Shift+Click to capture (Esc to cancel).";

    [ObservableProperty]
    private string _pickerTargetNameInput = "Set time automatically";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPickerAutomationId))]
    private string _pickerCapturedAutomationId = string.Empty;

    public bool HasPickerAutomationId => !string.IsNullOrWhiteSpace(PickerCapturedAutomationId);

    [ObservableProperty]
    private bool _pickerUseAutomationId;

    [ObservableProperty]
    private string _pickerProcessNameInput = string.Empty;

    [ObservableProperty]
    private bool _pickerScopeToApp;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsPickerLockValueMode))]
    [NotifyPropertyChangedFor(nameof(ControlLockModeDescription))]
    private SettingsControlLockMode _selectedControlLockMode = SettingsControlLockMode.LockOn;

    public bool IsPickerLockValueMode => SelectedControlLockMode == SettingsControlLockMode.LockValue;

    public string ControlLockModeDescription => SelectedControlLockMode switch
    {
        SettingsControlLockMode.Block => "Blocks clicks and keyboard toggles on the matching control or Settings page.",
        SettingsControlLockMode.LockOn => "Recommended for switches: keeps the toggle ON and reverts or blocks turning it OFF.",
        SettingsControlLockMode.LockOff => "Keeps the toggle OFF and blocks turning it ON.",
        SettingsControlLockMode.LockValue => "Locks a text/dropdown/slider setting to the required value below.",
        SettingsControlLockMode.TrapClose => "Monitors the matching Settings page and closes or escapes it immediately.",
        _ => string.Empty
    };

    [ObservableProperty]
    private string _pickerLockValueInput = string.Empty;

    [ObservableProperty]
    private string? _selectedSettingsGuardRule;

    // DNS & Firewall (Tab 4)
    [ObservableProperty]
    private DnsProvider _selectedDnsProvider = DnsProvider.CleanBrowsingFamily;

    [ObservableProperty]
    private bool _useCustomDohProvider;

    [ObservableProperty]
    private string _customDohNameInput = "My Custom DoH";

    [ObservableProperty]
    private string _customDohUrlInput = "https://dns.example.com/dns-query";

    [ObservableProperty]
    private string _customDohIpsInput = "1.1.1.3, 1.0.0.3";

    [ObservableProperty]
    private string _dnsProbeResultText = "Click 'Test Selected DNS Provider' to verify ISP reachability before locking DNS.";

    [ObservableProperty]
    private FirewallMode _selectedFirewallMode = FirewallMode.Standard;


    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBrowserDohFallbackEditable))]
    private bool _dnsEnforcementEnabled;

    public bool IsBrowserDohFallbackEditable => !DnsEnforcementEnabled;

    [ObservableProperty]
    private bool _autoBindInterfaceDns = true;

    [ObservableProperty]
    private bool _enforceSafeSearchAtDns = true;

    [ObservableProperty]
    private bool _blockQuicAndDohBypassIps;

    [ObservableProperty]
    private bool _allowQuicCompatibilityOptOut;

    [ObservableProperty]
    private bool _blockVpnTunnelPorts;

    [ObservableProperty]
    private bool _disableSmhnr = true;

    [ObservableProperty]
    private bool _captivePortalBypassAllowed = true;

    // Simplified DNS UX state (cards, NextDNS, Split-DNS YouTube, legacy banners)
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NextDnsValidationText))]
    private string _nextDnsProfileIdInput = string.Empty;

    [ObservableProperty]
    private bool _isNextDnsEditorVisible;

    [ObservableProperty]
    private bool _isCustomDohEditorVisible;

    [ObservableProperty]
    private bool _isPendingDnsTurnOff;

    [ObservableProperty]
    private bool _isPendingDnsProviderSwitch;

    [ObservableProperty]
    private string _pendingDnsSwitchMessage = string.Empty;

    private DnsProvider? _pendingDnsSwitchTarget;

    [ObservableProperty]
    private bool _isLegacyEmergencyLockdownActive;

    [ObservableProperty]
    private string _legacyEmergencyLockdownName = string.Empty;

    [ObservableProperty]
    private bool _isPartialDnsProtectionActive;

    [ObservableProperty]
    private bool _isOnlyQuicOptOutActive;

    [ObservableProperty]
    private string _activeDnsBadgeText = "Off (System Default)";

    [ObservableProperty]
    private bool _isDnsCurrentlyActive;

    [ObservableProperty]
    private string _activeDnsProviderKey = "off";

    [ObservableProperty]
    private bool _isYouTubeSplitDnsActive;

    [ObservableProperty]
    private bool _isYouTubeStrictLegacyActive;

    [ObservableProperty]
    private bool _isYouTubeForceDoHConflict;

    public string NextDnsValidationText
    {
        get
        {
            var raw = NextDnsProfileIdInput?.Trim() ?? string.Empty;
            if (raw.Length == 0) return "Enter your 6-character hex NextDNS Profile ID or paste https://dns.nextdns.io/a1b2c3.";
            var id = DnsProvider.NormalizeNextDnsProfileId(raw);
            return id is not null
                ? $"Validated: https://dns.nextdns.io/{id} (Resolver IPs: {string.Join(", ", DnsProvider.NextDnsServerAddresses)})"
                : "Invalid NextDNS ID. Enter exactly 6 hex characters (e.g. a1b2c3) or a dns.nextdns.io URL.";
        }
    }

    // Simplified Cooldown & Tamper UX state
    [ObservableProperty]
    private string _unifiedDelayMinutesText = "15";

    [ObservableProperty]
    private bool _hasSplitCooldownFloor;

    [ObservableProperty]
    private string _splitCooldownSummaryText = string.Empty;

    [ObservableProperty]
    private string _cooldownSummarySubtitle = "15m cooldown";

    [ObservableProperty]
    private bool _isCooldownAdvancedExpanded;

    [ObservableProperty]
    private bool _isAccountabilityExpanded;

    [ObservableProperty]
    private bool _hasCustodianEnrolled;

    [ObservableProperty]
    private string _custodianStatusText = "No offline P-256 Custodian key enrolled.";

    [ObservableProperty]
    private string _custodianLabelInput = string.Empty;

    [ObservableProperty]
    private string _custodianPublicKeyInput = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ExtractedNtfyTopic))]
    [NotifyPropertyChangedFor(nameof(HasNtfyTopic))]
    private string _witnessWebhookUrlInput = string.Empty;

    public string? ExtractedNtfyTopic => WitnessWebhookValidator.ExtractNtfyTopic(WitnessWebhookUrlInput);
    public bool HasNtfyTopic => !string.IsNullOrWhiteSpace(ExtractedNtfyTopic);

    [ObservableProperty]
    private bool _witnessNotifyOnTamper = true;

    [ObservableProperty]
    private bool _witnessNotifyOnCooldown = true;

    [ObservableProperty]
    private bool _witnessNotifyOnOverride = true;

    [ObservableProperty]
    private bool _witnessNotifyOnUninstall = true;

    [ObservableProperty]
    private string _commitmentNoteInput = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(UnlockPauseDurationLabel))]
    private int _selectedReflectionSeconds;

    public string UnlockPauseDurationLabel =>
        SelectedReflectionSeconds <= 0 ? "Off" : $"{SelectedReflectionSeconds}s";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsUnlockPauseScopeAll))]
    private bool _cooldownReflectionCriticalOnly = true;

    public bool IsUnlockPauseScopeAll
    {
        get => !CooldownReflectionCriticalOnly;
        set
        {
            if (value && CooldownReflectionCriticalOnly)
            {
                CooldownReflectionCriticalOnly = false;
            }
        }
    }

    [ObservableProperty]
    private string _custodianOverrideTokenInput = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NeedsAttentionCount), nameof(HasNeedsAttention))]
    private bool _showDashboardUpdateBanner;

    [ObservableProperty]
    private bool _hasRecentAuditEntries;


    [ObservableProperty]
    private TamperProtectionTier? _effectiveTamperProtectionTier = TamperProtectionTier.Off;

    [ObservableProperty]
    private bool _isTamperTierOff = true;

    [ObservableProperty]
    private bool _isTamperTierStandard;

    [ObservableProperty]
    private bool _isTamperTierStrict;

    [ObservableProperty]
    private bool _isTamperTierCustom;

    // Simplified Browser UX state
    [ObservableProperty]
    private bool _lockBrowserProxyDirect;

    [ObservableProperty]
    private bool _isRecommendedBrowsersActive;

    [ObservableProperty]
    private string _browserCardSummaryText = "Off";

    [ObservableProperty]
    private bool _isLegacyTextOnlyActive;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsKeywordScopeMissingVisibleContent))]
    private bool _remoteListsEnabled;

    [ObservableProperty]
    private string _dnsAllowedDomainsInput = string.Empty;

    [ObservableProperty]
    private string _overrideDomainInput = string.Empty;

    [ObservableProperty]
    private DnsOverrideKind _selectedOverrideKind = DnsOverrideKind.Cname;

    [ObservableProperty]
    private string _overrideTargetInput = string.Empty;

    [ObservableProperty]
    private bool _overrideMirrorToHosts = true;

    [ObservableProperty]
    private CustomDnsOverrideRule? _selectedCustomDnsOverride;

    [ObservableProperty]
    private string _networkBlockedAppPathInput = string.Empty;

    [ObservableProperty]
    private string? _selectedNetworkBlockedApp;

    // Web & Keyword Filter (Tab 5)
    [ObservableProperty]
    private string _keywordFilterStatusText = "Checking active keyword feeds...";

    [ObservableProperty]
    private string _urlTestInput = "https://www.google.com/search?q=test&safe=off";

    [ObservableProperty]
    private string _urlTestResultSummary = "Click 'Test URL' to evaluate against your active CoreVeto policy.";

    [ObservableProperty]
    private string _blockedDomainsInput = string.Empty;

    [ObservableProperty]
    private string _allowedWebPatternsInput = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsKeywordScopeMissingVisibleContent))]
    private string _blockedKeywordsInput = string.Empty;

    [ObservableProperty]
    private string _ignoredKeywordsInput = string.Empty;

    [ObservableProperty]
    private bool _contextBrainEnabled = true;

    [ObservableProperty]
    private string _brainStrictTopicsInput = string.Empty;

    [ObservableProperty]
    private string _brainAllowedContextNotesInput = string.Empty;

    [ObservableProperty]
    private bool _safeSearchEnforced;

    [ObservableProperty]
    private bool _hostsProtectionEnabled;

    [ObservableProperty]
    private bool _autoTrustSafeWindowsApps = true;

    [ObservableProperty]
    private bool _scanTypedTextFields = true;

    [ObservableProperty]
    private string _trustedScannerAppsInput = string.Empty;

    [ObservableProperty]
    private SearchEngineEnforcementMode _selectedSearchEngineMode = SearchEngineEnforcementMode.Unrestricted;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsKeywordScopeMissingVisibleContent))]
    private KeywordBlockingScope _selectedKeywordScope = KeywordBlockingScope.BrowsersOnly;

    public bool IsKeywordScopeMissingVisibleContent =>
        SelectedKeywordScope != KeywordBlockingScope.BrowsersAndWindowContent &&
        (!string.IsNullOrWhiteSpace(BlockedKeywordsInput) ||
         _localPolicy.Configuration.WebFilter.BlockedKeywords.Count > 0 ||
         RemoteListsEnabled ||
         (_latestServiceStatus?.RemoteKeywordCount ?? 0) > 0);

    [RelayCommand]
    private async Task EnableVisibleContentKeywordScopeAsync(CancellationToken cancellationToken)
    {
        SelectedKeywordScope = KeywordBlockingScope.BrowsersAndWindowContent;
        await ApplyWebFilterAsync(cancellationToken);
    }

    // Browser Hardening (Tab 6)
    [ObservableProperty]
    private bool _managedBrowsersEnabled;

    [ObservableProperty]
    private bool _disableIncognito;

    [ObservableProperty]
    private bool _disableHistoryDeletion;

    [ObservableProperty]
    private bool _disableGuestAndProfileCreation;

    [ObservableProperty]
    private bool _disableDeveloperTools;

    [ObservableProperty]
    private bool _blockInternalEscapeRoutes;

    [ObservableProperty]
    private bool _blockUnmanagedBrowsers;

    [ObservableProperty]
    private bool _blockEmbeddedWebViewApps;

    [ObservableProperty]
    private bool _protectForcedExtensionSettingsOnDisk;

    [ObservableProperty]
    private bool _textOnlyNoImagesMode;

    [ObservableProperty]
    private bool _forceBrowserDoH;

    [ObservableProperty]
    private bool _blockInstallerDownloads;

    [ObservableProperty]
    private bool _lockSafeSearchUrlParameters;

    [ObservableProperty]
    private YouTubeRestrictionMode _selectedYouTubeMode = YouTubeRestrictionMode.Unrestricted;

    [ObservableProperty]
    private BlockNotificationMode _selectedBlockNotificationMode = BlockNotificationMode.Compact;

    [ObservableProperty]
    private bool _allowChromeBrowser = true;

    [ObservableProperty]
    private bool _allowEdgeBrowser = true;

    [ObservableProperty]
    private bool _allowBraveBrowser = true;

    [ObservableProperty]
    private bool _allowFirefoxBrowser = true;

    [ObservableProperty]
    private string _extensionRuleInput = string.Empty;

    [ObservableProperty]
    private string _forcedExtensionsInput = string.Empty;

    partial void OnForcedExtensionsInputChanged(string value) => RebuildForcedExtensionItems();

    [ObservableProperty]
    private ForcedExtensionDisplayItem? _selectedForcedExtension;

    [ObservableProperty]
    private string _extensionParsePreview = "Paste a Chrome Web Store URL, Edge Add-ons URL, Firefox Add-ons URL, extension ID, or use a quick preset below.";

    // App Blocker & Schedules (Tabs 7 & 8)
    private bool _isSyncingNewAppControls;
    private string? _pendingInboxHighlightGroupKey;
    private string? _pendingInboxHighlightTarget;

    [ObservableProperty]
    private NewAppGuardMode _selectedNewAppGuard = NewAppGuardMode.Off;

    partial void OnSelectedNewAppGuardChanged(NewAppGuardMode value)
    {
        if (_isHydratingSnapshot || _isSyncingNewAppControls)
        {
            return;
        }

        _isSyncingNewAppControls = true;
        try
        {
            if (value == NewAppGuardMode.Off)
            {
                SelectedNewAppEnforcementMode = GuardEnforcementMode.Off;
            }
            else if (SelectedNewAppEnforcementMode == GuardEnforcementMode.Off)
            {
                SelectedNewAppEnforcementMode = GuardEnforcementMode.AuditLearning;
            }
        }
        finally
        {
            _isSyncingNewAppControls = false;
        }
    }


    [ObservableProperty]
    private string _appPickerSearchText = string.Empty;

    partial void OnAppPickerSearchTextChanged(string value) => ApplyAppPickerFilter();

    [ObservableProperty]
    private string _focusAppPickerSearchText = string.Empty;

    partial void OnFocusAppPickerSearchTextChanged(string value) => ApplyFocusAppPickerFilter();

    [ObservableProperty]
    private bool _focusDistractingAppsOnly = true;

    partial void OnFocusDistractingAppsOnlyChanged(bool value) => ApplyFocusAppPickerFilter();

    [ObservableProperty]
    private RunningAppOption? _selectedFocusAppPickerOption;

    [ObservableProperty]
    private RunningAppOption? _selectedRunningApp;

    partial void OnSelectedRunningAppChanged(RunningAppOption? value)
    {
        if (value is not null)
        {
            _ = InspectAppExecutableAsync(value.ExecutablePath);
        }
    }

    [ObservableProperty]
    private AppIdentityRuleMode _selectedAppIdentityMode = AppIdentityRuleMode.AutoSmartIdentity;


    partial void OnSelectedAppIdentityModeChanged(AppIdentityRuleMode value)
    {
        if (_lastInspectedApp is not null)
        {
            PickedAppRuleToken = AppIdentityInspector.BuildRuleToken(_lastInspectedApp, value);
        }
    }

    [ObservableProperty]
    private string _pickedAppPathInput = string.Empty;

    [ObservableProperty]
    private string _pickedAppRuleToken = string.Empty;

    [ObservableProperty]
    private string _pickedAppIdentitySummary =
        "Pick a running app or browse an .exe to generate a tamper-proof rule (Authenticode publisher, SHA-256 hash, or install folder) that cannot be bypassed by renaming the .exe.";

    [ObservableProperty]
    private bool _blockUnsignedOrTamperedApps;

    [ObservableProperty]
    private GuardEnforcementMode _selectedUnsignedGuardMode = GuardEnforcementMode.Off;

    partial void OnSelectedUnsignedGuardModeChanged(GuardEnforcementMode value)
    {
        if (!_isHydratingSnapshot)
        {
            BlockUnsignedOrTamperedApps = value != GuardEnforcementMode.Off;
        }
    }


    [ObservableProperty]
    private UnsignedEnforcementScope _selectedUnsignedScope = UnsignedEnforcementScope.HighRiskAndMotwOnly;


    // =========================================================================
    // v1.2.0 Unified 3-Mode App Protection, Install New App Window,
    // Strict Auto-Learn Progress & Opt-in Developer Workspaces
    // =========================================================================

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsProtectionModeOff))]
    [NotifyPropertyChangedFor(nameof(IsProtectionModeSmart))]
    [NotifyPropertyChangedFor(nameof(IsProtectionModeStrict))]
    private AppProtectionMode _effectiveAppProtectionMode = AppProtectionMode.Off;

    public bool IsProtectionModeOff => EffectiveAppProtectionMode == AppProtectionMode.Off;
    public bool IsProtectionModeSmart => EffectiveAppProtectionMode == AppProtectionMode.SmartProtection;
    public bool IsProtectionModeStrict => EffectiveAppProtectionMode == AppProtectionMode.StrictLockdown;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsUnknownSignedKeepOffline))]
    [NotifyPropertyChangedFor(nameof(IsUnknownSignedBlockCompletely))]
    private UnknownSignedAppHandling _effectiveUnknownSignedAppBehavior = UnknownSignedAppHandling.KeepOffline;

    public bool IsUnknownSignedKeepOffline => EffectiveUnknownSignedAppBehavior == UnknownSignedAppHandling.KeepOffline;
    public bool IsUnknownSignedBlockCompletely => EffectiveUnknownSignedAppBehavior == UnknownSignedAppHandling.BlockCompletely;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSmartScopeWebOnly))]
    [NotifyPropertyChangedFor(nameof(IsSmartScopeAllNewApps))]
    [NotifyPropertyChangedFor(nameof(SmartScopeDescriptionText))]
    private SmartQuarantineScope _effectiveSmartQuarantineScope = SmartQuarantineScope.AllNewApps;

    public bool IsSmartScopeWebOnly => EffectiveSmartQuarantineScope == SmartQuarantineScope.WebAndDownloaderApps;
    public bool IsSmartScopeAllNewApps => EffectiveSmartQuarantineScope == SmartQuarantineScope.AllNewApps;
    public string SmartScopeDescriptionText => IsSmartScopeWebOnly
        ? "Only new browsers, WebView2/Electron apps, and media/P2P downloaders are quarantined or sandboxed — ordinary offline apps run freely."
        : "Every newly downloaded or post-baseline executable is quarantined or kept offline until approved in App Inbox.";

    [ObservableProperty]
    private int _offlineSandboxedAppCount;

    partial void OnOfflineSandboxedAppCountChanged(int value) => UpdateOfflineSandboxStatusSummary();

    [ObservableProperty]
    private string _offlineSandboxStatusSummary = "Unknown signed apps run offline in a kernel WFP sandbox (loopback only, zero popups until they try to go online). Unsigned binaries are still terminated.";

    private void UpdateOfflineSandboxStatusSummary()
    {
        if (EffectiveAppProtectionMode != AppProtectionMode.SmartProtection)
        {
            return;
        }

        if (EffectiveUnknownSignedAppBehavior == UnknownSignedAppHandling.KeepOffline)
        {
            var liveOfflineNote = OfflineSandboxedAppCount > 0
                ? $" ({OfflineSandboxedAppCount} app(s) currently sandboxed offline)"
                : string.Empty;
            OfflineSandboxStatusSummary =
                $"Validly signed non-elevated unknown apps stay offline (loopback only, Internet & LAN blocked){liveOfflineNote}. Unsigned binaries, elevated apps, WebView2 apps, and risky scripts are still terminated immediately.";
        }
        else
        {
            OfflineSandboxStatusSummary =
                "All unknown apps (signed and unsigned) are terminated immediately and held in the Inbox. Switching back to Keep Offline obeys your Cooldown and Commitment Lock.";
        }
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsInstallWindowInactive))]
    private bool _isInstallWindowActive;

    public bool IsInstallWindowInactive => !IsInstallWindowActive;

    [ObservableProperty]
    private string _installWindowStatusText = string.Empty;

    [ObservableProperty]
    private bool _canStartInstallWindow = true;

    [ObservableProperty]
    private string _installWindowHintText = "Temporarily open a 15, 30, or 60 minute install window for large suites or games. Newly installed apps are registered automatically when the window closes.";

    [ObservableProperty]
    private bool _isStrictAutoLearnActive;

    [ObservableProperty]
    private string _strictAutoLearnStatusText = string.Empty;

    [ObservableProperty]
    private string _newDeveloperWorkspacePath = string.Empty;

    public ObservableCollection<DeveloperWorkspaceEntry> DeveloperWorkspaces { get; } = [];


    [ObservableProperty]
    private GuardEnforcementMode _selectedNewAppEnforcementMode = GuardEnforcementMode.Off;

    partial void OnSelectedNewAppEnforcementModeChanged(GuardEnforcementMode value)
    {
        if (_isHydratingSnapshot || _isSyncingNewAppControls)
        {
            return;
        }

        _isSyncingNewAppControls = true;
        try
        {
            if (value == GuardEnforcementMode.Off)
            {
                SelectedNewAppGuard = NewAppGuardMode.Off;
            }
            else if (SelectedNewAppGuard == NewAppGuardMode.Off)
            {
                SelectedNewAppGuard = NewAppGuardMode.DelayBeforeLaunch;
            }
        }
        finally
        {
            _isSyncingNewAppControls = false;
        }
    }


    [ObservableProperty]
    private AuditLearningWindowPreset _selectedLearningWindowPreset = AuditLearningWindowPreset.Hours24;

    [ObservableProperty]
    private string _learningWindowStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasLearningWindowStatus;

    [ObservableProperty]
    private InboxAppDisplayItem? _selectedInboxApp;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NeedsAttentionCount), nameof(HasNeedsAttention))]
    private bool _hasInboxApps;

    [ObservableProperty]
    private int _inboxAppCount;

    [ObservableProperty]
    private string _inboxBadgeHeadline = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NeedsAttentionCount), nameof(HasNeedsAttention))]
    private bool _isBootCircuitBreakerTripped;

    [ObservableProperty]
    private string _bootCircuitBreakerBannerTitle = "Anti-Brick Safe Mode Active — Tier 6 App Guards Demoted to Learning Mode";

    [ObservableProperty]
    private string _bootCircuitBreakerBannerDetail = string.Empty;

    [ObservableProperty]
    private string _bootCircuitBreakerOffendersText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NeedsAttentionCount), nameof(HasNeedsAttention))]
    private bool _isBootGraceWindowActive;

    [ObservableProperty]
    private string _baselineScanStatusText = "Run an elevated SYSTEM baseline scan to inventory services, MSIX packages, Program Files roots, and scheduled tasks before enforcing Smart Quarantine.";

    [ObservableProperty]
    private bool _hasBaselineCandidates;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ApprovePendingNewAppCommand))]
    private PendingAppApprovalDisplayItem? _selectedPendingNewApp;

    [ObservableProperty]
    private bool _focusModeEnabled;

    [ObservableProperty]
    private string _alwaysBlockedAppsInput = string.Empty;

    [ObservableProperty]
    private string _focusBlockedAppsInput = string.Empty;

    [ObservableProperty]
    private string _approvedAppsInput = string.Empty;

    [ObservableProperty]
    private string _customFocusLockMinutesText = "120";

    [ObservableProperty]
    private bool _scheduleEnabled;

    [ObservableProperty]
    private string _scheduleStartHourText = "22";

    [ObservableProperty]
    private string _scheduleStartMinuteText = "0";

    [ObservableProperty]
    private string _scheduleEndHourText = "6";

    [ObservableProperty]
    private string _scheduleEndMinuteText = "30";

    [ObservableProperty]
    private bool _scheduleInternetBlackout;

    [ObservableProperty]
    private bool _scheduleFocusAppsAndWeb = true;

    [ObservableProperty]
    private bool _dailyAllowanceEnabled;

    [ObservableProperty]
    private string _dailyAllowanceBudgetMinutesText = "15";

    [ObservableProperty]
    private string _dailyAllowanceEligibleAppsInput = string.Empty;

    [ObservableProperty]
    private string _dailyAllowanceStatusText = "Daily Allowance is inactive.";

    // Folder Protector (Tab 9)
    [ObservableProperty]
    private string _folderPathInput = @"C:\Users\Public\ProtectedVault";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FolderProtectionModeDescription))]
    private FolderProtectionMode _selectedFolderProtectionMode = FolderProtectionMode.StrictImmutableVault;

    public string FolderProtectionModeDescription => SelectedFolderProtectionMode switch
    {
        FolderProtectionMode.PreventFolderDeleteAllowAppWrites => "Protects the folder against deletion or renaming while apps can still modify files inside.",
        FolderProtectionMode.PreserveContentsAppendFriendly => "Allows creating new files inside the folder while blocking edits or deletions of existing files.",
        FolderProtectionMode.StrictImmutableVault => "Maximum protection: Prevents renaming, editing, creating, or deleting any file in the folder until a 15m Update Window is granted.",
        _ => string.Empty
    };

    [ObservableProperty]
    private string _folderValidationMessage = "Valid protectable path (safe for file lock protection).";

    [ObservableProperty]
    private ProtectedFolderEntry? _selectedProtectedFolder;

    [ObservableProperty]
    private string _protectedAppPathInput = string.Empty;

    [ObservableProperty]
    private ProtectedAppEntry? _selectedProtectedApp;

    [ObservableProperty]
    private CloudDriveLocation? _selectedCloudDrive;

    [ObservableProperty]
    private string _cloudBackupStatusText = "No local cloud sync folder detected yet.";

    // Recovery & Backups (Tab 10)
    [ObservableProperty]
    private string _backupPreviewJson = string.Empty;

    [ObservableProperty]
    private string _recoveryCardPayloadText = string.Empty;

    [ObservableProperty]
    private string _releasePackagePathInput = string.Empty;

    [ObservableProperty]
    private string _releaseEnvelopePathInput = string.Empty;

    [ObservableProperty]
    private string _releasePublicKeyInput = CoreGuardConstants.ReleaseSigningPublicKeyBase64;

    [ObservableProperty]
    private string _releaseVerificationResultText = "Select a ReleaseSignature.json envelope (and optional package file) to verify Ed25519 signature & SHA-256.";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowInstallUpdateButton))]
    private bool _isUpdateAvailable;

    [ObservableProperty]
    private string _availableUpdateVersion = string.Empty;

    [ObservableProperty]
    private string _updateStatusText = "Checks GitLab Releases every 6 hours automatically (never installs without your approval).";

    [ObservableProperty]
    private string _updateBannerTitle = string.Empty;

    [ObservableProperty]
    private string _updateBannerSubtitle = string.Empty;

    [ObservableProperty]
    private bool _canInstallUpdate;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanCheckForUpdates))]
    [NotifyPropertyChangedFor(nameof(ShowInstallUpdateButton))]
    private bool _isUpdateBusy;

    [ObservableProperty]
    private double _updateProgressValue;

    [ObservableProperty]
    private bool _isUpdateProgressIndeterminate;

    [ObservableProperty]
    private string _updateActionButtonText = "Install Verified Update";

    public bool ShowInstallUpdateButton => IsUpdateAvailable || IsUpdateBusy;

    // Audit Log Filters (Tab 11)
    [ObservableProperty]
    private string _auditSearchText = string.Empty;

    [ObservableProperty]
    private string _selectedAuditEventFilter = "All";

    partial void OnAuditSearchTextChanged(string value) => RefreshAuditFilters();

    partial void OnSelectedAuditEventFilterChanged(string value) => RefreshAuditFilters();

    partial void OnExtensionRuleInputChanged(string value)
    {
        var parsed = BrowserExtensionParser.Parse(value);
        ExtensionParsePreview = parsed is null
            ? "Paste a Chrome Web Store URL, Edge Add-ons URL, Firefox AMO URL, extension ID, or preset."
            : $"{BrowserExtensionParser.DescribeTargetBrowsers(parsed)} | Normalized: {parsed.NormalizedRule}";
    }

    partial void OnFolderPathInputChanged(string value)
    {
        var safe = ResourceProtectionPolicy.IsSafeProtectableFolderPath(value);
        FolderValidationMessage = safe
            ? "Valid protectable path (safe for NTFS protection)."
            : "Blocked for safety: OS roots, C:\\Windows\\*, and bare C:\\Users\\<name> cannot be locked.";
    }

    [RelayCommand]
    private async Task RefreshStatusAsync(CancellationToken cancellationToken)
    {
        await _ipcGate.WaitAsync(cancellationToken);
        try
        {
            await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
        }
        finally
        {
            _ipcGate.Release();
        }
    }

    public async Task AutoRefreshStatusAsync(CancellationToken cancellationToken)
    {
        if (!await _ipcGate.WaitAsync(0, cancellationToken))
        {
            return;
        }

        try
        {
            await RefreshInternalAsync(isAutoRefresh: true, cancellationToken);
        }
        finally
        {
            _ipcGate.Release();
        }
    }

    private async Task RefreshInternalAsync(bool isAutoRefresh, CancellationToken cancellationToken)
    {
        try
        {
            var status = await _ipcClient.GetStatusAsync(cancellationToken);
            if (status is null)
            {
                var svcState = QueryCoreGuardServiceState();
                var err = _ipcClient.LastErrorMessage;
                var offlineReason = svcState switch
                {
                    "NotInstalled" => "CoreGuardService is not installed — run the CoreVeto Setup installer.",
                    "Stopped" => "CoreGuardService is Stopped — click 'Start Service' on the left sidebar to start it.",
                    "StartPending" => "CoreGuardService is starting — retrying automatically...",
                    "Stopping" or "Paused" => $"CoreGuardService is {svcState} — click 'Start Service' to resume it.",
                    "Running" => $"CoreGuardService is running, but IPC failed ({err ?? "connection rejected"}). Make sure CoreGuard.App.exe is running from the installed Program Files folder.",
                    _ => string.IsNullOrWhiteSpace(err)
                        ? "CoreGuardService is offline — click 'Start Service' on the left sidebar."
                        : $"CoreGuardService offline ({err}). Click 'Start Service' to start or repair the service."
                };
                MarkOffline(offlineReason);
                return;
            }

            IsServiceConnected = status.ServiceHealthy;
            ServiceStatusBadge = status.ServiceHealthy ? $"Connected (v{status.Version})" : "Degraded";
            WfpStatusText = status.WfpActive ? "Active (IPv4 + IPv6)" : "Inactive";
            OfflineSandboxedAppCount = status.OfflineSandboxedAppCount;

            if (status.LocalDnsActive)
            {
                var health = status.DnsUpstreamHealthy
                    ? (status.LastDnsLatencyMs > 0 ? $" • {status.LastDnsLatencyMs} ms" : " • Healthy")
                    : " • Upstream Unreachable";
                DnsStatusText = $"Listening (127.0.0.1 / ::1){health}";
            }
            else
            {
                DnsStatusText = "Off";
            }

            RemoteListsStatusText = status.LastRemoteSyncUtc is { } synced
                ? $"{status.RemoteDomainCount:N0} domains • {status.RemoteKeywordCount:N0} keywords • Synced {synced.ToLocalTime():t}"
                : (status.RemoteDomainCount > 0 || status.RemoteKeywordCount > 0
                    ? $"{status.RemoteDomainCount:N0} cached domains • {status.RemoteKeywordCount:N0} cached keywords"
                    : "Not synced yet");

            CommitmentLockStatusText = status.LockedUntil is { } until && until > DateTimeOffset.UtcNow
                ? $"Locked until {until.ToLocalTime():g} ({FormatRemaining(until - DateTimeOffset.UtcNow)})"
                : "Unlocked";

            EtwStatusText = status.EtwProcessMonitorActive
                ? "Active (<5 ms Kernel Monitor)"
                : "1s Polling Fallback";
            IsBootGraceWindowActive = status.BootGraceWindowActive;
            IsBootCircuitBreakerTripped = status.BootCircuitBreakerTripped;
            ApplyParityStatusSnapshot(status);
            if (status.BootCircuitBreakerTripped)
            {
                BootCircuitBreakerBannerDetail =
                    (status.BootCircuitBreakerReason ?? "CoreVeto detected repeated shell or boot-window instability and automatically switched Tier 6 guards to Learning Mode.") +
                    " Core DNS, WFP Firewall, Hosts, Browser Hardening, Cooldowns, and Anti-Tamper remain 100% ENFORCED.";
            }
            AppLockerHealthText = !status.AppLockerSupported
                ? "Enterprise/Ed. Only (Real-Time Monitor Active)"
                : (status.AppLockerActive ? "Active (Enforced)" : "Supported (Disabled)");
            HostsLockStatusText = status.HostsFileLockedImmutable
                ? "Immutable (SYSTEM-only ACL)"
                : "Auto-Heal Watcher";
            WindowsEditionText = string.IsNullOrWhiteSpace(status.WindowsEdition)
                ? "Windows"
                : status.WindowsEdition;

            var snapshot = await _ipcClient.GetPolicySnapshotAsync(cancellationToken);
            if (snapshot is not null)
            {
                ApplyPolicySnapshot(snapshot, overwriteUserEdits: !isAutoRefresh && !_suppressRefreshOverwrite);
            }

            if (!isAutoRefresh)
            {
                await RefreshHardwareAuditInternalAsync(cancellationToken);
            }

            var cfg = snapshot?.Configuration ?? _localPolicy.Configuration;
            var customKwCount = cfg.WebFilter.BlockedKeywords.Count;
            var remoteKwCount = cfg.RemoteLists.Enabled ? status.RemoteKeywordCount : 0;
            var totalKwCount = customKwCount + remoteKwCount;
            var scannerLabel = status.AgentConnected ? "Scanner Active" : "Desktop Agent Standby";
            var scopeLabel = cfg.WebFilter.KeywordScope switch
            {
                KeywordBlockingScope.BrowsersAndWindowContent => "Browser Pages + Desktop Chat Content",
                KeywordBlockingScope.BrowsersAndApps => "Browser Pages + Desktop App Titles",
                _ => "Browser Pages, Titles & URLs"
            };
            KeywordFilterStatusText = totalKwCount == 0
                ? (cfg.RemoteLists.Enabled
                    ? $"{scannerLabel} · Remote Keyword Feeds ON, 0 keywords cached yet — click 'Sync Blocklists Now' or check internet access."
                    : $"{scannerLabel} · 0 keywords loaded (0 custom, Remote Feeds OFF) · Scope: {scopeLabel}")
                : $"{scannerLabel} · {totalKwCount:N0} keywords loaded ({remoteKwCount:N0} remote + {customKwCount:N0} custom) · Scope: {scopeLabel}";

            var agentNeeded = cfg.Shields.ProtectSensitiveSettingsPanesWhenLocked ||
                              cfg.WebFilter.BlockedKeywords.Count > 0 ||
                              cfg.RemoteLists.Enabled;
            AgentStatusText = status.AgentConnected
                ? "Connected (Session 1+)"
                : (agentNeeded
                    ? "Starting / Reconnecting..."
                    : "Standby (starts when Settings Guard, Keywords, or Remote Lists are enabled)");

            ServiceStatusSummary =
                $"CoreVeto v{status.Version} | DNS: {DnsStatusText} | WFP: {WfpStatusText} | ETW: {(status.EtwProcessMonitorActive ? "On" : "Poll")} | Pending: {status.PendingChangeCount}";

            ApplyUpdateStatusSnapshot(
                status.Version,
                status.UpdateAvailable,
                status.AvailableUpdateVersion,
                status.LastUpdateCheckUtc,
                status.UpdateState,
                status.UpdateStatusMessage,
                status.UpdateIsBusy,
                status.UpdateProgressPercent,
                status.UpdateDownloadedBytes,
                status.UpdateTotalBytes);

            _latestServiceStatus = status;
            OnPropertyChanged(nameof(IsKeywordScopeMissingVisibleContent));
            UpdateTraySummaryAndAlerts(status);
        }
        catch (Exception ex)
        {
            MarkOffline($"CoreGuard.Service unreachable ({ex.Message}).");
        }
    }

    private void MarkOffline(string summary)
    {
        IsServiceConnected = false;
        ServiceStatusBadge = "Service Offline";
        ServiceStatusSummary = summary;
        WfpStatusText = "Unknown (Offline)";
        DnsStatusText = "Unknown (Offline)";
        AgentStatusText = "Unknown (Offline)";
        CommitmentLockStatusText = "Service Offline";
        _latestServiceStatus = null;
        UpdateTraySummaryAndAlerts(null);
    }

    private void UpdateTraySummaryAndAlerts(ServiceStatusSnapshot? status)
    {
        var nowUtc = DateTimeOffset.UtcNow;
        var summary = TrayFlyoutSummaryBuilder.Build(status, status is null ? null : _localPolicy, nowUtc);
        CurrentTraySummary = summary;

        if (status is not null)
        {
            var ab = _localPolicy.Configuration.AppBlocker;
            var currentAlertState = new TrayLockAlertSnapshot(
                IsConnected: status.ServiceHealthy,
                BootCircuitBreakerTripped: status.BootCircuitBreakerTripped,
                BootCircuitBreakerReason: status.BootCircuitBreakerReason,
                IsCommitmentLocked: ab.IsLocked(nowUtc) || (status.LockedUntil is { } lu && lu > nowUtc),
                FocusModeEnabled: ab.FocusModeEnabled,
                IsInstallWindowActive: summary.IsInstallWindowActive,
                ReadyToConfirmCount: summary.ReadyToConfirmCount);

            if (_lastTrayAlertSnapshot is not null &&
                _localPolicy.Configuration.BlockNotificationMode != BlockNotificationMode.Off)
            {
                foreach (var alert in TrayLockAlertDetector.DetectTransitionAlerts(_lastTrayAlertSnapshot, currentAlertState))
                {
                    TrayTransitionAlertRaised?.Invoke(alert);
                }
            }

            _lastTrayAlertSnapshot = currentAlertState;
        }
        else if (_lastTrayAlertSnapshot is not null)
        {
            _lastTrayAlertSnapshot = _lastTrayAlertSnapshot with { IsConnected = false };
        }

        TraySummaryUpdated?.Invoke(summary);
    }

    private static string FormatRemaining(TimeSpan ts)
    {
        if (ts.TotalHours >= 1)
            return $"{(int)ts.TotalHours}h {ts.Minutes}m left";
        return $"{Math.Max(1, (int)Math.Ceiling(ts.TotalMinutes))}m left";
    }

    private static string FormatDelayShort(TimeSpan ts)
    {
        var totalMins = (int)Math.Round(ts.TotalMinutes);
        if (totalMins >= 60 && totalMins % 60 == 0)
        {
            return $"{totalMins / 60}h";
        }
        return $"{totalMins}m";
    }

    partial void OnIsAdvancedSidebarExpandedChanged(bool value)
    {
        HasActiveAdvancedTools = ActiveAdvancedToolsCount > 0 && !value;
    }

    private DnsProvider ResolveEffectiveDnsProvider()
    {
        if (IsNextDnsEditorVisible && DnsProvider.CreateNextDns(NextDnsProfileIdInput) is { } nextDns)
        {
            return nextDns;
        }

        if (!UseCustomDohProvider)
        {
            return SelectedDnsProvider;
        }

        var ips = SplitTokens(CustomDohIpsInput).ToArray();
        return DnsProvider.Custom(CustomDohNameInput, CustomDohUrlInput, ips);
    }

    [RelayCommand]
    private async Task SelectDnsPresetAsync(string? key, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(key)) return;
        IsPendingDnsTurnOff = false;
        IsPendingDnsProviderSwitch = false;
        _pendingDnsSwitchTarget = null;

        if (string.Equals(key, "off", StringComparison.OrdinalIgnoreCase))
        {
            IsNextDnsEditorVisible = false;
            IsCustomDohEditorVisible = false;
            if (_localPolicy.Configuration.Dns.HasActiveRestrictions)
            {
                IsPendingDnsTurnOff = true;
            }
            return;
        }

        if (string.Equals(key, "nextdns", StringComparison.OrdinalIgnoreCase))
        {
            IsNextDnsEditorVisible = true;
            IsCustomDohEditorVisible = false;
            return;
        }

        if (string.Equals(key, "custom", StringComparison.OrdinalIgnoreCase))
        {
            IsNextDnsEditorVisible = false;
            IsCustomDohEditorVisible = true;
            UseCustomDohProvider = true;
            return;
        }

        IsNextDnsEditorVisible = false;
        IsCustomDohEditorVisible = false;
        UseCustomDohProvider = false;

        DnsProvider? target = key.ToLowerInvariant() switch
        {
            "cleanbrowsingfamily" => DnsProvider.CleanBrowsingFamily,
            "cloudflarefamily" => DnsProvider.CloudflareFamily,
            "cleanbrowsingadult" => DnsProvider.CleanBrowsingAdult,
            "cleanbrowsingsecurity" => DnsProvider.CleanBrowsingSecurity,
            "adguardfamily" => DnsProvider.AdGuardFamily,
            "controldfamily" => DnsProvider.ControlDFamily,
            "quad9" => DnsProvider.Quad9,
            _ => null
        };
        if (target is null) return;

        SelectedDnsProvider = target;
        if (!_localPolicy.Configuration.Dns.Enabled)
        {
            await SendDnsProviderAndBundleAsync(target, cancellationToken);
        }
        else if (!Equals(target, _localPolicy.Configuration.Dns.Provider))
        {
            _pendingDnsSwitchTarget = target;
            PendingDnsSwitchMessage = $"Switching from {_localPolicy.Configuration.Dns.Provider.DisplayName} to {target.DisplayName} requires a critical cooldown.";
            IsPendingDnsProviderSwitch = true;
        }
    }

    private async Task SendDnsProviderAndBundleAsync(DnsProvider target, CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        try
        {
            var pResp = await SendSingleAsync(IpcCommandType.SetDnsProvider, target, cancellationToken);
            if (!pResp.Ok)
            {
                SetFeedback(pResp.Message ?? "Failed to select DNS provider.", "Error");
                return;
            }
            var bResp = await SendSingleAsync(IpcCommandType.SetDnsProtectionBundle, new SetDnsProtectionBundleDto(true), cancellationToken);
            if (!bResp.Ok)
            {
                SetFeedback(bResp.Message ?? "Failed to enforce DNS filtering.", "Error");
                return;
            }
            SetFeedback(bResp.Message ?? $"Enabled DNS filtering with {target.DisplayName}.", "Success");
            _dirtySections.Remove("Dns");
            await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private async Task SaveNextDnsProviderAsync(CancellationToken cancellationToken)
    {
        var provider = DnsProvider.CreateNextDns(NextDnsProfileIdInput);
        if (provider is null)
        {
            SetFeedback("Enter a valid 6-character hex NextDNS Profile ID or dns.nextdns.io URL.", "Warning");
            return;
        }

        if (!_localPolicy.Configuration.Dns.Enabled)
        {
            await SendDnsProviderAndBundleAsync(provider, cancellationToken);
        }
        else
        {
            await SendMutationAsync(IpcCommandType.SetDnsProvider, provider, cancellationToken);
        }
    }

    [RelayCommand]
    private async Task SaveCustomDohProviderAsync(CancellationToken cancellationToken)
    {
        var ips = SplitTokens(CustomDohIpsInput).ToArray();
        var provider = DnsProvider.Custom(CustomDohNameInput, CustomDohUrlInput, ips);
        if (!provider.TryValidate(out var err))
        {
            SetFeedback(err ?? "Invalid custom DoH configuration.", "Error");
            return;
        }

        if (!_localPolicy.Configuration.Dns.Enabled)
        {
            await SendDnsProviderAndBundleAsync(provider, cancellationToken);
        }
        else
        {
            await SendMutationAsync(IpcCommandType.SetDnsProvider, provider, cancellationToken);
        }
    }

    [RelayCommand]
    private async Task ConfirmPendingDnsTurnOffAsync(CancellationToken cancellationToken)
    {
        IsPendingDnsTurnOff = false;
        await SendMutationAsync(IpcCommandType.SetDnsProtectionBundle, new SetDnsProtectionBundleDto(false), cancellationToken);
    }

    [RelayCommand]
    private async Task ConfirmPendingDnsSwitchAsync(CancellationToken cancellationToken)
    {
        var target = _pendingDnsSwitchTarget;
        _pendingDnsSwitchTarget = null;
        IsPendingDnsProviderSwitch = false;
        if (target is null) return;
        await SendMutationAsync(IpcCommandType.SetDnsProvider, target, cancellationToken);
    }

    [RelayCommand]
    private void CancelPendingDnsAction()
    {
        IsPendingDnsTurnOff = false;
        IsPendingDnsProviderSwitch = false;
        _pendingDnsSwitchTarget = null;
    }

    [RelayCommand]
    private Task TurnOffEmergencyLockdownAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.SetFirewallMode, FirewallMode.StrictAntiBypass, cancellationToken);

    [RelayCommand]
    private Task RestoreFullDnsAntiBypassAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.SetDnsProtectionBundle, new SetDnsProtectionBundleDto(true), cancellationToken);

    [RelayCommand]
    private Task ReblockQuicAsync(CancellationToken cancellationToken)
    {
        var dns = _localPolicy.Configuration.Dns;
        var dto = new DnsOptionsDto(
            DisableSmartMultiHomedNameResolution: dns.DisableSmartMultiHomedNameResolution,
            CaptivePortalBypassAllowed: dns.CaptivePortalBypassAllowed,
            AutoBindInterfaceDns: dns.AutoBindInterfaceDns,
            EnforceSafeSearchAtDns: dns.EnforceSafeSearchAtDns,
            RemoteListsEnabled: _localPolicy.Configuration.RemoteLists.Enabled,
            BlockQuicAndDohBypassIps: dns.BlockQuicAndDohBypassIps,
            BlockVpnTunnelPorts: dns.BlockVpnTunnelPorts,
            AllowQuicCompatibilityOptOut: false);
        return SendMutationAsync(IpcCommandType.SetDnsOptions, dto, cancellationToken);
    }

    [RelayCommand]
    private async Task SetYouTubeModeQuickAsync(string? modeName, CancellationToken cancellationToken)
    {
        if (!Enum.TryParse<YouTubeRestrictionMode>(modeName, ignoreCase: true, out var mode)) return;
        SelectedYouTubeMode = mode;
        var next = _localPolicy.Configuration.BrowserHardening with { YouTubeMode = mode };
        await SendMutationAsync(IpcCommandType.SetBrowserHardening, next, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyRecommendedBrowsersAsync(CancellationToken cancellationToken)
    {
        var next = _localPolicy.Configuration.BrowserHardening with
        {
            ManagedBrowsersEnabled = true,
            DisableIncognito = true,
            DisableGuestAndProfileCreation = true,
            LockBrowserProxyDirect = true,
            BlockUnapprovedExtensions = true,
            BlockInternalBrowserEscapeRoutes = true,
            LockSafeSearchUrlParameters = true,
            ProtectForcedExtensionSettingsOnDisk = true
        };
        return SendMutationAsync(IpcCommandType.SetBrowserHardening, next, cancellationToken);
    }

    [RelayCommand]
    private Task TurnOffLegacyTextOnlyAsync(CancellationToken cancellationToken)
    {
        TextOnlyNoImagesMode = false;
        var next = _localPolicy.Configuration.BrowserHardening with { TextOnlyNoImagesMode = false };
        return SendMutationAsync(IpcCommandType.SetBrowserHardening, next, cancellationToken);
    }

    [RelayCommand]
    private Task AllowAllBrowsersAsync(CancellationToken cancellationToken)
    {
        var next = _localPolicy.Configuration.BrowserHardening with
        {
            AllowedManagedBrowsers =
            [
                ManagedBrowserKind.Chrome,
                ManagedBrowserKind.Edge,
                ManagedBrowserKind.Brave,
                ManagedBrowserKind.Firefox
            ]
        };
        return SendMutationAsync(IpcCommandType.SetBrowserHardening, next, cancellationToken);
    }

    [RelayCommand]
    private Task SelectSingleBrowserAsync(string? browserName, CancellationToken cancellationToken)
    {
        if (!Enum.TryParse<ManagedBrowserKind>(browserName, ignoreCase: true, out var kind)) return Task.CompletedTask;
        var next = _localPolicy.Configuration.BrowserHardening with
        {
            ManagedBrowsersEnabled = true,
            BlockUnmanagedBrowsers = true,
            AutoDetectHeuristicBrowsers = true,
            AllowedManagedBrowsers = [kind]
        };
        return SendMutationAsync(IpcCommandType.SetBrowserHardening, next, cancellationToken);
    }

    [RelayCommand]
    private void SelectUnifiedDelayPreset(string? minutesStr)
    {
        if (!string.IsNullOrWhiteSpace(minutesStr))
        {
            UnifiedDelayMinutesText = minutesStr;
        }
    }

    [RelayCommand]
    private Task ApplyUnifiedCooldownDelayAsync(CancellationToken cancellationToken)
    {
        if (!double.TryParse(UnifiedDelayMinutesText, NumberStyles.Float, CultureInfo.InvariantCulture, out var mins) ||
            mins is < 0 or > 2880)
        {
            SetFeedback("Enter a Cooldown Delay between 0 and 2880 minutes (up to 48 hours).", "Warning");
            return Task.CompletedTask;
        }

        var wholeMinutes = mins > 0 && mins < 1 ? 1 : (int)Math.Round(mins);
        return SendMutationAsync(IpcCommandType.SetUnifiedCooldownDelay, new SetUnifiedCooldownDelayDto(wholeMinutes), cancellationToken);
    }

    [RelayCommand]
    private void OpenCooldownSplitFloorAdvanced()
    {
        IsCooldownAdvancedExpanded = true;
    }

    [RelayCommand]
    private Task SelectTamperTierAsync(string? tierName, CancellationToken cancellationToken)
    {
        if (!Enum.TryParse<TamperProtectionTier>(tierName, ignoreCase: true, out var tier)) return Task.CompletedTask;
        var s = _localPolicy.Configuration.Shields;
        var dto = tier switch
        {
            TamperProtectionTier.Off => new ShieldsCoreUpdateDto(
                ServiceDaclHardeningEnabled: false,
                SafeModeRegistrationEnabled: false,
                SystemTimeAndAuthProtectionEnabled: false,
                BlockShellsAndAdminToolsWhenLocked: false,
                LockEnforcementFilesImmutable: false,
                BlockVpnAndProxyAppsWhenLocked: s.BlockVpnAndProxyAppsWhenLocked,
                ProtectSensitiveSettingsPanesWhenLocked: s.ProtectSensitiveSettingsPanesWhenLocked,
                CliSelfProtectionLevel: CliSelfProtectionLevel.Balanced,
                BlockedSettingsItems: s.BlockedSettingsItems.ToList(),
                BlockVirtualizationAndWslWhenLocked: s.BlockVirtualizationAndWslWhenLocked,
                BlockUsbBootAndDiskToolsWhenLocked: s.BlockUsbBootAndDiskToolsWhenLocked,
                BlockRemovableUsbStorageWhenLocked: s.BlockRemovableUsbStorageWhenLocked,
                ProtectRecoveryAndBootEntryWhenLocked: false,
                BlockRemoteDesktopWhenLocked: s.BlockRemoteDesktopWhenLocked,
                BlockSshTunnelsWhenLocked: s.BlockSshTunnelsWhenLocked),
            TamperProtectionTier.Standard => new ShieldsCoreUpdateDto(
                ServiceDaclHardeningEnabled: true,
                SafeModeRegistrationEnabled: true,
                SystemTimeAndAuthProtectionEnabled: true,
                BlockShellsAndAdminToolsWhenLocked: false,
                LockEnforcementFilesImmutable: true,
                BlockVpnAndProxyAppsWhenLocked: s.BlockVpnAndProxyAppsWhenLocked,
                ProtectSensitiveSettingsPanesWhenLocked: s.ProtectSensitiveSettingsPanesWhenLocked,
                CliSelfProtectionLevel: CliSelfProtectionLevel.Balanced,
                BlockedSettingsItems: s.BlockedSettingsItems.ToList(),
                BlockVirtualizationAndWslWhenLocked: s.BlockVirtualizationAndWslWhenLocked,
                BlockUsbBootAndDiskToolsWhenLocked: s.BlockUsbBootAndDiskToolsWhenLocked,
                BlockRemovableUsbStorageWhenLocked: s.BlockRemovableUsbStorageWhenLocked,
                ProtectRecoveryAndBootEntryWhenLocked: false,
                BlockRemoteDesktopWhenLocked: s.BlockRemoteDesktopWhenLocked,
                BlockSshTunnelsWhenLocked: s.BlockSshTunnelsWhenLocked),
            _ => new ShieldsCoreUpdateDto(
                ServiceDaclHardeningEnabled: true,
                SafeModeRegistrationEnabled: true,
                SystemTimeAndAuthProtectionEnabled: true,
                BlockShellsAndAdminToolsWhenLocked: true,
                LockEnforcementFilesImmutable: true,
                BlockVpnAndProxyAppsWhenLocked: s.BlockVpnAndProxyAppsWhenLocked,
                ProtectSensitiveSettingsPanesWhenLocked: s.ProtectSensitiveSettingsPanesWhenLocked,
                CliSelfProtectionLevel: CliSelfProtectionLevel.Strict,
                BlockedSettingsItems: s.BlockedSettingsItems.ToList(),
                BlockVirtualizationAndWslWhenLocked: s.BlockVirtualizationAndWslWhenLocked,
                BlockUsbBootAndDiskToolsWhenLocked: s.BlockUsbBootAndDiskToolsWhenLocked,
                BlockRemovableUsbStorageWhenLocked: s.BlockRemovableUsbStorageWhenLocked,
                ProtectRecoveryAndBootEntryWhenLocked: true,
                BlockRemoteDesktopWhenLocked: s.BlockRemoteDesktopWhenLocked,
                BlockSshTunnelsWhenLocked: s.BlockSshTunnelsWhenLocked)
        };
        return SendMutationAsync(IpcCommandType.SetShieldsCore, dto, cancellationToken);
    }

    [RelayCommand]
    private async Task RefreshHardwareAuditAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        try
        {
            await RefreshHardwareAuditInternalAsync(cancellationToken);
            SetFeedback("Refreshed hardware, firmware, and safe recovery security audit.", "Info");
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    private async Task RefreshHardwareAuditInternalAsync(CancellationToken cancellationToken)
    {
        var audit = await _ipcClient.GetHardwareSecurityAuditAsync(cancellationToken);
        if (audit is null)
        {
            return;
        }

        HardwareAuditSecureBoot = audit.SecureBootStatus;
        HardwareAuditTpm = audit.TpmStatus;
        HardwareAuditBitLocker = audit.BitLockerStatus;
        HardwareAuditSafeBoot = audit.SafeBootRegistered ? "Registered (Minimal + Network)" : "Not Registered";
        HardwareAuditWinRe = audit.WinReStatus;
        HardwareAuditUsbLock = audit.UsbStorageLockActive ? "Active (Deny Write + Execute)" : "Off";
        HardwareAuditBootMode = audit.BootMode;
        HardwareAuditMemoryIntegrity = audit.MemoryIntegrityStatus;
        HardwareAuditSafeBootAcl = audit.SafeBootAclHardened ? "Locked (SYSTEM-only ACL)" : "Standard ACL";
        HardwareAuditRecommendations = string.IsNullOrWhiteSpace(audit.ActionableRecommendations)
            ? "All audited OS & firmware security checks look healthy."
            : audit.ActionableRecommendations;
        HardwareAuditSummary = audit.Summary;
    }

    [RelayCommand]
    private async Task TestDnsProviderAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        try
        {
            var provider = ResolveEffectiveDnsProvider();
            if (!provider.TryValidate(out var err))
            {
                DnsProbeResultText = err ?? "Invalid DNS provider configuration.";
                SetFeedback(DnsProbeResultText, "Error");
                return;
            }

            DnsProbeResultText = $"Testing {provider.DisplayName} over direct-IP DoH...";
            var resp = await SendSingleAsync(IpcCommandType.TestDnsProvider, provider, cancellationToken);
            DnsProbeResultText = resp.Message ?? (resp.Ok ? "Reachable." : "Unreachable.");
            SetFeedback(DnsProbeResultText, resp.Ok ? "Success" : "Warning");
        }
        catch (Exception ex)
        {
            DnsProbeResultText = $"Probe failed: {ex.Message}";
            SetFeedback(DnsProbeResultText, "Error");
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private async Task ForceSyncRemoteListsAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        try
        {
            SetFeedback("Syncing 14 remote blocklist feeds + HaGeZi DoH bypass IPs...", "Info");
            var resp = await SendSingleAsync(IpcCommandType.ForceSyncRemoteLists, true, cancellationToken);
            SetFeedback(resp.Message ?? (resp.Ok ? "Synced." : "Sync failed."), resp.Ok ? "Success" : "Error");
            if (resp.Ok)
            {
                await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
            }
        }
        catch (Exception ex)
        {
            SetFeedback($"Sync error: {ex.Message}", "Error");
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private async Task TestUrlAsync(CancellationToken cancellationToken)
    {
        var input = UrlTestInput.Trim();
        if (string.IsNullOrWhiteSpace(input))
        {
            UrlTestResultSummary = "ALLOWED — Enter a URL or domain to test.";
            return;
        }

        UrlEvaluationResult? result = null;
        try
        {
            var resp = await SendSingleAsync(IpcCommandType.EvaluateUrlWithRemote, input, cancellationToken);
            if (resp.Ok && !string.IsNullOrWhiteSpace(resp.PayloadJson))
            {
                result = JsonSerializer.Deserialize<UrlEvaluationResult>(resp.PayloadJson, PolicyEngineJson.Options);
            }
        }
        catch
        {
            // Fall back to local policy evaluation if Service IPC is unavailable.
        }

        result ??= RuleEvaluator.EvaluateUrl(input, _localPolicy.Configuration, DateTimeOffset.Now);
        UrlTestResultSummary = result.IsBlocked
            ? $"BLOCKED — {result.Summary}"
            : $"ALLOWED — {result.Summary}";
    }

    [RelayCommand]
    private Task FetchAndAddExtensionAsync(CancellationToken cancellationToken) =>
        ResolveAndAddExtensionAsync(ExtensionRuleInput, cancellationToken);

    [RelayCommand]
    private Task AddExtensionPresetAsync(string presetName, CancellationToken cancellationToken) =>
        ResolveAndAddExtensionAsync(presetName, cancellationToken);

    [RelayCommand]
    private void RemoveSelectedForcedExtension()
    {
        if (SelectedForcedExtension is null)
        {
            SetFeedback("Select an extension in the Forced Extensions list first.", "Warning");
            return;
        }

        var removed = SelectedForcedExtension;
        var current = SplitRulesSmart(ForcedExtensionsInput);
        current.Remove(removed.NormalizedRule);
        ForcedExtensionsInput = JoinRuleLines(current);
        RebuildForcedExtensionItems();
        SetFeedback($"Removed '{removed.DisplayLabel}' from Forced Extensions. Click Apply Browser Hardening to enforce.", "Info");
    }

    private async Task ResolveAndAddExtensionAsync(string rawInput, CancellationToken cancellationToken)
    {
        var resolved = await BrowserExtensionLookupService.ResolveAsync(rawInput, cancellationToken);
        if (resolved is null)
        {
            SetFeedback("Could not parse extension URL/ID. Try a Chrome/Edge/Firefox store link, extension ID, or preset button.", "Warning");
            return;
        }

        _extensionNameCache[resolved.NormalizedRule] = resolved.DisplayName;
        var current = SplitRulesSmart(ForcedExtensionsInput);
        current.Add(resolved.NormalizedRule);
        ForcedExtensionsInput = JoinRuleLines(current);
        RebuildForcedExtensionItems();

        if (string.Equals(rawInput, ExtensionRuleInput, StringComparison.Ordinal))
        {
            ExtensionRuleInput = string.Empty;
        }

        ExtensionParsePreview = $"{resolved.DisplayName} ({resolved.StoreLabel}) -> {resolved.TargetBrowsers}";
        SetFeedback($"Added '{resolved.DisplayName}' to Forced Extensions. Click Apply Browser Hardening to save.", "Info");
    }

    private void RebuildForcedExtensionItems()
    {
        var selectedRule = SelectedForcedExtension?.NormalizedRule;
        var items = SplitRulesSmart(ForcedExtensionsInput)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .Select(rule =>
            {
                _extensionNameCache.TryGetValue(rule, out var cachedName);
                var (displayLabel, targets) = BrowserExtensionLookupService.FormatDisplayLabel(rule, cachedName);
                return new ForcedExtensionDisplayItem(rule, displayLabel, targets);
            })
            .ToList();
        SyncCollection(ForcedExtensionItems, items, x => x.NormalizedRule, StringComparer.OrdinalIgnoreCase);
        if (selectedRule is not null)
        {
            SelectedForcedExtension = ForcedExtensionItems.FirstOrDefault(x =>
                string.Equals(x.NormalizedRule, selectedRule, StringComparison.OrdinalIgnoreCase));
        }
    }

    [RelayCommand]
    private void AddParsedExtension()
    {
        _ = ResolveAndAddExtensionAsync(ExtensionRuleInput, CancellationToken.None);
    }

    [RelayCommand]
    private void NavigateToTab(object? parameter)
    {
        if (parameter is int idx && idx >= 0 && idx < NavigationTabs.Count)
        {
            SelectedTabIndex = idx;
        }
        else if (parameter is string text &&
                 int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) &&
                 parsed >= 0 &&
                 parsed < NavigationTabs.Count)
        {
            SelectedTabIndex = parsed;
        }
    }

    public void UpdatePickerHoverPreview(PickedUiElement picked)
    {
        var label = !string.IsNullOrWhiteSpace(picked.ElementName)
            ? picked.ElementName
            : (!string.IsNullOrWhiteSpace(picked.AutomationId) ? picked.AutomationId : "(unnamed control)");
        var idSuffix = !string.IsNullOrWhiteSpace(picked.AutomationId)
            ? $" | Id: {picked.AutomationId}"
            : string.Empty;
        var stateSuffix = picked.ToggleIsOn is { } on
            ? $" | Toggle: {(on ? "ON" : "OFF")}"
            : (!string.IsNullOrWhiteSpace(picked.CurrentValue) ? $" | Value: {picked.CurrentValue}" : string.Empty);
        PickerLivePreviewText =
            $"Hovering [{picked.ProcessName}] \"{label}\"{idSuffix} ({picked.ControlType}){stateSuffix} — Press F8 or Ctrl+Shift+Click to capture (Esc to cancel).";
    }

    public void ApplyPickedElement(PickedUiElement picked)
    {
        PickerCapturedAutomationId = picked.AutomationId;
        PickerTargetNameInput = !string.IsNullOrWhiteSpace(picked.ElementName)
            ? picked.ElementName
            : (!string.IsNullOrWhiteSpace(picked.AutomationId) ? picked.AutomationId : picked.WindowTitle);
        PickerUseAutomationId = string.IsNullOrWhiteSpace(picked.ElementName) &&
                                !string.IsNullOrWhiteSpace(picked.AutomationId);
        PickerProcessNameInput = picked.ProcessName;
        PickerScopeToApp = !IsWindowsSettingsHost(picked.ProcessName);

        if (picked.ToggleIsOn == true)
        {
            SelectedControlLockMode = SettingsControlLockMode.LockOn;
        }
        else if (picked.ToggleIsOn == false)
        {
            SelectedControlLockMode = SettingsControlLockMode.LockOff;
        }
        else if (!string.IsNullOrWhiteSpace(picked.CurrentValue))
        {
            SelectedControlLockMode = SettingsControlLockMode.LockValue;
            PickerLockValueInput = picked.CurrentValue;
        }
        else
        {
            SelectedControlLockMode = SettingsControlLockMode.Block;
        }

        var scopeText = PickerScopeToApp && !string.IsNullOrWhiteSpace(PickerProcessNameInput)
            ? $" | Scoped to: {PickerProcessNameInput}"
            : string.Empty;
        PickerLivePreviewText =
            $"Captured: Name=\"{picked.ElementName}\" | AutomationId=\"{picked.AutomationId}\" | Type={picked.ControlType} | App={picked.ProcessName}{scopeText}";
        SetFeedback($"Captured control '{PickerTargetNameInput}'. Review the mode below and click 'Add Control Lock Rule & Enable Settings Guard'.", "Success");
    }

    private static bool IsWindowsSettingsHost(string? processName) =>
        processName is not null &&
        (processName.Equals("SystemSettings", StringComparison.OrdinalIgnoreCase) ||
         processName.Equals("ApplicationFrameHost", StringComparison.OrdinalIgnoreCase) ||
         processName.Equals("mmc", StringComparison.OrdinalIgnoreCase) ||
         processName.Equals("control", StringComparison.OrdinalIgnoreCase) ||
         processName.Equals("rundll32", StringComparison.OrdinalIgnoreCase));

    public void SetPickerStatusMessage(string message, string tone = "Info") =>
        SetFeedback(message, tone);

    [RelayCommand]
    private async Task AddEncodedSettingsRuleAsync(CancellationToken cancellationToken)
    {
        var effectiveTerm = PickerUseAutomationId && !string.IsNullOrWhiteSpace(PickerCapturedAutomationId)
            ? PickerCapturedAutomationId.Trim()
            : PickerTargetNameInput.Trim();

        if (string.IsNullOrWhiteSpace(effectiveTerm))
        {
            SetFeedback("Enter a Settings page or app control label first, or use the Live Screen Picker.", "Warning");
            return;
        }

        if (SelectedControlLockMode == SettingsControlLockMode.LockValue && string.IsNullOrWhiteSpace(PickerLockValueInput))
        {
            SetFeedback("Enter a Required Value before adding a LockValue rule.", "Warning");
            return;
        }

        var processScope = PickerScopeToApp && !string.IsNullOrWhiteSpace(PickerProcessNameInput)
            ? PickerProcessNameInput.Trim()
            : null;

        await AddSettingsGuardRuleCoreAsync(
            SelectedControlLockMode,
            effectiveTerm,
            SelectedControlLockMode == SettingsControlLockMode.LockValue ? PickerLockValueInput.Trim() : null,
            processScope,
            cancellationToken);
    }

    [RelayCommand]
    private Task AddPresetLockSetTimeAutoAsync(CancellationToken cancellationToken) =>
        AddSettingsGuardRuleCoreAsync(SettingsControlLockMode.LockOn, "Set time automatically", null, null, cancellationToken);

    [RelayCommand]
    private Task AddPresetBlockProxyPageAsync(CancellationToken cancellationToken) =>
        AddSettingsGuardRuleCoreAsync(SettingsControlLockMode.Block, "proxy", null, null, cancellationToken);

    [RelayCommand]
    private Task AddPresetBlockVpnPageAsync(CancellationToken cancellationToken) =>
        AddSettingsGuardRuleCoreAsync(SettingsControlLockMode.Block, "vpn", null, null, cancellationToken);

    [RelayCommand]
    private Task AddPresetBlockDateAndTimePageAsync(CancellationToken cancellationToken) =>
        AddSettingsGuardRuleCoreAsync(SettingsControlLockMode.Block, "date & time", null, null, cancellationToken);

    [RelayCommand]
    private Task AddPresetLockSmartScreenAsync(CancellationToken cancellationToken) =>
        AddSettingsGuardRuleCoreAsync(SettingsControlLockMode.LockOn, "Check apps and files", null, null, cancellationToken);

    [RelayCommand]
    private Task RemoveSelectedSettingsGuardRuleAsync(CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(SelectedSettingsGuardRule))
        {
            SetFeedback("Select an active Settings Guard rule from the list first.", "Warning");
            return Task.CompletedTask;
        }

        var currentShields = _localPolicy.Configuration.Shields;
        var nextItems = currentShields.BlockedSettingsItems
            .Where(r => !string.Equals(r, SelectedSettingsGuardRule, StringComparison.OrdinalIgnoreCase))
            .OrderBy(r => r, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var dto = new ShieldsCoreUpdateDto(
            ServiceDaclHardeningEnabled: currentShields.ServiceDaclHardeningEnabled,
            SafeModeRegistrationEnabled: currentShields.SafeModeRegistrationEnabled,
            SystemTimeAndAuthProtectionEnabled: currentShields.SystemTimeAndAuthProtectionEnabled,
            BlockShellsAndAdminToolsWhenLocked: currentShields.BlockShellsAndAdminToolsWhenLocked,
            LockEnforcementFilesImmutable: currentShields.LockEnforcementFilesImmutable,
            BlockVpnAndProxyAppsWhenLocked: currentShields.BlockVpnAndProxyAppsWhenLocked,
            ProtectSensitiveSettingsPanesWhenLocked: currentShields.ProtectSensitiveSettingsPanesWhenLocked,
            BlockedSettingsItems: nextItems,
            BlockVirtualizationAndWslWhenLocked: currentShields.BlockVirtualizationAndWslWhenLocked,
            CliSelfProtectionLevel: currentShields.CliSelfProtectionLevel,
            BlockUsbBootAndDiskToolsWhenLocked: currentShields.BlockUsbBootAndDiskToolsWhenLocked,
            BlockRemovableUsbStorageWhenLocked: currentShields.BlockRemovableUsbStorageWhenLocked,
            ProtectRecoveryAndBootEntryWhenLocked: currentShields.ProtectRecoveryAndBootEntryWhenLocked,
            BlockRemoteDesktopWhenLocked: currentShields.BlockRemoteDesktopWhenLocked,
            BlockSshTunnelsWhenLocked: currentShields.BlockSshTunnelsWhenLocked);
        return SendMutationAsync(IpcCommandType.SetShieldsCore, dto, cancellationToken);
    }

    private Task AddSettingsGuardRuleCoreAsync(
        SettingsControlLockMode mode,
        string targetTerm,
        string? lockedValue,
        string? processName,
        CancellationToken cancellationToken)
    {
        var encoded = SettingsGuardRules.EncodeRule(mode, targetTerm, lockedValue, processName);
        var currentShields = _localPolicy.Configuration.Shields;
        var nextItems = currentShields.BlockedSettingsItems
            .Append(encoded)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(r => r, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var dto = new ShieldsCoreUpdateDto(
            ServiceDaclHardeningEnabled: currentShields.ServiceDaclHardeningEnabled,
            SafeModeRegistrationEnabled: currentShields.SafeModeRegistrationEnabled,
            SystemTimeAndAuthProtectionEnabled: currentShields.SystemTimeAndAuthProtectionEnabled,
            BlockShellsAndAdminToolsWhenLocked: currentShields.BlockShellsAndAdminToolsWhenLocked,
            LockEnforcementFilesImmutable: currentShields.LockEnforcementFilesImmutable,
            BlockVpnAndProxyAppsWhenLocked: currentShields.BlockVpnAndProxyAppsWhenLocked,
            ProtectSensitiveSettingsPanesWhenLocked: true,
            BlockedSettingsItems: nextItems,
            BlockVirtualizationAndWslWhenLocked: currentShields.BlockVirtualizationAndWslWhenLocked,
            CliSelfProtectionLevel: currentShields.CliSelfProtectionLevel,
            BlockUsbBootAndDiskToolsWhenLocked: currentShields.BlockUsbBootAndDiskToolsWhenLocked,
            BlockRemovableUsbStorageWhenLocked: currentShields.BlockRemovableUsbStorageWhenLocked,
            ProtectRecoveryAndBootEntryWhenLocked: currentShields.ProtectRecoveryAndBootEntryWhenLocked,
            BlockRemoteDesktopWhenLocked: currentShields.BlockRemoteDesktopWhenLocked,
            BlockSshTunnelsWhenLocked: currentShields.BlockSshTunnelsWhenLocked);
        return SendMutationAsync(IpcCommandType.SetShieldsCore, dto, cancellationToken);
    }

    [RelayCommand]
    private async Task ApplyRecommendedStarterSetupAsync(CancellationToken cancellationToken)
    {
        const string summary =
            "This applies CoreVeto's safe Recommended Starter Setup:\n\n" +
            "WILL ENABLE:\n" +
            "• Family-safe encrypted DNS (CleanBrowsing Family + SafeSearch + Auto-Bind DNS)\n" +
            "• Community blocklists & keyword filter feeds\n" +
            "• Browser Hardening (Block Incognito/InPrivate, disable DevTools & internal browser pages, lock SafeSearch URLs, force uBlock Origin Lite)\n" +
            "• Hosts file & browser policy file locking\n" +
            "• Safe Mode survival, online clock tamper sync & CoreVeto service protection\n\n" +
            "KEPT OFF FOR SAFETY:\n" +
            "• Internet Blackout & Allowlist-Only Firewall\n" +
            "• Block Unsigned/Tampered Apps & OS Lockouts (Task Manager, Regedit, CMD)\n\n" +
            "Apply Recommended Starter Setup now?";
        if (!Confirm("Apply Recommended Starter Setup", summary))
        {
            return;
        }

        await ApplyStarterSetupSelectionAsync(new StarterSetupSelection(), cancellationToken);
    }

    public async Task ApplyStarterSetupSelectionAsync(StarterSetupSelection selection, CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        if (!selection.EnableDns &&
            !selection.EnableRemoteLists &&
            !selection.EnableBrowserHardening &&
            !selection.EnableHostsAndImmutability &&
            !selection.EnableSafeModeAndTimeSync &&
            !selection.EnableServicePermissionsLock &&
            selection.ProtectionMode == AppProtectionMode.Off &&
            !selection.EnableOsTamperLocks)
        {
            SetFeedback("Select at least one protection layer in the Setup Wizard to apply.", "Warning");
            return;
        }

        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        var messages = new List<string>();
        var anyQueued = false;
        try
        {
            var cur = _localPolicy.Configuration;
            var curWf = cur.WebFilter;
            var curBh = cur.BrowserHardening;
            var curShields = cur.Shields;

            var curCooldown = _localPolicy.Cooldown;
            var commands = new List<(IpcCommandType Command, object Payload)>();
            var (stdDelay, critDelay, _) = QuickSetupPresetCatalog.ResolveDelays(selection.DelayPreset);
            if (curCooldown.StandardDelay != stdDelay || curCooldown.CriticalMinimumDelay != critDelay)
            {
                commands.Add((IpcCommandType.SetCooldownSettings, new CooldownSettings
                {
                    StandardDelay = stdDelay,
                    CriticalMinimumDelay = critDelay,
                    PermitDirectTightening = true
                }));
            }

            if (selection.EnableDns || selection.EnableRemoteLists)
            {
                if (selection.EnableDns)
                {
                    commands.Add((IpcCommandType.SetDnsProvider, DnsProvider.CleanBrowsingFamily));
                }

                commands.Add((IpcCommandType.SetDnsOptions, new DnsOptionsDto(
                    DisableSmartMultiHomedNameResolution: selection.EnableDns || cur.Dns.DisableSmartMultiHomedNameResolution,
                    CaptivePortalBypassAllowed: selection.EnableDns || cur.Dns.CaptivePortalBypassAllowed,
                    AutoBindInterfaceDns: selection.EnableDns || cur.Dns.AutoBindInterfaceDns,
                    EnforceSafeSearchAtDns: selection.EnableDns || cur.Dns.EnforceSafeSearchAtDns,
                    RemoteListsEnabled: selection.EnableRemoteLists || cur.RemoteLists.Enabled,
                    BlockQuicAndDohBypassIps: cur.Dns.BlockQuicAndDohBypassIps,
                    BlockVpnTunnelPorts: cur.Dns.BlockVpnTunnelPorts)));

                if (selection.EnableDns)
                {
                    commands.Add((IpcCommandType.SetDnsEnabled, true));
                    commands.Add((IpcCommandType.SetFirewallMode, cur.Dns.FirewallMode == FirewallMode.Standard ? FirewallMode.Standard : cur.Dns.FirewallMode));
                }
            }

            if (selection.EnableDns || selection.EnableHostsAndImmutability)
            {
                commands.Add((IpcCommandType.SetWebFilter, curWf with
                {
                    SafeSearchEnforced = selection.EnableDns || curWf.SafeSearchEnforced,
                    HostsProtectionEnabled = selection.EnableHostsAndImmutability || curWf.HostsProtectionEnabled,
                    AutoTrustSafeWindowsApps = true
                }));
            }

            if (selection.EnableBrowserHardening || selection.YouTubeMode != curBh.YouTubeMode)
            {
                commands.Add((IpcCommandType.SetBrowserHardening, curBh with
                {
                    ManagedBrowsersEnabled = selection.EnableBrowserHardening || curBh.ManagedBrowsersEnabled,
                    DisableIncognito = selection.EnableBrowserHardening || curBh.DisableIncognito,
                    DisableGuestAndProfileCreation = selection.EnableBrowserHardening || curBh.DisableGuestAndProfileCreation,
                    DisableDeveloperTools = selection.EnableBrowserHardening || curBh.DisableDeveloperTools,
                    BlockInternalBrowserEscapeRoutes = selection.EnableBrowserHardening || curBh.BlockInternalBrowserEscapeRoutes,
                    ForceBrowserDoH = curBh.ForceBrowserDoH,
                    LockSafeSearchUrlParameters = selection.EnableBrowserHardening || curBh.LockSafeSearchUrlParameters,
                    ProtectForcedExtensionSettingsOnDisk = selection.EnableHostsAndImmutability || curBh.ProtectForcedExtensionSettingsOnDisk,
                    YouTubeMode = selection.YouTubeMode,
                    ForcedExtensions = selection.EnableBrowserHardening
                        ? curBh.ForcedExtensions.Append("uBlock Origin Lite").ToHashSet(StringComparer.OrdinalIgnoreCase)
                        : curBh.ForcedExtensions
                }));
            }

            if (selection.EnableHostsAndImmutability || selection.EnableSafeModeAndTimeSync || selection.EnableServicePermissionsLock)
            {
                commands.Add((IpcCommandType.SetShieldsCore, new ShieldsCoreUpdateDto(
                    ServiceDaclHardeningEnabled: selection.EnableServicePermissionsLock || curShields.ServiceDaclHardeningEnabled,
                    SafeModeRegistrationEnabled: selection.EnableSafeModeAndTimeSync || curShields.SafeModeRegistrationEnabled,
                    SystemTimeAndAuthProtectionEnabled: selection.EnableSafeModeAndTimeSync || curShields.SystemTimeAndAuthProtectionEnabled,
                    BlockShellsAndAdminToolsWhenLocked: curShields.BlockShellsAndAdminToolsWhenLocked,
                    LockEnforcementFilesImmutable: selection.EnableHostsAndImmutability || curShields.LockEnforcementFilesImmutable,
                    BlockVpnAndProxyAppsWhenLocked: curShields.BlockVpnAndProxyAppsWhenLocked,
                    ProtectSensitiveSettingsPanesWhenLocked: curShields.ProtectSensitiveSettingsPanesWhenLocked,
                    BlockedSettingsItems: curShields.BlockedSettingsItems.ToList(),
                    BlockVirtualizationAndWslWhenLocked: curShields.BlockVirtualizationAndWslWhenLocked,
                    CliSelfProtectionLevel: curShields.CliSelfProtectionLevel == CliSelfProtectionLevel.Strict
                        ? CliSelfProtectionLevel.Strict
                        : CliSelfProtectionLevel.Balanced,
                    BlockUsbBootAndDiskToolsWhenLocked: curShields.BlockUsbBootAndDiskToolsWhenLocked,
                    BlockRemovableUsbStorageWhenLocked: curShields.BlockRemovableUsbStorageWhenLocked,
                    ProtectRecoveryAndBootEntryWhenLocked: selection.EnableSafeModeAndTimeSync || curShields.ProtectRecoveryAndBootEntryWhenLocked,
                    BlockRemoteDesktopWhenLocked: curShields.BlockRemoteDesktopWhenLocked,
                    BlockSshTunnelsWhenLocked: curShields.BlockSshTunnelsWhenLocked)));
            }

            if (selection.EnableOsTamperLocks)
            {
                commands.Add((IpcCommandType.SetOsTamperLocks, curShields.OsTamperLocks with
                {
                    DisableTaskManager = true,
                    DisableRegistryTools = true,
                    HideRunDialog = true
                }));
            }

            if (selection.ProtectionMode != AppProtectionMode.Off &&
                selection.ProtectionMode != cur.AppBlocker.EffectiveProtectionMode)
            {
                commands.Add((IpcCommandType.SetAppProtectionMode, new SetAppProtectionModeDto(selection.ProtectionMode)));
            }

            foreach (var (cmd, payload) in commands)
            {
                var resp = await SendSingleAsync(cmd, payload, cancellationToken);
                if (!resp.Ok)
                {
                    SetFeedback(resp.Message ?? $"Failed applying {cmd}.", "Error");
                    await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
                    return;
                }

                if (!string.IsNullOrWhiteSpace(resp.Message))
                {
                    messages.Add(resp.Message);
                    if (resp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase) ||
                        resp.Message.Contains("cooldown", StringComparison.OrdinalIgnoreCase))
                    {
                        anyQueued = true;
                    }
                }
            }

            SetFeedback(
                messages.Count > 0 ? string.Join(" | ", messages.Distinct()) : "Recommended Starter Setup applied.",
                anyQueued ? "Warning" : "Success");
            await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
        }
        catch (Exception ex)
        {
            SetFeedback($"Starter setup error: {ex.Message}", "Error");
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private void GenerateBackupPreview()
    {
        var backup = _localPolicy.ExportBackup(DateTimeOffset.UtcNow);
        BackupPreviewJson = PolicyEngineJson.SerializeBackup(backup);
        SetFeedback("Generated secret-free JSON backup preview (passcodes & lockbox excluded).", "Success");
    }

    [RelayCommand]
    private void GeneratePortableWebRulesPreview()
    {
        var portable = PortableWebRulesPayload.Export(_localPolicy.Configuration, DateTimeOffset.UtcNow);
        BackupPreviewJson = portable.Serialize();
        SetFeedback("Generated cross-platform Portable Web Rules JSON (Mac / Windows / Android).", "Success");
    }

    [RelayCommand]
    private async Task ImportBackupJsonAsync(CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(BackupPreviewJson))
        {
            SetFeedback("Paste a CoreVeto JSON backup or Portable Web Rules payload before importing.", "Warning");
            return;
        }

        try
        {
            if (PortableWebRulesPayload.IsPortableWebRulesJson(BackupPreviewJson))
            {
                if (!PortableWebRulesPayload.TryDeserialize(BackupPreviewJson, out var webRules, out var error) ||
                    webRules is null)
                {
                    SetFeedback(error, "Error");
                    return;
                }

                var mergedConfig = webRules.ApplyOnto(_localPolicy.Configuration);
                var wrappedBackup = new CoreGuardBackupPayload
                {
                    SchemaVersion = CoreGuardBackupPayload.CurrentSchemaVersion,
                    ExportedAt = DateTimeOffset.UtcNow,
                    Configuration = mergedConfig,
                    Cooldown = _localPolicy.Cooldown
                };
                await SendMutationAsync(IpcCommandType.ImportBackup, wrappedBackup, cancellationToken);
                return;
            }

            var payload = PolicyEngineJson.DeserializeBackup(BackupPreviewJson);
            await SendMutationAsync(IpcCommandType.ImportBackup, payload, cancellationToken);
        }
        catch (Exception ex)
        {
            SetFeedback($"Invalid JSON payload: {ex.Message}", "Error");
        }
    }

    public async Task GenerateEncryptedRecoveryCardAsync(string passphrase)
    {
        if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length < 6)
        {
            SetFeedback("Enter a recovery passphrase of at least 6 characters.", "Warning");
            return;
        }

        try
        {
            var encoded = await Task.Run(() =>
            {
                var recoveryCode = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12));
                var payload = new ProfileRecoveryCardPayload(
                    CreatedAt: DateTimeOffset.UtcNow,
                    DnsRemovalPasscode: null,
                    BrowserRemovalPasscode: null,
                    EmergencyAdminRecoveryCode: recoveryCode);
                var envelope = ProfileRecoveryCardCrypto.Encrypt(payload, passphrase);
                return JsonSerializer.Serialize(envelope, PolicyEngineJson.Options);
            });
            RecoveryCardPayloadText = encoded;
            SetFeedback("Generated AES-256-GCM encrypted Profile Recovery Card (compatible with CoreVeto macOS).", "Success");
        }
        catch (Exception ex)
        {
            SetFeedback($"Failed to encrypt recovery card: {ex.Message}", "Error");
        }
    }

    public async Task ImportEncryptedRecoveryCardAsync(string passphrase, CancellationToken cancellationToken)
    {
        var rawText = RecoveryCardPayloadText;
        if (string.IsNullOrWhiteSpace(rawText) || string.IsNullOrWhiteSpace(passphrase))
        {
            SetFeedback("Provide both the encrypted Recovery Card JSON and its passphrase.", "Warning");
            return;
        }

        try
        {
            var (decrypted, formattedJson) = await Task.Run(() =>
            {
                var envelope = JsonSerializer.Deserialize<EncryptedProfileRecoveryCard>(rawText, PolicyEngineJson.Options)
                    ?? throw new System.IO.InvalidDataException("Invalid encrypted recovery card JSON.");
                var dec = ProfileRecoveryCardCrypto.Decrypt(envelope, passphrase);
                return (dec, JsonSerializer.Serialize(dec, PolicyEngineJson.Options));
            }, cancellationToken);
            RecoveryCardPayloadText = formattedJson;
            SetFeedback($"Decrypted Recovery Card created {decrypted.CreatedAt.ToLocalTime():g}.", "Success");
        }
        catch (Exception ex)
        {
            SetFeedback($"Recovery card decryption failed: {ex.Message}", "Error");
        }
    }

    [RelayCommand]
    private void RefreshCloudDrives()
    {
        var prevRoot = SelectedCloudDrive?.RootPath;
        var drives = CloudBackupHelper.DetectCloudDrives();
        SyncCollection(DetectedCloudDrives, drives.ToList(), d => d.RootPath, StringComparer.OrdinalIgnoreCase);
        if (prevRoot is not null)
        {
            SelectedCloudDrive = DetectedCloudDrives.FirstOrDefault(d =>
                string.Equals(d.RootPath, prevRoot, StringComparison.OrdinalIgnoreCase));
        }

        SelectedCloudDrive ??= DetectedCloudDrives.FirstOrDefault();
        CloudBackupStatusText = DetectedCloudDrives.Count == 0
            ? "No OneDrive, Google Drive, Dropbox, or iCloud Drive sync folder was found on this PC."
            : $"Detected {DetectedCloudDrives.Count} cloud folder(s). Backup file: {SelectedCloudDrive?.BackupFilePath}";
    }

    partial void OnSelectedCloudDriveChanged(CloudDriveLocation? value)
    {
        if (value is not null)
        {
            CloudBackupStatusText = $"Ready: {value.BackupFilePath}";
        }
    }

    public async Task SaveCloudBackupAsync(string passphrase)
    {
        if (SelectedCloudDrive is null)
        {
            SetFeedback("No cloud sync folder selected. Click Refresh or check OneDrive/Google Drive/Dropbox/iCloud setup.", "Warning");
            return;
        }

        var drive = SelectedCloudDrive;
        try
        {
            var backup = _localPolicy.ExportBackup(DateTimeOffset.UtcNow);
            await Task.Run(() => CloudBackupHelper.SaveEncryptedBackup(drive.BackupFilePath, backup, passphrase));
            CloudBackupStatusText = $"Saved encrypted backup at {DateTimeOffset.Now:t} -> {drive.BackupFilePath}";
            SetFeedback($"Saved AES-256-GCM encrypted backup to {drive.ProviderName}.", "Success");
        }
        catch (Exception ex)
        {
            SetFeedback($"Cloud backup failed: {ex.Message}", "Error");
        }
    }

    public async Task RestoreCloudBackupAsync(string passphrase, CancellationToken cancellationToken)
    {
        if (SelectedCloudDrive is null)
        {
            SetFeedback("No cloud sync folder selected.", "Warning");
            return;
        }

        var drive = SelectedCloudDrive;
        try
        {
            CoreGuardBackupPayload payload;
            try
            {
                payload = await Task.Run(() => CloudBackupHelper.LoadEncryptedBackup(drive.BackupFilePath, passphrase, allowPlaintextFallback: false), cancellationToken);
            }
            catch (InvalidDataException) when (Confirm(
                "Unencrypted Backup File",
                "This backup file is plain JSON rather than an AES-256-GCM encrypted backup. Import it anyway?"))
            {
                payload = await Task.Run(() => CloudBackupHelper.LoadEncryptedBackup(drive.BackupFilePath, passphrase, allowPlaintextFallback: true), cancellationToken);
            }

            var ok = await SendMutationAsync(IpcCommandType.ImportBackup, payload, cancellationToken);
            if (ok)
            {
                CloudBackupStatusText = $"Restored encrypted backup from {drive.BackupFilePath}";
            }
        }
        catch (Exception ex)
        {
            SetFeedback($"Cloud restore failed: {ex.Message}", "Error");
        }
    }

    [RelayCommand]
    private Task ApplyCooldownSettingsAsync(CancellationToken cancellationToken) =>
        ApplyCooldownSettingsCoreAsync(cancellationToken);

    private async Task<bool> ApplyCooldownSettingsCoreAsync(CancellationToken cancellationToken)
    {
        if (!double.TryParse(StandardDelayMinutesText, NumberStyles.Float, CultureInfo.InvariantCulture, out var stdMins) ||
            stdMins is < 0 or > 2880 ||
            !double.TryParse(CriticalDelayMinutesText, NumberStyles.Float, CultureInfo.InvariantCulture, out var critMins) ||
            critMins is < 0 or > 2880)
        {
            SetFeedback("Enter Standard Delay and Critical Delay between 0 and 2880 minutes (up to 48 hours).", "Warning");
            return false;
        }

        var settings = new CooldownSettings
        {
            StandardDelay = TimeSpan.FromMinutes(stdMins),
            CriticalMinimumDelay = TimeSpan.FromMinutes(critMins),
            PermitDirectTightening = PermitDirectTightening
        };
        return await SendMutationAsync(IpcCommandType.SetCooldownSettings, settings, cancellationToken);
    }

    public async Task ConfirmPendingChangeByIdAsync(Guid changeId, CancellationToken cancellationToken = default)
    {
        var item = PendingChanges.FirstOrDefault(p => p.Id == changeId);
        if (item is not null && !await RunUnlockPauseGateIfNeededAsync([item], cancellationToken))
        {
            return;
        }

        await SendMutationAsync(IpcCommandType.ConfirmPendingChange, changeId, cancellationToken);
    }

    private async Task<bool> RunUnlockPauseGateIfNeededAsync(
        IReadOnlyList<PendingChangeDisplayItem> readyItems,
        CancellationToken cancellationToken)
    {
        if (readyItems.Count == 0 || RequestUnlockPauseConfirmationAsync is null)
        {
            return true;
        }

        var acct = (_localPolicy.Configuration.Accountability ?? new AccountabilitySettings()).Normalized();
        var needsPause = readyItems.Any(item => acct.ShouldRequireUnlockPause(item.Severity));
        if (!needsPause)
        {
            return true;
        }

        var summary = readyItems.Count == 1
            ? readyItems[0].Summary
            : $"{readyItems.Count} pending changes ({readyItems[0].Summary}…)";
        var (confirmed, note) = await RequestUnlockPauseConfirmationAsync(
            summary,
            acct.CooldownReflectionSeconds,
            acct.CommitmentNote);
        if (!confirmed)
        {
            SetFeedback("Unlock cancelled — protection kept active.", "Info");
            return false;
        }

        if (!string.IsNullOrWhiteSpace(note))
        {
            await SendSingleAsync(
                IpcCommandType.RecordLocalReflectionNote,
                new RecordLocalReflectionNoteDto(readyItems[0].Id, note.Trim()),
                cancellationToken);
        }

        return true;
    }

    public Task EnableFocusModeNowAsync(CancellationToken cancellationToken = default)
    {
        var curAb = _localPolicy.Configuration.AppBlocker;
        var nextUnsignedMode = curAb.EffectiveUnsignedGuardMode;
        var nextNewAppMode = curAb.EffectiveNewAppGuardEnforcementMode;
        var nextNewAppGuard = nextNewAppMode == GuardEnforcementMode.Off
            ? NewAppGuardMode.Off
            : (curAb.NewAppGuard == NewAppGuardMode.Off ? NewAppGuardMode.DelayBeforeLaunch : curAb.NewAppGuard);

        var dto = new AppBlockerUpdateDto(
            NewAppGuard: nextNewAppGuard,
            AlwaysBlockedAppIdentifiers: curAb.AlwaysBlockedAppIdentifiers.ToList(),
            BlockedAppIdentifiers: curAb.BlockedAppIdentifiers.ToList(),
            ApprovedAppIdentifiers: curAb.ApprovedAppIdentifiers.ToList(),
            FocusModeEnabled: true,
            BlockUnsignedOrTamperedApps: nextUnsignedMode != GuardEnforcementMode.Off,
            UnsignedGuardMode: nextUnsignedMode,
            UnsignedScope: curAb.UnsignedScope,
            NewAppGuardEnforcementMode: nextNewAppMode,
            LearningWindowPreset: curAb.LearningWindowPreset);
        return SendMutationAsync(IpcCommandType.SetAppBlocker, dto, cancellationToken);
    }

    public void UpdateSelectedPendingChanges(IEnumerable<PendingChangeDisplayItem> items)
    {
        SelectedPendingChangesList.Clear();
        SelectedPendingChangesList.AddRange(items);
        SelectedPendingChange = SelectedPendingChangesList.FirstOrDefault();
        ConfirmSelectedPendingCommand.NotifyCanExecuteChanged();
    }

    private List<PendingChangeDisplayItem> GetEffectiveSelectedPendingItems() =>
        SelectedPendingChangesList.Count > 0
            ? [.. SelectedPendingChangesList]
            : (SelectedPendingChange is not null ? [SelectedPendingChange] : []);

    private bool CanConfirmSelectedPending()
    {
        var items = GetEffectiveSelectedPendingItems();
        return items.Any(p => p.ReadyAt <= DateTimeOffset.UtcNow);
    }

    private bool CanApproveSelectedPendingNewApp() =>
        SelectedPendingNewApp is { } pending && pending.ReadyAtUtc <= DateTimeOffset.UtcNow;

    public void TickPendingCountdowns()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var item in PendingChanges)
        {
            item.UpdateCountdown(now);
        }

        foreach (var app in PendingNewAppApprovals)
        {
            app.UpdateCountdown(now);
        }

        foreach (var inboxApp in BlockedAndQuarantinedApps)
        {
            inboxApp.UpdateCountdown(now);
        }

        ConfirmSelectedPendingCommand.NotifyCanExecuteChanged();
        ApprovePendingNewAppCommand.NotifyCanExecuteChanged();
    }

    [RelayCommand(CanExecute = nameof(CanConfirmSelectedPending))]
    private async Task ConfirmSelectedPendingAsync(CancellationToken cancellationToken)
    {
        var readyItems = GetEffectiveSelectedPendingItems()
            .Where(p => p.ReadyAt <= DateTimeOffset.UtcNow)
            .ToList();
        if (readyItems.Count == 0)
        {
            SetFeedback("Select at least one ready pending change to confirm.", "Warning");
            return;
        }

        if (!await RunUnlockPauseGateIfNeededAsync(readyItems, cancellationToken))
        {
            return;
        }

        await ExecuteBatchPendingCommandAsync(
            readyItems,
            (item, ct) => SendSingleAsync(IpcCommandType.ConfirmPendingChange, item.Id, ct),
            $"Confirmed {readyItems.Count} pending change(s).",
            stopOnFailure: false,
            cancellationToken);
    }

    [RelayCommand]
    private async Task CancelSelectedPendingAsync(CancellationToken cancellationToken)
    {
        var selected = GetEffectiveSelectedPendingItems();
        if (selected.Count == 0)
        {
            SetFeedback("Select one or more pending changes to cancel (use Shift+Click or Ctrl+Click).", "Warning");
            return;
        }

        await ExecuteBatchPendingCommandAsync(
            selected,
            (item, ct) => SendSingleAsync(IpcCommandType.CancelPendingChange, item.Id, ct),
            $"Cancelled {selected.Count} pending change(s).",
            stopOnFailure: false,
            cancellationToken);
    }

    private async Task<bool> ExecuteBatchPendingCommandAsync(
        IReadOnlyList<PendingChangeDisplayItem> items,
        Func<PendingChangeDisplayItem, CancellationToken, Task<IpcResponse>> sendItem,
        string fallbackSuccessMessage,
        bool stopOnFailure,
        CancellationToken cancellationToken)
    {
        if (IsBusy) return false;
        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        var messages = new List<string>();
        var anyFailed = false;
        var anySucceeded = false;
        try
        {
            foreach (var item in items)
            {
                var resp = await sendItem(item, cancellationToken);
                if (!resp.Ok)
                {
                    anyFailed = true;
                    SetFeedback(resp.Message ?? "Failed processing selected pending change.", "Error");
                    if (stopOnFailure)
                    {
                        break;
                    }
                }
                else
                {
                    anySucceeded = true;
                    if (!string.IsNullOrWhiteSpace(resp.Message))
                    {
                        messages.Add(resp.Message);
                    }
                }
            }

            if (!anyFailed)
            {
                SetFeedback(messages.Count == 1 ? messages[0] : fallbackSuccessMessage, "Success");
            }

            if (anySucceeded)
            {
                await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
            }

            return !anyFailed && anySucceeded;
        }
        catch (Exception ex)
        {
            SetFeedback($"IPC error: {ex.Message}", "Error");
            return false;
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private Task ApplyDnsAndFirewallAsync(CancellationToken cancellationToken) =>
        ApplyDnsAndFirewallCoreAsync(cancellationToken);

    private async Task<bool> ApplyDnsAndFirewallCoreAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return false;
        if (SelectedFirewallMode == FirewallMode.InternetBlackout &&
            _localPolicy.Configuration.Dns.FirewallMode != FirewallMode.InternetBlackout &&
            !Confirm("Confirm Internet Blackout", "Internet Blackout blocks ALL outbound non-LAN internet traffic at the Windows system firewall (preserving LAN/SSH only). Reverting requires Critical cooldown. Continue?"))
        {
            return false;
        }

        var nextAllowedDomains = SplitTokens(DnsAllowedDomainsInput).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList();
        if (SelectedFirewallMode == FirewallMode.AllowlistOnly &&
            _localPolicy.Configuration.Dns.FirewallMode != FirewallMode.AllowlistOnly &&
            nextAllowedDomains.Count == 0 &&
            !Confirm("Confirm Empty Allowlist-Only Mode", "Your Allowed Domains list is empty. Enabling Allowlist-Only Mode will block all non-LAN outbound web traffic until allowed domains are approved. Continue?"))
        {
            return false;
        }

        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        var messages = new List<string>();
        var anyQueued = false;
        try
        {
            var provider = ResolveEffectiveDnsProvider();
            if (!provider.TryValidate(out var err))
            {
                SetFeedback(err ?? "Invalid DNS provider.", "Error");
                return false;
            }

            if (!nextAllowedDomains.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(_localPolicy.Configuration.Dns.AllowedDomains))
            {
                var allowResp = await SendSingleAsync(IpcCommandType.SetDnsAllowedDomains, nextAllowedDomains, cancellationToken);
                if (!allowResp.Ok)
                {
                    SetFeedback(allowResp.Message ?? "Failed to update DNS allowed domains.", "Error");
                    return false;
                }
                if (!string.IsNullOrWhiteSpace(allowResp.Message))
                {
                    messages.Add(allowResp.Message);
                    if (allowResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase)) anyQueued = true;
                }
            }

            // Order matters: set provider BEFORE enabling DNS so initial provider choice applies immediately without cooldown!
            var providerResp = await SendSingleAsync(IpcCommandType.SetDnsProvider, provider, cancellationToken);
            if (!providerResp.Ok)
            {
                SetFeedback(providerResp.Message ?? "Failed to update DNS provider.", "Error");
                return false;
            }
            if (!string.IsNullOrWhiteSpace(providerResp.Message))
            {
                messages.Add(providerResp.Message);
                if (providerResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase)) anyQueued = true;
            }

            var optionsDto = new DnsOptionsDto(
                DisableSmartMultiHomedNameResolution: DisableSmhnr,
                CaptivePortalBypassAllowed: CaptivePortalBypassAllowed,
                AutoBindInterfaceDns: AutoBindInterfaceDns,
                EnforceSafeSearchAtDns: EnforceSafeSearchAtDns,
                RemoteListsEnabled: RemoteListsEnabled,
                BlockQuicAndDohBypassIps: BlockQuicAndDohBypassIps,
                BlockVpnTunnelPorts: BlockVpnTunnelPorts,
                AllowQuicCompatibilityOptOut: AllowQuicCompatibilityOptOut);
            var optResp = await SendSingleAsync(IpcCommandType.SetDnsOptions, optionsDto, cancellationToken);
            if (!optResp.Ok)
            {
                SetFeedback(optResp.Message ?? "Failed to update DNS options.", "Error");
                return false;
            }
            if (!string.IsNullOrWhiteSpace(optResp.Message))
            {
                messages.Add(optResp.Message);
                if (optResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase)) anyQueued = true;
            }

            var enableResp = await SendSingleAsync(IpcCommandType.SetDnsEnabled, DnsEnforcementEnabled, cancellationToken);
            if (!enableResp.Ok)
            {
                SetFeedback(enableResp.Message ?? "Failed to toggle DNS enforcement.", "Error");
                return false;
            }
            if (!string.IsNullOrWhiteSpace(enableResp.Message))
            {
                messages.Add(enableResp.Message);
                if (enableResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase)) anyQueued = true;
            }

            var fwResp = await SendSingleAsync(IpcCommandType.SetFirewallMode, SelectedFirewallMode, cancellationToken);
            if (!fwResp.Ok)
            {
                SetFeedback(fwResp.Message ?? "Failed to update network firewall mode.", "Error");
                return false;
            }
            if (!string.IsNullOrWhiteSpace(fwResp.Message))
            {
                messages.Add(fwResp.Message);
                if (fwResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase)) anyQueued = true;
            }

            if (_dirtySections.Contains("YouTubeMode") ||
                SelectedYouTubeMode != _localPolicy.Configuration.BrowserHardening.YouTubeMode)
            {
                var (ytOk, ytError, ytQueued, ytMessages) = await ApplyYouTubeModeInternalAsync(cancellationToken);
                if (!ytOk)
                {
                    SetFeedback(ytError ?? "Failed to update YouTube Restricted Mode.", "Error");
                    return false;
                }
                if (ytQueued) anyQueued = true;
                messages.AddRange(ytMessages);
                _dirtySections.Remove("YouTubeMode");
            }

            SetFeedback(string.Join(" | ", messages.Distinct()), anyQueued ? "Warning" : "Success");
            _dirtySections.Remove("Dns");
            _preserveUnsavedOtherSections = true;
            try
            {
                await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
            }
            finally
            {
                _preserveUnsavedOtherSections = false;
            }
            return true;
        }
        catch (Exception ex)
        {
            SetFeedback($"IPC error: {ex.Message}", "Error");
            return false;
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private Task ApplyWebFilterAsync(CancellationToken cancellationToken) =>
        ApplyWebFilterCoreAsync(cancellationToken);

    private async Task<bool> ApplyWebFilterCoreAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return false;

        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        var messages = new List<string>();
        var anyQueued = false;
        try
        {
            var curDns = _localPolicy.Configuration.Dns;
            if (RemoteListsEnabled != _localPolicy.Configuration.RemoteLists.Enabled ||
                SafeSearchEnforced != curDns.EnforceSafeSearchAtDns)
            {
                var dnsResp = await SendSingleAsync(
                    IpcCommandType.SetDnsOptions,
                    new DnsOptionsDto(
                        DisableSmartMultiHomedNameResolution: curDns.DisableSmartMultiHomedNameResolution,
                        CaptivePortalBypassAllowed: curDns.CaptivePortalBypassAllowed,
                        AutoBindInterfaceDns: curDns.AutoBindInterfaceDns,
                        EnforceSafeSearchAtDns: SafeSearchEnforced,
                        RemoteListsEnabled: RemoteListsEnabled,
                        BlockQuicAndDohBypassIps: curDns.BlockQuicAndDohBypassIps,
                        BlockVpnTunnelPorts: curDns.BlockVpnTunnelPorts),
                    cancellationToken);
                if (!dnsResp.Ok)
                {
                    SetFeedback(dnsResp.Message ?? "Failed to update DNS SafeSearch / Remote Lists options.", "Error");
                    return false;
                }

                if (!string.IsNullOrWhiteSpace(dnsResp.Message))
                {
                    messages.Add(dnsResp.Message);
                    if (dnsResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase) ||
                        dnsResp.Message.Contains("cooldown", StringComparison.OrdinalIgnoreCase))
                    {
                        anyQueued = true;
                    }
                }
            }

            var enabledPacks = CategoryPackItems
                .Where(i => i.IsEnabled)
                .Select(i => i.Pack)
                .ToHashSet();

            var mixedBlocks = MixedServiceItems
                .Where(i => i.Scope != MixedServiceScope.Off)
                .Select(i => new MixedServiceBlock(i.Service, i.Scope))
                .ToList();

            var next = _localPolicy.Configuration.WebFilter with
            {
                BlockedDomains = SplitTokens(BlockedDomainsInput),
                AllowedWebPatterns = SplitTokens(AllowedWebPatternsInput),
                BlockedKeywords = SplitTokens(BlockedKeywordsInput),
                IgnoredKeywords = SplitTokens(IgnoredKeywordsInput),
                ContextBrainEnabled = ContextBrainEnabled,
                BrainStrictTopics = SplitTokens(BrainStrictTopicsInput),
                BrainAllowedContextNotes = SplitTokens(BrainAllowedContextNotesInput),
                SafeSearchEnforced = SafeSearchEnforced,
                HostsProtectionEnabled = HostsProtectionEnabled,
                AutoTrustSafeWindowsApps = AutoTrustSafeWindowsApps,
                ScanTypedTextFields = ScanTypedTextFields,
                TrustedScannerAppIdentifiers = SplitRulesSmart(TrustedScannerAppsInput),
                EnabledCategoryPacks = enabledPacks,
                MixedServiceBlocks = mixedBlocks,
                SearchEngineMode = SelectedSearchEngineMode,
                KeywordScope = SelectedKeywordScope
            };
            var wfResp = await SendSingleAsync(IpcCommandType.SetWebFilter, next, cancellationToken);
            if (!wfResp.Ok)
            {
                SetFeedback(wfResp.Message ?? "Failed to update Web Filter.", "Error");
                return false;
            }

            if (!string.IsNullOrWhiteSpace(wfResp.Message))
            {
                messages.Add(wfResp.Message);
                if (wfResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase) ||
                    wfResp.Message.Contains("cooldown", StringComparison.OrdinalIgnoreCase))
                {
                    anyQueued = true;
                }
            }

            SetFeedback(string.Join(" | ", messages.Distinct()), anyQueued ? "Warning" : "Success");
            _dirtySections.Remove("WebFilter");
            _preserveUnsavedOtherSections = true;
            try
            {
                await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
            }
            finally
            {
                _preserveUnsavedOtherSections = false;
            }

            return true;
        }
        catch (Exception ex)
        {
            SetFeedback($"IPC error: {ex.Message}", "Error");
            return false;
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private Task ApplyDnsAllowedDomainsAsync(CancellationToken cancellationToken)
    {
        var list = SplitTokens(DnsAllowedDomainsInput).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList();
        return SendMutationAsync(IpcCommandType.SetDnsAllowedDomains, list, cancellationToken);
    }

    [RelayCommand]
    private Task AddCustomDnsOverrideAsync(CancellationToken cancellationToken)
    {
        var raw = new CustomDnsOverrideRule
        {
            DomainPattern = OverrideDomainInput,
            Kind = SelectedOverrideKind,
            Target = OverrideTargetInput,
            MirrorToHosts = OverrideMirrorToHosts
        };
        if (!DnsOverrideValidator.TryNormalize(raw, out var normalized, out var err) || normalized is null)
        {
            SetFeedback(err ?? "Invalid custom DNS override.", "Warning");
            return Task.CompletedTask;
        }

        var nextList = _localPolicy.Configuration.Dns.CustomOverrides
            .Where(r => !string.Equals(r.DomainPattern, normalized.DomainPattern, StringComparison.OrdinalIgnoreCase))
            .Append(normalized)
            .OrderBy(r => r.DomainPattern, StringComparer.OrdinalIgnoreCase)
            .ToList();
        OverrideDomainInput = string.Empty;
        OverrideTargetInput = string.Empty;
        return SendMutationAsync(IpcCommandType.SetDnsCustomOverrides, nextList, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyYouTubeModeAsync(CancellationToken cancellationToken) =>
        ApplyYouTubeModeCoreAsync(cancellationToken);

    private async Task<bool> ApplyYouTubeModeCoreAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return false;

        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        try
        {
            var (ok, error, queued, messages) = await ApplyYouTubeModeInternalAsync(cancellationToken);
            if (!ok)
            {
                SetFeedback(error ?? "Failed to update YouTube Restricted Mode.", "Error");
                return false;
            }

            var msg = string.Join(" | ", messages.Distinct());
            SetFeedback(
                string.IsNullOrWhiteSpace(msg) ? $"YouTube Restricted Mode updated ({SelectedYouTubeMode})." : msg,
                queued ? "Warning" : "Success");

            _dirtySections.Remove("YouTubeMode");
            _preserveUnsavedOtherSections = true;
            try
            {
                await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
            }
            finally
            {
                _preserveUnsavedOtherSections = false;
            }

            return true;
        }
        catch (Exception ex)
        {
            SetFeedback($"IPC error: {ex.Message}", "Error");
            return false;
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    private async Task<(bool Ok, string? Error, bool Queued, List<string> Messages)> ApplyYouTubeModeInternalAsync(
        CancellationToken cancellationToken)
    {
        var messages = new List<string>();
        var anyQueued = false;

        var nextBh = _localPolicy.Configuration.BrowserHardening with { YouTubeMode = SelectedYouTubeMode };
        var bhResp = await SendSingleAsync(IpcCommandType.SetBrowserHardening, nextBh, cancellationToken);
        if (!bhResp.Ok)
        {
            return (false, bhResp.Message ?? "Failed to update YouTube Restricted Mode.", false, messages);
        }
        if (!string.IsNullOrWhiteSpace(bhResp.Message))
        {
            messages.Add(bhResp.Message);
            if (bhResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase) ||
                bhResp.Message.Contains("cooldown", StringComparison.OrdinalIgnoreCase))
            {
                anyQueued = true;
            }
        }

        // Clean up or upgrade legacy manual CustomOverrides entries for YouTube if present so older configs stay consistent.
        var currentOverrides = _localPolicy.Configuration.Dns.CustomOverrides;
        static bool IsLegacyYouTubePresetRule(CustomDnsOverrideRule r) =>
            (string.Equals(r.DomainPattern, "youtube.com", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(r.DomainPattern, "*.youtube.com", StringComparison.OrdinalIgnoreCase)) &&
            r.Kind == DnsOverrideKind.Cname &&
            (string.Equals(r.Target, SafeSearchDnsCatalog.YouTubeStrictTarget, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(r.Target, SafeSearchDnsCatalog.YouTubeModerateTarget, StringComparison.OrdinalIgnoreCase));

        List<CustomDnsOverrideRule>? updatedOverrides = null;
        if (SelectedYouTubeMode == YouTubeRestrictionMode.Unrestricted && currentOverrides.Any(IsLegacyYouTubePresetRule))
        {
            updatedOverrides = currentOverrides
                .Where(r => !IsLegacyYouTubePresetRule(r))
                .OrderBy(r => r.DomainPattern, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        else if (SelectedYouTubeMode == YouTubeRestrictionMode.Strict &&
                 currentOverrides.Any(r => IsLegacyYouTubePresetRule(r) &&
                                           string.Equals(r.Target, SafeSearchDnsCatalog.YouTubeModerateTarget, StringComparison.OrdinalIgnoreCase)))
        {
            updatedOverrides = currentOverrides
                .Select(r => IsLegacyYouTubePresetRule(r) &&
                             string.Equals(r.Target, SafeSearchDnsCatalog.YouTubeModerateTarget, StringComparison.OrdinalIgnoreCase)
                    ? r with { Target = SafeSearchDnsCatalog.YouTubeStrictTarget }
                    : r)
                .OrderBy(r => r.DomainPattern, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        if (updatedOverrides is not null)
        {
            var ovResp = await SendSingleAsync(IpcCommandType.SetDnsCustomOverrides, updatedOverrides, cancellationToken);
            if (!ovResp.Ok)
            {
                return (false, ovResp.Message ?? "Failed to synchronize legacy YouTube DNS overrides.", anyQueued, messages);
            }
            if (!string.IsNullOrWhiteSpace(ovResp.Message))
            {
                messages.Add(ovResp.Message);
                if (ovResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase) ||
                    ovResp.Message.Contains("cooldown", StringComparison.OrdinalIgnoreCase))
                {
                    anyQueued = true;
                }
            }
        }

        return (true, null, anyQueued, messages);
    }

    [RelayCommand]
    private Task RemoveSelectedDnsOverrideAsync(CancellationToken cancellationToken)
    {
        if (SelectedCustomDnsOverride is null)
        {
            SetFeedback("Select a custom DNS override in the list first.", "Warning");
            return Task.CompletedTask;
        }

        var nextList = _localPolicy.Configuration.Dns.CustomOverrides
            .Where(r => !string.Equals(r.DomainPattern, SelectedCustomDnsOverride.DomainPattern, StringComparison.OrdinalIgnoreCase))
            .ToList();
        return SendMutationAsync(IpcCommandType.SetDnsCustomOverrides, nextList, cancellationToken);
    }

    [RelayCommand]
    private Task AddNetworkBlockedAppAsync(CancellationToken cancellationToken)
    {
        var rawPath = NetworkBlockedAppPathInput.Trim().Replace('/', '\\');
        if (string.IsNullOrWhiteSpace(rawPath) || rawPath.Length < 4 || rawPath[1] != ':' || rawPath[2] != '\\')
        {
            SetFeedback("Enter or browse to a full rooted .exe path (e.g. C:\\Program Files\\App\\app.exe).", "Warning");
            return Task.CompletedTask;
        }

        var next = _localPolicy.Configuration.Dns.NetworkBlockedAppPaths
            .Append(rawPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .ToList();
        NetworkBlockedAppPathInput = string.Empty;
        return SendMutationAsync(IpcCommandType.SetNetworkBlockedApps, next, cancellationToken);
    }

    [RelayCommand]
    private Task RemoveSelectedNetworkBlockedAppAsync(CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(SelectedNetworkBlockedApp))
        {
            SetFeedback("Select a network-blocked app path first.", "Warning");
            return Task.CompletedTask;
        }

        var next = _localPolicy.Configuration.Dns.NetworkBlockedAppPaths
            .Where(p => !string.Equals(p, SelectedNetworkBlockedApp, StringComparison.OrdinalIgnoreCase))
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .ToList();
        return SendMutationAsync(IpcCommandType.SetNetworkBlockedApps, next, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyBrowserHardeningAsync(CancellationToken cancellationToken) =>
        ApplyBrowserHardeningCoreAsync(cancellationToken);

    private Task<bool> ApplyBrowserHardeningCoreAsync(CancellationToken cancellationToken)
    {
        var forced = SplitRulesSmart(ForcedExtensionsInput);
        var allowed = new HashSet<ManagedBrowserKind>();
        if (AllowChromeBrowser) allowed.Add(ManagedBrowserKind.Chrome);
        if (AllowEdgeBrowser) allowed.Add(ManagedBrowserKind.Edge);
        if (AllowBraveBrowser) allowed.Add(ManagedBrowserKind.Brave);
        if (AllowFirefoxBrowser) allowed.Add(ManagedBrowserKind.Firefox);

        var next = _localPolicy.Configuration.BrowserHardening with
        {
            ManagedBrowsersEnabled = ManagedBrowsersEnabled,
            DisableIncognito = DisableIncognito,
            DisableHistoryDeletion = DisableHistoryDeletion,
            DisableGuestAndProfileCreation = DisableGuestAndProfileCreation,
            DisableDeveloperTools = DisableDeveloperTools,
            BlockInternalBrowserEscapeRoutes = BlockInternalEscapeRoutes,
            BlockUnmanagedBrowsers = BlockUnmanagedBrowsers,
            BlockEmbeddedWebViewApps = BlockEmbeddedWebViewApps,
            ProtectForcedExtensionSettingsOnDisk = ProtectForcedExtensionSettingsOnDisk,
            LockBrowserProxyDirect = LockBrowserProxyDirect,
            TextOnlyNoImagesMode = TextOnlyNoImagesMode,
            ForceBrowserDoH = ForceBrowserDoH,
            BlockInstallerDownloads = BlockInstallerDownloads,
            LockSafeSearchUrlParameters = LockSafeSearchUrlParameters,
            YouTubeMode = _localPolicy.Configuration.BrowserHardening.YouTubeMode,
            AllowedManagedBrowsers = allowed,
            ForcedExtensions = forced,
            DistractionRemovalPresets = DistractionPresetItems
                .Where(p => p.IsEnabled)
                .Select(p => p.Preset)
                .ToHashSet(),
            MediaRules = BrowserMediaRules.Select(r => r.Normalized()).ToList(),
            BlockPageStyle = SelectedBlockPageStyle,
            CompanionExtensionId = string.IsNullOrWhiteSpace(CompanionExtensionIdInput) ? null : CompanionExtensionIdInput.Trim(),
            ForcedExtensionAddedAtUtc = _localPolicy.Configuration.BrowserHardening.ForcedExtensionAddedAtUtc
        };
        return SendMutationAsync(IpcCommandType.SetBrowserHardening, next, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyAppBlockerAsync(CancellationToken cancellationToken) =>
        ApplyAppBlockerCoreAsync(cancellationToken);

    private async Task<bool> ApplyAppBlockerCoreAsync(CancellationToken cancellationToken)
    {
        var curAb = _localPolicy.Configuration.AppBlocker;
        // Preserve the active ProtectionMode guard settings (managed via the 3 Mode Cards) so saving
        // explicit block lists or legacy approved identifiers never clobbers Smart Protection / Strict Lockdown.
        var nextUnsignedMode = curAb.EffectiveUnsignedGuardMode;
        var nextNewAppMode = curAb.EffectiveNewAppGuardEnforcementMode;
        var nextNewAppGuard = nextNewAppMode == GuardEnforcementMode.Off
            ? NewAppGuardMode.Off
            : (curAb.NewAppGuard == NewAppGuardMode.Off ? NewAppGuardMode.DelayBeforeLaunch : curAb.NewAppGuard);

        var dto = new AppBlockerUpdateDto(
            NewAppGuard: nextNewAppGuard,
            AlwaysBlockedAppIdentifiers: [.. SplitRulesSmart(AlwaysBlockedAppsInput)],
            BlockedAppIdentifiers: [.. SplitRulesSmart(FocusBlockedAppsInput)],
            ApprovedAppIdentifiers: [.. SplitRulesSmart(ApprovedAppsInput)],
            FocusModeEnabled: FocusModeEnabled,
            BlockUnsignedOrTamperedApps: nextUnsignedMode != GuardEnforcementMode.Off,
            UnsignedGuardMode: nextUnsignedMode,
            UnsignedScope: curAb.UnsignedScope,
            NewAppGuardEnforcementMode: nextNewAppMode,
            LearningWindowPreset: curAb.LearningWindowPreset);
        return await SendMutationAsync(IpcCommandType.SetAppBlocker, dto, cancellationToken);
    }

    [RelayCommand]
    private async Task RunSystemBaselineScanAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        try
        {
            BaselineScanStatusText = "Scanning Session 0 services, MSIX packages, Program Files roots, and scheduled tasks as SYSTEM...";
            var result = await _ipcClient.ScanSystemBaselineAsync(cancellationToken);
            if (result is null)
            {
                BaselineScanStatusText = $"SYSTEM baseline scan failed: {_ipcClient.LastErrorMessage ?? "Service unreachable."}";
                SetFeedback(BaselineScanStatusText, "Error");
                return;
            }

            BaselineCandidates.Clear();
            foreach (var c in result.Candidates)
            {
                BaselineCandidates.Add(new BaselineCandidateDisplayItem(c));
            }

            HasBaselineCandidates = BaselineCandidates.Count > 0;
            BaselineScanStatusText =
                $"Found {result.Candidates.Count} grouped app(s) ({result.ServicesScanned} services, {result.MsixScanned} MSIX, {result.ProgramFilesScanned} Program Files dirs, {result.ScheduledTasksScanned} tasks). Review below, then approve.";
            SetFeedback(BaselineScanStatusText, "Success");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            BaselineScanStatusText = $"SYSTEM baseline scan error: {ex.Message}";
            SetFeedback(BaselineScanStatusText, "Error");
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private Task ApproveBaselineKeepLearningAsync(CancellationToken cancellationToken) =>
        ApplySelectedBaselineAsync(GuardEnforcementMode.AuditLearning, cancellationToken);

    [RelayCommand]
    private async Task ApproveBaselineAndEnforceAsync(CancellationToken cancellationToken)
    {
        if (!Confirm(
            "Approve Baseline & Switch to Enforce",
            "CoreVeto will trust the selected machine baseline apps and switch Smart Quarantine & Block Unsigned (Tier 1) to Enforce mode.\n\nAny future unapproved or unsigned high-risk app will be blocked and routed to the App Inbox. Continue?"))
        {
            return;
        }

        await ApplySelectedBaselineAsync(GuardEnforcementMode.Enforce, cancellationToken);
    }

    private async Task ApplySelectedBaselineAsync(GuardEnforcementMode targetMode, CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        var selectedRules = BaselineCandidates
            .Where(c => c.IsSelected && c.Candidate.SignatureStatus != SignatureVerificationStatus.Tampered)
            .Select(c => new AppTrustRule
            {
                Scope = c.Candidate.SuggestedScope,
                Value = c.Candidate.Value,
                DisplayName = c.Candidate.DisplayName,
                ApprovedAtUtc = now,
                OverridesHeuristicAndWebView = true,
                OverridesUnsigned = true
            })
            .ToList();

        var dto = new ApplyBaselineTrustRulesDto(
            Rules: selectedRules,
            TargetUnsignedMode: SelectedUnsignedGuardMode == GuardEnforcementMode.Off ? targetMode : (targetMode > SelectedUnsignedGuardMode ? targetMode : SelectedUnsignedGuardMode),
            TargetNewAppMode: targetMode,
            TargetNewAppGuard: SelectedNewAppGuard == NewAppGuardMode.Off ? NewAppGuardMode.DelayBeforeLaunch : SelectedNewAppGuard,
            TargetUnsignedScope: SelectedUnsignedScope,
            LearningWindowPreset: SelectedLearningWindowPreset);

        if (await SendMutationAsync(IpcCommandType.ApplyBaselineTrustRules, dto, cancellationToken))
        {
            BaselineCandidates.Clear();
            HasBaselineCandidates = false;
            BaselineScanStatusText = $"Approved {selectedRules.Count} baseline app rule(s) ({targetMode}).";
        }
    }

    [RelayCommand]
    private Task SelectProtectionModeOffAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.SetAppProtectionMode, new SetAppProtectionModeDto(AppProtectionMode.Off), cancellationToken);

    [RelayCommand]
    private Task SelectProtectionModeSmartAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.SetAppProtectionMode, new SetAppProtectionModeDto(AppProtectionMode.SmartProtection), cancellationToken);

    [RelayCommand]
    private Task SelectProtectionModeStrictAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.SetAppProtectionMode, new SetAppProtectionModeDto(AppProtectionMode.StrictLockdown), cancellationToken);

    [RelayCommand]
    private Task SelectUnknownSignedKeepOfflineAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(
            IpcCommandType.SetUnknownSignedAppBehavior,
            new SetUnknownSignedAppBehaviorDto(UnknownSignedAppHandling.KeepOffline),
            cancellationToken);

    [RelayCommand]
    private Task SelectUnknownSignedBlockCompletelyAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(
            IpcCommandType.SetUnknownSignedAppBehavior,
            new SetUnknownSignedAppBehaviorDto(UnknownSignedAppHandling.BlockCompletely),
            cancellationToken);

    [RelayCommand]
    private Task SelectSmartScopeWebAndDownloadersAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(
            IpcCommandType.SetSmartQuarantineScope,
            new SetSmartQuarantineScopeDto(SmartQuarantineScope.WebAndDownloaderApps),
            cancellationToken);

    [RelayCommand]
    private Task SelectSmartScopeAllNewAppsAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(
            IpcCommandType.SetSmartQuarantineScope,
            new SetSmartQuarantineScopeDto(SmartQuarantineScope.AllNewApps),
            cancellationToken);

    public Task RequestInstallWindowMinutesAsync(int minutes, CancellationToken cancellationToken = default) =>
        SendMutationAsync(IpcCommandType.RequestInstallWindow, new RequestInstallWindowDto(minutes), cancellationToken);

    [RelayCommand]
    private Task EndInstallWindowEarlyAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.EndInstallWindowEarly, true, cancellationToken);

    [RelayCommand]
    private Task PromoteStrictLockdownNowAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.PromoteStrictLockdownNow, true, cancellationToken);

    [RelayCommand]
    private async Task AddDeveloperWorkspaceAsync(CancellationToken cancellationToken)
    {
        var path = (NewDeveloperWorkspacePath ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(path))
        {
            SetFeedback("Choose a dedicated project folder first.", "Warning");
            return;
        }

        if (await SendMutationAsync(IpcCommandType.AddDeveloperWorkspace, new DeveloperWorkspaceDto(path), cancellationToken))
        {
            NewDeveloperWorkspacePath = string.Empty;
        }
    }

    [RelayCommand]
    private Task RemoveDeveloperWorkspaceAsync(DeveloperWorkspaceEntry? entry, CancellationToken cancellationToken)
    {
        if (entry is null) return Task.CompletedTask;
        return SendMutationAsync(IpcCommandType.RemoveDeveloperWorkspace, entry.Id, cancellationToken);
    }

    [RelayCommand]
    private Task AllowInboxAppAsync(InboxAppDisplayItem? item, CancellationToken cancellationToken)
    {
        var target = item ?? SelectedInboxApp;
        if (target is null) return Task.CompletedTask;
        return SendMutationAsync(
            IpcCommandType.ApproveInboxApp,
            new ApproveInboxAppDto(target.GroupKey, target.RecommendedAllowScope, ConfirmedMegaPublisher: false),
            cancellationToken);
    }

    [RelayCommand]
    private Task AllowInboxExactBinaryAsync(InboxAppDisplayItem? item, CancellationToken cancellationToken)
    {
        var target = item ?? SelectedInboxApp;
        if (target is null || !target.CanAllowExactBinary) return Task.CompletedTask;
        return SendMutationAsync(
            IpcCommandType.ApproveInboxApp,
            new ApproveInboxAppDto(target.GroupKey, AppTrustScope.ExactBinaryHash, ConfirmedMegaPublisher: false),
            cancellationToken);
    }

    [RelayCommand]
    private Task TrustInboxInstallFolderAsync(InboxAppDisplayItem? item, CancellationToken cancellationToken)
    {
        var target = item ?? SelectedInboxApp;
        if (target is null || !target.CanTrustInstallFolder) return Task.CompletedTask;
        return SendMutationAsync(
            IpcCommandType.ApproveInboxApp,
            new ApproveInboxAppDto(target.GroupKey, AppTrustScope.InstallFolder, ConfirmedMegaPublisher: false),
            cancellationToken);
    }

    [RelayCommand]
    private async Task TrustInboxPublisherAsync(InboxAppDisplayItem? item, CancellationToken cancellationToken)
    {
        var target = item ?? SelectedInboxApp;
        if (target is null || !target.CanTrustPublisher) return;

        var confirmedMega = false;
        if (target.RequiresMegaPublisherWarning)
        {
            if (!Confirm(
                "Mega-Publisher Global Trust Warning",
                $"'{target.Entry.SignerCn}' signs hundreds of different applications and utilities.\n\nTrusting the entire publisher globally will allow EVERY app signed by '{target.Entry.SignerCn}' past Smart Quarantine, Unsigned, and WebView guards. Prefer 'Allow App' instead unless you really want global publisher trust.\n\nTrust '{target.Entry.SignerCn}' globally anyway?"))
            {
                return;
            }

            confirmedMega = true;
        }

        await SendMutationAsync(
            IpcCommandType.ApproveInboxApp,
            new ApproveInboxAppDto(target.GroupKey, AppTrustScope.PublisherGlobal, confirmedMega),
            cancellationToken);
    }

    [RelayCommand]
    private Task DismissInboxAppAsync(InboxAppDisplayItem? item, CancellationToken cancellationToken)
    {
        var target = item ?? SelectedInboxApp;
        if (target is null) return Task.CompletedTask;
        return SendMutationAsync(IpcCommandType.DismissInboxApp, target.GroupKey, cancellationToken);
    }

    [RelayCommand]
    private void OpenInboxRuleSection(InboxAppDisplayItem? item)
    {
        var target = item ?? SelectedInboxApp;
        SelectedTabIndex = target?.DeepLinkSection switch
        {
            "Shields" => 6,
            "WebFilter" => 2,
            "BrowserHardening" => 3,
            "AppBlocker" => 4,
            "FocusSchedules" => 5,
            _ => 4
        };
        if (target?.DeepLinkSection == "Shields")
        {
            SettingsLockerSubTabIndex = 1;
        }
    }

    [RelayCommand]
    private void OpenAppInbox()
    {
        SelectedTabIndex = 4;
    }

    public void SelectInboxAppByTarget(string? target, string? groupKey = null)
    {
        SelectedTabIndex = 4;
        if (string.IsNullOrWhiteSpace(groupKey) && string.IsNullOrWhiteSpace(target))
        {
            return;
        }

        var match = FindInboxApp(groupKey, target, preferOfflineSandboxed: false);
        if (match is not null)
        {
            SelectedInboxApp = match;
            _pendingInboxHighlightGroupKey = null;
            _pendingInboxHighlightTarget = null;
            return;
        }

        // Toast clicked before the 5s refresh cycle pulled the new Inbox item — trigger an immediate refresh and select on arrival.
        _pendingInboxHighlightGroupKey = string.IsNullOrWhiteSpace(groupKey) ? null : groupKey.Trim();
        _pendingInboxHighlightTarget = string.IsNullOrWhiteSpace(target) ? null : target.Trim();
        _ = RefreshInternalAsync(isAutoRefresh: true, CancellationToken.None);
    }

    public async Task KeepOfflineInboxAppByTargetAsync(string? target, string? groupKey = null)
    {
        if (string.IsNullOrWhiteSpace(groupKey) && string.IsNullOrWhiteSpace(target))
        {
            return;
        }

        try
        {
            var match = FindInboxApp(groupKey, target, preferOfflineSandboxed: true);
            if (match is null)
            {
                await RefreshInternalAsync(isAutoRefresh: true, CancellationToken.None);
                match = FindInboxApp(groupKey, target, preferOfflineSandboxed: true);
            }

            var resolvedGroupKey = match?.GroupKey ?? (string.IsNullOrWhiteSpace(groupKey) ? null : groupKey.Trim());
            if (!string.IsNullOrWhiteSpace(resolvedGroupKey))
            {
                await SendMutationAsync(IpcCommandType.DismissInboxApp, resolvedGroupKey, CancellationToken.None);
            }
        }
        catch (Exception ex)
        {
            ReportUiError(ex);
        }
    }

    private InboxAppDisplayItem? FindInboxApp(string? groupKey, string? target, bool preferOfflineSandboxed) =>
        InboxAppLookup.FindBestMatch(
            BlockedAndQuarantinedApps,
            a => a.GroupKey,
            a => a.DisplayName,
            a => a.SampleExecutablePath,
            a => a.IsOfflineSandboxed,
            groupKey,
            target,
            preferOfflineSandboxed);

    [RelayCommand]
    private Task RemoveAppTrustRuleAsync(AppTrustRuleDisplayItem? item, CancellationToken cancellationToken)
    {
        if (item is null) return Task.CompletedTask;
        return SendMutationAsync(IpcCommandType.RemoveAppTrustRule, item.Id, cancellationToken);
    }

    [RelayCommand]
    private async Task RearmBootCircuitBreakerAsync(CancellationToken cancellationToken)
    {
        if (!Confirm(
            "Re-Arm Tier 6 App Guards",
            "Re-arming resumes active enforcement for Block Unsigned, Smart Quarantine, WebView, and Heuristic Browser guards.\n\nMake sure you reviewed and allowed any legitimate apps in the Blocked & Quarantined Apps Inbox first. Continue?"))
        {
            return;
        }

        await SendMutationAsync(IpcCommandType.RearmBootCircuitBreaker, true, cancellationToken);
    }

    [RelayCommand(CanExecute = nameof(CanApproveSelectedPendingNewApp))]
    private async Task ApprovePendingNewAppAsync(CancellationToken cancellationToken)
    {
        if (SelectedPendingNewApp is null)
        {
            SetFeedback("Select a quarantined new app entry first.", "Warning");
            return;
        }

        await SendMutationAsync(IpcCommandType.ApprovePendingNewApp, SelectedPendingNewApp.Token, cancellationToken);
    }

    [RelayCommand]
    private async Task DismissPendingNewAppAsync(CancellationToken cancellationToken)
    {
        if (SelectedPendingNewApp is null)
        {
            SetFeedback("Select a quarantined new app entry first.", "Warning");
            return;
        }

        await SendMutationAsync(IpcCommandType.DismissPendingNewApp, SelectedPendingNewApp.Token, cancellationToken);
    }

    [RelayCommand]
    private Task SyncSystemClockAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.SyncSystemClock, true, cancellationToken);

    [RelayCommand]
    private Task SyncTimeZoneAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.SyncTimeZone, true, cancellationToken);

    [RelayCommand]
    private Task ApplyBlockNotificationModeAsync(CancellationToken cancellationToken) =>
        ApplyBlockNotificationModeCoreAsync(cancellationToken);

    private Task<bool> ApplyBlockNotificationModeCoreAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.SetBlockNotificationMode, SelectedBlockNotificationMode, cancellationToken);

    [RelayCommand]
    private Task ApplyShieldsCoreAsync(CancellationToken cancellationToken) =>
        ApplyShieldsCoreCoreAsync(cancellationToken);

    private async Task<bool> ApplyShieldsCoreCoreAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return false;
        if (ServiceDaclHardeningEnabled &&
            !_localPolicy.Configuration.Shields.ServiceDaclHardeningEnabled &&
            !Confirm("Confirm CoreVeto Service Protection", "Locking CoreGuardService permissions stops even administrators from stopping CoreGuardService or altering its Windows service registry keys until unlocked after cooldown. Continue?"))
        {
            return false;
        }

        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        var messages = new List<string>();
        var anyQueued = false;
        try
        {
            var dto = new ShieldsCoreUpdateDto(
                ServiceDaclHardeningEnabled: ServiceDaclHardeningEnabled,
                SafeModeRegistrationEnabled: SafeModeRegistrationEnabled,
                SystemTimeAndAuthProtectionEnabled: SystemTimeAndAuthProtectionEnabled,
                BlockShellsAndAdminToolsWhenLocked: BlockShellsAndAdminToolsWhenLocked,
                LockEnforcementFilesImmutable: LockEnforcementFilesImmutable,
                BlockVpnAndProxyAppsWhenLocked: BlockVpnAndProxyAppsWhenLocked,
                ProtectSensitiveSettingsPanesWhenLocked: ProtectSensitiveSettingsPanesWhenLocked,
                BlockedSettingsItems: [.. SplitLines(BlockedSettingsItemsInput)],
                BlockVirtualizationAndWslWhenLocked: BlockVirtualizationAndWslWhenLocked,
                CliSelfProtectionLevel: SelectedCliSelfProtectionLevel,
                BlockUsbBootAndDiskToolsWhenLocked: BlockUsbBootAndDiskToolsWhenLocked,
                BlockRemovableUsbStorageWhenLocked: BlockRemovableUsbStorageWhenLocked,
                ProtectRecoveryAndBootEntryWhenLocked: ProtectRecoveryAndBootEntryWhenLocked,
                BlockRemoteDesktopWhenLocked: BlockRemoteDesktopWhenLocked,
                BlockSshTunnelsWhenLocked: BlockSshTunnelsWhenLocked);
            var shieldsResp = await SendSingleAsync(IpcCommandType.SetShieldsCore, dto, cancellationToken);
            if (!shieldsResp.Ok)
            {
                SetFeedback(shieldsResp.Message ?? "Failed to update System Shields.", "Error");
                return false;
            }

            if (!string.IsNullOrWhiteSpace(shieldsResp.Message))
            {
                messages.Add(shieldsResp.Message);
                if (shieldsResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase) ||
                    shieldsResp.Message.Contains("cooldown", StringComparison.OrdinalIgnoreCase))
                {
                    anyQueued = true;
                }
            }

            var desiredAllowedTools = SplitRulesSmart(ExemptShellTokensInput);
            var curOsLocks = _localPolicy.Configuration.Shields.OsTamperLocks;
            if (!desiredAllowedTools.SetEquals(curOsLocks.ExemptShellAndAdminTokens))
            {
                var osResp = await SendSingleAsync(
                    IpcCommandType.SetOsTamperLocks,
                    curOsLocks with { ExemptShellAndAdminTokens = desiredAllowedTools },
                    cancellationToken);
                if (!osResp.Ok)
                {
                    SetFeedback(osResp.Message ?? "Failed to update Allowed Developer Tools.", "Error");
                    return false;
                }

                if (!string.IsNullOrWhiteSpace(osResp.Message))
                {
                    messages.Add(osResp.Message);
                    if (osResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase) ||
                        osResp.Message.Contains("cooldown", StringComparison.OrdinalIgnoreCase))
                    {
                        anyQueued = true;
                    }
                }
            }

            SetFeedback(string.Join(" | ", messages.Distinct()), anyQueued ? "Warning" : "Success");
            _dirtySections.Remove("Shields");
            _dirtySections.Remove("OsLocks");
            _preserveUnsavedOtherSections = true;
            try
            {
                await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
            }
            finally
            {
                _preserveUnsavedOtherSections = false;
            }

            return true;
        }
        catch (Exception ex)
        {
            SetFeedback($"IPC error: {ex.Message}", "Error");
            return false;
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private Task ApplyDailyScheduleAsync(CancellationToken cancellationToken) =>
        ApplyDailyScheduleCoreAsync(cancellationToken);

    private Task<bool> ApplyDailyScheduleCoreAsync(CancellationToken cancellationToken)
    {
        if (!int.TryParse(ScheduleStartHourText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var sh) || sh is < 0 or > 23 ||
            !int.TryParse(ScheduleStartMinuteText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var sm) || sm is < 0 or > 59 ||
            !int.TryParse(ScheduleEndHourText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var eh) || eh is < 0 or > 23 ||
            !int.TryParse(ScheduleEndMinuteText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var em) || em is < 0 or > 59)
        {
            SetFeedback("Enter valid schedule hours (0-23) and minutes (0-59).", "Warning");
            return Task.FromResult(false);
        }

        var currentSched = _localPolicy.Configuration.AppBlocker.DailySchedule;
        if (ScheduleEnabled &&
            ScheduleInternetBlackout &&
            !(currentSched.Enabled && currentSched.EnforcesInternetBlackout) &&
            !Confirm("Confirm Scheduled Internet Blackout", "During the configured Daily Schedule window, ALL outbound non-LAN internet traffic will be blocked at the Windows system firewall (preserving LAN/SSH only). Continue?"))
        {
            return Task.FromResult(false);
        }

        var next = _localPolicy.Configuration.AppBlocker.DailySchedule with
        {
            Enabled = ScheduleEnabled,
            StartHour = sh,
            StartMinute = sm,
            EndHour = eh,
            EndMinute = em,
            EnforcesInternetBlackout = ScheduleInternetBlackout,
            EnforcesFocusAppsAndWeb = ScheduleFocusAppsAndWeb,
            EnforcesScreenLock = ScheduleScreenLock
        };
        return SendMutationAsync(IpcCommandType.SetDailySchedule, next, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyDailyAllowanceAsync(CancellationToken cancellationToken) =>
        ApplyDailyAllowanceCoreAsync(cancellationToken);

    private Task<bool> ApplyDailyAllowanceCoreAsync(CancellationToken cancellationToken)
    {
        if (!int.TryParse(DailyAllowanceBudgetMinutesText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var budget) ||
            budget is < 1 or > 240)
        {
            SetFeedback("Enter a valid Daily Allowance budget (1-240 minutes).", "Warning");
            return Task.FromResult(false);
        }

        var cfg = _localPolicy.Configuration.AppBlocker.DailyAllowance with
        {
            Enabled = DailyAllowanceEnabled,
            DailyBudgetMinutes = budget,
            EligibleAppIdentifiers = SplitRulesSmart(DailyAllowanceEligibleAppsInput)
        };
        return SendMutationAsync(IpcCommandType.SetDailyAllowance, cfg, cancellationToken);
    }

    [RelayCommand]
    private Task StartAllowanceBreakTenMinAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.StartAllowanceBreak, 10, cancellationToken);

    [RelayCommand]
    private Task EndAllowanceBreakEarlyAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.EndAllowanceBreakEarly, true, cancellationToken);

    [RelayCommand]
    private async Task LockFocusOneHourAsync(CancellationToken cancellationToken)
    {
        if (!Confirm("Confirm Commitment Lock", "Lock Focus Session for 1 hour? All pending cooldown changes will extend until the lock expires and cannot be cancelled early."))
        {
            return;
        }

        await SendMutationAsync(IpcCommandType.LockFocusSession, DateTimeOffset.UtcNow.AddHours(1), cancellationToken);
    }

    [RelayCommand]
    private async Task LockFocusFourHoursAsync(CancellationToken cancellationToken)
    {
        if (!Confirm("Confirm Commitment Lock", "Lock Focus Session for 4 hours? All pending cooldown changes will extend until the lock expires and cannot be cancelled early."))
        {
            return;
        }

        await SendMutationAsync(IpcCommandType.LockFocusSession, DateTimeOffset.UtcNow.AddHours(4), cancellationToken);
    }

    [RelayCommand]
    private async Task LockFocusCustomAsync(CancellationToken cancellationToken)
    {
        if (!int.TryParse(CustomFocusLockMinutesText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var mins) ||
            mins is < 5 or > 43_200)
        {
            SetFeedback("Enter a custom focus lock duration between 5 and 43200 minutes (30 days).", "Warning");
            return;
        }

        if (!Confirm("Confirm Commitment Lock", $"Lock Focus Session for {mins} minutes ({FormatRemaining(TimeSpan.FromMinutes(mins))})? This cannot be cancelled early."))
        {
            return;
        }

        await SendMutationAsync(IpcCommandType.LockFocusSession, DateTimeOffset.UtcNow.AddMinutes(mins), cancellationToken);
    }

    [RelayCommand]
    private Task ApplyAdminDemotionAsync(CancellationToken cancellationToken) =>
        ApplyAdminDemotionCoreAsync(cancellationToken);

    private Task<bool> ApplyAdminDemotionCoreAsync(CancellationToken cancellationToken)
    {
        if (DemoteAdminWhileLocked && !_localPolicy.Configuration.Shields.DemoteAdminWhileLocked)
        {
            var passcodeWarning = HasEmergencyPasscode
                ? string.Empty
                : "\n\nRecommendation: Set an Emergency Override Passcode first if you ever need instant admin restoration.";
            if (!Confirm(
                    "Confirm Standard-User Mode",
                    "Enabling Standard-User Mode removes your account from Windows Administrators while locked so UAC stops admin bypasses. You can still use 'Request Admin Window' anytime for temporary elevation, or turn this off after cooldown." + passcodeWarning + "\n\nContinue?"))
            {
                return Task.FromResult(false);
            }
        }

        return SendMutationAsync(IpcCommandType.SetDemoteAdminWhileLocked, DemoteAdminWhileLocked, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyOsTamperLocksAsync(CancellationToken cancellationToken) =>
        ApplyOsTamperLocksCoreAsync(cancellationToken);

    private Task<bool> ApplyOsTamperLocksCoreAsync(CancellationToken cancellationToken)
    {
        var cur = _localPolicy.Configuration.Shields.OsTamperLocks;
        var enablingLock =
            (DisableTaskManager && !cur.DisableTaskManager) ||
            (DisableRegistryTools && !cur.DisableRegistryTools) ||
            (HideRunDialog && !cur.HideRunDialog) ||
            (DisableControlPanelAndSettings && !cur.DisableControlPanelAndSettings) ||
            (SelectedCommandPromptLock != CommandPromptLockMode.Off && cur.CommandPromptLock == CommandPromptLockMode.Off);

        if (enablingLock &&
            !Confirm("Confirm OS Tamper Locks", "Enabling Windows OS Tamper Locks disables Task Manager, Registry Editor, Win+R, Control Panel/Settings, or CMD across HKLM and all user hives. Reverting requires Critical cooldown. Continue?"))
        {
            return Task.FromResult(false);
        }

        var opts = new OsTamperLockOptions
        {
            DisableTaskManager = DisableTaskManager,
            DisableRegistryTools = DisableRegistryTools,
            CommandPromptLock = SelectedCommandPromptLock,
            HideRunDialog = HideRunDialog,
            DisableControlPanelAndSettings = DisableControlPanelAndSettings,
            ExemptShellAndAdminTokens = SplitRulesSmart(ExemptShellTokensInput),
            CustomBlockedProcessTokens = SplitRulesSmart(CustomBlockedProcessTokensInput)
        };
        return SendMutationAsync(IpcCommandType.SetOsTamperLocks, opts, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyAppLockerOptionsAsync(CancellationToken cancellationToken) =>
        ApplyAppLockerOptionsCoreAsync(cancellationToken);

    private Task<bool> ApplyAppLockerOptionsCoreAsync(CancellationToken cancellationToken)
    {
        if (SelectedAppLockerMode == AppLockerEnforcementMode.Enforce &&
            _localPolicy.Configuration.Shields.AppLocker.Mode != AppLockerEnforcementMode.Enforce &&
            !Confirm("Confirm AppLocker Enforce Mode", "Switching AppLocker to Enforce mode blocks non-permitted executables before launch (Windows Enterprise / Education only). Reverting requires cooldown. Continue?"))
        {
            return Task.FromResult(false);
        }

        var opts = _localPolicy.Configuration.Shields.AppLocker with
        {
            Mode = SelectedAppLockerMode,
            BlockUnmanagedBrowsers = AppLockerBlockUnmanagedBrowsers,
            BlockAlwaysBlockedApps = AppLockerBlockAlwaysBlockedApps,
            BlockShellsAndAdminTools = AppLockerBlockShells,
            CustomDenyPaths = SplitLines(AppLockerCustomDenyPathsInput),
            CustomAllowPaths = SplitLines(AppLockerCustomAllowPathsInput)
        };
        return SendMutationAsync(IpcCommandType.SetAppLockerOptions, opts, cancellationToken);
    }

    [RelayCommand]
    private Task RequestTemporaryAdminWindowAsync(CancellationToken cancellationToken)
    {
        var mins = Math.Clamp(SelectedAdminWindowMinutes, 5, 60);
        return SendMutationAsync(IpcCommandType.RequestTemporaryAdminWindow, mins, cancellationToken);
    }

    [RelayCommand]
    private async Task RequestUninstallAsync(CancellationToken cancellationToken)
    {
        if (!Confirm("Confirm Uninstall Request", "Request uninstall authorization? Under active protections this queues at your Cooldown Delay (or can be overridden with your emergency passcode) so service cleanup can proceed once confirmed."))
        {
            return;
        }

        await SendMutationAsync(IpcCommandType.RequestUninstall, true, cancellationToken);
    }

    [RelayCommand]
    private async Task ProtectFolderAsync(CancellationToken cancellationToken)
    {
        if (!ResourceProtectionPolicy.IsSafeProtectableFolderPath(FolderPathInput))
        {
            SetFeedback("Cannot protect Windows system roots, bare drives, or bare user profile directories.", "Warning");
            return;
        }

        var rawName = System.IO.Path.GetFileName(FolderPathInput.TrimEnd('\\', '/', ' '));
        var displayName = string.IsNullOrWhiteSpace(rawName) ? "Protected Folder" : rawName;
        await SendMutationAsync(
            IpcCommandType.ProtectFolder,
            new ProtectFolderDto(FolderPathInput.Trim(), displayName, SelectedFolderProtectionMode),
            cancellationToken);
    }

    [RelayCommand]
    private async Task GrantFolderUpdateWindowAsync(CancellationToken cancellationToken)
    {
        if (SelectedProtectedFolder is null)
        {
            SetFeedback("Select a protected folder in the list first.", "Warning");
            return;
        }

        await SendMutationAsync(
            IpcCommandType.GrantFolderUpdateWindow,
            new GrantFolderUpdateWindowDto(SelectedProtectedFolder.Path, 15),
            cancellationToken);
    }

    [RelayCommand]
    private async Task UnprotectSelectedFolderAsync(CancellationToken cancellationToken)
    {
        if (SelectedProtectedFolder is null)
        {
            SetFeedback("Select a protected folder in the list first.", "Warning");
            return;
        }

        await SendMutationAsync(IpcCommandType.UnprotectFolder, SelectedProtectedFolder.Path, cancellationToken);
    }

    [RelayCommand]
    private async Task ProtectAppAsync(CancellationToken cancellationToken)
    {
        var raw = ProtectedAppPathInput.Trim().Replace('/', '\\');
        if (string.IsNullOrWhiteSpace(raw) || raw.Length < 4 || raw[1] != ':' || raw[2] != '\\')
        {
            SetFeedback("Enter or browse to a valid rooted .exe path to lock & pin.", "Warning");
            return;
        }

        var display = Path.GetFileNameWithoutExtension(raw);
        if (string.IsNullOrWhiteSpace(display))
        {
            display = Path.GetFileName(raw);
        }

        await SendMutationAsync(
            IpcCommandType.ProtectApp,
            new ProtectAppDto(raw, display, ProtectExecutableImmutable: true),
            cancellationToken);
    }

    [RelayCommand]
    private async Task GrantAppUpdateWindowAsync(CancellationToken cancellationToken)
    {
        if (SelectedProtectedApp is null)
        {
            SetFeedback("Select a protected app first.", "Warning");
            return;
        }

        await SendMutationAsync(
            IpcCommandType.GrantAppUpdateWindow,
            new GrantAppUpdateWindowDto(SelectedProtectedApp.Id, 15),
            cancellationToken);
    }

    [RelayCommand]
    private async Task UnprotectSelectedAppAsync(CancellationToken cancellationToken)
    {
        if (SelectedProtectedApp is null)
        {
            SetFeedback("Select a protected app first.", "Warning");
            return;
        }

        await SendMutationAsync(IpcCommandType.UnprotectApp, SelectedProtectedApp.Id, cancellationToken);
    }

    [RelayCommand]
    private async Task VerifyReleasePackageAsync(CancellationToken cancellationToken)
    {
        try
        {
            var envPath = ReleaseEnvelopePathInput.Trim();
            if (string.IsNullOrWhiteSpace(envPath) || !File.Exists(envPath))
            {
                ReleaseVerificationResultText = "Select an existing ReleaseSignature.json envelope file first.";
                SetFeedback(ReleaseVerificationResultText, "Warning");
                return;
            }

            var pkgPath = ReleasePackagePathInput.Trim();
            var keyB64 = string.IsNullOrWhiteSpace(ReleasePublicKeyInput)
                ? CoreGuardConstants.ReleaseSigningPublicKeyBase64
                : ReleasePublicKeyInput.Trim();
            var currentInstalled = typeof(MainViewModel).Assembly.GetName().Version is { } asmVer
                ? $"{asmVer.Major}.{asmVer.Minor}.{asmVer.Build}"
                : null;

            var (summaryText, tone) = await Task.Run(() =>
            {
                var envBytes = File.ReadAllBytes(envPath);
                var manifest = ReleaseSignatureVerifier.VerifyEnvelopeBytes(envBytes, keyB64, currentInstalled);

                if (string.IsNullOrWhiteSpace(pkgPath))
                {
                    return ($"Envelope VERIFIED OK: v{manifest.Version} (Build #{manifest.BuildNumber}, {manifest.GitlabProject}).", "Success");
                }

                if (!File.Exists(pkgPath))
                {
                    return ($"Verification FAILED: Selected release package file was not found ({pkgPath}).", "Error");
                }

                var pkgName = Path.GetFileName(pkgPath);
                var actualHex = ReleaseSignatureVerifier.ComputeFileSha256Hex(pkgPath);
                var matchedZipRuntime = manifest.ZipSha256ByRuntime?
                    .FirstOrDefault(kv => string.Equals(kv.Value, actualHex, StringComparison.OrdinalIgnoreCase)).Key;
                var matchedInstallerRuntime = manifest.InstallerSha256ByRuntime?
                    .FirstOrDefault(kv => string.Equals(kv.Value, actualHex, StringComparison.OrdinalIgnoreCase)).Key;
                string? matchedRole =
                    string.Equals(actualHex, manifest.AppBinarySha256, StringComparison.OrdinalIgnoreCase) ? "CoreGuard.App" :
                    string.Equals(actualHex, manifest.ServiceBinarySha256, StringComparison.OrdinalIgnoreCase) ? "CoreGuard.Service" :
                    string.Equals(actualHex, manifest.AgentBinarySha256, StringComparison.OrdinalIgnoreCase) ? "CoreGuard.Agent" :
                    !string.IsNullOrWhiteSpace(matchedInstallerRuntime) ? $"CoreVeto Setup Installer ({matchedInstallerRuntime})" :
                    !string.IsNullOrWhiteSpace(manifest.InstallerSha256) &&
                    string.Equals(actualHex, manifest.InstallerSha256, StringComparison.OrdinalIgnoreCase) ? "CoreVeto Setup Installer" :
                    !string.IsNullOrWhiteSpace(matchedZipRuntime) ? $"CoreVeto Portable Package ({matchedZipRuntime})" :
                    null;

                if (matchedRole is not null)
                {
                    return ($"VERIFIED OK: Ed25519 + SHA-256 matched v{manifest.Version} ({matchedRole}).", "Success");
                }

                return ($"Verification FAILED: Envelope OK (v{manifest.Version} #{manifest.BuildNumber}), but '{pkgName}' SHA-256 ({actualHex[..16]}...) does NOT match any signed binary/installer/ZIP in manifest.", "Error");
            }, cancellationToken);

            ReleaseVerificationResultText = summaryText;
            SetFeedback(summaryText, tone);
        }
        catch (Exception ex)
        {
            ReleaseVerificationResultText = $"Verification FAILED: {ex.Message}";
            SetFeedback(ReleaseVerificationResultText, "Error");
        }
    }

    private void ApplyUpdateStatusSnapshot(
        string currentVersion,
        bool updateAvailable,
        string? latestVersion,
        DateTimeOffset? lastCheckedUtc,
        string? state,
        string? statusMessage,
        bool isBusy = false,
        int? progressPercent = null,
        long? downloadedBytes = null,
        long? totalBytes = null)
    {
        IsUpdateAvailable = updateAvailable && !string.IsNullOrWhiteSpace(latestVersion);
        AvailableUpdateVersion = latestVersion ?? string.Empty;
        var isUpdateBusy =
            isBusy ||
            string.Equals(state, "Installing", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(state, "Downloading", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(state, "Verifying", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(state, "Checking", StringComparison.OrdinalIgnoreCase);
        IsUpdateBusy = isUpdateBusy;
        CanInstallUpdate = IsUpdateAvailable && !isUpdateBusy;
        UpdateProgressValue = progressPercent is { } pct ? Math.Clamp(pct, 0, 100) : 0;
        IsUpdateProgressIndeterminate = isUpdateBusy && progressPercent is null;

        UpdateActionButtonText = state switch
        {
            "Downloading" when progressPercent is { } dlPct => $"Downloading ({dlPct}%)...",
            "Downloading" => "Downloading...",
            "Verifying" => "Verifying...",
            "Installing" => "Installing...",
            _ => "Install Verified Update"
        };

        if (IsUpdateAvailable)
        {
            UpdateBannerTitle = $"Update Available: CoreVeto v{latestVersion} (Ed25519 Verified)";
            UpdateBannerSubtitle = $"You are running v{currentVersion}. Installing applies v{latestVersion} via CoreGuardService while keeping anti-tamper protections active.";
        }
        else
        {
            UpdateBannerTitle = "Software Updates";
            UpdateBannerSubtitle = string.Empty;
        }

        if (!string.IsNullOrWhiteSpace(statusMessage))
        {
            var checkedSuffix = !isUpdateBusy && lastCheckedUtc is { } checkedAt
                ? $" (Last checked: {checkedAt.ToLocalTime():g})"
                : string.Empty;
            UpdateStatusText = statusMessage.Contains("Last checked:", StringComparison.OrdinalIgnoreCase)
                ? statusMessage
                : statusMessage + checkedSuffix;
        }
    }

    [RelayCommand]
    private async Task CheckForUpdatesAsync(CancellationToken cancellationToken)
    {
        if (IsBusy || IsUpdateBusy) return;

        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        IsUpdateBusy = true;
        IsUpdateProgressIndeterminate = true;
        UpdateProgressValue = 0;
        var clearedBusy = false;
        try
        {
            UpdateStatusText = "Checking GitLab Releases and verifying Ed25519 signature...";
            var status = await _ipcClient.CheckForUpdatesAsync(cancellationToken);
            if (status is null)
            {
                SetFeedback("Failed to check for updates (CoreGuardService did not return an update payload).", "Error");
                return;
            }

            ApplyUpdateStatusSnapshot(
                status.CurrentVersion,
                status.UpdateAvailable,
                status.LatestVersion,
                status.LastCheckedUtc,
                status.State,
                status.StatusMessage,
                status.IsBusy,
                status.ProgressPercent,
                status.DownloadedBytes,
                status.TotalBytes);
            clearedBusy = true;

            var tone = status.State == "Error" ? "Error"
                : status.State == "BlockedByPolicy" ? "Warning"
                : "Success";
            SetFeedback(status.StatusMessage ?? "Update check completed.", tone);
        }
        catch (Exception ex)
        {
            SetFeedback($"Update check error: {ex.Message}", "Error");
        }
        finally
        {
            if (!clearedBusy)
            {
                IsUpdateBusy = false;
                IsUpdateProgressIndeterminate = false;
            }
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private async Task InstallVerifiedUpdateAsync(CancellationToken cancellationToken)
    {
        if (IsBusy || IsUpdateBusy) return;
        var targetLabel = string.IsNullOrWhiteSpace(AvailableUpdateVersion)
            ? "the latest verified release"
            : $"CoreVeto v{AvailableUpdateVersion}";
        if (!Confirm(
                "Install Verified CoreVeto Update",
                $"Download, Ed25519-verify, and install {targetLabel}?\n\nCoreGuard.Service and CoreGuard.App will restart briefly (~5 seconds). Anti-tamper locks remain enabled the entire time."))
        {
            return;
        }

        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        IsUpdateBusy = true;
        CanInstallUpdate = false;
        IsUpdateProgressIndeterminate = true;
        UpdateProgressValue = 0;
        UpdateActionButtonText = "Starting Update...";
        try
        {
            UpdateStatusText = $"Downloading and verifying {targetLabel}...";
            var resp = await _ipcClient.InstallVerifiedUpdateAsync(cancellationToken);
            if (!resp.Ok)
            {
                IsUpdateBusy = false;
                IsUpdateProgressIndeterminate = false;
                UpdateActionButtonText = "Install Verified Update";
                SetFeedback(resp.Message ?? "Verified update failed.", "Error");
                await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
                return;
            }

            SetFeedback(resp.Message ?? "Verified update download started in background...", "Success");
            UpdateStatusText = resp.Message ?? "Verified update download started in background...";
            await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
        }
        catch (Exception ex)
        {
            IsUpdateBusy = false;
            IsUpdateProgressIndeterminate = false;
            UpdateActionButtonText = "Install Verified Update";
            SetFeedback($"Verified update error: {ex.Message}", "Error");
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private async Task InstallOfflineVerifiedUpdateAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        var envPath = ReleaseEnvelopePathInput.Trim();
        var pkgPath = ReleasePackagePathInput.Trim();
        if (string.IsNullOrWhiteSpace(envPath) || !File.Exists(envPath) ||
            string.IsNullOrWhiteSpace(pkgPath) || !File.Exists(pkgPath))
        {
            SetFeedback("Select both an existing ReleaseSignature.json and a CoreVeto .zip package above.", "Warning");
            return;
        }

        if (!pkgPath.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
        {
            SetFeedback("Offline zero-unlock installer expects a signed portable .zip package (not Setup.exe).", "Warning");
            return;
        }

        if (!Confirm(
                "Install Offline Verified Update",
                $"Verify and apply '{Path.GetFileName(pkgPath)}' using CoreVeto's pinned Ed25519 release key?\n\nCoreGuard.Service and CoreGuard.App will restart briefly while anti-tamper protections stay active."))
        {
            return;
        }

        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        try
        {
            var resp = await _ipcClient.InstallOfflineVerifiedUpdateAsync(envPath, pkgPath, cancellationToken);
            SetFeedback(
                resp.Message ?? (resp.Ok ? "Verified offline update staged." : "Offline update failed."),
                resp.Ok ? "Success" : "Error");
        }
        catch (Exception ex)
        {
            SetFeedback($"Offline update error: {ex.Message}", "Error");
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    public string BuildAuditExportJson()
    {
        var payload = new
        {
            ExportedUtc = DateTimeOffset.UtcNow,
            AuditEntries = FilteredAuditEntries.ToList(),
            BlockedEvents = FilteredBlockedEvents.ToList()
        };
        return JsonSerializer.Serialize(payload, PolicyEngineJson.Options);
    }

    public string BuildAuditExportCsv()
    {
        var sb = new StringBuilder();
        sb.AppendLine("Category,TimestampUtc,Kind,TargetOrSummary,Details");
        static string Csv(string? value)
        {
            if (string.IsNullOrEmpty(value)) return "\"\"";
            return "\"" + value.Replace("\"", "\"\"").Replace("\r", " ").Replace("\n", " ") + "\"";
        }

        foreach (var a in FilteredAuditEntries)
        {
            sb.AppendLine($"Audit,{Csv(a.Timestamp.ToUniversalTime().ToString("O"))},{Csv(a.Kind.ToString())},{Csv(a.Summary)},{Csv(a.Details)}");
        }

        foreach (var b in FilteredBlockedEvents)
        {
            sb.AppendLine($"Blocked,{Csv(b.Timestamp.ToUniversalTime().ToString("O"))},{Csv(b.Kind.ToString())},{Csv(b.Target)},{Csv(b.Reason)}");
        }

        return sb.ToString();
    }

    private void RefreshAuditFilters()
    {
        var query = AuditSearchText.Trim();
        var kindFilter = SelectedAuditEventFilter;

        var auditMatches = AuditEntries
            .Where(a => string.IsNullOrEmpty(query) ||
                        a.Summary.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                        a.Kind.ToString().Contains(query, StringComparison.OrdinalIgnoreCase) ||
                        (a.Details?.Contains(query, StringComparison.OrdinalIgnoreCase) ?? false))
            .ToList();
        SyncCollection(FilteredAuditEntries, auditMatches, a => a.Id);

        var blockedMatches = RecentBlockedEvents
            .Where(b => (kindFilter == "All" || string.Equals(b.Kind.ToString(), kindFilter, StringComparison.OrdinalIgnoreCase)) &&
                        (string.IsNullOrEmpty(query) ||
                         b.Target.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                         b.Reason.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                         b.Kind.ToString().Contains(query, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        SyncCollection(FilteredBlockedEvents, blockedMatches, b => b.Id);
    }

    public async Task<bool> SetEmergencyPasscodeAsync(string newPasscode, string? currentPasscode, CancellationToken cancellationToken)
    {
        var trimmedNew = (newPasscode ?? string.Empty).Trim();
        if (trimmedNew.Length < 4)
        {
            SetFeedback("Enter a new emergency passcode of at least 4 characters.", "Warning");
            return false;
        }

        var trimmedCurrent = string.IsNullOrWhiteSpace(currentPasscode) ? null : currentPasscode.Trim();
        return await SendMutationAsync(
            IpcCommandType.SetPasscode,
            new SetPasscodeDto(trimmedNew, trimmedCurrent),
            cancellationToken);
    }

    public Task<bool> ClearEmergencyPasscodeAsync(string? currentPasscode, CancellationToken cancellationToken) =>
        SendMutationAsync(
            IpcCommandType.ClearPasscode,
            string.IsNullOrWhiteSpace(currentPasscode) ? null : currentPasscode.Trim(),
            cancellationToken);

    [RelayCommand]
    private async Task ApplyEscapeHatchShieldsAsync(CancellationToken cancellationToken)
    {
        var s = _localPolicy.Configuration.Shields;
        var dto = new ShieldsCoreUpdateDto(
            ServiceDaclHardeningEnabled: s.ServiceDaclHardeningEnabled,
            SafeModeRegistrationEnabled: s.SafeModeRegistrationEnabled,
            SystemTimeAndAuthProtectionEnabled: s.SystemTimeAndAuthProtectionEnabled,
            BlockShellsAndAdminToolsWhenLocked: s.BlockShellsAndAdminToolsWhenLocked,
            LockEnforcementFilesImmutable: s.LockEnforcementFilesImmutable,
            BlockVpnAndProxyAppsWhenLocked: s.BlockVpnAndProxyAppsWhenLocked,
            ProtectSensitiveSettingsPanesWhenLocked: s.ProtectSensitiveSettingsPanesWhenLocked,
            BlockedSettingsItems: s.BlockedSettingsItems.ToList(),
            BlockVirtualizationAndWslWhenLocked: s.BlockVirtualizationAndWslWhenLocked,
            CliSelfProtectionLevel: s.CliSelfProtectionLevel,
            BlockUsbBootAndDiskToolsWhenLocked: s.BlockUsbBootAndDiskToolsWhenLocked,
            BlockRemovableUsbStorageWhenLocked: s.BlockRemovableUsbStorageWhenLocked,
            ProtectRecoveryAndBootEntryWhenLocked: s.ProtectRecoveryAndBootEntryWhenLocked,
            BlockRemoteDesktopWhenLocked: BlockRemoteDesktopWhenLocked,
            BlockSshTunnelsWhenLocked: BlockSshTunnelsWhenLocked);
        await SendMutationAsync(IpcCommandType.SetShieldsCore, dto, cancellationToken);
    }

    [RelayCommand]
    private async Task SaveAccountabilitySettingsAsync(CancellationToken cancellationToken)
    {
        var next = new AccountabilitySettings
        {
            CustodianPublicKeyBase64 = string.IsNullOrWhiteSpace(CustodianPublicKeyInput) ? null : CustodianPublicKeyInput.Trim(),
            CustodianLabel = string.IsNullOrWhiteSpace(CustodianLabelInput) ? null : CustodianLabelInput.Trim(),
            WitnessWebhookUrl = string.IsNullOrWhiteSpace(WitnessWebhookUrlInput) ? null : WitnessWebhookUrlInput.Trim(),
            WitnessNotifyOnTamper = WitnessNotifyOnTamper,
            WitnessNotifyOnCooldown = WitnessNotifyOnCooldown,
            WitnessNotifyOnOverride = WitnessNotifyOnOverride,
            WitnessNotifyOnUninstall = WitnessNotifyOnUninstall,
            CommitmentNote = CommitmentNoteInput ?? string.Empty,
            CooldownReflectionSeconds = AccountabilitySettings.NormalizeReflectionSeconds(SelectedReflectionSeconds),
            CooldownReflectionCriticalOnly = CooldownReflectionCriticalOnly
        };
        await SendMutationAsync(IpcCommandType.SetAccountabilitySettings, new SetAccountabilitySettingsDto(next), cancellationToken);
    }

    [RelayCommand]
    private void GeneratePrivateNtfyTopic()
    {
        var url = WitnessWebhookValidator.GeneratePrivateNtfyUrl();
        WitnessWebhookUrlInput = url;
        var topic = WitnessWebhookValidator.ExtractNtfyTopic(url);
        if (!string.IsNullOrWhiteSpace(topic))
        {
            CopyTextToClipboardRequested?.Invoke(topic);
            SetFeedback($"Generated private ntfy topic '{topic}' and copied it — paste in the ntfy app, then Save.", "Success");
        }
    }

    [RelayCommand]
    private void CopyNtfyTopic()
    {
        var topic = ExtractedNtfyTopic;
        if (string.IsNullOrWhiteSpace(topic))
        {
            return;
        }

        CopyTextToClipboardRequested?.Invoke(topic);
        SetFeedback($"Copied ntfy topic '{topic}'.", "Info");
    }

    [RelayCommand]
    private async Task RemoveCustodianAsync(CancellationToken cancellationToken)
    {
        var current = (_localPolicy.Configuration.Accountability ?? new AccountabilitySettings()).Normalized();
        var next = current with { CustodianPublicKeyBase64 = null, CustodianLabel = null };
        await SendMutationAsync(IpcCommandType.SetAccountabilitySettings, new SetAccountabilitySettingsDto(next), cancellationToken);
    }

    [RelayCommand]
    private async Task SendWitnessTestPingAsync(CancellationToken cancellationToken)
    {
        var url = WitnessWebhookUrlInput?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(url))
        {
            SetFeedback("Enter an https:// Witness webhook URL first.", "Warning");
            return;
        }
        var resp = await SendSingleAsync(IpcCommandType.SendWitnessTestPing, new SendWitnessTestPingDto(url), cancellationToken);
        SetFeedback(resp.Message ?? (resp.Ok ? "Test ping sent." : "Test ping failed."), resp.Ok ? "Success" : "Error");
    }

    public async Task<bool> EnrollGeneratedCustodianAsync(string publicKeyBase64, string? label, CancellationToken cancellationToken)
    {
        var current = (_localPolicy.Configuration.Accountability ?? new AccountabilitySettings()).Normalized();
        var next = current with
        {
            CustodianPublicKeyBase64 = publicKeyBase64,
            CustodianLabel = string.IsNullOrWhiteSpace(label) ? current.CustodianLabel : label.Trim()
        };
        var ok = await SendMutationAsync(IpcCommandType.SetAccountabilitySettings, new SetAccountabilitySettingsDto(next), cancellationToken);
        if (ok)
        {
            CustodianPublicKeyInput = publicKeyBase64;
        }
        return ok;
    }

    public string? BuildChallengeForSelectedPending()
    {
        var item = SelectedPendingChange ?? PendingChanges.FirstOrDefault();
        var pub = _localPolicy.Configuration.Accountability?.CustodianPublicKeyBase64;
        if (item is null || string.IsNullOrWhiteSpace(pub) || !CustodianCrypto.ValidatePublicKeyBase64(pub, out _))
        {
            return null;
        }
        return CustodianCrypto.BuildChallenge(item.Id, pub, DateTimeOffset.UtcNow, 60);
    }

    [RelayCommand]
    private async Task OverrideSelectedPendingWithCustodianAsync(CancellationToken cancellationToken)
    {
        var item = SelectedPendingChange ?? PendingChanges.FirstOrDefault();
        var token = CustodianOverrideTokenInput?.Trim() ?? string.Empty;
        if (item is null || string.IsNullOrWhiteSpace(token))
        {
            SetFeedback("Select a pending change and paste a CVTOK1 unlock token.", "Warning");
            return;
        }
        var resp = await SendSingleAsync(
            IpcCommandType.OverridePendingChangeWithCustodian,
            new OverridePendingChangeWithCustodianDto(item.Id, token),
            cancellationToken);
        SetFeedback(resp.Message ?? (resp.Ok ? "Custodian override succeeded." : "Custodian override failed."), resp.Ok ? "Success" : "Error");
        if (resp.Ok)
        {
            CustodianOverrideTokenInput = string.Empty;
            await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
        }
    }

    public async Task<bool> OverrideSelectedPendingAsync(string passcode, CancellationToken cancellationToken)
    {
        var items = GetEffectiveSelectedPendingItems();
        if (items.Count == 0)
        {
            SetFeedback("Select one or more pending changes to override (use Shift+Click or Ctrl+Click).", "Warning");
            return false;
        }

        if (string.IsNullOrWhiteSpace(passcode))
        {
            SetFeedback("Enter your emergency passcode to override.", "Warning");
            return false;
        }

        var trimmedPasscode = passcode.Trim();
        return await ExecuteBatchPendingCommandAsync(
            items,
            (item, ct) => SendSingleAsync(
                IpcCommandType.OverridePendingChange,
                new OverridePendingChangeDto(item.Id, trimmedPasscode),
                ct),
            $"Overrode {items.Count} pending change(s).",
            stopOnFailure: true,
            cancellationToken);
    }

    [RelayCommand]
    private void DismissFeedback()
    {
        _feedbackCts?.Cancel();
        IsFeedbackVisible = false;
    }

    public void ReportUiError(Exception ex) => SetFeedback($"UI error: {ex.Message}", "Error");

    private bool Confirm(string title, string message) =>
        ConfirmAction?.Invoke(title, message) ?? true;

    private void SetFeedback(string message, string tone)
    {
        _feedbackCts?.Cancel();
        _feedbackCts?.Dispose();
        _feedbackCts = null;

        ActionFeedbackMessage = message;
        FeedbackTone = tone;
        IsFeedbackVisible = true;

        if (tone is "Success" or "Info")
        {
            var cts = new CancellationTokenSource();
            _feedbackCts = cts;
            _ = AutoDismissFeedbackAsync(cts);
        }
    }

    private async Task AutoDismissFeedbackAsync(CancellationTokenSource cts)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(8), cts.Token);
            if (!cts.IsCancellationRequested)
            {
                IsFeedbackVisible = false;
            }
        }
        catch (OperationCanceledException)
        {
            // Superseded by newer feedback or manual dismiss.
        }
    }

    private Task<IpcResponse> SendSingleAsync<T>(IpcCommandType command, T payload, CancellationToken cancellationToken) =>
        _ipcClient.SendAsync(
            new IpcRequest(Guid.NewGuid(), command, JsonSerializer.Serialize(payload, PolicyEngineJson.Options)),
            cancellationToken);

    private async Task<bool> SendMutationAsync<T>(IpcCommandType command, T payload, CancellationToken cancellationToken)
    {
        if (IsBusy) return false;
        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        try
        {
            var resp = await SendSingleAsync(command, payload, cancellationToken);
            var msg = resp.Message ?? (resp.Ok ? "Applied." : "Failed.");
            var tone = !resp.Ok
                ? "Error"
                : msg.Contains("queued", StringComparison.OrdinalIgnoreCase) || msg.Contains("cooldown", StringComparison.OrdinalIgnoreCase)
                    ? "Warning"
                    : "Success";
            SetFeedback(msg, tone);
            if (resp.Ok)
            {
                var savedSection = GetDirtySectionForCommand(command);
                if (savedSection is not null)
                {
                    _dirtySections.Remove(savedSection);
                }

                _preserveUnsavedOtherSections = true;
                try
                {
                    await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
                }
                finally
                {
                    _preserveUnsavedOtherSections = false;
                }
            }

            return resp.Ok;
        }
        catch (Exception ex)
        {
            SetFeedback($"IPC error: {ex.Message}", "Error");
            return false;
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    private static string? GetDirtySectionForCommand(IpcCommandType command) => command switch
    {
        IpcCommandType.SetCooldownSettings => "Cooldown",
        IpcCommandType.SetDemoteAdminWhileLocked => "AdminDemotion",
        IpcCommandType.SetOsTamperLocks => "OsLocks",
        IpcCommandType.SetAppLockerOptions => "AppLocker",
        IpcCommandType.SetShieldsCore => "Shields",
        IpcCommandType.SetDnsEnabled or IpcCommandType.SetFirewallMode or IpcCommandType.SetDnsProvider or
        IpcCommandType.SetDnsOptions or IpcCommandType.SetDnsAllowedDomains or IpcCommandType.SetDnsCustomOverrides or
        IpcCommandType.SetNetworkBlockedApps => "Dns",
        IpcCommandType.SetWebFilter => "WebFilter",
        IpcCommandType.SetBrowserHardening => "BrowserHardening",
        IpcCommandType.SetBlockNotificationMode => "BlockNotifications",
        IpcCommandType.SetAppBlocker or IpcCommandType.ApplyBaselineTrustRules or
        IpcCommandType.SetAppProtectionMode or IpcCommandType.SetUnknownSignedAppBehavior or
        IpcCommandType.SetSmartQuarantineScope or
        IpcCommandType.RequestInstallWindow or
        IpcCommandType.EndInstallWindowEarly or IpcCommandType.AddDeveloperWorkspace or
        IpcCommandType.RemoveDeveloperWorkspace or IpcCommandType.PromoteStrictLockdownNow => "AppBlocker",
        IpcCommandType.SetDailySchedule => "DailySchedule",
        IpcCommandType.SetDailyAllowance => "DailyAllowance",
        _ => null
    };

    private static HashSet<string> SplitTokens(string raw) =>
        raw.Split([',', ';', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

    private static HashSet<string> SplitRulesSmart(string raw)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawLine in raw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (string.IsNullOrWhiteSpace(rawLine))
            {
                continue;
            }

            var isStructuredRule =
                rawLine.Contains('\\') ||
                rawLine.Contains('/') ||
                rawLine.Contains("://", StringComparison.Ordinal) ||
                rawLine.StartsWith("signer:", StringComparison.OrdinalIgnoreCase) ||
                rawLine.StartsWith("auto:", StringComparison.OrdinalIgnoreCase) ||
                rawLine.StartsWith("path:", StringComparison.OrdinalIgnoreCase) ||
                rawLine.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase) ||
                rawLine.StartsWith("thumbprint:", StringComparison.OrdinalIgnoreCase) ||
                rawLine.StartsWith("firefox:", StringComparison.OrdinalIgnoreCase) ||
                rawLine.StartsWith("chrome:", StringComparison.OrdinalIgnoreCase) ||
                rawLine.StartsWith("edge:", StringComparison.OrdinalIgnoreCase);

            if (isStructuredRule)
            {
                result.Add(rawLine);
                continue;
            }

            foreach (var part in rawLine.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!string.IsNullOrWhiteSpace(part))
                {
                    result.Add(part);
                }
            }
        }

        return result;
    }

    private static string JoinRuleLines(IEnumerable<string> values) =>
        string.Join(Environment.NewLine, values.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));

    private void ApplyPolicySnapshot(PolicyEngine snapshot, bool overwriteUserEdits)
    {
        _isHydratingSnapshot = true;
        try
        {
            ApplyPolicySnapshotCore(snapshot, overwriteUserEdits);
        }
        finally
        {
            _isHydratingSnapshot = false;
        }
    }

    private void ApplyPolicySnapshotCore(PolicyEngine snapshot, bool overwriteUserEdits)
    {
        _localPolicy = snapshot;

        HasEmergencyPasscode = snapshot.PasscodeDigest is not null;
        PasscodeStatusText = HasEmergencyPasscode
            ? "Emergency passcode configured (5-attempt lockout protection active)"
            : "No emergency passcode configured yet";

        // Notice we intentionally keep Windows RemoteLists / Shield/Settings status synced below.
        var shields = snapshot.Configuration.Shields;
        TempAdminStatusText = shields.TemporaryAdminWindowUntil is { } adminUntil && adminUntil > DateTimeOffset.UtcNow
            ? $"Temporary Admin Window active ({FormatRemaining(adminUntil - DateTimeOffset.UtcNow)})"
            : string.Empty;

        var selectedSettingsRule = SelectedSettingsGuardRule;
        SyncCollection(
            ActiveSettingsGuardRules,
            shields.BlockedSettingsItems.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList(),
            s => s,
            StringComparer.OrdinalIgnoreCase);
        if (selectedSettingsRule is not null)
        {
            SelectedSettingsGuardRule = ActiveSettingsGuardRules.FirstOrDefault(r =>
                string.Equals(r, selectedSettingsRule, StringComparison.OrdinalIgnoreCase));
        }

        var dnsConfig = snapshot.Configuration.Dns;
        var pendingProviderChange = snapshot.PendingChanges.FirstOrDefault(p =>
            string.Equals(p.DeduplicationKey, "dns.provider", StringComparison.OrdinalIgnoreCase));
        var activeIps = dnsConfig.Provider.ServerAddresses.Count > 0
            ? string.Join(", ", dnsConfig.Provider.ServerAddresses.Take(2))
            : "none";
        ActiveDnsProviderStatusText = pendingProviderChange is null
            ? $"Currently Enforced Upstream DNS: {dnsConfig.Provider.DisplayName} ({dnsConfig.Provider.ServerUrl} • Bootstrap: {activeIps})"
            : $"Currently Enforced Upstream DNS: {dnsConfig.Provider.DisplayName} (Pending switch in Cooldown: '{pendingProviderChange.Summary}' ready at {pendingProviderChange.ReadyAt.ToLocalTime():t})";

        var webConfig = snapshot.Configuration.WebFilter;
        var bhConfig = snapshot.Configuration.BrowserHardening;
        Step1DnsStatus = dnsConfig.Enabled
            ? $"Active — {dnsConfig.Provider.DisplayName} ({dnsConfig.FirewallMode})"
            : "Not active — pick a safe DNS filter & lock DNS";
        Step2BrowserStatus = bhConfig.ManagedBrowsersEnabled
            ? $"Active — {bhConfig.ForcedExtensions.Count} extension(s), SafeSearch {(webConfig.SafeSearchEnforced ? "On" : "Off")}"
            : "Not active — block incognito & lock SafeSearch";
        var activeShieldCount =
            (shields.ServiceDaclHardeningEnabled ? 1 : 0) +
            (shields.SafeModeRegistrationEnabled ? 1 : 0) +
            (shields.SystemTimeAndAuthProtectionEnabled ? 1 : 0) +
            (shields.LockEnforcementFilesImmutable ? 1 : 0) +
            (shields.ProtectSensitiveSettingsPanesWhenLocked ? 1 : 0);
        Step3ShieldsStatus = activeShieldCount > 0
            ? $"{activeShieldCount}/5 core shields active ({ActiveSettingsGuardRules.Count} Settings rule(s))"
            : "Optional — add Settings locks & system shields";
        Step4PasscodeStatus = HasEmergencyPasscode
            ? "Configured — recovery & emergency override ready"
            : "Recommended — set an emergency passcode for recovery";

        var ab = snapshot.Configuration.AppBlocker;
        var remainingBudgetSecs = Math.Max(0, ab.DailyAllowance.DailyBudgetMinutes * 60 - ab.ActiveAllowanceLease.SecondsUsedToday);
        DailyAllowanceStatusText = !ab.DailyAllowance.Enabled
            ? "Daily Allowance is disabled."
            : ab.ActiveAllowanceLease.IsActive(DateTimeOffset.UtcNow)
                ? $"Allowance Break ACTIVE ({FormatRemaining(ab.ActiveAllowanceLease.ActiveUntil!.Value - DateTimeOffset.UtcNow)})"
                : $"Budget remaining today: {remainingBudgetSecs / 60}m {remainingBudgetSecs % 60}s of {ab.DailyAllowance.DailyBudgetMinutes}m";

        TotalProcessBlocks = snapshot.Stats.TotalProcessBlocks;
        TotalKeywordBlocks = snapshot.Stats.TotalKeywordBlocks;
        TotalTamperBlocks = snapshot.Stats.TotalTamperBlocks;

        // Always update live read-only collections without UI flicker (preserving selection by Id/Path when possible).
        var nowUtc = DateTimeOffset.UtcNow;
        var selectedPendingId = SelectedPendingChange?.Id;
        var selectedPendingIds = SelectedPendingChangesList.Select(p => p.Id).ToHashSet();
        var pendingDisplay = snapshot.PendingChanges.Select(p => new PendingChangeDisplayItem(p, nowUtc)).ToList();
        SyncCollection(PendingChanges, pendingDisplay, p => p.Id);
        HasPendingChanges = PendingChanges.Count > 0;
        SyncCollection(PendingDnsChanges, pendingDisplay.Where(p => PendingChange.IsDnsOrFirewallKey(p.Change.DeduplicationKey)).ToList(), p => p.Id);
        HasPendingDnsChanges = PendingDnsChanges.Count > 0;
        SyncCollection(PendingBrowserChanges, pendingDisplay.Where(p => PendingChange.IsBrowserHardeningKey(p.Change.DeduplicationKey)).ToList(), p => p.Id);
        HasPendingBrowserChanges = PendingBrowserChanges.Count > 0;
        SyncCollection(PendingWebFilterChanges, pendingDisplay.Where(p => PendingChange.IsWebFilterKey(p.Change.DeduplicationKey)).ToList(), p => p.Id);
        HasPendingWebFilterChanges = PendingWebFilterChanges.Count > 0;

        // Advanced tools badge count (App & Folder Protector + Recovery)
        var advCount = 0;
        if (snapshot.Configuration.ResourceProtection.ProtectedApps.Count > 0 ||
            snapshot.Configuration.ResourceProtection.ProtectedFolders.Count > 0)
        {
            advCount++;
        }
        ActiveAdvancedToolsCount = advCount;
        HasActiveAdvancedTools = advCount > 0 && !IsAdvancedSidebarExpanded;
        ActiveAdvancedToolsBadgeText = $"{advCount} active";

        // Derived simplified status flags
        IsDnsCurrentlyActive = dnsConfig.Enabled;
        ActiveDnsBadgeText = dnsConfig.Enabled ? dnsConfig.Provider.DisplayName : "Off (System Default)";
        ActiveDnsProviderKey = !dnsConfig.Enabled
            ? "off"
            : DnsProvider.ExtractNextDnsProfileId(dnsConfig.Provider) is not null
                ? "nextdns"
                : dnsConfig.Provider.Kind switch
                {
                    DnsProviderKind.CleanBrowsingFamily => "cleanbrowsingfamily",
                    DnsProviderKind.CloudflareFamily => "cloudflarefamily",
                    DnsProviderKind.CleanBrowsingAdult => "cleanbrowsingadult",
                    DnsProviderKind.CleanBrowsingSecurity => "cleanbrowsingsecurity",
                    DnsProviderKind.AdGuardFamily => "adguardfamily",
                    DnsProviderKind.ControlDFamily => "controldfamily",
                    DnsProviderKind.Quad9 => "quad9",
                    _ => "custom"
                };
        IsLegacyEmergencyLockdownActive = dnsConfig.IsEmergencyLockdownActive;
        LegacyEmergencyLockdownName = dnsConfig.FirewallMode.ToString();
        IsPartialDnsProtectionActive = dnsConfig.HasActiveRestrictions && !dnsConfig.IsFullAntiBypassActive;
        IsOnlyQuicOptOutActive = dnsConfig.Enabled &&
                                 dnsConfig.WfpPortBlockEnabled &&
                                 dnsConfig.BlockQuicAndDohBypassIps &&
                                 dnsConfig.FirewallMode >= FirewallMode.StrictAntiBypass &&
                                 dnsConfig.AllowQuicCompatibilityOptOut;
        var forcesYt = SafeSearchDnsCatalog.ForcesUpstreamYouTubeRestriction(dnsConfig.Provider);
        IsYouTubeSplitDnsActive = dnsConfig.Enabled && bhConfig.YouTubeMode == YouTubeRestrictionMode.Unrestricted && forcesYt && !bhConfig.ForceBrowserDoH;
        IsYouTubeStrictLegacyActive = bhConfig.YouTubeMode == YouTubeRestrictionMode.Strict;
        IsYouTubeForceDoHConflict = bhConfig.ForceBrowserDoH && bhConfig.YouTubeMode == YouTubeRestrictionMode.Unrestricted && forcesYt;

        IsRecommendedBrowsersActive = bhConfig.ManagedBrowsersEnabled &&
                                      bhConfig.DisableIncognito &&
                                      bhConfig.DisableGuestAndProfileCreation &&
                                      bhConfig.LockBrowserProxyDirect &&
                                      bhConfig.BlockUnapprovedExtensions &&
                                      bhConfig.BlockInternalBrowserEscapeRoutes &&
                                      bhConfig.LockSafeSearchUrlParameters &&
                                      bhConfig.ProtectForcedExtensionSettingsOnDisk;
        IsLegacyTextOnlyActive = bhConfig.TextOnlyNoImagesMode;
        var browserLockCount =
            (bhConfig.DisableIncognito ? 1 : 0) +
            (bhConfig.DisableGuestAndProfileCreation ? 1 : 0) +
            (bhConfig.LockBrowserProxyDirect ? 1 : 0) +
            (bhConfig.BlockUnapprovedExtensions ? 1 : 0) +
            (bhConfig.BlockInternalBrowserEscapeRoutes ? 1 : 0) +
            (bhConfig.LockSafeSearchUrlParameters ? 1 : 0) +
            (bhConfig.ProtectForcedExtensionSettingsOnDisk ? 1 : 0) +
            (bhConfig.DisableHistoryDeletion ? 1 : 0) +
            (bhConfig.DisableDeveloperTools ? 1 : 0) +
            (bhConfig.BlockInstallerDownloads ? 1 : 0);
        BrowserCardSummaryText = browserLockCount > 0
            ? $"{browserLockCount} lock{(browserLockCount == 1 ? "" : "s")} active"
            : (bhConfig.HasActiveRestrictions ? "Managed" : "Off");

        var stdDelay = snapshot.Cooldown.StandardDelay;
        var critDelay = snapshot.Cooldown.EffectiveDelay(PolicyChangeSeverity.Critical);
        HasSplitCooldownFloor = snapshot.Cooldown.CriticalMinimumDelay > snapshot.Cooldown.StandardDelay;
        SplitCooldownSummaryText = $"Separate critical floor active: {stdDelay.TotalMinutes:F0}m standard / {snapshot.Cooldown.CriticalMinimumDelay.TotalMinutes:F0}m critical.";
        CooldownSummarySubtitle = stdDelay == critDelay
            ? $"{FormatDelayShort(stdDelay)} cooldown"
            : $"{FormatDelayShort(stdDelay)} / {FormatDelayShort(critDelay)} cooldown";

        var tamperTier = shields.EffectiveTamperProtectionTier;
        EffectiveTamperProtectionTier = tamperTier;
        IsTamperTierOff = tamperTier == TamperProtectionTier.Off;
        IsTamperTierStandard = tamperTier == TamperProtectionTier.Standard;
        IsTamperTierStrict = tamperTier == TamperProtectionTier.Strict;
        IsTamperTierCustom = tamperTier is null;
        SelectedPendingChangesList.Clear();
        SelectedPendingChangesList.AddRange(PendingChanges.Where(p => selectedPendingIds.Contains(p.Id)));
        if (selectedPendingId is { } pid)
        {
            SelectedPendingChange = PendingChanges.FirstOrDefault(p => p.Id == pid);
        }
        ConfirmSelectedPendingCommand.NotifyCanExecuteChanged();

        var selectedPendingAppToken = SelectedPendingNewApp?.Token;
        var pendingAppsDisplay = ab.PendingNewAppApprovals.Select(p => new PendingAppApprovalDisplayItem(p, nowUtc)).ToList();
        SyncCollection(PendingNewAppApprovals, pendingAppsDisplay, p => p.Token, StringComparer.OrdinalIgnoreCase);
        OnPropertyChanged(nameof(HasPendingNewAppApprovals));
        if (selectedPendingAppToken is not null)
        {
            SelectedPendingNewApp = PendingNewAppApprovals.FirstOrDefault(p =>
                string.Equals(p.Token, selectedPendingAppToken, StringComparison.OrdinalIgnoreCase));
        }

        // Sync unified Blocked & Quarantined Apps Inbox in-place (preserving open Helper Expanders & selection).
        var selectedInboxKey = SelectedInboxApp?.GroupKey;
        var orderedInbox = ab.BlockedAndQuarantinedApps
            .OrderByDescending(e => e.LastSeenUtc)
            .ToList();
        SyncInboxCollectionInPlace(orderedInbox, nowUtc);
        if ((!string.IsNullOrWhiteSpace(_pendingInboxHighlightGroupKey) ||
             !string.IsNullOrWhiteSpace(_pendingInboxHighlightTarget)) &&
            FindInboxApp(_pendingInboxHighlightGroupKey, _pendingInboxHighlightTarget, preferOfflineSandboxed: false) is { } pendingMatch)
        {
            SelectedInboxApp = pendingMatch;
            _pendingInboxHighlightGroupKey = null;
            _pendingInboxHighlightTarget = null;
        }
        else if (selectedInboxKey is not null)
        {
            SelectedInboxApp = BlockedAndQuarantinedApps.FirstOrDefault(e =>
                string.Equals(e.GroupKey, selectedInboxKey, StringComparison.OrdinalIgnoreCase));
        }

        InboxAppCount = BlockedAndQuarantinedApps.Count;
        HasInboxApps = InboxAppCount > 0;
        var learningHits = BlockedAndQuarantinedApps.Count(i => i.WasDryRunAudit);
        InboxBadgeHeadline = InboxAppCount == 0
            ? string.Empty
            : (learningHits > 0
                ? $"{InboxAppCount} app(s) in Blocked & Quarantined Inbox ({learningHits} dry-run learning hit(s) ready to review)"
                : $"{InboxAppCount} app(s) in Blocked & Quarantined Inbox");

        LearningWindowStatusText = FormatLearningWindowStatus(ab, nowUtc);
        HasLearningWindowStatus = !string.IsNullOrWhiteSpace(LearningWindowStatusText);

        var trustDisplay = ab.AppTrustRules
            .OrderBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase)
            .Select(r => new AppTrustRuleDisplayItem(r))
            .ToList();
        SyncCollection(ActiveAppTrustRules, trustDisplay, r => r.CanonicalKey, StringComparer.OrdinalIgnoreCase);

        // Sync v1.2.0 unified App Protection mode, Offline Sandbox handling, Hardened Install Window, Strict Auto-Learn, and Developer Workspaces.
        EffectiveAppProtectionMode = ab.EffectiveProtectionMode;
        EffectiveUnknownSignedAppBehavior = ab.EffectiveUnknownSignedAppBehavior;
        EffectiveSmartQuarantineScope = ab.SmartQuarantineScope;
        UpdateOfflineSandboxStatusSummary();
        var isCommittedLocked = ab.IsLocked(nowUtc);
        var winActive = ab.ActiveInstallWindow.IsActive(nowUtc) && !isCommittedLocked;
        IsInstallWindowActive = winActive;
        CanStartInstallWindow = !isCommittedLocked && !winActive;
        if (winActive && ab.ActiveInstallWindow.ActiveUntilUtc is { } winUntil)
        {
            var rem = winUntil - nowUtc;
            var remMins = Math.Max(1, (int)Math.Ceiling(rem.TotalMinutes));
            InstallWindowStatusText = $"Install Window active until {winUntil.ToLocalTime():t} ({remMins} min remaining). Newly installed apps will be registered automatically when closed.";
        }
        else
        {
            InstallWindowStatusText = string.Empty;
        }

        InstallWindowHintText = isCommittedLocked
            ? $"Install New App window is disabled while Commitment Lock is active until {ab.LockedUntil!.Value.ToLocalTime():g}."
            : (snapshot.Cooldown.EffectiveDelay(PolicyChangeSeverity.Critical) > TimeSpan.Zero
                ? $"Opening an Install Window follows your {FormatRemaining(snapshot.Cooldown.EffectiveDelay(PolicyChangeSeverity.Critical))} Cooldown delay before activating."
                : "Temporarily open a 15, 30, or 60 minute window for large app suites. Newly installed apps are registered automatically when the window closes.");

        var autoLearn = ab.StrictAutoLearn;
        IsStrictAutoLearnActive = ab.EffectiveProtectionMode == AppProtectionMode.StrictLockdown &&
                                  autoLearn.IsActive &&
                                  !autoLearn.IsPromotedToFullStrict;
        if (IsStrictAutoLearnActive)
        {
            var activeHours = autoLearn.ActiveInteractiveSeconds / 3600.0;
            var wallHours = autoLearn.StartedAtUtc is { } started ? Math.Max(0, (nowUtc - started).TotalHours) : 0;
            StrictAutoLearnStatusText =
                $"Strict Lockdown is learning your existing apps silently ({wallHours:F1}h / 48h elapsed · {activeHours:F1}h / 8h active desktop time · {autoLearn.AutoPromotedRuleCount} app(s) learned). Newly downloaded apps are already blocked.";
        }
        else if (ab.EffectiveProtectionMode == AppProtectionMode.StrictLockdown && autoLearn.IsPromotedToFullStrict)
        {
            StrictAutoLearnStatusText = "Strict Lockdown is fully active — only approved apps can run.";
        }
        else
        {
            StrictAutoLearnStatusText = string.Empty;
        }

        SyncCollection(DeveloperWorkspaces, ab.DeveloperWorkspaces, w => w.FolderPath, StringComparer.OrdinalIgnoreCase);

        if (snapshot.BootCircuitBreaker is { } breaker)
        {
            IsBootCircuitBreakerTripped = breaker.IsTripped;
            if (breaker.IsTripped)
            {
                BootCircuitBreakerBannerDetail =
                    (breaker.TripReason ?? "CoreVeto detected repeated shell or boot-window instability and demoted Tier 6 app guards to Learning Mode.") +
                    " Core DNS, WFP Firewall, Hosts, Browser Hardening, Cooldowns, and Anti-Tamper remain 100% ENFORCED.";
                BootCircuitBreakerOffendersText = breaker.OffendingProcesses.Count > 0
                    ? $"Triggering process(es): {string.Join(", ", breaker.OffendingProcesses)}"
                    : string.Empty;
            }
            else
            {
                BootCircuitBreakerOffendersText = string.Empty;
            }
        }

        var selectedFolderPath = SelectedProtectedFolder?.Path;
        SyncCollection(ProtectedFolders, snapshot.Configuration.ResourceProtection.ProtectedFolders, f => f.Path, StringComparer.OrdinalIgnoreCase);
        if (selectedFolderPath is not null)
        {
            SelectedProtectedFolder = ProtectedFolders.FirstOrDefault(f =>
                string.Equals(f.Path, selectedFolderPath, StringComparison.OrdinalIgnoreCase));
        }

        var selectedAppId = SelectedProtectedApp?.Id;
        SyncCollection(ProtectedApps, snapshot.Configuration.ResourceProtection.ProtectedApps, a => a.Id, StringComparer.OrdinalIgnoreCase);
        if (selectedAppId is not null)
        {
            SelectedProtectedApp = ProtectedApps.FirstOrDefault(a =>
                string.Equals(a.Id, selectedAppId, StringComparison.OrdinalIgnoreCase));
        }

        var selectedOverrideDomain = SelectedCustomDnsOverride?.DomainPattern;
        SyncCollection(CustomDnsOverrides, snapshot.Configuration.Dns.CustomOverrides, r => r.DomainPattern, StringComparer.OrdinalIgnoreCase);
        if (selectedOverrideDomain is not null)
        {
            SelectedCustomDnsOverride = CustomDnsOverrides.FirstOrDefault(r =>
                string.Equals(r.DomainPattern, selectedOverrideDomain, StringComparison.OrdinalIgnoreCase));
        }

        var selectedNetApp = SelectedNetworkBlockedApp;
        SyncCollection(NetworkBlockedApps, snapshot.Configuration.Dns.NetworkBlockedAppPaths.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList(), p => p, StringComparer.OrdinalIgnoreCase);
        if (selectedNetApp is not null)
        {
            SelectedNetworkBlockedApp = NetworkBlockedApps.FirstOrDefault(p =>
                string.Equals(p, selectedNetApp, StringComparison.OrdinalIgnoreCase));
        }

        List<BlockedEventRecord> unseenBlocked = [];
        if (!_hasInitialBlockedSnapshot)
        {
            foreach (var ev in snapshot.Stats.RecentBlockedEvents)
            {
                _seenBlockedEventIds.Add(ev.Id);
            }

            _hasInitialBlockedSnapshot = true;
        }
        else
        {
            foreach (var ev in snapshot.Stats.RecentBlockedEvents)
            {
                if (_seenBlockedEventIds.Add(ev.Id))
                {
                    unseenBlocked.Add(ev);
                }
            }

            if (_seenBlockedEventIds.Count > 2000)
            {
                var keepIds = snapshot.Stats.RecentBlockedEvents.Select(e => e.Id).ToHashSet();
                _seenBlockedEventIds.RemoveWhere(id => !keepIds.Contains(id));
            }
        }

        SyncCollection(AuditEntries, snapshot.AuditLog.AsEnumerable().Reverse().ToList(), e => e.Id);
        SyncCollection(RecentAuditEntries, snapshot.AuditLog.AsEnumerable().Reverse().Take(6).ToList(), e => e.Id);
        HasRecentAuditEntries = RecentAuditEntries.Count > 0;
        ShowDashboardUpdateBanner = IsUpdateAvailable || IsUpdateBusy;
        SyncCollection(RecentBlockedEvents, snapshot.Stats.RecentBlockedEvents.AsEnumerable().Reverse().ToList(), e => e.Id);
        RefreshAuditFilters();
        HydrateParitySections(snapshot, overwriteUserEdits);
        ConfirmSelectedPendingCommand.NotifyCanExecuteChanged();
        ApprovePendingNewAppCommand.NotifyCanExecuteChanged();

        if (unseenBlocked.Count > 0 &&
            snapshot.Configuration.BlockNotificationMode != BlockNotificationMode.Off &&
            (DateTimeOffset.UtcNow - _lastToastUtc) >= TimeSpan.FromSeconds(2))
        {
            var newest = unseenBlocked.MaxBy(e => e.Timestamp);
            if (newest is not null)
            {
                _lastToastUtc = DateTimeOffset.UtcNow;
                NewBlockedEventToast?.Invoke(newest, snapshot.Configuration.BlockNotificationMode);
            }
        }

        if (overwriteUserEdits || !_dirtySections.Contains("BlockNotifications"))
        {
            SelectedBlockNotificationMode = snapshot.Configuration.BlockNotificationMode;
        }

        // During background 5s auto-refresh, don't clobber unsaved form inputs the user is actively typing!
        if (!overwriteUserEdits)
        {
            return;
        }

        bool ShouldHydrateSection(string section) =>
            !_preserveUnsavedOtherSections || !_dirtySections.Contains(section);

        if (ShouldHydrateSection("Cooldown"))
        {
            var stdMins = Math.Round(snapshot.Cooldown.StandardDelay.TotalMinutes, 4);
            var critMins = Math.Round(snapshot.Cooldown.CriticalMinimumDelay.TotalMinutes, 4);
            StandardDelayMinutesText = stdMins.ToString("0.####", CultureInfo.InvariantCulture);
            CriticalDelayMinutesText = critMins.ToString("0.####", CultureInfo.InvariantCulture);
            UnifiedDelayMinutesText = Math.Max(stdMins, critMins).ToString("0.####", CultureInfo.InvariantCulture);
            PermitDirectTightening = snapshot.Cooldown.PermitDirectTightening;
        }

        if (ShouldHydrateSection("AdminDemotion"))
        {
            DemoteAdminWhileLocked = shields.DemoteAdminWhileLocked;
        }

        if (ShouldHydrateSection("Shields"))
        {
            ServiceDaclHardeningEnabled = shields.ServiceDaclHardeningEnabled;
            SafeModeRegistrationEnabled = shields.SafeModeRegistrationEnabled;
            SystemTimeAndAuthProtectionEnabled = shields.SystemTimeAndAuthProtectionEnabled;
            BlockShellsAndAdminToolsWhenLocked = shields.BlockShellsAndAdminToolsWhenLocked;
            LockEnforcementFilesImmutable = shields.LockEnforcementFilesImmutable;
            BlockVpnAndProxyAppsWhenLocked = shields.BlockVpnAndProxyAppsWhenLocked;
            ProtectSensitiveSettingsPanesWhenLocked = shields.ProtectSensitiveSettingsPanesWhenLocked;
            BlockVirtualizationAndWslWhenLocked = shields.BlockVirtualizationAndWslWhenLocked;
            BlockRemoteDesktopWhenLocked = shields.BlockRemoteDesktopWhenLocked;
            BlockSshTunnelsWhenLocked = shields.BlockSshTunnelsWhenLocked;
            BlockUsbBootAndDiskToolsWhenLocked = shields.BlockUsbBootAndDiskToolsWhenLocked;
            BlockRemovableUsbStorageWhenLocked = shields.BlockRemovableUsbStorageWhenLocked;
            ProtectRecoveryAndBootEntryWhenLocked = shields.ProtectRecoveryAndBootEntryWhenLocked;
            SelectedCliSelfProtectionLevel = shields.CliSelfProtectionLevel;
            BlockedSettingsItemsInput = string.Join(Environment.NewLine, shields.BlockedSettingsItems.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
            SyncSettingsCheckboxesFromInput(BlockedSettingsItemsInput);
        }

        if (ShouldHydrateSection("Accountability"))
        {
            var acct = (snapshot.Configuration.Accountability ?? new AccountabilitySettings()).Normalized();
            HasCustodianEnrolled = acct.HasCustodian;
            CustodianStatusText = acct.HasCustodian
                ? $"Enrolled: {(string.IsNullOrWhiteSpace(acct.CustodianLabel) ? "Trusted Custodian" : acct.CustodianLabel)} (fingerprint {acct.CustodianFingerprintHex ?? "invalid"})"
                : "No offline P-256 Custodian key enrolled.";
            CustodianPublicKeyInput = acct.CustodianPublicKeyBase64 ?? string.Empty;
            CustodianLabelInput = acct.CustodianLabel ?? string.Empty;
            WitnessWebhookUrlInput = acct.WitnessWebhookUrl ?? string.Empty;
            WitnessNotifyOnTamper = acct.WitnessNotifyOnTamper;
            WitnessNotifyOnCooldown = acct.WitnessNotifyOnCooldown;
            WitnessNotifyOnOverride = acct.WitnessNotifyOnOverride;
            WitnessNotifyOnUninstall = acct.WitnessNotifyOnUninstall;
            CommitmentNoteInput = acct.CommitmentNote;
            SelectedReflectionSeconds = acct.CooldownReflectionSeconds;
            CooldownReflectionCriticalOnly = acct.CooldownReflectionCriticalOnly;
        }

        if (ShouldHydrateSection("OsLocks"))
        {
            var osLocks = shields.OsTamperLocks;
            DisableTaskManager = osLocks.DisableTaskManager;
            DisableRegistryTools = osLocks.DisableRegistryTools;
            SelectedCommandPromptLock = osLocks.CommandPromptLock;
            HideRunDialog = osLocks.HideRunDialog;
            DisableControlPanelAndSettings = osLocks.DisableControlPanelAndSettings;
            ExemptShellTokensInput = JoinRuleLines(osLocks.ExemptShellAndAdminTokens);
            CustomBlockedProcessTokensInput = JoinRuleLines(osLocks.CustomBlockedProcessTokens);
        }

        if (ShouldHydrateSection("AppLocker"))
        {
            var appLocker = shields.AppLocker;
            SelectedAppLockerMode = appLocker.Mode;
            AppLockerBlockUnmanagedBrowsers = appLocker.BlockUnmanagedBrowsers;
            AppLockerBlockAlwaysBlockedApps = appLocker.BlockAlwaysBlockedApps;
            AppLockerBlockShells = appLocker.BlockShellsAndAdminTools;
            AppLockerCustomDenyPathsInput = JoinRuleLines(appLocker.CustomDenyPaths);
            AppLockerCustomAllowPathsInput = JoinRuleLines(appLocker.CustomAllowPaths);
        }

        if (ShouldHydrateSection("Dns"))
        {
            var dns = snapshot.Configuration.Dns;
            DnsEnforcementEnabled = dns.Enabled;
            if (DnsProvider.ExtractNextDnsProfileId(dns.Provider) is { } nextId)
            {
                NextDnsProfileIdInput = nextId;
                IsNextDnsEditorVisible = true;
                IsCustomDohEditorVisible = false;
                UseCustomDohProvider = false;
            }
            else if (dns.Provider.Kind == DnsProviderKind.CustomDoH)
            {
                UseCustomDohProvider = true;
                IsNextDnsEditorVisible = false;
                IsCustomDohEditorVisible = true;
                CustomDohNameInput = dns.Provider.DisplayName;
                CustomDohUrlInput = dns.Provider.ServerUrl;
                CustomDohIpsInput = string.Join(", ", dns.Provider.ServerAddresses);
            }
            else
            {
                UseCustomDohProvider = false;
                IsNextDnsEditorVisible = false;
                IsCustomDohEditorVisible = false;
                SelectedDnsProvider = DnsPresets.FirstOrDefault(p => p.Kind == dns.Provider.Kind) ?? DnsProvider.CleanBrowsingFamily;
            }
            SelectedFirewallMode = dns.FirewallMode;
            AutoBindInterfaceDns = dns.AutoBindInterfaceDns;
            EnforceSafeSearchAtDns = dns.EnforceSafeSearchAtDns;
            BlockQuicAndDohBypassIps = dns.BlockQuicAndDohBypassIps;
            AllowQuicCompatibilityOptOut = dns.AllowQuicCompatibilityOptOut;
            BlockVpnTunnelPorts = dns.BlockVpnTunnelPorts;
            DisableSmhnr = dns.DisableSmartMultiHomedNameResolution;
            CaptivePortalBypassAllowed = dns.CaptivePortalBypassAllowed;
            RemoteListsEnabled = snapshot.Configuration.RemoteLists.Enabled;
            DnsAllowedDomainsInput = string.Join(", ", dns.AllowedDomains.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        }

        if (ShouldHydrateSection("WebFilter"))
        {
            var wf = snapshot.Configuration.WebFilter;
            BlockedDomainsInput = string.Join(", ", wf.BlockedDomains.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
            AllowedWebPatternsInput = string.Join(", ", wf.AllowedWebPatterns.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
            BlockedKeywordsInput = string.Join(", ", wf.BlockedKeywords.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
            IgnoredKeywordsInput = string.Join(", ", wf.IgnoredKeywords.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
            ContextBrainEnabled = wf.ContextBrainEnabled;
            BrainStrictTopicsInput = string.Join(", ", wf.BrainStrictTopics.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
            BrainAllowedContextNotesInput = string.Join(", ", wf.BrainAllowedContextNotes.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
            SafeSearchEnforced = wf.SafeSearchEnforced;
            HostsProtectionEnabled = wf.HostsProtectionEnabled;
            AutoTrustSafeWindowsApps = wf.AutoTrustSafeWindowsApps;
            ScanTypedTextFields = wf.ScanTypedTextFields;
            TrustedScannerAppsInput = JoinRuleLines(wf.TrustedScannerAppIdentifiers);
            SelectedSearchEngineMode = wf.SearchEngineMode;
            SelectedKeywordScope = wf.KeywordScope;
            OnPropertyChanged(nameof(IsKeywordScopeMissingVisibleContent));
            RemoteListsEnabled = snapshot.Configuration.RemoteLists.Enabled;

            foreach (var item in CategoryPackItems)
            {
                item.IsEnabled = wf.EnabledCategoryPacks.Contains(item.Pack);
            }

            var mixedLookup = wf.MixedServiceBlocks.ToDictionary(m => m.Service, m => m.Scope);
            foreach (var item in MixedServiceItems)
            {
                item.Scope = mixedLookup.TryGetValue(item.Service, out var sc) ? sc : MixedServiceScope.Off;
            }
        }

        if (ShouldHydrateSection("BrowserHardening"))
        {
            var bh = snapshot.Configuration.BrowserHardening;
            ManagedBrowsersEnabled = bh.ManagedBrowsersEnabled;
            DisableIncognito = bh.DisableIncognito;
            DisableHistoryDeletion = bh.DisableHistoryDeletion;
            DisableGuestAndProfileCreation = bh.DisableGuestAndProfileCreation;
            DisableDeveloperTools = bh.DisableDeveloperTools;
            BlockInternalEscapeRoutes = bh.BlockInternalBrowserEscapeRoutes;
            BlockUnmanagedBrowsers = bh.BlockUnmanagedBrowsers;
            BlockEmbeddedWebViewApps = bh.BlockEmbeddedWebViewApps;
            ProtectForcedExtensionSettingsOnDisk = bh.ProtectForcedExtensionSettingsOnDisk;
            LockBrowserProxyDirect = bh.LockBrowserProxyDirect;
            TextOnlyNoImagesMode = bh.TextOnlyNoImagesMode;
            ForceBrowserDoH = bh.ForceBrowserDoH;
            BlockInstallerDownloads = bh.BlockInstallerDownloads;
            LockSafeSearchUrlParameters = bh.LockSafeSearchUrlParameters;
            AllowChromeBrowser = bh.AllowedManagedBrowsers.Contains(ManagedBrowserKind.Chrome);
            AllowEdgeBrowser = bh.AllowedManagedBrowsers.Contains(ManagedBrowserKind.Edge);
            AllowBraveBrowser = bh.AllowedManagedBrowsers.Contains(ManagedBrowserKind.Brave);
            AllowFirefoxBrowser = bh.AllowedManagedBrowsers.Contains(ManagedBrowserKind.Firefox);
            ForcedExtensionsInput = JoinRuleLines(bh.ForcedExtensions);
            RebuildForcedExtensionItems();
        }

        if (ShouldHydrateSection("YouTubeMode"))
        {
            SelectedYouTubeMode = snapshot.Configuration.BrowserHardening.YouTubeMode;
        }

        if (ShouldHydrateSection("AppBlocker"))
        {
            SelectedNewAppGuard = ab.NewAppGuard;
            SelectedNewAppEnforcementMode = ab.EffectiveNewAppGuardEnforcementMode;
            SelectedUnsignedGuardMode = ab.EffectiveUnsignedGuardMode;
            SelectedUnsignedScope = ab.UnsignedScope;
            SelectedLearningWindowPreset = ab.LearningWindowPreset;
            BlockUnsignedOrTamperedApps = ab.EffectiveUnsignedGuardMode != GuardEnforcementMode.Off;
            FocusModeEnabled = ab.FocusModeEnabled;
            AlwaysBlockedAppsInput = JoinRuleLines(ab.AlwaysBlockedAppIdentifiers);
            FocusBlockedAppsInput = JoinRuleLines(ab.BlockedAppIdentifiers);
            ApprovedAppsInput = JoinRuleLines(ab.ApprovedAppIdentifiers);
        }

        if (ShouldHydrateSection("DailySchedule"))
        {
            ScheduleEnabled = ab.DailySchedule.Enabled;
            ScheduleStartHourText = ab.DailySchedule.StartHour.ToString(CultureInfo.InvariantCulture);
            ScheduleStartMinuteText = ab.DailySchedule.StartMinute.ToString(CultureInfo.InvariantCulture);
            ScheduleEndHourText = ab.DailySchedule.EndHour.ToString(CultureInfo.InvariantCulture);
            ScheduleEndMinuteText = ab.DailySchedule.EndMinute.ToString(CultureInfo.InvariantCulture);
            ScheduleInternetBlackout = ab.DailySchedule.EnforcesInternetBlackout;
            ScheduleFocusAppsAndWeb = ab.DailySchedule.EnforcesFocusAppsAndWeb;
            ScheduleScreenLock = ab.DailySchedule.EnforcesScreenLock;
        }

        if (ShouldHydrateSection("DailyAllowance"))
        {
            DailyAllowanceEnabled = ab.DailyAllowance.Enabled;
            DailyAllowanceBudgetMinutesText = ab.DailyAllowance.DailyBudgetMinutes.ToString(CultureInfo.InvariantCulture);
            DailyAllowanceEligibleAppsInput = JoinRuleLines(ab.DailyAllowance.EligibleAppIdentifiers);
        }

        if (_preserveUnsavedOtherSections)
        {
            UpdateDirtyBanner();
        }
        else
        {
            ClearDirtyState();
        }
    }

    protected override void OnPropertyChanged(PropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (_isHydratingSnapshot || string.IsNullOrEmpty(e.PropertyName))
        {
            return;
        }

        var section = GetDirtySectionForProperty(e.PropertyName);
        if (section is not null)
        {
            MarkDirtySection(section);
        }
    }

    private static string? GetDirtySectionForProperty(string propertyName) => propertyName switch
    {
        nameof(StandardDelayMinutesText) or nameof(CriticalDelayMinutesText) or nameof(PermitDirectTightening) => "Cooldown",
        nameof(DemoteAdminWhileLocked) => "AdminDemotion",
        nameof(DisableTaskManager) or nameof(DisableRegistryTools) or nameof(SelectedCommandPromptLock) or
        nameof(HideRunDialog) or nameof(DisableControlPanelAndSettings) or nameof(ExemptShellTokensInput) or
        nameof(CustomBlockedProcessTokensInput) => "OsLocks",
        nameof(SelectedAppLockerMode) or nameof(AppLockerBlockUnmanagedBrowsers) or nameof(AppLockerBlockAlwaysBlockedApps) or
        nameof(AppLockerBlockShells) or nameof(AppLockerCustomDenyPathsInput) or nameof(AppLockerCustomAllowPathsInput) => "AppLocker",
        nameof(ServiceDaclHardeningEnabled) or nameof(SafeModeRegistrationEnabled) or nameof(SystemTimeAndAuthProtectionEnabled) or
        nameof(BlockShellsAndAdminToolsWhenLocked) or nameof(LockEnforcementFilesImmutable) or nameof(BlockVpnAndProxyAppsWhenLocked) or
        nameof(ProtectSensitiveSettingsPanesWhenLocked) or nameof(BlockVirtualizationAndWslWhenLocked) or
        nameof(BlockUsbBootAndDiskToolsWhenLocked) or nameof(BlockRemovableUsbStorageWhenLocked) or
        nameof(ProtectRecoveryAndBootEntryWhenLocked) or nameof(SelectedCliSelfProtectionLevel) or
        nameof(BlockedSettingsItemsInput) or nameof(HideSettingsDateAndTime) or nameof(HideSettingsProxy) or
        nameof(HideSettingsVpn) or nameof(HideSettingsOtherUsers) or nameof(HideSettingsRecovery) or
        nameof(HideSettingsDefender) => "Shields",
        nameof(DnsEnforcementEnabled) or nameof(SelectedDnsProvider) or nameof(UseCustomDohProvider) or
        nameof(CustomDohNameInput) or nameof(CustomDohUrlInput) or nameof(CustomDohIpsInput) or
        nameof(SelectedFirewallMode) or nameof(AutoBindInterfaceDns) or nameof(EnforceSafeSearchAtDns) or
        nameof(BlockQuicAndDohBypassIps) or nameof(AllowQuicCompatibilityOptOut) or nameof(BlockVpnTunnelPorts) or nameof(DisableSmhnr) or
        nameof(CaptivePortalBypassAllowed) or nameof(DnsAllowedDomainsInput) => "Dns",
        nameof(SyncHageziMultiPro) or nameof(SyncHageziGambling) or nameof(SyncHageziThreatIntel) or nameof(SyncOisdBig) => "CommunityDns",
        nameof(SafeSearchEnforced) or nameof(RemoteListsEnabled) or nameof(HostsProtectionEnabled) or nameof(AutoTrustSafeWindowsApps) or nameof(ScanTypedTextFields) or nameof(ContextBrainEnabled) or
        nameof(SelectedSearchEngineMode) or nameof(SelectedKeywordScope) or nameof(BlockedDomainsInput) or
        nameof(AllowedWebPatternsInput) or nameof(BlockedKeywordsInput) or nameof(IgnoredKeywordsInput) or
        nameof(BrainStrictTopicsInput) or nameof(BrainAllowedContextNotesInput) or
        nameof(TrustedScannerAppsInput) => "WebFilter",
        nameof(ManagedBrowsersEnabled) or nameof(DisableIncognito) or nameof(DisableHistoryDeletion) or
        nameof(DisableGuestAndProfileCreation) or nameof(DisableDeveloperTools) or nameof(BlockInternalEscapeRoutes) or
        nameof(BlockUnmanagedBrowsers) or nameof(BlockEmbeddedWebViewApps) or nameof(ProtectForcedExtensionSettingsOnDisk) or
        nameof(LockBrowserProxyDirect) or
        nameof(BlockInstallerDownloads) or nameof(LockSafeSearchUrlParameters) or nameof(ForceBrowserDoH) or
        nameof(TextOnlyNoImagesMode) or nameof(ForcedExtensionsInput) or
        nameof(AllowChromeBrowser) or nameof(AllowEdgeBrowser) or nameof(AllowBraveBrowser) or
        nameof(AllowFirefoxBrowser) or nameof(SelectedBlockPageStyle) or nameof(CompanionExtensionIdInput) => "BrowserHardening",
        nameof(SelectedYouTubeMode) => "YouTubeMode",
        nameof(SelectedBlockNotificationMode) => "BlockNotifications",
        nameof(FocusModeEnabled) or nameof(BlockUnsignedOrTamperedApps) or nameof(SelectedNewAppGuard) or
        nameof(SelectedUnsignedGuardMode) or nameof(SelectedUnsignedScope) or nameof(SelectedNewAppEnforcementMode) or
        nameof(SelectedLearningWindowPreset) or
        nameof(AlwaysBlockedAppsInput) or nameof(FocusBlockedAppsInput) or nameof(ApprovedAppsInput) => "AppBlocker",
        nameof(ScheduleEnabled) or nameof(ScheduleStartHourText) or nameof(ScheduleStartMinuteText) or
        nameof(ScheduleEndHourText) or nameof(ScheduleEndMinuteText) or nameof(ScheduleInternetBlackout) or
        nameof(ScheduleFocusAppsAndWeb) or nameof(ScheduleScreenLock) => "DailySchedule",
        nameof(DailyAllowanceEnabled) or nameof(DailyAllowanceBudgetMinutesText) or nameof(DailyAllowanceEligibleAppsInput) => "DailyAllowance",
        _ => null
    };

    private void MarkDirtySection(string section)
    {
        if (_isHydratingSnapshot) return;
        if (_dirtySections.Add(section))
        {
            UpdateDirtyBanner();
        }
    }

    private void ClearDirtyState()
    {
        _dirtySections.Clear();
        UpdateDirtyBanner();
    }

    private void UpdateDirtyBanner()
    {
        HasUnsavedChanges = _dirtySections.Count > 0;
        UnsavedChangesBannerText = _dirtySections.Count == 0
            ? string.Empty
            : $"Unsaved changes in: {string.Join(", ", _dirtySections.OrderBy(s => s, StringComparer.OrdinalIgnoreCase))}";
    }

    [RelayCommand]
    private async Task SaveUnsavedChangesAsync(CancellationToken cancellationToken)
    {
        var sections = _dirtySections.ToList();
        if (sections.Count == 0)
        {
            return;
        }

        _suppressRefreshOverwrite = true;
        var batchMessages = new List<string>();
        var anyQueued = false;
        var anyError = false;
        try
        {
            foreach (var section in sections)
            {
                var ok = section switch
                {
                    "Cooldown" => await ApplyCooldownSettingsCoreAsync(cancellationToken),
                    "AdminDemotion" => await ApplyAdminDemotionCoreAsync(cancellationToken),
                    "OsLocks" => await ApplyOsTamperLocksCoreAsync(cancellationToken),
                    "AppLocker" => await ApplyAppLockerOptionsCoreAsync(cancellationToken),
                    "Shields" => await ApplyShieldsCoreCoreAsync(cancellationToken),
                    "Dns" => await ApplyDnsAndFirewallCoreAsync(cancellationToken),
                    "CommunityDns" => await SaveCommunityDnsFeedsCoreAsync(cancellationToken),
                    "WebFilter" => await ApplyWebFilterCoreAsync(cancellationToken),
                    "BrowserHardening" => await ApplyBrowserHardeningCoreAsync(cancellationToken),
                    "YouTubeMode" => await ApplyYouTubeModeCoreAsync(cancellationToken),
                    "BlockNotifications" => await ApplyBlockNotificationModeCoreAsync(cancellationToken),
                    "AppBlocker" => await ApplyAppBlockerCoreAsync(cancellationToken),
                    "DailySchedule" => await ApplyDailyScheduleCoreAsync(cancellationToken),
                    "DailyAllowance" => await ApplyDailyAllowanceCoreAsync(cancellationToken),
                    _ => true
                };
                if (!string.IsNullOrWhiteSpace(ActionFeedbackMessage))
                {
                    batchMessages.Add($"{section}: {ActionFeedbackMessage}");
                }

                if (!ok)
                {
                    anyError = true;
                }
                else
                {
                    if (FeedbackTone == "Warning") anyQueued = true;
                    _dirtySections.Remove(section);
                }
            }
        }
        finally
        {
            _suppressRefreshOverwrite = false;
            UpdateDirtyBanner();
        }

        if (_dirtySections.Count == 0)
        {
            await RefreshStatusAsync(cancellationToken);
        }

        if (batchMessages.Count > 0)
        {
            SetFeedback(
                string.Join(" | ", batchMessages.Distinct()),
                anyError ? "Error" : (anyQueued ? "Warning" : "Success"));
        }
    }

    [RelayCommand]
    private void DiscardUnsavedChanges()
    {
        ApplyPolicySnapshot(_localPolicy, overwriteUserEdits: true);
        SetFeedback("Discarded unsaved edits and restored active policy values.", "Info");
    }

    private static HashSet<string> SplitLines(string raw) =>
        raw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
           .Where(s => !string.IsNullOrWhiteSpace(s))
           .ToHashSet(StringComparer.OrdinalIgnoreCase);

    private static readonly string[] BuiltInSettingsPageTokens =
    [
        "lock_on:set time automatically",
        "date & time", "date and time", "dateandtime", "regionformatting",
        "proxy", "internet properties", "network-proxy",
        "vpn", "network-vpn",
        "wifi & ethernet", "network connections", "network-wifisettings", "network-ethernet",
        "other users", "users & groups", "accounts-otherusers", "accounts-family",
        "recovery", "startup disk",
        "windows update", "windowsupdate",
        "apps & features", "appsfeatures",
        "windows defender", "windowsdefender"
    ];

    [RelayCommand]
    private void ClearBuiltInSettingsPages()
    {
        var items = SplitLines(BlockedSettingsItemsInput);
        items.RemoveWhere(t =>
            string.Equals(t.Trim(), "lock_on:set time automatically", StringComparison.OrdinalIgnoreCase) ||
            BuiltInSettingsPageTokens.Any(tok => MatchesSettingsTokenOrUri(t, tok)));
        BlockedSettingsItemsInput = string.Join(Environment.NewLine, items.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        SetFeedback("Cleared built-in Windows Settings page locks while preserving your custom Element Blocker rules. Click 'Apply System Shields & Settings Locks' to save.", "Info");
    }

    [RelayCommand]
    private void SelectRecommendedSettingsPages()
    {
        var items = SplitLines(BlockedSettingsItemsInput);
        foreach (var rec in ShieldProtectionPolicy.DefaultBlockedSettingsItems)
        {
            items.Add(rec);
        }

        BlockedSettingsItemsInput = string.Join(Environment.NewLine, items.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        SetFeedback("Selected recommended Windows Settings page locks while preserving custom rules.", "Info");
    }

    private void ToggleRawSettingsLine(string rawLine, bool enable)
    {
        if (_syncingSettingsCheckboxes) return;
        _syncingSettingsCheckboxes = true;
        try
        {
            var items = SplitLines(BlockedSettingsItemsInput);
            if (enable)
            {
                items.Add(rawLine);
            }
            else
            {
                items.RemoveWhere(t => string.Equals(t.Trim(), rawLine, StringComparison.OrdinalIgnoreCase));
            }

            BlockedSettingsItemsInput = string.Join(Environment.NewLine, items.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        }
        finally
        {
            _syncingSettingsCheckboxes = false;
        }
    }

    private void ToggleBlockedSettingsToken(string token, bool enable, params string[] aliases)
    {
        if (_syncingSettingsCheckboxes) return;
        _syncingSettingsCheckboxes = true;
        try
        {
            var items = SplitLines(BlockedSettingsItemsInput);
            if (enable)
            {
                items.Add(token);
            }
            else
            {
                items.RemoveWhere(t =>
                    MatchesSettingsTokenOrUri(t, token) ||
                    aliases.Any(alias => MatchesSettingsTokenOrUri(t, alias)));
            }

            BlockedSettingsItemsInput = string.Join(Environment.NewLine, items.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        }
        finally
        {
            _syncingSettingsCheckboxes = false;
        }
    }

    private void SyncSettingsCheckboxesFromInput(string input)
    {
        _syncingSettingsCheckboxes = true;
        try
        {
            var items = SplitLines(input);
            LockSetTimeAutomatically = items.Any(t => string.Equals(t.Trim(), "lock_on:set time automatically", StringComparison.OrdinalIgnoreCase));
            HideSettingsDateAndTime = items.Any(t => MatchesSettingsTokenOrUri(t, "date & time") || MatchesSettingsTokenOrUri(t, "dateandtime"));
            HideSettingsProxy = items.Any(t => MatchesSettingsTokenOrUri(t, "proxy") || MatchesSettingsTokenOrUri(t, "network-proxy"));
            HideSettingsVpn = items.Any(t => MatchesSettingsTokenOrUri(t, "vpn") || MatchesSettingsTokenOrUri(t, "network-vpn"));
            HideSettingsWifiAndEthernet = items.Any(t => MatchesSettingsTokenOrUri(t, "wifi & ethernet") || MatchesSettingsTokenOrUri(t, "network-wifisettings") || MatchesSettingsTokenOrUri(t, "network-ethernet"));
            HideSettingsOtherUsers = items.Any(t => MatchesSettingsTokenOrUri(t, "other users") || MatchesSettingsTokenOrUri(t, "accounts-otherusers"));
            HideSettingsRecovery = items.Any(t => MatchesSettingsTokenOrUri(t, "recovery"));
            HideSettingsWindowsUpdate = items.Any(t => MatchesSettingsTokenOrUri(t, "windows update") || MatchesSettingsTokenOrUri(t, "windowsupdate"));
            HideSettingsAppsFeatures = items.Any(t => MatchesSettingsTokenOrUri(t, "apps & features") || MatchesSettingsTokenOrUri(t, "appsfeatures"));
            HideSettingsDefender = items.Any(t => MatchesSettingsTokenOrUri(t, "windows defender") || MatchesSettingsTokenOrUri(t, "windowsdefender"));
        }
        finally
        {
            _syncingSettingsCheckboxes = false;
        }
    }

    private static bool MatchesSettingsTokenOrUri(string rawToken, string target)
    {
        var parsed = SettingsGuardRules.ParseRule(rawToken);
        if (parsed is null ||
            !string.IsNullOrWhiteSpace(parsed.ProcessName) ||
            parsed.Mode is not (SettingsControlLockMode.Block or SettingsControlLockMode.TrapClose))
        {
            return false;
        }

        var normalizedTerm = StripMsSettingsPrefix(parsed.TargetTerm);
        var normalizedTarget = StripMsSettingsPrefix(target);
        return string.Equals(normalizedTerm, normalizedTarget, StringComparison.OrdinalIgnoreCase);
    }

    private static string StripMsSettingsPrefix(string value)
    {
        var t = value.Trim();
        return t.StartsWith("ms-settings:", StringComparison.OrdinalIgnoreCase)
            ? t["ms-settings:".Length..].Trim()
            : t;
    }

    [RelayCommand]
    private async Task RefreshRunningAppsAsync()
    {
        var list = await Task.Run(AppIdentityInspector.ListInstalledAndRunningApps);
        _allDiscoveredApps = list;
        ApplyAppPickerFilter();
        ApplyFocusAppPickerFilter();
    }

    private static readonly string[] DistractingAppTokens =
    [
        "discord", "steam", "epicgames", "battle.net", "riot", "origin", "ea ", "ubisoft",
        "spotify", "twitch", "netflix", "telegram", "whatsapp", "slack", "reddit", "tiktok",
        "instagram", "vlc", "roblox", "minecraft", "chrome", "msedge", "firefox", "brave", "opera"
    ];

    private void ApplyAppPickerFilter()
    {
        var prevPath = SelectedRunningApp?.ExecutablePath;
        var filtered = FilterDiscoveredApps(AppPickerSearchText, distractingOnly: false);
        SyncCollection(RunningApps, filtered, a => a.ExecutablePath, StringComparer.OrdinalIgnoreCase);
        if (prevPath is not null)
        {
            SelectedRunningApp = RunningApps.FirstOrDefault(a =>
                string.Equals(a.ExecutablePath, prevPath, StringComparison.OrdinalIgnoreCase));
        }
    }

    private void ApplyFocusAppPickerFilter()
    {
        var prevPath = SelectedFocusAppPickerOption?.ExecutablePath;
        var filtered = FilterDiscoveredApps(FocusAppPickerSearchText, distractingOnly: FocusDistractingAppsOnly);
        SyncCollection(FilteredFocusApps, filtered, a => a.ExecutablePath, StringComparer.OrdinalIgnoreCase);
        if (prevPath is not null)
        {
            SelectedFocusAppPickerOption = FilteredFocusApps.FirstOrDefault(a =>
                string.Equals(a.ExecutablePath, prevPath, StringComparison.OrdinalIgnoreCase));
        }
    }

    private List<RunningAppOption> FilterDiscoveredApps(string searchQuery, bool distractingOnly)
    {
        IEnumerable<RunningAppOption> source = _allDiscoveredApps;
        if (distractingOnly)
        {
            source = source.Where(a =>
            {
                var hay = $"{a.DisplayLabel} {a.ProcessName} {a.ExecutablePath}";
                return DistractingAppTokens.Any(tok => hay.Contains(tok, StringComparison.OrdinalIgnoreCase));
            });
        }

        var query = searchQuery.Trim();
        if (!string.IsNullOrWhiteSpace(query))
        {
            var terms = query.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            source = source.Where(a =>
            {
                var hay = $"{a.DisplayLabel} {a.ProcessName} {a.ExecutablePath}";
                return terms.All(t => hay.Contains(t, StringComparison.OrdinalIgnoreCase));
            });
        }

        return source.ToList();
    }

    public bool ConfirmNetworkBlockForPath(string executablePath)
    {
        var name = System.IO.Path.GetFileName(executablePath);
        return Confirm(
            "Confirm Network Firewall Block",
            $"Block all internet access for:\n\n{name}\n{executablePath}\n\nAdd to WFP Network Blocklist now?");
    }

    [RelayCommand]
    private async Task AddSelectedFocusAppAsync()
    {
        if (SelectedFocusAppPickerOption is null)
        {
            SetFeedback("Select or pick an app first.", "Warning");
            return;
        }

        await AddFocusBlockedFromPathAsync(SelectedFocusAppPickerOption.ExecutablePath);
    }

    public async Task AddFocusBlockedFromPathAsync(string executablePath)
    {
        var info = await Task.Run(() => AppIdentityInspector.InspectExecutable(executablePath));
        var token = info is not null
            ? AppIdentityInspector.BuildRuleToken(info, AppIdentityRuleMode.AutoSmartIdentity)
            : $"path:{executablePath.Trim()}";
        FocusBlockedAppsInput = AppendTokenToInput(FocusBlockedAppsInput, token);
        SetFeedback($"Added '{System.IO.Path.GetFileName(executablePath)}' to Focus-Session Blocked Apps. Click 'Apply Focus Mode Settings' to save.", "Info");
    }

    public async Task InspectAppExecutableAsync(string executablePath)
    {
        PickedAppPathInput = executablePath;
        PickedAppIdentitySummary = "Inspecting executable signature & SHA-256 hash...";
        var info = await Task.Run(() => AppIdentityInspector.InspectExecutable(executablePath));
        _lastInspectedApp = info;
        if (info is null)
        {
            PickedAppRuleToken = string.Empty;
            PickedAppIdentitySummary = "Select or browse to an existing .exe file to inspect its publisher signature and SHA-256 hash.";
            return;
        }

        PickedAppRuleToken = AppIdentityInspector.BuildRuleToken(info, SelectedAppIdentityMode);
        var signerDesc = !string.IsNullOrWhiteSpace(info.SignerCommonName)
            ? $"Signed by: {info.SignerCommonName} (Thumbprint: {info.ThumbprintSha1?[..Math.Min(12, info.ThumbprintSha1.Length)]}…)"
            : "Unsigned executable (SHA-256 hash or folder path recommended)";
        var hashDesc = !string.IsNullOrWhiteSpace(info.Sha256Hash)
            ? $"SHA-256: {info.Sha256Hash[..Math.Min(16, info.Sha256Hash.Length)]}…"
            : "SHA-256: unavailable";
        PickedAppIdentitySummary = $"{info.ProcessName}.exe — {signerDesc} | {hashDesc}";
    }

    [RelayCommand]
    private void AddPickedAppToAlwaysBlocked()
    {
        if (!TryResolvePickedAppToken(out var token)) return;
        AlwaysBlockedAppsInput = AppendTokenToInput(AlwaysBlockedAppsInput, token);
        SetFeedback($"Added '{token}' to Always-Blocked Apps. Click 'Apply App Blocker Settings' (or 'Save & Apply Changes') to enforce.", "Info");
    }

    [RelayCommand]
    private void AddPickedAppToFocusBlocked()
    {
        if (!TryResolvePickedAppToken(out var token)) return;
        FocusBlockedAppsInput = AppendTokenToInput(FocusBlockedAppsInput, token);
        SetFeedback($"Added '{token}' to Focus-Session Blocked Apps. Click 'Apply App Blocker Settings' (or 'Save & Apply Changes') to enforce.", "Info");
    }

    [RelayCommand]
    private void AddPickedAppToApproved()
    {
        if (!TryResolvePickedAppToken(out var token)) return;
        ApprovedAppsInput = AppendTokenToInput(ApprovedAppsInput, token);
        SetFeedback($"Added '{token}' to Approved Apps. Click 'Apply App Blocker Settings' (or 'Save & Apply Changes') to enforce.", "Info");
    }

    private bool TryResolvePickedAppToken(out string token)
    {
        token = PickedAppRuleToken.Trim();
        if (string.IsNullOrWhiteSpace(token) && !string.IsNullOrWhiteSpace(PickedAppPathInput))
        {
            var info = AppIdentityInspector.InspectExecutable(PickedAppPathInput);
            if (info is not null)
            {
                _lastInspectedApp = info;
                PickedAppRuleToken = AppIdentityInspector.BuildRuleToken(info, SelectedAppIdentityMode);
                token = PickedAppRuleToken.Trim();
            }
        }

        if (string.IsNullOrWhiteSpace(token))
        {
            SetFeedback("Select a running app or click Browse .exe first to generate a tamper-proof rule.", "Warning");
            return false;
        }

        return true;
    }

    public void AddAllowedDevToolFromExe(string executablePath, AppIdentityRuleMode mode = AppIdentityRuleMode.PublisherSignature)
    {
        var info = AppIdentityInspector.InspectExecutable(executablePath);
        if (info is null)
        {
            SetFeedback("Could not read that executable. Make sure the .exe file exists.", "Warning");
            return;
        }

        var token = AppIdentityInspector.BuildRuleToken(info, mode);
        if (string.IsNullOrWhiteSpace(token))
        {
            token = info.ProcessName;
        }

        ExemptShellTokensInput = AppendTokenToInput(ExemptShellTokensInput, token);
        SetFeedback($"Added '{token}' to Allowed Developer Tools. Click 'Apply System Shields & Settings Locks' to save.", "Info");
    }

    private static string AppendTokenToInput(string existing, string token)
    {
        var items = SplitRulesSmart(existing);
        items.Add(token);
        return JoinRuleLines(items);
    }

    private static string FormatLearningWindowStatus(AppBlockerPolicy ab, DateTimeOffset nowUtc)
    {
        var parts = new List<string>(2);
        static string Describe(string label, GuardEnforcementMode mode, DateTimeOffset? endsUtc, AuditLearningWindowPreset preset, DateTimeOffset now)
        {
            if (mode != GuardEnforcementMode.AuditLearning) return string.Empty;
            if (preset == AuditLearningWindowPreset.Manual || endsUtc is null)
            {
                return $"{label}: Manual Learning Mode (zero kills until you switch to Enforce)";
            }

            var rem = endsUtc.Value - now;
            if (rem <= TimeSpan.Zero)
            {
                return $"{label}: Learning window complete — review Inbox and switch to Enforce when ready";
            }

            return rem.TotalHours >= 1
                ? $"{label}: Learning Mode (~{(int)Math.Ceiling(rem.TotalHours)}h remaining; ends {endsUtc.Value.ToLocalTime():g})"
                : $"{label}: Learning Mode (~{Math.Max(1, (int)Math.Ceiling(rem.TotalMinutes))}m remaining)";
        }

        var uText = Describe("Unsigned Guard", ab.EffectiveUnsignedGuardMode, ab.UnsignedLearningEndsUtc, ab.LearningWindowPreset, nowUtc);
        if (!string.IsNullOrEmpty(uText)) parts.Add(uText);
        var nText = Describe("Smart Quarantine", ab.EffectiveNewAppGuardEnforcementMode, ab.NewAppLearningEndsUtc, ab.LearningWindowPreset, nowUtc);
        if (!string.IsNullOrEmpty(nText)) parts.Add(nText);
        return string.Join("  |  ", parts);
    }

    private void SyncInboxCollectionInPlace(IList<BlockedOrQuarantinedAppEntry> orderedEntries, DateTimeOffset nowUtc)
    {
        var existingByKey = new Dictionary<string, InboxAppDisplayItem>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in BlockedAndQuarantinedApps)
        {
            existingByKey[item.GroupKey] = item;
        }

        var nextKeys = orderedEntries.Select(e => e.GroupKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
        for (var i = BlockedAndQuarantinedApps.Count - 1; i >= 0; i--)
        {
            if (!nextKeys.Contains(BlockedAndQuarantinedApps[i].GroupKey))
            {
                BlockedAndQuarantinedApps.RemoveAt(i);
            }
        }

        for (var targetIdx = 0; targetIdx < orderedEntries.Count; targetIdx++)
        {
            var entry = orderedEntries[targetIdx];
            if (existingByKey.TryGetValue(entry.GroupKey, out var existing))
            {
                existing.UpdateFrom(entry, nowUtc);
                var currentIdx = BlockedAndQuarantinedApps.IndexOf(existing);
                if (currentIdx >= 0 && currentIdx != targetIdx)
                {
                    BlockedAndQuarantinedApps.Move(currentIdx, targetIdx);
                }
            }
            else
            {
                BlockedAndQuarantinedApps.Insert(targetIdx, new InboxAppDisplayItem(entry, nowUtc));
            }
        }
    }

    private static void SyncCollection<T, TKey>(
        ObservableCollection<T> target,
        IList<T> source,
        Func<T, TKey> keySelector,
        IEqualityComparer<TKey>? comparer = null) where TKey : notnull
    {
        comparer ??= EqualityComparer<TKey>.Default;
        if (target.Count == source.Count)
        {
            var sameKeys = true;
            for (var i = 0; i < target.Count; i++)
            {
                if (!comparer.Equals(keySelector(target[i]), keySelector(source[i])))
                {
                    sameKeys = false;
                    break;
                }
            }

            if (sameKeys)
            {
                for (var i = 0; i < target.Count; i++)
                {
                    if (!EqualityComparer<T>.Default.Equals(target[i], source[i]))
                    {
                        target[i] = source[i];
                    }
                }

                return;
            }
        }

        target.Clear();
        foreach (var item in source)
        {
            target.Add(item);
        }
    }

    [RelayCommand]
    private async Task StartServiceAsync(CancellationToken cancellationToken)
    {
        if (IsServiceConnected)
        {
            await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
            return;
        }

        IsBusy = true;
        try
        {
            var serviceExe = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "Service", "CoreGuard.Service.exe"));
            var useServiceBinary = File.Exists(serviceExe);
            SetFeedback("Requesting administrator permission to start CoreGuardService...", "Info");

            var psi = new ProcessStartInfo
            {
                FileName = useServiceBinary ? serviceExe : Path.Combine(Environment.SystemDirectory, "sc.exe"),
                Arguments = useServiceBinary ? "--ensure-running" : $"start {CoreGuardConstants.ServiceName}",
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };

            using var proc = Process.Start(psi);
            if (proc is not null)
            {
                using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                waitCts.CancelAfter(TimeSpan.FromSeconds(35));
                try
                {
                    await proc.WaitForExitAsync(waitCts.Token);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    // Continue to IPC polling even if the wait window elapsed.
                }
            }

            for (var i = 0; i < 5; i++)
            {
                await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
                if (IsServiceConnected)
                {
                    SetFeedback("CoreGuardService started and connected.", "Success");
                    return;
                }

                await Task.Delay(1000, cancellationToken);
            }

            var svcState = QueryCoreGuardServiceState();
            SetFeedback(
                $"CoreGuardService did not come online yet (State: {svcState}). Check Windows Event Viewer (Application/System) for CoreGuard.Service details.",
                "Warning");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            SetFeedback("Administrator prompt was cancelled. Click 'Start Service' and approve UAC to start CoreGuardService.", "Warning");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            SetFeedback($"Failed to start CoreVeto Service: {ex.Message}", "Error");
        }
        finally
        {
            IsBusy = false;
        }
    }

    private static string QueryCoreGuardServiceState()
    {
        if (!OperatingSystem.IsWindows())
        {
            return "Unknown";
        }

        const uint scManagerConnect = 0x0001;
        const uint serviceQueryStatus = 0x0004;
        const int errAccessDenied = 5;
        const int errServiceDoesNotExist = 1060;

        var scm = OpenSCManagerW(0, 0, scManagerConnect);
        if (scm == 0)
        {
            return "Unknown";
        }

        try
        {
            var svc = OpenServiceW(scm, CoreGuardConstants.ServiceName, serviceQueryStatus);
            if (svc == 0)
            {
                var err = Marshal.GetLastWin32Error();
                return err switch
                {
                    errServiceDoesNotExist => "NotInstalled",
                    errAccessDenied => "AccessDenied",
                    _ => "Unknown"
                };
            }

            try
            {
                if (!QueryServiceStatus(svc, out var status))
                {
                    return "Unknown";
                }

                return status.dwCurrentState switch
                {
                    1 => "Stopped",
                    2 => "StartPending",
                    3 => "StopPending",
                    4 => "Running",
                    5 => "StartPending",
                    6 => "Stopping",
                    7 => "Paused",
                    _ => "Unknown"
                };
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint OpenSCManagerW(nint lpMachineName, nint lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint OpenServiceW(nint hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(nint hService, out NativeServiceStatus lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(nint hSCObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeServiceStatus
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }
}
