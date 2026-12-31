using System.Text.Json;
using System.Text.Json.Serialization;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Processes;

namespace CoreGuard.Core.Models;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum StarterProfilePreset
{
    FocusAndStudy,
    DigitalMinimalist,
    FamilyCleanDevice,
    StrictUnbypassable
}

public sealed record StarterProfileDiffPreview(
    StarterProfilePreset Preset,
    IReadOnlyList<string> Highlights,
    string CooldownSummary,
    string? WarningMessage);

/// <summary>
/// 4 ready-made JSON starter profile templates matching macOS StarterProfileCatalog.swift.
/// Produces standard secret-free CoreGuardBackupPayload JSON compatible with PolicyEngine.ImportBackup.
/// </summary>
public static class StarterProfileCatalog
{
    public static IReadOnlyList<StarterProfilePreset> AllPresets { get; } =
    [
        StarterProfilePreset.FocusAndStudy,
        StarterProfilePreset.DigitalMinimalist,
        StarterProfilePreset.FamilyCleanDevice,
        StarterProfilePreset.StrictUnbypassable
    ];

    public static string DisplayName(StarterProfilePreset preset) => preset switch
    {
        StarterProfilePreset.FocusAndStudy => "Focus & Study",
        StarterProfilePreset.DigitalMinimalist => "Digital Minimalist",
        StarterProfilePreset.FamilyCleanDevice => "Family / Kids Clean Device",
        StarterProfilePreset.StrictUnbypassable => "Strict Unbypassable",
        _ => preset.ToString()
    };

    public static string ShortTagline(StarterProfilePreset preset) => preset switch
    {
        StarterProfilePreset.FocusAndStudy => "Blocks distractions, keeps managed browsers & dev tools smooth.",
        StarterProfilePreset.DigitalMinimalist => "Cuts social/video feeds with strict YouTube & 1h cooldown.",
        StarterProfilePreset.FamilyCleanDevice => "Full adult, AI, VPN & SafeSearch protection for family PCs.",
        StarterProfilePreset.StrictUnbypassable => "Max anti-bypass lockdown with 24h cooldown.",
        _ => string.Empty
    };

    public static int SuggestedDelayMinutes(StarterProfilePreset preset) => preset switch
    {
        StarterProfilePreset.FocusAndStudy => 15,
        StarterProfilePreset.DigitalMinimalist => 60,
        StarterProfilePreset.FamilyCleanDevice => 240,
        StarterProfilePreset.StrictUnbypassable => 1440,
        _ => 15
    };

    public static string CooldownSummary(StarterProfilePreset preset) => preset switch
    {
        StarterProfilePreset.FocusAndStudy => "Cooldown 15m",
        StarterProfilePreset.DigitalMinimalist => "Cooldown 1h",
        StarterProfilePreset.FamilyCleanDevice => "Cooldown 4h",
        StarterProfilePreset.StrictUnbypassable => "Cooldown 24h",
        _ => "Cooldown 15m"
    };

    public static CoreGuardBackupPayload BuildBackupPayload(StarterProfilePreset preset, DateTimeOffset now)
    {
        var delay = TimeSpan.FromMinutes(SuggestedDelayMinutes(preset));
        var cooldown = new CooldownSettings
        {
            StandardDelay = delay,
            CriticalMinimumDelay = delay,
            PermitDirectTightening = true
        };

        var dns = new DnsPolicy
        {
            Enabled = true,
            Provider = preset == StarterProfilePreset.DigitalMinimalist
                ? DnsProvider.AdGuardFamily
                : DnsProvider.CleanBrowsingFamily,
            AutoBindInterfaceDns = true,
            WfpPortBlockEnabled = true,
            CaptivePortalBypassAllowed = true,
            FirewallMode = FirewallMode.StrictAntiBypass,
            BlockQuicAndDohBypassIps = true,
            BlockVpnTunnelPorts = true,
            DisableSmartMultiHomedNameResolution = true,
            EnforceSafeSearchAtDns = true
        };

        var baseBrowser = new BrowserHardeningPolicy
        {
            ManagedBrowsersEnabled = true,
            DisableIncognito = true,
            DisableGuestAndProfileCreation = true,
            ForcedExtensions = new HashSet<string>(["CoreVeto", "uBlock Origin Lite"], StringComparer.OrdinalIgnoreCase),
            ForceBrowserDoH = false,
            BlockUnmanagedBrowsers = true,
            AutoDetectHeuristicBrowsers = true,
            BlockInternalBrowserEscapeRoutes = true,
            YouTubeMode = YouTubeRestrictionMode.Moderate,
            LockSafeSearchUrlParameters = true,
            BlockUnapprovedExtensions = true,
            ProtectForcedExtensionSettingsOnDisk = true
        };

        var baseAppBlocker = new AppBlockerPolicy
        {
            ProtectionMode = AppProtectionMode.SmartProtection,
            UnknownSignedAppBehavior = UnknownSignedAppHandling.KeepOffline,
            NewAppGuard = NewAppGuardMode.DelayBeforeLaunch,
            NewAppGuardEnforcementMode = GuardEnforcementMode.Enforce,
            BlockUnsignedOrTamperedApps = true,
            UnsignedGuardMode = GuardEnforcementMode.Enforce,
            DailySchedule = new DailyScheduleWindow(),
            DailyAllowance = new DailyAllowanceConfig()
        };

        var baseShields = new ShieldProtectionPolicy
        {
            ServiceDaclHardeningEnabled = true,
            SafeModeRegistrationEnabled = true,
            SystemTimeAndAuthProtectionEnabled = true,
            CliSelfProtectionLevel = CliSelfProtectionLevel.Balanced,
            BlockShellsAndAdminToolsWhenLocked = false,
            LockEnforcementFilesImmutable = true,
            ProtectSensitiveSettingsPanesWhenLocked = true
        };

        var config = preset switch
        {
            StarterProfilePreset.FocusAndStudy => new PolicyConfiguration
            {
                Dns = dns,
                WebFilter = new WebFilterPolicy
                {
                    SafeSearchEnforced = true,
                    HostsProtectionEnabled = true,
                    EnabledCategoryPacks = [BlocklistCategoryPack.SocialMedia, BlocklistCategoryPack.GamingAndChat]
                },
                RemoteLists = new RemoteBlocklistsPolicy { Enabled = false },
                BrowserHardening = baseBrowser with
                {
                    DistractionRemovalPresets = [DistractionRemovalPreset.YoutubeShorts]
                },
                AppBlocker = baseAppBlocker,
                Shields = baseShields
            },

            StarterProfilePreset.DigitalMinimalist => new PolicyConfiguration
            {
                Dns = dns,
                WebFilter = new WebFilterPolicy
                {
                    SafeSearchEnforced = true,
                    HostsProtectionEnabled = true,
                    EnabledCategoryPacks =
                    [
                        BlocklistCategoryPack.SocialMedia,
                        BlocklistCategoryPack.VideoStreaming,
                        BlocklistCategoryPack.AdultAndMixed
                    ],
                    MixedServiceBlocks =
                    [
                        new MixedServiceBlock(MixedService.Reddit, MixedServiceScope.AppAndWeb),
                        new MixedServiceBlock(MixedService.XTwitter, MixedServiceScope.AppAndWeb),
                        new MixedServiceBlock(MixedService.Instagram, MixedServiceScope.AppAndWeb),
                        new MixedServiceBlock(MixedService.TikTok, MixedServiceScope.AppAndWeb),
                        new MixedServiceBlock(MixedService.Snapchat, MixedServiceScope.AppAndWeb),
                        new MixedServiceBlock(MixedService.Tumblr, MixedServiceScope.AppAndWeb)
                    ]
                },
                RemoteLists = new RemoteBlocklistsPolicy { Enabled = false },
                BrowserHardening = baseBrowser with
                {
                    DisableHistoryDeletion = true,
                    DisableDeveloperTools = true,
                    BlockInstallerDownloads = true,
                    YouTubeMode = YouTubeRestrictionMode.Strict,
                    DistractionRemovalPresets =
                    [
                        DistractionRemovalPreset.YoutubeShorts,
                        DistractionRemovalPreset.YoutubeHomeFeed,
                        DistractionRemovalPreset.YoutubeSidebarAndEndScreens,
                        DistractionRemovalPreset.InstagramReelsAndExplore,
                        DistractionRemovalPreset.FacebookFeedAndReels,
                        DistractionRemovalPreset.RedditHomeFeed,
                        DistractionRemovalPreset.XTwitterHomeFeed
                    ]
                },
                AppBlocker = baseAppBlocker,
                Shields = baseShields
            },

            StarterProfilePreset.FamilyCleanDevice => new PolicyConfiguration
            {
                Dns = dns,
                WebFilter = new WebFilterPolicy
                {
                    SafeSearchEnforced = true,
                    HostsProtectionEnabled = true,
                    EnabledCategoryPacks =
                    [
                        BlocklistCategoryPack.AdultAndMixed,
                        BlocklistCategoryPack.VpnAndProxies,
                        BlocklistCategoryPack.UnmoderatedAiTools
                    ]
                },
                RemoteLists = new RemoteBlocklistsPolicy
                {
                    Enabled = true,
                    SyncAdultFeeds = true,
                    SyncProxyFeeds = true,
                    SyncAiNsfwFeeds = true,
                    SyncAnonViewerFeeds = true,
                    SearchEngineFeedMode = RemoteSearchEngineFeedMode.HighPriorityOnly,
                    SyncUnmanagedProxyBrowsers = true,
                    SyncHageziDohBypassIps = true
                },
                BrowserHardening = baseBrowser with
                {
                    DisableHistoryDeletion = true,
                    DisableDeveloperTools = true,
                    BlockInstallerDownloads = true,
                    YouTubeMode = YouTubeRestrictionMode.Strict,
                    DistractionRemovalPresets = [DistractionRemovalPreset.YoutubeShorts]
                },
                AppBlocker = baseAppBlocker,
                Shields = baseShields with
                {
                    BlockVpnAndProxyAppsWhenLocked = true
                }
            },

            StarterProfilePreset.StrictUnbypassable => new PolicyConfiguration
            {
                Dns = dns,
                WebFilter = new WebFilterPolicy
                {
                    SafeSearchEnforced = true,
                    HostsProtectionEnabled = true,
                    EnabledCategoryPacks =
                    [
                        BlocklistCategoryPack.AdultAndMixed,
                        BlocklistCategoryPack.VpnAndProxies,
                        BlocklistCategoryPack.UnmoderatedAiTools
                    ]
                },
                RemoteLists = new RemoteBlocklistsPolicy
                {
                    Enabled = true,
                    SyncAdultFeeds = true,
                    SyncProxyFeeds = true,
                    SyncAiNsfwFeeds = true,
                    SyncAnonViewerFeeds = true,
                    SearchEngineFeedMode = RemoteSearchEngineFeedMode.HighPriorityOnly,
                    SyncUnmanagedProxyBrowsers = true,
                    SyncHageziDohBypassIps = true
                },
                BrowserHardening = baseBrowser with
                {
                    DisableHistoryDeletion = true,
                    DisableDeveloperTools = true,
                    BlockInstallerDownloads = true,
                    BlockEmbeddedWebViewApps = true,
                    LockBrowserProxyDirect = true,
                    YouTubeMode = YouTubeRestrictionMode.Strict,
                    DistractionRemovalPresets =
                    [
                        DistractionRemovalPreset.YoutubeShorts,
                        DistractionRemovalPreset.InstagramReelsAndExplore,
                        DistractionRemovalPreset.FacebookFeedAndReels
                    ]
                },
                AppBlocker = baseAppBlocker with
                {
                    ProtectionMode = AppProtectionMode.StrictLockdown,
                    UnknownSignedAppBehavior = UnknownSignedAppHandling.BlockCompletely,
                    NewAppGuard = NewAppGuardMode.LockCompletely
                },
                Shields = baseShields with
                {
                    CliSelfProtectionLevel = CliSelfProtectionLevel.Strict,
                    BlockShellsAndAdminToolsWhenLocked = true,
                    BlockVpnAndProxyAppsWhenLocked = true
                }
            },

            _ => new PolicyConfiguration()
        };

        return new CoreGuardBackupPayload
        {
            SchemaVersion = CoreGuardBackupPayload.CurrentSchemaVersion,
            ExportedAt = now,
            Configuration = config,
            Cooldown = cooldown
        };
    }

    public static StarterProfileDiffPreview PreviewDiff(
        StarterProfilePreset preset,
        PolicyConfiguration currentConfig,
        CooldownSettings currentCooldown)
    {
        var target = BuildBackupPayload(preset, DateTimeOffset.UtcNow);
        var highlights = new List<string>();

        switch (preset)
        {
            case StarterProfilePreset.FocusAndStudy:
                highlights.Add("CleanBrowsing Family DNS + WFP anti-bypass + SafeSearch");
                highlights.Add("Blocks Social Media & Gaming/Chat category packs");
                highlights.Add("Forces CoreVeto + uBlock Origin Lite + hides YouTube Shorts");
                highlights.Add("Smart Protection keeps unknown signed apps offline");
                break;
            case StarterProfilePreset.DigitalMinimalist:
                highlights.Add("AdGuard Family DNS + strict YouTube mode");
                highlights.Add("Blocks Social Media, Video Streaming & 6 mixed services (app + web)");
                highlights.Add("Hides YouTube, Instagram, Facebook, Reddit & X feeds");
                highlights.Add("Disables history deletion, DevTools & installer downloads");
                break;
            case StarterProfilePreset.FamilyCleanDevice:
                highlights.Add("CleanBrowsing Family DNS + SafeSearch + strict YouTube mode");
                highlights.Add("Enables 14 community adult, proxy, AI NSFW & search-engine feeds");
                highlights.Add("Blocks VPN & proxy apps and locks sensitive Windows Settings");
                highlights.Add("4-hour cooldown delay protects changes from impulsive reversal");
                break;
            case StarterProfilePreset.StrictUnbypassable:
                highlights.Add("Strict Lockdown: blocks all unapproved new apps & embedded WebViews");
                highlights.Add("Blocks shells/admin tools, VPNs, direct proxy bypass & DevTools");
                highlights.Add("Enables all adult, proxy, AI NSFW & search-engine feeds");
                highlights.Add("24-hour cooldown delay on every relaxation");
                break;
        }

        var warnings = new List<string>();
        if (preset == StarterProfilePreset.StrictUnbypassable)
        {
            warnings.Add("24-hour cooldown applies immediately and locks shells/admin tools, VPNs, and unapproved new apps.");
        }

        if (currentConfig.HasActiveRestrictions &&
            (target.Cooldown.StandardDelay < currentCooldown.StandardDelay ||
             target.Cooldown.CriticalMinimumDelay < currentCooldown.CriticalMinimumDelay))
        {
            warnings.Add("Tighter rules apply immediately; looser settings or shorter cooldowns queue under your current cooldown delay.");
        }

        return new StarterProfileDiffPreview(
            preset,
            highlights,
            CooldownSummary(preset),
            warnings.Count > 0 ? string.Join(" ", warnings) : null);
    }

    public static string ExportJson(StarterProfilePreset preset, DateTimeOffset now) =>
        JsonSerializer.Serialize(BuildBackupPayload(preset, now), PolicyEngineJson.Options);
}
