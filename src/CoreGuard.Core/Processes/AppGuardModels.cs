using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Processes;

/// <summary>
/// 4-state Authenticode / Catalog / MSIX signature verification outcome.
/// Distinguishes unsigned files from cryptographically tampered files and transient I/O errors
/// so sharing violations or PPL ACCESS_DENIED never trigger false kills.
/// </summary>
public enum SignatureVerificationStatus
{
    Unknown = 0,
    Valid = 1,
    Unsigned = 2,
    Tampered = 3,
    IndeterminateIoError = 4
}

/// <summary>
/// Resolved volume/drive class for a process executable path.
/// </summary>
public enum ProcessDriveKind
{
    Unknown = 0,
    FixedOsVolume = 1,
    FixedNonOsVolume = 2,
    Removable = 3,
    Remote = 4,
    CdRom = 5,
    RamDisk = 6
}

/// <summary>
/// 3-state enforcement lifecycle for Tier 6 behavioral &amp; unsigned-app guards.
/// Defaults to AuditLearning on first enable so users can review hits before killing processes.
/// </summary>
public enum GuardEnforcementMode
{
    Off = 0,
    AuditLearning = 1,
    Enforce = 2
}

/// <summary>
/// Risk-tiered scope controlling where SignatureVerificationStatus.Unsigned binaries are enforced.
/// SignatureVerificationStatus.Tampered is ALWAYS blocked everywhere regardless of scope.
/// </summary>
public enum UnsignedEnforcementScope
{
    /// <summary>
    /// Tier 1 (Default): Mark-of-the-Web (ZoneId &gt;= 3), Downloads, Desktop, Temp, %LOCALAPPDATA%\Temp,
    /// %PUBLIC%, removable USB drives, UNC/network shares, writable %SystemRoot% drop zones, and spoofed OS/CoreGuard binaries.
    /// Fixed OS-volume Program Files, WindowsApps, and DriverStore\FileRepository are exempt from Unsigned.
    /// </summary>
    HighRiskAndMotwOnly = 0,

    /// <summary>
    /// Tier 2: Everything in Tier 1 plus user-writable %LOCALAPPDATA%, %APPDATA%, and %USERPROFILE% locations.
    /// Fixed OS-volume Program Files, WindowsApps, and DriverStore\FileRepository remain exempt from Unsigned.
    /// </summary>
    HighRiskMotwAndUserAppData = 1,

    /// <summary>
    /// Tier 3 (Legacy Strict): Enforces Unsigned on all non-system paths outside Tier 0 / Tier 5 allowlists.
    /// </summary>
    AllNonSystemPaths = 2
}

/// <summary>
/// Learning-mode window preset when first enabling Block Unsigned or Smart Quarantine.
/// </summary>
public enum AuditLearningWindowPreset
{
    Hours24 = 0,
    Hours72 = 1,
    Manual = 2
}

/// <summary>
/// Trust granularity for unified Tier 5 AppTrustRule allowlist entries.
/// </summary>
public enum AppTrustScope
{
    ExactBinaryHash = 0,
    InstallFolder = 1,
    MsixPackage = 2,
    PublisherAndProduct = 3,
    PublisherGlobal = 4
}

/// <summary>
/// Unified 3-mode App &amp; Binary Protection model (v1.2.0):
/// Off | SmartProtection (Recommended, day-1 via Hybrid MFT-USN, no Auto-Learn) | StrictLockdown (SmartProtection + Strict Auto-Learn).
/// </summary>
public enum AppProtectionMode
{
    Off = 0,
    SmartProtection = 1,
    StrictLockdown = 2
}

/// <summary>
/// Controls how Smart Protection handles eligible unknown validly signed non-elevated apps:
/// KeepOffline (default on new installs: 0ms WFP kernel network sandbox, loopback-only) vs.
/// BlockCompletely (process-kill immediately; preserved on upgrades from prior versions).
/// Strict Lockdown always enforces BlockCompletely.
/// </summary>
public enum UnknownSignedAppHandling
{
    KeepOffline = 0,
    BlockCompletely = 1
}

/// <summary>
/// Controls which newly introduced apps are intercepted by Smart Protection (Tier 6d).
/// WebAndDownloaderApps focuses on browsers, embedded WebView2/Electron apps, and media/P2P downloaders;
/// AllNewApps preserves the legacy behavior of guarding every post-watermark/MOTW executable.
/// </summary>
public enum SmartQuarantineScope
{
    WebAndDownloaderApps = 0,
    AllNewApps = 1
}

/// <summary>
/// Safe Self-Update verification channel matched for a post-watermark signed binary.
/// </summary>
public enum SafeSelfUpdateChannel
{
    None = 0,
    MsixStoreSamePfn = 1,
    InPlaceFolderSameSigner = 2,
    CrossFolderSquirrelSamePublisherProduct = 3,
    TempStagedTrustedParentSameSigner = 4,
    WindowsUpdateOrDriverStore = 5
}

/// <summary>
/// Opt-in developer workspace directory where locally built unsigned zero-MOTW tools &amp; scripts
/// are exempted from Tier 6c/6d/script guards while Tiers 2/3/4/6a/6b and MOTW remain 100% enforced.
/// </summary>
public sealed record DeveloperWorkspaceEntry
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public required string FolderPath { get; init; }
    public required string DisplayName { get; init; }
    public DateTimeOffset AddedAtUtc { get; init; }
}

/// <summary>
/// Persisted per-volume NTFS USN journal watermark captured when Smart Protection or Strict Lockdown activates.
/// </summary>
public sealed record VolumeUsnWatermark
{
    public required string DriveLetter { get; init; }
    public uint VolumeSerial { get; init; }
    public ulong UsnJournalId { get; init; }
    public long WatermarkUsn { get; init; }
    public DateTimeOffset CapturedAtUtc { get; init; }
}

/// <summary>
/// Bounded temporary Install New App window (15m / 30m / 60m) with per-volume start USNs
/// for FSCTL_READ_USN_JOURNAL delta auto-registration at window close.
/// </summary>
public sealed record InstallWindowState
{
    public DateTimeOffset? StartedAtUtc { get; init; }
    public DateTimeOffset? ActiveUntilUtc { get; init; }
    public int DurationMinutes { get; init; }
    public List<VolumeUsnWatermark> WindowStartUsns { get; init; } = [];

    public bool IsActive(DateTimeOffset nowUtc) =>
        ActiveUntilUtc is { } until && nowUtc < until;

    public bool Equals(InstallWindowState? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return StartedAtUtc == other.StartedAtUtc &&
               ActiveUntilUtc == other.ActiveUntilUtc &&
               DurationMinutes == other.DurationMinutes &&
               WindowStartUsns.SequenceEqual(other.WindowStartUsns);
    }

    public override int GetHashCode() => HashCode.Combine(StartedAtUtc, ActiveUntilUtc, DurationMinutes);
}

/// <summary>
/// Tracks Strict Lockdown activity-based Auto-Learn progress toward automatic promotion:
/// 48h wall-clock + >= 8h active interactive desktop time + 6h quiet period (extends up to 7-day cap).
/// </summary>
public sealed record StrictAutoLearnState
{
    public bool IsActive { get; init; }
    public bool IsPromotedToFullStrict { get; init; }
    public DateTimeOffset? StartedAtUtc { get; init; }
    public DateTimeOffset? LastNewPreBaselineAppSeenUtc { get; init; }
    public DateTimeOffset? PromotedAtUtc { get; init; }
    public long ActiveInteractiveSeconds { get; init; }
    public int AutoPromotedRuleCount { get; init; }
}

/// <summary>
/// Structured rule identifier returned by the unified Tier 0-6 ProcessPolicyEvaluator pipeline.
/// </summary>
public enum ProcessRuleId
{
    None = 0,
    Tier0OsSafetyWall = 1,
    Tier2ShieldShellOrAdmin = 20,
    Tier2ShieldCliTamper = 21,
    Tier2ShieldVirtualizationOrWsl = 22,
    Tier2ShieldUsbBootOrDisk = 23,
    Tier2ShieldRecoveryEscape = 24,
    Tier2ShieldVpnOrProxy = 25,
    Tier2ShieldRemoteDesktop = 26,
    Tier2ShieldSshTunnel = 27,
    Tier3ExplicitAlwaysBlocked = 30,
    Tier3ExplicitMixedService = 31,
    Tier3ExplicitFocusOrSchedule = 32,
    Tier3ExplicitCategoryPack = 33,
    Tier3ExplicitUnmanagedBrowser = 34,
    Tier3ExplicitDisallowedManagedBrowser = 35,
    Tier3BrowserLaunchFlagBypass = 36,
    Tier4TamperedSignature = 40,
    Tier5UnifiedTrustAllowlist = 50,
    Tier6HeuristicBrowser = 60,
    Tier6EmbeddedWebView = 61,
    Tier6UnsignedInScope = 62,
    Tier6NewAppQuarantine = 63,
    Tier6ScriptOrLolBinPayload = 64,
    Tier6DllSideload = 65,
    Tier6OfflineSandbox = 66
}

/// <summary>
/// Unified Tier 5 app trust rule evaluated once ahead of all Tier 6 guards
/// (Heuristic Browser, Embedded WebView, Block Unsigned, and Smart Quarantine).
/// </summary>
public sealed record AppTrustRule
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public required AppTrustScope Scope { get; init; }
    public required string Value { get; init; }
    public required string DisplayName { get; init; }
    public DateTimeOffset ApprovedAtUtc { get; init; }
    public bool OverridesHeuristicAndWebView { get; init; } = true;
    public bool OverridesUnsigned { get; init; } = true;

    /// <summary>
    /// Optional Authenticode leaf Common Name pinned to an <see cref="AppTrustScope.InstallFolder"/> rule.
    /// When set, executables inside the folder MUST carry a valid signature from this exact Signer CN.
    /// </summary>
    public string? PinnedSignerCn { get; init; }

    /// <summary>
    /// Optional NTFS USN watermark recorded when an <see cref="AppTrustScope.InstallFolder"/> rule was approved.
    /// Unsigned binaries in admin-only folders created after this USN are rejected.
    /// </summary>
    public long? ApprovedWatermarkUsn { get; init; }

    /// <summary>
    /// NTFS USN Journal ID associated with <see cref="ApprovedWatermarkUsn"/> so journal resets fail closed.
    /// </summary>
    public ulong? VolumeUsnJournalId { get; init; }

    public string CanonicalKey => Scope switch
    {
        AppTrustScope.MsixPackage => $"msix:{NormalizeRawValue(Value, "msix:")}",
        AppTrustScope.InstallFolder => $"folder:{NormalizeFolderValue(Value)}",
        AppTrustScope.PublisherAndProduct => $"pubprod:{NormalizeRawValue(Value, "pubprod:")}",
        AppTrustScope.ExactBinaryHash => $"binary:{NormalizeRawValue(Value, "binary:").ToLowerInvariant()}",
        AppTrustScope.PublisherGlobal => $"signer:{NormalizeRawValue(Value, "signer:")}",
        _ => Value.Trim()
    };

    private static string NormalizeRawValue(string value, string prefix)
    {
        var t = (value ?? string.Empty).Trim();
        if (t.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            t = t[prefix.Length..].Trim();
        }

        return t;
    }

    private static string NormalizeFolderValue(string value) =>
        AppGroupKeyBuilder.NormalizePath(NormalizeRawValue(value, "folder:")).TrimEnd('\\');
}

/// <summary>
/// Unified Inbox entry deduplicated by deterministic GroupKey capturing both blocked processes
/// and AuditLearning dry-run hits across Tiers 2-6.
/// </summary>
public sealed record BlockedOrQuarantinedAppEntry
{
    public required string GroupKey { get; init; }
    public required string DisplayName { get; init; }
    public ProcessRuleId MatchedRule { get; init; }
    public string RuleBadge { get; init; } = string.Empty;
    public required string RuleExplanation { get; init; }
    public bool WasDryRunAudit { get; init; }
    public bool IsReversibleViaAllow { get; init; }
    public string? DeepLinkSection { get; init; }
    public required string SampleExecutablePath { get; init; }
    public List<string> HelperExecutablePaths { get; init; } = [];
    public string? ParentAppGroupKey { get; init; }
    public string? ParentDisplayName { get; init; }
    public string? SignerCn { get; init; }
    public string? ProductName { get; init; }
    public string? PackageFamilyName { get; init; }
    public SignatureVerificationStatus SignatureStatus { get; init; } = SignatureVerificationStatus.Unknown;
    public int? MotwZoneId { get; init; }
    public string? MotwHostUrl { get; init; }
    public string? Sha256Hash { get; init; }
    public int HitCount { get; init; } = 1;
    public DateTimeOffset FirstSeenUtc { get; init; }
    public DateTimeOffset LastSeenUtc { get; init; }
    public DateTimeOffset ReadyToAllowAtUtc { get; init; }
    public TimeSpan TentativeForwardShift { get; init; }
    public bool CanTrustInstallFolder { get; init; }
    public string? InstallFolderRoot { get; init; }
    public bool RequiresMegaPublisherWarning { get; init; }
    public string? ShadowedByExplicitRuleWarning { get; init; }
    public bool IsOfflineSandboxed { get; init; }
    public List<string> BlockedNetworkDestinations { get; init; } = [];
    public int? LiveProcessId { get; init; }

    public bool Equals(BlockedOrQuarantinedAppEntry? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return string.Equals(GroupKey, other.GroupKey, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(DisplayName, other.DisplayName, StringComparison.Ordinal) &&
               MatchedRule == other.MatchedRule &&
               string.Equals(RuleBadge, other.RuleBadge, StringComparison.Ordinal) &&
               string.Equals(RuleExplanation, other.RuleExplanation, StringComparison.Ordinal) &&
               WasDryRunAudit == other.WasDryRunAudit &&
               IsReversibleViaAllow == other.IsReversibleViaAllow &&
               string.Equals(DeepLinkSection, other.DeepLinkSection, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(SampleExecutablePath, other.SampleExecutablePath, StringComparison.OrdinalIgnoreCase) &&
               HelperExecutablePaths.SequenceEqual(other.HelperExecutablePaths, StringComparer.OrdinalIgnoreCase) &&
               string.Equals(ParentAppGroupKey, other.ParentAppGroupKey, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(ParentDisplayName, other.ParentDisplayName, StringComparison.Ordinal) &&
               string.Equals(SignerCn, other.SignerCn, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(ProductName, other.ProductName, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(PackageFamilyName, other.PackageFamilyName, StringComparison.OrdinalIgnoreCase) &&
               SignatureStatus == other.SignatureStatus &&
               MotwZoneId == other.MotwZoneId &&
               string.Equals(MotwHostUrl, other.MotwHostUrl, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(Sha256Hash, other.Sha256Hash, StringComparison.OrdinalIgnoreCase) &&
               HitCount == other.HitCount &&
               FirstSeenUtc == other.FirstSeenUtc &&
               LastSeenUtc == other.LastSeenUtc &&
               ReadyToAllowAtUtc == other.ReadyToAllowAtUtc &&
               TentativeForwardShift == other.TentativeForwardShift &&
               CanTrustInstallFolder == other.CanTrustInstallFolder &&
               string.Equals(InstallFolderRoot, other.InstallFolderRoot, StringComparison.OrdinalIgnoreCase) &&
               RequiresMegaPublisherWarning == other.RequiresMegaPublisherWarning &&
               string.Equals(ShadowedByExplicitRuleWarning, other.ShadowedByExplicitRuleWarning, StringComparison.Ordinal) &&
               IsOfflineSandboxed == other.IsOfflineSandboxed &&
               BlockedNetworkDestinations.SequenceEqual(other.BlockedNetworkDestinations, StringComparer.OrdinalIgnoreCase) &&
               LiveProcessId == other.LiveProcessId;
    }

    public override int GetHashCode() => HashCode.Combine(
        StringComparer.OrdinalIgnoreCase.GetHashCode(GroupKey),
        MatchedRule,
        WasDryRunAudit,
        HitCount,
        ReadyToAllowAtUtc,
        IsOfflineSandboxed);
}

/// <summary>
/// Persisted per-BootSessionId anti-brick circuit breaker state.
/// If tripped, ONLY Tier 6 guards demote to AuditLearning while DNS/WFP/Hosts/Browser/Cooldown/Anti-Tamper stay 100% enforced.
/// </summary>
public sealed record BootCircuitBreakerState
{
    public string BootSessionId { get; init; } = string.Empty;
    public int ServiceCrashCountInBootWindow { get; init; }
    public DateTimeOffset? LastServiceStartUtc { get; init; }
    public bool IsTripped { get; init; }
    public DateTimeOffset? TrippedAtUtc { get; init; }
    public string? TripReason { get; init; }
    public DateTimeOffset? LastIntentionalRestartUtc { get; init; }
    public List<string> OffendingProcesses { get; init; } = [];

    public bool Equals(BootCircuitBreakerState? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return string.Equals(BootSessionId, other.BootSessionId, StringComparison.Ordinal) &&
               ServiceCrashCountInBootWindow == other.ServiceCrashCountInBootWindow &&
               LastServiceStartUtc == other.LastServiceStartUtc &&
               IsTripped == other.IsTripped &&
               TrippedAtUtc == other.TrippedAtUtc &&
               LastIntentionalRestartUtc == other.LastIntentionalRestartUtc &&
               string.Equals(TripReason, other.TripReason, StringComparison.Ordinal) &&
               OffendingProcesses.SequenceEqual(other.OffendingProcesses, StringComparer.OrdinalIgnoreCase);
    }

    public override int GetHashCode() => HashCode.Combine(
        BootSessionId, ServiceCrashCountInBootWindow, IsTripped, TrippedAtUtc, TripReason);
}

/// <summary>
/// Grouped candidate entry produced by the SYSTEM Machine Baseline Builder in CoreGuard.Service.
/// </summary>
public sealed record BaselineAppCandidate
{
    public required string GroupKey { get; init; }
    public required AppTrustScope SuggestedScope { get; init; }
    public required string Value { get; init; }
    public required string DisplayName { get; init; }
    public required string SourceCategory { get; init; }
    public required string SampleExecutablePath { get; init; }
    public string? SignerCn { get; init; }
    public string? ProductName { get; init; }
    public string? PackageFamilyName { get; init; }
    public SignatureVerificationStatus SignatureStatus { get; init; }
    public bool AlreadyTrusted { get; init; }
}

/// <summary>
/// Deterministic AppGroupKey and identity helper shared across Core, Service, and App.
/// Enforces the hard invariant that shared dump folders can never receive folder: grouping or InstallFolder trust.
/// </summary>
public static partial class AppGroupKeyBuilder
{
    private static readonly HashSet<string> MultiAppVendorFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft", "Google", "Adobe", "JetBrains", "Mozilla", "Oracle", "Intel",
        "NVIDIA Corporation", "AMD", "Valve", "Epic Games", "Autodesk", "Cisco",
        "VMware", "Parallels", "Python Software Foundation", "WindowsPowerShell",
        "PowerShell", "Electronic Arts", "Riot Games", "Blizzard Entertainment",
        "Dell", "HP", "Lenovo", "ASUS", "Realtek", "Logitech", "Razer", "Corsair",
        "Steam", "SteamLibrary", "Battle.net", "GOG Galaxy", "GOG Games",
        "EA Games", "Origin Games", "Ubisoft", "Ubisoft Game Launcher", "XboxGames"
    };

    private static readonly HashSet<string> GameLibraryStagingSubdirs = new(StringComparer.OrdinalIgnoreCase)
    {
        "downloading", "temp", "workshop", "shadercache", "compatdata", "sourcemods"
    };

    private static readonly HashSet<string> GenericExecutableSubfolders = new(StringComparer.OrdinalIgnoreCase)
    {
        "bin", "bin64", "app", "apps", "x64", "x86", "arm64", "lib", "libs",
        "resources", "application", "current", "service", "agent", "client",
        "runtime", "tools", "helper", "helpers", "libexec"
    };

    private static readonly HashSet<string> MegaPublisherMarkers = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft", "google", "adobe", "valve", "meta platforms", "apple inc",
        "mozilla", "nvidia", "intel", "advanced micro devices", "oracle", "jetbrains",
        "amazon", "qualcomm"
    };

    private static readonly HashSet<string> GenericProductNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "application", "installer", "setup", "updater", "launcher", "helper", "service",
        "windows", "microsoft windows", "windows operating system",
        "microsoft windows operating system", "todo: <product name>"
    };

    public static bool IsGenericProductName(string? value)
    {
        var collapsed = CollapseWhitespace(value);
        if (string.IsNullOrWhiteSpace(collapsed))
        {
            return true;
        }

        var cleaned = collapsed
            .Replace("®", string.Empty, StringComparison.Ordinal)
            .Replace("™", string.Empty, StringComparison.Ordinal)
            .Replace("©", string.Empty, StringComparison.Ordinal)
            .Replace("(R)", string.Empty, StringComparison.OrdinalIgnoreCase)
            .Replace("(TM)", string.Empty, StringComparison.OrdinalIgnoreCase);
        cleaned = CollapseWhitespace(cleaned);
        return string.IsNullOrWhiteSpace(cleaned) || GenericProductNames.Contains(cleaned);
    }

    [GeneratedRegex(@"(?:^|,)\s*CN\s*=\s*(?:""([^""]+)""|([^,]+))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SignerCnRegex();

    public static string? ExtractSignerCommonName(string? signerSubjectOrCn)
    {
        if (string.IsNullOrWhiteSpace(signerSubjectOrCn))
        {
            return null;
        }

        var trimmed = signerSubjectOrCn.Trim();
        var match = SignerCnRegex().Match(trimmed);
        if (match.Success)
        {
            var cn = !string.IsNullOrEmpty(match.Groups[1].Value)
                ? match.Groups[1].Value
                : match.Groups[2].Value;
            return CollapseWhitespace(cn);
        }

        // Already a bare CN string without X.509 RDN prefixes.
        return CollapseWhitespace(trimmed.Trim('"'));
    }

    public static bool IsMegaPublisher(string? signerSubjectOrCn)
    {
        var cn = ExtractSignerCommonName(signerSubjectOrCn);
        if (string.IsNullOrWhiteSpace(cn))
        {
            return false;
        }

        return MegaPublisherMarkers.Any(m => cn.Contains(m, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Extracts PackageFamilyName (&lt;Name&gt;_&lt;PublisherId&gt;) from either an explicit value
    /// or a %ProgramFiles%\WindowsApps\&lt;PackageFullName&gt;\... executable path.
    /// </summary>
    public static string? TryResolvePackageFamilyName(string? explicitPfn, string? executablePath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPfn))
        {
            return explicitPfn.Trim();
        }

        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return null;
        }

        var norm = NormalizePath(executablePath);
        const string marker = @":\Program Files\WindowsApps\";
        var idx = norm.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            return null;
        }

        var remainder = norm[(idx + marker.Length)..];
        var slashIdx = remainder.IndexOf('\\');
        var packageFolder = slashIdx > 0 ? remainder[..slashIdx] : remainder;
        if (string.IsNullOrWhiteSpace(packageFolder))
        {
            return null;
        }

        // PackageFullName format: <Name>_<Version>_<Architecture>_<ResourceId>_<PublisherId>
        var firstUnderscore = packageFolder.IndexOf('_');
        var lastUnderscore = packageFolder.LastIndexOf('_');
        if (firstUnderscore > 0 && lastUnderscore > firstUnderscore && lastUnderscore < packageFolder.Length - 1)
        {
            var name = packageFolder[..firstUnderscore];
            var publisherId = packageFolder[(lastUnderscore + 1)..];
            if (!string.IsNullOrWhiteSpace(name) && publisherId.Length is >= 8 and <= 20)
            {
                return $"{name}_{publisherId}";
            }
        }

        return null;
    }

    /// <summary>
    /// Returns a canonical dedicated 1-2 segment app install root ONLY for executables inside
    /// %ProgramFiles%, %ProgramFiles(x86)%, or %LOCALAPPDATA%\Programs.
    /// Hard invariant: NEVER returns a root for Downloads, Desktop, Temp, %USERPROFILE%, %PUBLIC%,
    /// Windows, System32, Common Files, WindowsApps, UNC paths, or drive roots.
    /// </summary>
    public static string? TryGetDedicatedInstallFolderRoot(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return null;
        }

        var norm = NormalizePath(executablePath);
        if (norm.StartsWith(@"\\", StringComparison.Ordinal) ||
            norm.Length < 4 ||
            !char.IsAsciiLetter(norm[0]) ||
            norm[1] != ':' ||
            norm[2] != '\\')
        {
            return null;
        }

        var lastSlash = norm.LastIndexOf('\\');
        if (lastSlash <= 2)
        {
            return null;
        }

        var dir = norm[..lastSlash];
        if (ProcessPolicyEvaluator.IsSharedOrBroadDirectory(dir))
        {
            return null;
        }

        var drivePrefix = norm[..2]; // e.g. "C:"
        var rel = norm[2..];         // e.g. "\Program Files\Discord\app-1.0\Discord.exe"

        // Dedicated per-game library containers (Steam\steamapps\common\<Game>, Ubisoft\...\games\<Game>,
        // GOG Galaxy\Games\<Game>, Epic Games\<Game>, EA Games\<Game>, Battle.net\<Game>, XboxGames\<Game>, etc.)
        // resolve strictly to the individual <Game> directory and NEVER collapse the parent launcher/library root.
        if (TryGetDedicatedGameLibraryAppRoot(drivePrefix, rel, out var gameLibraryRoot))
        {
            return ProcessPolicyEvaluator.IsSharedOrBroadDirectory(gameLibraryRoot) ? null : gameLibraryRoot;
        }

        string? baseRoot = null;
        string? afterBase = null;

        if (rel.StartsWith(@"\Program Files\", StringComparison.OrdinalIgnoreCase))
        {
            baseRoot = drivePrefix + @"\Program Files";
            afterBase = rel[@"\Program Files\".Length..];
        }
        else if (rel.StartsWith(@"\Program Files (x86)\", StringComparison.OrdinalIgnoreCase))
        {
            baseRoot = drivePrefix + @"\Program Files (x86)";
            afterBase = rel[@"\Program Files (x86)\".Length..];
        }
        else if (rel.StartsWith(@"\Users\", StringComparison.OrdinalIgnoreCase))
        {
            var userRel = rel[@"\Users\".Length..];
            var userParts = userRel.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            // Expect: <username>\AppData\Local\Programs\<App>\...\foo.exe
            if (userParts.Length >= 6 &&
                !userParts[0].Equals("Public", StringComparison.OrdinalIgnoreCase) &&
                userParts[1].Equals("AppData", StringComparison.OrdinalIgnoreCase) &&
                userParts[2].Equals("Local", StringComparison.OrdinalIgnoreCase) &&
                userParts[3].Equals("Programs", StringComparison.OrdinalIgnoreCase))
            {
                baseRoot = $@"{drivePrefix}\Users\{userParts[0]}\AppData\Local\Programs";
                afterBase = string.Join('\\', userParts.Skip(4));
            }
        }

        if (baseRoot is null || string.IsNullOrEmpty(afterBase))
        {
            return null;
        }

        var segments = afterBase.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        // Must have at least <AppDir>\<exeFile>
        if (segments.Length < 2)
        {
            return null;
        }

        var firstDir = segments[0];
        if (firstDir.Equals("Common Files", StringComparison.OrdinalIgnoreCase) ||
            firstDir.Equals("WindowsApps", StringComparison.OrdinalIgnoreCase) ||
            firstDir.Equals("ModifiableWindowsApps", StringComparison.OrdinalIgnoreCase) ||
            firstDir.Equals("Uninstall Information", StringComparison.OrdinalIgnoreCase) ||
            firstDir.Equals("Temp", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string candidateRoot;
        if (MultiAppVendorFolders.Contains(firstDir))
        {
            // Hard invariant: never collapse a multi-app mega-vendor root (e.g. C:\Program Files\Google
            // or C:\Program Files\Microsoft) into a single folder: trust rule. Require a real 2nd app segment.
            if (segments.Length < 3 ||
                GenericExecutableSubfolders.Contains(segments[1]) ||
                segments[1].StartsWith("app-", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            candidateRoot = $@"{baseRoot}\{firstDir}\{segments[1]}";
        }
        else
        {
            candidateRoot = $@"{baseRoot}\{firstDir}";
        }

        return ProcessPolicyEvaluator.IsSharedOrBroadDirectory(candidateRoot) ? null : candidateRoot;
    }

    private static bool TryGetDedicatedGameLibraryAppRoot(string drivePrefix, string rel, out string? gameRoot)
    {
        gameRoot = null;
        var parts = rel.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        // Must have at least <container>\<game>\<exe>
        if (parts.Length < 3)
        {
            return false;
        }

        // 1. Steam / SteamLibrary: ...\Steam\steamapps\common\<Game>\<exe> or ...\SteamLibrary\steamapps\common\<Game>\<exe>
        for (var i = 0; i < parts.Length - 2; i++)
        {
            if (parts[i].Equals("steamapps", StringComparison.OrdinalIgnoreCase))
            {
                if (parts[i + 1].Equals("common", StringComparison.OrdinalIgnoreCase) &&
                    i + 3 < parts.Length &&
                    !GenericExecutableSubfolders.Contains(parts[i + 2]))
                {
                    gameRoot = $@"{drivePrefix}\{string.Join('\\', parts.Take(i + 3))}";
                    return true;
                }

                // Any other steamapps subdir (downloading, temp, workshop, etc.) must NEVER collapse into InstallFolder.
                return true;
            }
        }

        // 2. Ubisoft Game Launcher: ...\Ubisoft Game Launcher\games\<Game>\<exe>
        for (var i = 0; i < parts.Length - 2; i++)
        {
            if (parts[i].Equals("Ubisoft Game Launcher", StringComparison.OrdinalIgnoreCase) &&
                parts[i + 1].Equals("games", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 3 < parts.Length && !GenericExecutableSubfolders.Contains(parts[i + 2]))
                {
                    gameRoot = $@"{drivePrefix}\{string.Join('\\', parts.Take(i + 3))}";
                }

                return true;
            }
        }

        // 3. GOG Galaxy: ...\GOG Galaxy\Games\<Game>\<exe>
        for (var i = 0; i < parts.Length - 2; i++)
        {
            if (parts[i].Equals("GOG Galaxy", StringComparison.OrdinalIgnoreCase) &&
                parts[i + 1].Equals("Games", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 3 < parts.Length && !GenericExecutableSubfolders.Contains(parts[i + 2]))
                {
                    gameRoot = $@"{drivePrefix}\{string.Join('\\', parts.Take(i + 3))}";
                }

                return true;
            }
        }

        // 4. Flat per-game library containers anywhere on a fixed volume (e.g., D:\Epic Games\<Game>\,
        //    C:\XboxGames\<Game>\, D:\GOG Games\<Game>\, C:\Program Files\EA Games\<Game>\,
        //    C:\Program Files (x86)\Origin Games\<Game>\, D:\Battle.net\<Game>\).
        for (var i = 0; i < parts.Length - 2; i++)
        {
            var seg = parts[i];
            if (seg.Equals("XboxGames", StringComparison.OrdinalIgnoreCase) ||
                seg.Equals("GOG Games", StringComparison.OrdinalIgnoreCase) ||
                seg.Equals("EA Games", StringComparison.OrdinalIgnoreCase) ||
                seg.Equals("Origin Games", StringComparison.OrdinalIgnoreCase) ||
                seg.Equals("Epic Games", StringComparison.OrdinalIgnoreCase) ||
                seg.Equals("Battle.net", StringComparison.OrdinalIgnoreCase))
            {
                // Require at least <Container>\<Game>\<exe> (never inside Users\Downloads/Desktop/Temp!)
                if (parts[0].Equals("Users", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                var gameDir = parts[i + 1];
                if (!GenericExecutableSubfolders.Contains(gameDir) &&
                    !GameLibraryStagingSubdirs.Contains(gameDir) &&
                    !gameDir.StartsWith("app-", StringComparison.OrdinalIgnoreCase))
                {
                    gameRoot = $@"{drivePrefix}\{string.Join('\\', parts.Take(i + 2))}";
                }

                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns true if the path lives inside a game library container (which is often user-writable even under Program Files).
    /// </summary>
    public static bool IsGameLibraryPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var norm = NormalizePath(path);
        return norm.Contains(@"\Steam\", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains(@"\SteamLibrary\", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains(@"\Epic Games\", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains(@"\GOG Galaxy\Games\", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains(@"\GOG Games\", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains(@"\EA Games\", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains(@"\Origin Games\", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains(@"\Battle.net\", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains(@"\Ubisoft Game Launcher\games\", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains(@"\XboxGames\", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Returns true when the folder is user-writable (e.g., under \Users\, non-OS fixed drives, or game library roots)
    /// rather than an admin-only fixed OS %ProgramFiles% / %ProgramFiles(x86)% install root.
    /// Unsigned apps in user-writable folders MUST use ExactBinaryHash (SHA-256) only.
    /// </summary>
    public static bool IsUserWritableInstallFolder(string? folderPath)
    {
        if (string.IsNullOrWhiteSpace(folderPath))
        {
            return true;
        }

        var norm = NormalizePath(folderPath).TrimEnd('\\') + @"\";
        if (IsGameLibraryPath(norm))
        {
            return true;
        }

        return !ProcessPolicyEvaluator.IsFixedOsProgramFilesPath(norm);
    }

    private static readonly HashSet<string> GeneralPurposeLauncherTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        // Shells & script hosts
        "cmd", "powershell", "pwsh", "windowsterminal", "wt", "bash", "sh", "zsh", "mintty",
        "gitbash", "wsl", "wslhost", "cscript", "wscript", "mshta", "explorer", "rundll32",
        "regsvr32", "forfiles", "pcalua", "python", "python3", "pythonw", "py", "pyw",
        "node", "deno", "bun", "perl", "ruby", "java", "javaw",
        // Browsers
        "chrome", "msedge", "brave", "firefox", "opera", "operagx", "vivaldi", "arc", "zen",
        "librewolf", "waterfox", "tor", "duckduckgo", "chromium", "iexplore",
        // Archivers
        "7z", "7zfm", "7zg", "winrar", "rar", "unrar", "winzip", "winzip32", "winzip64",
        "peazip", "bandizip", "nanazip", "tar", "unzip",
        // Downloaders & torrent clients
        "curl", "wget", "aria2c", "certutil", "bitsadmin", "idman", "fdm", "jdownloader2",
        "qbittorrent", "utorrent", "bittorrent", "transmission", "deluge",
        // Package managers
        "winget", "choco", "chocolatey", "scoop", "pip", "pip3", "npm", "npx", "yarn", "pnpm",
        "cargo", "rustup", "go", "dotnet", "conda", "mamba", "uv", "gem", "composer", "nu", "vcpkg"
    };

    private static readonly HashSet<string> SharedAppDataVendorContainers = new(StringComparer.OrdinalIgnoreCase)
    {
        "Temp", "Packages", "Microsoft", "Google", "Mozilla", "Adobe", "JetBrains",
        "Programs", "Windows", "ElevatedDiagnostics", "CrashDumps", "D3DSCache",
        "ConnectedDevicesPlatform", "Comms", "PeerDistRepub", "PlaceholderTileLogoFolder",
        "Publishers", "VirtualStore", "squirreltemp"
    };

    /// <summary>
    /// Returns true if the process is a general-purpose shell, browser, archiver, downloader, or package manager.
    /// Such apps MUST NEVER receive Scoped Installer Inheritance or Temp-Staged Self-Update parent trust.
    /// </summary>
    public static bool IsGeneralPurposeLauncher(string? processName, string? executablePath = null)
    {
        var token = PolicyConfiguration.CanonicalAppToken(processName ?? string.Empty);
        if (!string.IsNullOrEmpty(token) && GeneralPurposeLauncherTokens.Contains(token))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(executablePath))
        {
            var fileName = ExtractWindowsFileName(executablePath);
            var dotIdx = fileName.LastIndexOf('.');
            var fileStem = dotIdx > 0 ? fileName[..dotIdx] : fileName;
            var fileToken = PolicyConfiguration.CanonicalAppToken(fileStem);
            if (!string.IsNullOrEmpty(fileToken) && GeneralPurposeLauncherTokens.Contains(fileToken))
            {
                return true;
            }
        }

        return false;
    }

    public static string ExtractWindowsFileName(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        var trimmed = path.Trim().TrimEnd('\\', '/');
        var lastSep = trimmed.LastIndexOfAny(['\\', '/']);
        return lastSep >= 0 ? trimmed[(lastSep + 1)..] : trimmed;
    }

    private static readonly HashSet<string> BrowserLauncherTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "brave", "firefox", "opera", "operagx", "vivaldi", "arc", "zen",
        "librewolf", "waterfox", "tor", "duckduckgo", "chromium", "iexplore"
    };

    /// <summary>
    /// Returns true if the process is a browser executable (managed or unmanaged).
    /// </summary>
    public static bool IsBrowserLauncher(string? processName, string? executablePath = null)
    {
        var token = PolicyConfiguration.CanonicalAppToken(processName ?? string.Empty);
        if (!string.IsNullOrEmpty(token) && BrowserLauncherTokens.Contains(token))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(executablePath))
        {
            var fileName = ExtractWindowsFileName(executablePath);
            var dotIdx = fileName.LastIndexOf('.');
            var fileStem = dotIdx > 0 ? fileName[..dotIdx] : fileName;
            var fileToken = PolicyConfiguration.CanonicalAppToken(fileStem);
            if (!string.IsNullOrEmpty(fileToken) && BrowserLauncherTokens.Contains(fileToken))
            {
                return true;
            }
        }

        return false;
    }

    private static readonly string[] InstallerNameIndicators =
    [
        "setup", "install", "installer", "bootstrap", "bootstrapper",
        "updater", "update", "deploy", "squirrel", "nsis", "inno", "wix", "burn"
    ];

    /// <summary>
    /// Determines whether an approved validly signed entry is a software installer eligible for
    /// live PID ScopedInstallerTracker attachment (Decision Q7).
    /// Explicitly rejects general-purpose launchers (shells, browsers, archivers, downloaders, package managers).
    /// </summary>
    public static bool IsLikelySignedInstaller(
        SignatureVerificationStatus signatureStatus,
        string? displayName,
        string? executablePath,
        string? productName = null,
        int? motwZoneId = null)
    {
        if (signatureStatus != SignatureVerificationStatus.Valid)
        {
            return false;
        }

        if (IsGeneralPurposeLauncher(displayName, executablePath))
        {
            return false;
        }

        var fileName = !string.IsNullOrWhiteSpace(executablePath)
            ? ExtractWindowsFileName(executablePath)
            : string.Empty;
        var combined = $"{fileName} {displayName} {productName}";
        if (InstallerNameIndicators.Any(ind => combined.Contains(ind, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        // Signed executables launched from Downloads/Desktop/Temp/Public or carrying MOTW outside dedicated install roots
        // frequently act as Squirrel/NSIS/single-file installers (e.g. Obsidian-1.7.7.exe, ZoomWorkplace.exe).
        if (!string.IsNullOrWhiteSpace(executablePath))
        {
            var norm = NormalizePath(executablePath);
            if ((motwZoneId >= 3 || ProcessPolicyEvaluator.IsHighRiskDropZonePath(norm)) &&
                string.IsNullOrWhiteSpace(TryGetDedicatedInstallFolderRoot(norm)))
            {
                return true;
            }
        }

        return false;
    }

    public static bool HasPathTraversalOrInvalidSegment(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return true;
        }

        var norm = NormalizePath(path);
        foreach (var ch in norm)
        {
            if (char.IsControl(ch) || ch is '*' or '?' or '"' or '<' or '>' or '|')
            {
                return true;
            }
        }

        // Disallow double backslashes after optional leading \\ UNC prefix.
        var body = norm.StartsWith(@"\\", StringComparison.Ordinal) ? norm[2..] : norm;
        if (body.Contains(@"\\", StringComparison.Ordinal))
        {
            return true;
        }

        foreach (var seg in body.Split('\\', StringSplitOptions.RemoveEmptyEntries))
        {
            if (seg == "." || seg == "..")
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Strictly validates an opt-in Developer Workspace folder path (Decision 7).
    /// Hard-rejects drive roots, %USERPROFILE%, drop zones (Downloads/Desktop/Temp/Public/OneDrive),
    /// AppData, Program Files, ProgramData, Windows (%SystemRoot%), UNC paths, and path traversal (..).
    /// </summary>
    public static bool IsSafeDeveloperWorkspacePath(string? folderPath)
    {
        if (string.IsNullOrWhiteSpace(folderPath) || HasPathTraversalOrInvalidSegment(folderPath))
        {
            return false;
        }

        var norm = NormalizePath(folderPath).TrimEnd('\\');
        if (norm.StartsWith(@"\\", StringComparison.Ordinal) ||
            norm.Length < 4 ||
            !char.IsAsciiLetter(norm[0]) ||
            norm[1] != ':' ||
            norm[2] != '\\')
        {
            return false;
        }

        if (ProcessPolicyEvaluator.IsSharedOrBroadDirectory(norm))
        {
            return false;
        }

        var rel = norm[2..];
        // Hard-reject Windows, Program Files, ProgramData, Temp, Recovery, System Volume Information, $Recycle.Bin.
        if (rel.Equals(@"\Program Files", StringComparison.OrdinalIgnoreCase) ||
            rel.StartsWith(@"\Program Files\", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Program Files (x86)", StringComparison.OrdinalIgnoreCase) ||
            rel.StartsWith(@"\Program Files (x86)\", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\ProgramData", StringComparison.OrdinalIgnoreCase) ||
            rel.StartsWith(@"\ProgramData\", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Windows", StringComparison.OrdinalIgnoreCase) ||
            rel.StartsWith(@"\Windows\", StringComparison.OrdinalIgnoreCase) ||
            rel.StartsWith(@"\$Recycle.Bin", StringComparison.OrdinalIgnoreCase) ||
            rel.StartsWith(@"\System Volume Information", StringComparison.OrdinalIgnoreCase) ||
            rel.StartsWith(@"\Recovery", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Reject anything inside AppData, Downloads, Desktop, Temp, or Users\Public.
        if (norm.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase) ||
            norm.EndsWith(@"\AppData", StringComparison.OrdinalIgnoreCase) ||
            norm.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
            norm.EndsWith(@"\Downloads", StringComparison.OrdinalIgnoreCase) ||
            norm.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase) ||
            norm.EndsWith(@"\Desktop", StringComparison.OrdinalIgnoreCase) ||
            norm.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
            norm.EndsWith(@"\Temp", StringComparison.OrdinalIgnoreCase) ||
            norm.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase) ||
            norm.EndsWith(@"\Users\Public", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Reject bare C:\Users\<user> (must be a specific subfolder like C:\Users\<user>\source\repos or C:\dev\myproject).
        if (rel.StartsWith(@"\Users\", StringComparison.OrdinalIgnoreCase))
        {
            var parts = rel[@"\Users\".Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
            {
                return false;
            }

            // Also reject bare OneDrive root or Documents root.
            if (parts.Length == 2 &&
                (parts[1].StartsWith("OneDrive", StringComparison.OrdinalIgnoreCase) ||
                 parts[1].Equals("Documents", StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Returns a signer-pinned dedicated app folder root for Safe Self-Update (Channel 2),
    /// covering %ProgramFiles%, %ProgramFiles(x86)%, %LOCALAPPDATA%\Programs, game library per-game folders,
    /// AND dedicated single-app folders under %LOCALAPPDATA%\<App>\ or %APPDATA%\<App>\ (e.g., Discord, Slack, Spotify),
    /// while strictly excluding shared/container directories.
    /// </summary>
    public static string? TryGetSelfUpdateAppFolderRoot(string? executablePath)
    {
        var dedicated = TryGetDedicatedInstallFolderRoot(executablePath);
        if (!string.IsNullOrWhiteSpace(dedicated))
        {
            return dedicated;
        }

        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return null;
        }

        var norm = NormalizePath(executablePath);
        if (norm.StartsWith(@"\\", StringComparison.Ordinal) ||
            norm.Length < 4 ||
            !char.IsAsciiLetter(norm[0]) ||
            norm[1] != ':' ||
            norm[2] != '\\')
        {
            return null;
        }

        var drivePrefix = norm[..2];
        var rel = norm[2..];
        if (!rel.StartsWith(@"\Users\", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var parts = rel[@"\Users\".Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        // Expect: <username>\AppData\(Local|Roaming)\<AppFolder>\<...>\<exe>
        if (parts.Length < 5 ||
            parts[0].Equals("Public", StringComparison.OrdinalIgnoreCase) ||
            !parts[1].Equals("AppData", StringComparison.OrdinalIgnoreCase) ||
            (!parts[2].Equals("Local", StringComparison.OrdinalIgnoreCase) &&
             !parts[2].Equals("Roaming", StringComparison.OrdinalIgnoreCase)))
        {
            return null;
        }

        var appDir = parts[3];
        if (SharedAppDataVendorContainers.Contains(appDir))
        {
            // Allow 2-segment mega-vendor subfolder inside AppData\Local\<Vendor>\<App>\ (e.g. AppData\Local\Google\Chrome)
            // ONLY if it's a MultiAppVendorFolder and not Temp/Packages/Programs.
            if (MultiAppVendorFolders.Contains(appDir) &&
                parts.Length >= 6 &&
                !GenericExecutableSubfolders.Contains(parts[4]) &&
                !parts[4].Equals("Temp", StringComparison.OrdinalIgnoreCase) &&
                !parts[4].StartsWith("app-", StringComparison.OrdinalIgnoreCase))
            {
                var twoSeg = $@"{drivePrefix}\Users\{parts[0]}\AppData\{parts[2]}\{appDir}\{parts[4]}";
                return ProcessPolicyEvaluator.IsSharedOrBroadDirectory(twoSeg) ? null : twoSeg;
            }

            return null;
        }

        var root = $@"{drivePrefix}\Users\{parts[0]}\AppData\{parts[2]}\{appDir}";
        return ProcessPolicyEvaluator.IsSharedOrBroadDirectory(root) ? null : root;
    }

    /// <summary>
    /// Strict check for Microsoft runtime redistributable installers allowed under Scoped Installer Inheritance:
    /// Visual C++ Redistributable, .NET Runtime, Edge WebView2 Runtime, and DirectX Runtime ONLY.
    /// Inspects ONLY signed PE version metadata (ProductName, FileDescription, OriginalFileName) —
    /// NEVER the mutable on-disk ProcessName (so renaming powershell.exe to vc_redist.exe can never spoof!).
    /// </summary>
    public static bool IsAllowedMicrosoftRuntimeRedist(ProcessInspectionInfo proc)
    {
        if (proc.EffectiveSignatureStatus != SignatureVerificationStatus.Valid ||
            !ProcessPolicyEvaluator.IsMicrosoftSigner(proc.AuthenticodeSigner))
        {
            return false;
        }

        var combined = $"{proc.ProductName} {proc.FileDescription} {proc.OriginalFileName}";
        if (string.IsNullOrWhiteSpace(combined))
        {
            return false;
        }

        return combined.Contains("Visual C++", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("vc_redist", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("vcredist", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains(".NET Desktop Runtime", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains(".NET Runtime", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("windowsdesktop-runtime", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("dotnet-runtime", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("Edge WebView2", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("MicrosoftEdgeWebView2", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("DirectX", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("dxsetup", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Validates an ExactBinaryHash rule value, strictly rejecting legacy binary:path: / path: / name: fallbacks.
    /// </summary>
    public static bool IsValidExactBinaryHashValue(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var t = value.Trim();
        if (t.StartsWith("binary:", StringComparison.OrdinalIgnoreCase))
        {
            t = t["binary:".Length..].Trim();
        }

        if (t.Length < 4 ||
            t.StartsWith("path:", StringComparison.OrdinalIgnoreCase) ||
            t.StartsWith("name:", StringComparison.OrdinalIgnoreCase) ||
            t.Contains(':') ||
            t.Contains('\\') ||
            t.Contains('/') ||
            t.Contains('*') ||
            t.Contains('?'))
        {
            return false;
        }

        foreach (var ch in t)
        {
            if (char.IsWhiteSpace(ch))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsSafeInstallFolderRuleValue(string? folderPath)
    {
        if (string.IsNullOrWhiteSpace(folderPath) || HasPathTraversalOrInvalidSegment(folderPath))
        {
            return false;
        }

        var norm = NormalizePath(folderPath).TrimEnd('\\');
        if (ProcessPolicyEvaluator.IsSharedOrBroadDirectory(norm))
        {
            return false;
        }

        // Verify that a synthetic executable inside this folder resolves cleanly to a dedicated install root
        // that is either equal to norm or an ancestor within the allowed dedicated base roots.
        var probeRoot = TryGetDedicatedInstallFolderRoot(norm + @"\probe.exe");
        return !string.IsNullOrEmpty(probeRoot) &&
               (norm.Equals(probeRoot, StringComparison.OrdinalIgnoreCase) ||
                norm.StartsWith(probeRoot + @"\", StringComparison.OrdinalIgnoreCase));
    }

    public static string ComputeGroupKey(ProcessInspectionInfo proc)
    {
        var pfn = TryResolvePackageFamilyName(proc.PackageFamilyName, proc.ExecutablePath);
        if (!string.IsNullOrWhiteSpace(pfn))
        {
            return $"msix:{pfn}";
        }

        var installRoot = TryGetDedicatedInstallFolderRoot(proc.ExecutablePath);
        if (!string.IsNullOrWhiteSpace(installRoot))
        {
            return $"folder:{installRoot}";
        }

        var signerCn = ExtractSignerCommonName(proc.AuthenticodeSigner);
        var productName = CollapseWhitespace(proc.ProductName);
        if (proc.EffectiveSignatureStatus == SignatureVerificationStatus.Valid &&
            !string.IsNullOrWhiteSpace(signerCn) &&
            !string.IsNullOrWhiteSpace(productName) &&
            !IsGenericProductName(productName))
        {
            return $"pubprod:{signerCn}|{productName}";
        }

        if (!string.IsNullOrWhiteSpace(proc.Sha256Hash))
        {
            return $"binary:{proc.Sha256Hash.Trim().ToLowerInvariant()}";
        }

        var canon = PolicyConfiguration.CanonicalAppToken(proc.ProcessName);
        return $"binary:name:{(string.IsNullOrEmpty(canon) ? "unknown" : canon)}";
    }

    public static string ResolveFriendlyDisplayName(ProcessInspectionInfo proc)
    {
        var pfn = TryResolvePackageFamilyName(proc.PackageFamilyName, proc.ExecutablePath);
        if (!string.IsNullOrWhiteSpace(pfn))
        {
            var idx = pfn.IndexOf('_');
            var rawPkg = idx > 0 ? pfn[..idx] : pfn;
            var dotIdx = rawPkg.LastIndexOf('.');
            if (dotIdx > 0 && dotIdx < rawPkg.Length - 1)
            {
                return rawPkg[(dotIdx + 1)..];
            }

            return rawPkg;
        }

        var product = CollapseWhitespace(proc.ProductName);
        if (!string.IsNullOrWhiteSpace(product) && !IsGenericProductName(product))
        {
            return product;
        }

        var desc = CollapseWhitespace(proc.FileDescription);
        if (!string.IsNullOrWhiteSpace(desc) && !IsGenericProductName(desc))
        {
            return desc;
        }

        var folderRoot = TryGetDedicatedInstallFolderRoot(proc.ExecutablePath);
        if (!string.IsNullOrWhiteSpace(folderRoot))
        {
            var lastSep = folderRoot.LastIndexOf('\\');
            if (lastSep >= 0 && lastSep < folderRoot.Length - 1)
            {
                return folderRoot[(lastSep + 1)..];
            }
        }

        return string.IsNullOrWhiteSpace(proc.ProcessName) ? "Unknown App" : proc.ProcessName.Trim();
    }

    public static string NormalizePath(string path)
    {
        var norm = path.Trim().Replace('/', '\\');
        if (norm.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + norm[8..];
        }

        if (norm.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return norm[4..];
        }

        return norm;
    }

    /// <summary>
    /// Converts a rooted Windows drive path (C:\...) or UNC path (\\server\share\...) into its
    /// Win32 extended-length form (\\?\C:\... or \\?\UNC\server\share\...) when its length meets
    /// <paramref name="minLength"/>. Never double-prefixes \\?\ or \\.\ paths and never corrupts
    /// UNC paths into \\?\\\server\share\... or relative paths into \\?\relative.
    /// </summary>
    public static string ToExtendedLengthIoPath(string path, int minLength = 255)
    {
        if (string.IsNullOrEmpty(path))
        {
            return path;
        }

        if (path.StartsWith(@"\\?\", StringComparison.Ordinal) ||
            path.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return path;
        }

        if (path.Length < minLength)
        {
            return path;
        }

        var normalized = path.Replace('/', '\\');
        if (normalized.StartsWith(@"\\?\", StringComparison.Ordinal) ||
            normalized.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return normalized;
        }

        if (normalized.StartsWith(@"\\", StringComparison.Ordinal) && normalized.Length > 2)
        {
            return @"\\?\UNC\" + normalized[2..];
        }

        if (normalized.Length >= 3 &&
            char.IsAsciiLetter(normalized[0]) &&
            normalized[1] == ':' &&
            normalized[2] == '\\')
        {
            return @"\\?\" + normalized;
        }

        return path;
    }

    private static string? CollapseWhitespace(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        return string.Join(' ', value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
    }
}

public enum MsixBlockMapVerificationOutcome
{
    Valid = 0,
    FileMissingFromBlockMap = 1,
    Tampered = 2,
    IoError = 3
}

/// <summary>
/// Cross-platform cryptographic parser for MSIX AppxSignature.p7x signed SpcIndirectDataContent (APPX/AXBM)
/// and AppxBlockMap.xml 64 KB block verification supporting SHA-256, SHA-384, and SHA-512.
/// </summary>
public static class MsixSignatureContentInspector
{
    private const string SignedDataOid = "1.2.840.113549.1.7.2";
    private const string SpcIndirectDataOid = "1.3.6.1.4.1.311.2.1.4";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";
    private const string Sha512Oid = "2.16.840.1.101.3.4.2.3";

    public const int AppxBlockSizeBytes = 65_536;
    public const long MaxVerifiableMsixExeBytes = 512L * 1024 * 1024;

    private static readonly byte[] PkcxMagic = [(byte)'P', (byte)'K', (byte)'C', (byte)'X'];
    private static readonly byte[] Pk7xMagic = [(byte)'P', (byte)'K', (byte)'7', (byte)'X'];
    private static readonly byte[] AppxMagic = [(byte)'A', (byte)'P', (byte)'P', (byte)'X'];
    private static readonly byte[] AxbmTag = [(byte)'A', (byte)'X', (byte)'B', (byte)'M'];

    /// <summary>
    /// Strictly parses a WinVerifyTrust-validated AppxSignature.p7x (PK7X/PKCX + BER/DER PKCS#7 SignedData)
    /// and extracts the cryptographically signed AXBM (AppxBlockMap.xml) digest and its HashAlgorithmName
    /// directly from SpcIndirectDataContent.messageDigest.
    /// </summary>
    public static bool TryExtractSignedBlockMapDigest(
        ReadOnlyMemory<byte> p7xBytes,
        out byte[] expectedBlockMapDigest,
        out HashAlgorithmName hashAlgorithm)
    {
        expectedBlockMapDigest = [];
        hashAlgorithm = HashAlgorithmName.SHA256;

        var span = p7xBytes.Span;
        if (span.Length <= 64 ||
            (!span[..4].SequenceEqual(Pk7xMagic) && !span[..4].SequenceEqual(PkcxMagic)))
        {
            return false;
        }

        try
        {
            var reader = new AsnReader(p7xBytes[4..], AsnEncodingRules.BER);
            var contentInfo = reader.ReadSequence();
            var contentType = contentInfo.ReadObjectIdentifier();
            if (!string.Equals(contentType, SignedDataOid, StringComparison.Ordinal))
            {
                return false;
            }

            var signedDataExplicit = contentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
            var signedData = signedDataExplicit.ReadSequence();
            _ = signedData.ReadInteger(); // version
            _ = signedData.ReadSetOf();   // digestAlgorithms

            var encapContentInfo = signedData.ReadSequence();
            var eContentType = encapContentInfo.ReadObjectIdentifier();
            if (!string.Equals(eContentType, SpcIndirectDataOid, StringComparison.Ordinal))
            {
                return false;
            }

            if (!encapContentInfo.HasData)
            {
                return false;
            }

            var eContentExplicit = encapContentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
            AsnReader spcIndirect;
            var nextTag = eContentExplicit.PeekTag();
            if (nextTag.TagClass == TagClass.Universal && nextTag.TagValue == (int)UniversalTagNumber.OctetString)
            {
                var wrappedBytes = eContentExplicit.ReadOctetString();
                var innerReader = new AsnReader(wrappedBytes, AsnEncodingRules.BER);
                spcIndirect = innerReader.ReadSequence();
            }
            else
            {
                spcIndirect = eContentExplicit.ReadSequence();
            }

            _ = spcIndirect.ReadSequence(); // SpcAttributeTypeAndOptionalValue (data)
            var digestInfo = spcIndirect.ReadSequence();
            var digestAlgSeq = digestInfo.ReadSequence();
            var digestAlgOid = digestAlgSeq.ReadObjectIdentifier();
            var digestBytes = digestInfo.ReadOctetString();

            int expectedHashLen;
            switch (digestAlgOid)
            {
                case Sha256Oid:
                    hashAlgorithm = HashAlgorithmName.SHA256;
                    expectedHashLen = 32;
                    break;
                case Sha384Oid:
                    hashAlgorithm = HashAlgorithmName.SHA384;
                    expectedHashLen = 48;
                    break;
                case Sha512Oid:
                    hashAlgorithm = HashAlgorithmName.SHA512;
                    expectedHashLen = 64;
                    break;
                default:
                    return false;
            }

            if (digestBytes.Length < 4 + 4 + expectedHashLen ||
                !digestBytes.AsSpan(0, 4).SequenceEqual(AppxMagic))
            {
                return false;
            }

            var entryLen = 4 + expectedHashLen;
            if ((digestBytes.Length - 4) % entryLen != 0)
            {
                return false;
            }

            for (var offset = 4; offset + entryLen <= digestBytes.Length; offset += entryLen)
            {
                if (digestBytes.AsSpan(offset, 4).SequenceEqual(AxbmTag))
                {
                    expectedBlockMapDigest = digestBytes.AsSpan(offset + 4, expectedHashLen).ToArray();
                    return true;
                }
            }

            return false;
        }
        catch (AsnContentException)
        {
            return false;
        }
        catch (Exception)
        {
            return false;
        }
    }

    public static byte[] ComputeHash(ReadOnlySpan<byte> data, HashAlgorithmName algorithm)
    {
        if (algorithm == HashAlgorithmName.SHA256) return SHA256.HashData(data);
        if (algorithm == HashAlgorithmName.SHA384) return SHA384.HashData(data);
        if (algorithm == HashAlgorithmName.SHA512) return SHA512.HashData(data);
        throw new NotSupportedException($"Unsupported MSIX hash algorithm: {algorithm}");
    }

    public static bool TryResolveBlockMapHashAlgorithm(string? hashMethodUri, out HashAlgorithmName algorithm)
    {
        var uri = hashMethodUri?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(uri) ||
            uri.Equals("http://www.w3.org/2001/04/xmlenc#sha256", StringComparison.OrdinalIgnoreCase))
        {
            algorithm = HashAlgorithmName.SHA256;
            return true;
        }

        if (uri.Equals("http://www.w3.org/2001/04/xmldsig-more#sha384", StringComparison.OrdinalIgnoreCase))
        {
            algorithm = HashAlgorithmName.SHA384;
            return true;
        }

        if (uri.Equals("http://www.w3.org/2001/04/xmlenc#sha512", StringComparison.OrdinalIgnoreCase))
        {
            algorithm = HashAlgorithmName.SHA512;
            return true;
        }

        algorithm = default;
        return false;
    }

    public static (MsixBlockMapVerificationOutcome Outcome, string Detail) VerifyExecutableAgainstBlockMap(
        ReadOnlyMemory<byte> p7xBytes,
        ReadOnlyMemory<byte> blockMapBytes,
        string relativeExePath,
        Stream executableStream)
    {
        if (!TryExtractSignedBlockMapDigest(p7xBytes, out var expectedBlockMapDigest, out var p7xHashAlg))
        {
            return (MsixBlockMapVerificationOutcome.Tampered, "MSIX Signed AXBM Digest Missing or Malformed");
        }

        var actualBlockMapDigest = ComputeHash(blockMapBytes.Span, p7xHashAlg);
        if (!CryptographicOperations.FixedTimeEquals(actualBlockMapDigest, expectedBlockMapDigest))
        {
            return (MsixBlockMapVerificationOutcome.Tampered, "MSIX AppxBlockMap Hash Mismatch");
        }

        XDocument doc;
        try
        {
            using var ms = new MemoryStream(blockMapBytes.ToArray(), writable: false);
            doc = XDocument.Load(ms);
        }
        catch
        {
            return (MsixBlockMapVerificationOutcome.Tampered, "MSIX BlockMap Parse Error");
        }

        var hashMethodAttr = doc.Root?.Attribute("HashMethod")?.Value;
        if (!TryResolveBlockMapHashAlgorithm(hashMethodAttr, out var blockHashAlg))
        {
            return (MsixBlockMapVerificationOutcome.Tampered, "MSIX Unsupported BlockMap HashMethod");
        }

        XNamespace bmNs = "http://schemas.microsoft.com/appx/2010/blockmap";
        var normalizedRel = relativeExePath.Replace('/', '\\');
        var fileElement = doc.Root?
            .Elements(bmNs + "File")
            .FirstOrDefault(e => string.Equals(
                (e.Attribute("Name")?.Value ?? string.Empty).Replace('/', '\\'),
                normalizedRel,
                StringComparison.OrdinalIgnoreCase));

        if (fileElement is null)
        {
            return (MsixBlockMapVerificationOutcome.FileMissingFromBlockMap, "MSIX File Missing From BlockMap");
        }

        var expectedSizeAttr = fileElement.Attribute("Size")?.Value;
        if (!long.TryParse(expectedSizeAttr, out var expectedSize) || expectedSize < 0 || expectedSize > MaxVerifiableMsixExeBytes)
        {
            return (MsixBlockMapVerificationOutcome.Tampered, "MSIX Invalid BlockMap Size");
        }

        var expectedBlockHashes = fileElement
            .Elements(bmNs + "Block")
            .Select(b => b.Attribute("Hash")?.Value)
            .ToList();

        if (executableStream.Length != expectedSize)
        {
            return (MsixBlockMapVerificationOutcome.Tampered, "MSIX Executable Size Mismatch");
        }

        var expectedBlockCount = expectedSize == 0 ? 0 : (int)((expectedSize + AppxBlockSizeBytes - 1) / AppxBlockSizeBytes);
        if (expectedBlockHashes.Count != expectedBlockCount)
        {
            return (MsixBlockMapVerificationOutcome.Tampered, "MSIX Block Count Mismatch");
        }

        var buffer = new byte[AppxBlockSizeBytes];
        for (var i = 0; i < expectedBlockHashes.Count; i++)
        {
            var expectedHashB64 = expectedBlockHashes[i];
            if (string.IsNullOrWhiteSpace(expectedHashB64))
            {
                return (MsixBlockMapVerificationOutcome.Tampered, "MSIX Empty Block Hash");
            }

            byte[] expectedHashBytes;
            try
            {
                expectedHashBytes = Convert.FromBase64String(expectedHashB64.Trim());
            }
            catch
            {
                return (MsixBlockMapVerificationOutcome.Tampered, "MSIX Malformed Block Hash");
            }

            var toRead = (int)Math.Min(AppxBlockSizeBytes, expectedSize - ((long)i * AppxBlockSizeBytes));
            var totalRead = 0;
            while (totalRead < toRead)
            {
                var n = executableStream.Read(buffer, totalRead, toRead - totalRead);
                if (n <= 0)
                {
                    break;
                }

                totalRead += n;
            }

            if (totalRead != toRead)
            {
                return (MsixBlockMapVerificationOutcome.IoError, "MSIX Short Read");
            }

            var actualBlockHash = ComputeHash(buffer.AsSpan(0, totalRead), blockHashAlg);
            if (!CryptographicOperations.FixedTimeEquals(actualBlockHash, expectedHashBytes))
            {
                return (MsixBlockMapVerificationOutcome.Tampered, "MSIX Executable Block Hash Tampered");
            }
        }

        return (MsixBlockMapVerificationOutcome.Valid, "MSIX AppxSignature.p7x");
    }
}
