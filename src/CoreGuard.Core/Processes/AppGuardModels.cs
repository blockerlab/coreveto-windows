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
    Remote = 4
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
    Tier3ExplicitAlwaysBlocked = 30,
    Tier3ExplicitMixedService = 31,
    Tier3ExplicitFocusOrSchedule = 32,
    Tier3ExplicitCategoryPack = 33,
    Tier3ExplicitUnmanagedBrowser = 34,
    Tier3ExplicitDisallowedManagedBrowser = 35,
    Tier4TamperedSignature = 40,
    Tier5UnifiedTrustAllowlist = 50,
    Tier6HeuristicBrowser = 60,
    Tier6EmbeddedWebView = 61,
    Tier6UnsignedInScope = 62,
    Tier6NewAppQuarantine = 63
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
               string.Equals(ShadowedByExplicitRuleWarning, other.ShadowedByExplicitRuleWarning, StringComparison.Ordinal);
    }

    public override int GetHashCode() => HashCode.Combine(
        StringComparer.OrdinalIgnoreCase.GetHashCode(GroupKey),
        MatchedRule,
        WasDryRunAudit,
        HitCount,
        ReadyToAllowAtUtc);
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
        "Dell", "HP", "Lenovo", "ASUS", "Realtek", "Logitech", "Razer", "Corsair"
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

    public static bool IsSafeInstallFolderRuleValue(string? folderPath)
    {
        if (string.IsNullOrWhiteSpace(folderPath))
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

        if (!string.IsNullOrWhiteSpace(proc.ExecutablePath))
        {
            return $"binary:path:{NormalizePath(proc.ExecutablePath).ToLowerInvariant()}";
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
