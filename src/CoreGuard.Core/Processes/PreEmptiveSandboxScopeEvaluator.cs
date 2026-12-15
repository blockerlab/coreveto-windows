using CoreGuard.Core.Models;

namespace CoreGuard.Core.Processes;

/// <summary>
/// NTFS USN_REASON bit flags shared between cross-platform scoping logic and Windows USN journal watchers.
/// </summary>
public static class UsnReasonFlags
{
    public const uint DataOverwrite = 0x00000001;
    public const uint DataExtend = 0x00000002;
    public const uint DataTruncation = 0x00000004;
    public const uint NamedDataOverwrite = 0x00000010;
    public const uint NamedDataExtend = 0x00000020;
    public const uint NamedDataTruncation = 0x00000040;
    public const uint FileCreate = 0x00000100;
    public const uint FileDelete = 0x00000200;
    public const uint RenameOldName = 0x00001000;
    public const uint RenameNewName = 0x00002000;
    public const uint HardLinkChange = 0x00010000;
    public const uint StreamChange = 0x00200000;
    public const uint Close = 0x80000000;

    /// <summary>
    /// Strictly in-place overwrite/truncation flags — NEVER includes plain <see cref="DataExtend"/>.
    /// </summary>
    public const uint StrictOverwriteMask = DataOverwrite | DataTruncation;

    /// <summary>
    /// Data-modification or file-replacement flags relevant when modifying/replacing an existing known
    /// pre-baseline or previously tracked/approved executable.
    /// </summary>
    public const uint KnownExecutableModifyMask =
        DataOverwrite | DataTruncation | DataExtend | FileCreate | RenameNewName;
}

/// <summary>
/// Identifies which of the 4 scoped Decision Q3 triggers qualified a file for pre-emptive Sublayer-2 sandboxing.
/// </summary>
public enum PreEmptiveSandboxTrigger
{
    None = 0,
    MarkOfTheWeb = 1,
    HighRiskDropZone = 2,
    Hardlinked = 3,
    KnownExecutableOverwrite = 4
}

/// <summary>
/// GC action to apply to a tracked NTFS FileId when a USN_REASON_CLOSE record arrives.
/// </summary>
public enum TrackedFileIdUsnAction
{
    None = 0,
    PruneMissingPaths = 1,
    ReleaseAllPaths = 2
}

/// <summary>
/// Pure deterministic scoping gate for Decision Q3's Pre-Emptive NTFS USN Sandbox Watcher.
/// Strictly restricts pre-emptive WFP Sublayer-2 filter installation to:
/// (a) MOTW-tainted executables (ZoneId &gt;= 3),
/// (b) executables with any link in a High-Risk Drop Zone,
/// (c) hardlinked executables (USN_REASON_HARD_LINK_CHANGE or NumberOfLinks &gt; 1), OR
/// (d) overwrites/replacements of existing known pre-baseline or previously tracked/approved executables.
/// Plain new-file creation (USN_REASON_FILE_CREATE | USN_REASON_DATA_EXTEND) in arbitrary non-drop-zone
/// folders is intentionally excluded so compilers, installers, and game updates cannot churn the 512 LRU cap.
/// </summary>
public static class PreEmptiveSandboxScopeEvaluator
{
    public static PreEmptiveSandboxTrigger EvaluateTrigger(
        uint usnReason,
        int? motwZoneId,
        IReadOnlyList<string> candidateLinks,
        bool hasMultipleHardlinks,
        bool isKnownPreBaselineOrTrackedExecutable,
        bool isUsnTrackerInitialized)
    {
        if (motwZoneId >= 3)
        {
            return PreEmptiveSandboxTrigger.MarkOfTheWeb;
        }

        if (candidateLinks.Any(ProcessPolicyEvaluator.IsHighRiskDropZonePath))
        {
            return PreEmptiveSandboxTrigger.HighRiskDropZone;
        }

        if ((usnReason & UsnReasonFlags.HardLinkChange) != 0 || hasMultipleHardlinks)
        {
            return PreEmptiveSandboxTrigger.Hardlinked;
        }

        if (isKnownPreBaselineOrTrackedExecutable &&
            (usnReason & UsnReasonFlags.KnownExecutableModifyMask) != 0)
        {
            return PreEmptiveSandboxTrigger.KnownExecutableOverwrite;
        }

        // Before the MFT pre-baseline index finishes initial warmup, still catch strictly in-place
        // overwrites/truncations of existing files (never plain new-file creation / DATA_EXTEND alone).
        if (!isUsnTrackerInitialized &&
            (usnReason & UsnReasonFlags.StrictOverwriteMask) != 0 &&
            (usnReason & UsnReasonFlags.FileCreate) == 0)
        {
            return PreEmptiveSandboxTrigger.KnownExecutableOverwrite;
        }

        return PreEmptiveSandboxTrigger.None;
    }

    /// <summary>
    /// Returns true when a tracked FileId's USN record indicates a rename or hardlink unlink/change
    /// (without full MFT deletion) where stale Sublayer-2 path aliases should be pruned if missing on disk.
    /// Live Win11 ARM64 USN verification confirmed that unlinking one hardlink of a multi-link file emits
    /// USN_REASON_HARD_LINK_CHANGE | USN_REASON_CLOSE (not FILE_DELETE) and ReturnOnlyOnClose emits RENAME_NEW_NAME | CLOSE.
    /// </summary>
    public static bool ShouldPruneTrackedFileIdOnUsnReason(uint usnReason)
    {
        return (usnReason & UsnReasonFlags.FileDelete) == 0 &&
               (usnReason & (UsnReasonFlags.RenameOldName | UsnReasonFlags.RenameNewName | UsnReasonFlags.HardLinkChange)) != 0;
    }

    /// <summary>
    /// Classifies the GC action for an already-tracked NTFS FileId on a USN_REASON_CLOSE record
    /// regardless of its final filename (so a tracked .exe renamed to .bak and deleted in the same handle,
    /// emitting RENAME_NEW_NAME | FILE_DELETE | CLOSE with non-.exe filename, still releases all filters O(1)).
    /// </summary>
    public static TrackedFileIdUsnAction ClassifyTrackedFileIdUsnAction(uint usnReason)
    {
        if ((usnReason & UsnReasonFlags.FileDelete) != 0)
        {
            return TrackedFileIdUsnAction.ReleaseAllPaths;
        }

        if (ShouldPruneTrackedFileIdOnUsnReason(usnReason))
        {
            return TrackedFileIdUsnAction.PruneMissingPaths;
        }

        return TrackedFileIdUsnAction.None;
    }

    /// <summary>
    /// Selects eligible non-system, non-CoreGuard .exe link paths from a resolved path and optional enumerated
    /// NTFS hardlink aliases. Handles hardlinks where OpenFileById/GetFinalPathNameByHandleW returned a non-.exe
    /// alias (e.g., payload.bin hardlinked to evil.exe) or a System32 alias so external .exe aliases cannot bypass pre-emption.
    /// </summary>
    public static List<string> SelectCandidateExeLinks(
        string resolvedCanonicalPath,
        IReadOnlyList<string>? enumeratedHardlinks,
        Func<string, bool> isOwnInstallDirectory)
    {
        if (enumeratedHardlinks is { Count: > 0 })
        {
            var eligible = enumeratedHardlinks
                .Select(AppGroupKeyBuilder.NormalizePath)
                .Where(l => !string.IsNullOrWhiteSpace(l) &&
                            l.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                            !ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(l) &&
                            !isOwnInstallDirectory(l))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (eligible.Count > 0)
            {
                return eligible;
            }
        }

        var norm = AppGroupKeyBuilder.NormalizePath(resolvedCanonicalPath);
        if (string.IsNullOrWhiteSpace(norm) ||
            !norm.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(norm) ||
            isOwnInstallDirectory(norm))
        {
            return [];
        }

        return [norm];
    }

    public static bool IsPathMatchedByTrackedAppRules(string? canonicalPath, PolicyConfiguration config)
    {
        if (string.IsNullOrWhiteSpace(canonicalPath))
        {
            return false;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(canonicalPath);
        var pfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(null, norm);

        foreach (var rule in config.AppBlocker.AppTrustRules)
        {
            if (rule.Scope == AppTrustScope.InstallFolder && !string.IsNullOrWhiteSpace(rule.Value))
            {
                var folderPrefix = AppGroupKeyBuilder.NormalizePath(rule.Value).TrimEnd('\\') + @"\";
                if (norm.StartsWith(folderPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            else if (rule.Scope == AppTrustScope.MsixPackage &&
                     !string.IsNullOrWhiteSpace(pfn) &&
                     string.Equals(pfn, rule.Value.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        foreach (var entry in config.AppBlocker.BlockedAndQuarantinedApps)
        {
            if (!string.IsNullOrWhiteSpace(entry.SampleExecutablePath) &&
                string.Equals(AppGroupKeyBuilder.NormalizePath(entry.SampleExecutablePath), norm, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (entry.HelperExecutablePaths.Any(h =>
                    !string.IsNullOrWhiteSpace(h) &&
                    string.Equals(AppGroupKeyBuilder.NormalizePath(h), norm, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Determines whether an unlaunched pre-emptive Sublayer-2 entry qualifies for post-USN-init pre-baseline GC.
    /// Treats missing Mark-of-the-Web (null ZoneId) as clean (!(motwZoneId >= 3)) — never using lifted `ZoneId &lt; 3`,
    /// which evaluates to false for null in C#.
    /// </summary>
    public static bool ShouldReleaseOnPostUsnBaselineGc(
        bool isPreEmptive,
        bool hasRuntimeMeta,
        int? motwZoneId,
        bool hasMultipleHardlinks,
        bool isPreBaselineVerified) =>
        isPreEmptive &&
        !hasRuntimeMeta &&
        !(motwZoneId >= 3) &&
        !hasMultipleHardlinks &&
        isPreBaselineVerified;

    /// <summary>
    /// Determines whether a Windows process queried via GetProcessTimes is STILL ALIVE and matches
    /// <paramref name="expectedCreateTimeTicks"/>. Rejects terminated zombie processes whose EPROCESS
    /// remains open in PspCidTable due to lingering parent/debugger handles (exitTimeTicks &gt; 0).
    /// </summary>
    public static bool IsLiveProcessMatchingCreateTime(
        long createTimeTicks,
        long exitTimeTicks,
        long expectedCreateTimeTicks) =>
        createTimeTicks > 0 &&
        exitTimeTicks == 0 &&
        expectedCreateTimeTicks > 0 &&
        createTimeTicks == expectedCreateTimeTicks;

    public const uint SecurityMandatoryMediumRid = 0x00002000;

    /// <summary>
    /// Treats any Windows Mandatory Integrity Level strictly above Medium (0x2000) — including
    /// MediumPlus / UIAccess (0x2100, which can send synthetic input to High-IL elevated windows),
    /// High (0x3000), System (0x4000), and Protected (0x5000) — as elevated (disqualified from Offline Sandbox).
    /// </summary>
    public static bool IsIntegrityLevelElevated(uint integrityRid) =>
        integrityRid > SecurityMandatoryMediumRid;
}

public enum SandboxFilterResyncAction
{
    KeepAndPruneExtras = 0,
    RebindToEngineFilters = 1,
    RebuildCleanFilters = 2
}

public sealed record SandboxFilterResyncPlan(
    SandboxFilterResyncAction Action,
    IReadOnlyList<ulong> FilterIdsToBind,
    IReadOnlyList<ulong> FilterIdsToDelete);

/// <summary>
/// Pure deterministic reconciliation planner for live WFP Sublayer-2 filter IDs across BFE restarts
/// (where BFE reloads persisted filters with brand-new runtime LUIDs) and startup GC hydration.
/// </summary>
public static class SandboxFilterResyncPlanner
{
    public const int ExpectedFiltersPerApp = 4;

    public static SandboxFilterResyncPlan PlanForLiveEntry(
        IReadOnlyList<ulong> trackedFilterIds,
        IReadOnlyList<ulong> liveEngineFilterIds)
    {
        var liveUnique = liveEngineFilterIds
            .Where(id => id != 0)
            .Distinct()
            .ToList();

        var trackedUnique = trackedFilterIds
            .Where(id => id != 0)
            .Distinct()
            .ToList();

        var liveSet = new HashSet<ulong>(liveUnique);
        var trackedSet = new HashSet<ulong>(trackedUnique);

        // Case 1: All 4 tracked runtime IDs are still active in BFE (no BFE restart for this entry) ->
        // keep them and prune only duplicate extras.
        if (trackedUnique.Count == ExpectedFiltersPerApp && trackedUnique.All(liveSet.Contains))
        {
            var extras = liveUnique.Where(id => !trackedSet.Contains(id)).ToList();
            return new SandboxFilterResyncPlan(
                SandboxFilterResyncAction.KeepAndPruneExtras,
                trackedUnique,
                extras);
        }

        // Case 2: BFE restarted and reloaded the 4 persisted filters under brand-new runtime LUIDs
        // (zero overlap with pre-restart tracked IDs) -> rebind cleanly without deleting active blocks!
        var hasAnyOverlap = trackedUnique.Any(liveSet.Contains);
        if (!hasAnyOverlap && liveUnique.Count == ExpectedFiltersPerApp)
        {
            return new SandboxFilterResyncPlan(
                SandboxFilterResyncAction.RebindToEngineFilters,
                liveUnique,
                []);
        }

        // Case 3: Missing, partial (<4), or duplicated (>4) filter set with stale tracked IDs ->
        // delete any partial remnants and rebuild 4 clean filters.
        return new SandboxFilterResyncPlan(
            SandboxFilterResyncAction.RebuildCleanFilters,
            [],
            liveUnique);
    }
}

/// <summary>
/// Deterministic Inbox item lookup prioritizing exact GroupKey, then exact DisplayName/Path,
/// before falling back to substring matching (preventing toast "[Keep Offline]" collisions like "Setup" vs "Zoom Setup").
/// </summary>
public static class InboxAppLookup
{
    public static T? FindBestMatch<T>(
        IReadOnlyList<T> items,
        Func<T, string> getGroupKey,
        Func<T, string> getDisplayName,
        Func<T, string> getSamplePath,
        Func<T, bool> isOfflineSandboxed,
        string? groupKey,
        string? target,
        bool preferOfflineSandboxed = false) where T : class
    {
        if (items.Count == 0)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(groupKey))
        {
            var key = groupKey.Trim();
            foreach (var item in items)
            {
                if (string.Equals(getGroupKey(item), key, StringComparison.OrdinalIgnoreCase))
                {
                    return item;
                }
            }
        }

        if (string.IsNullOrWhiteSpace(target))
        {
            return null;
        }

        var trimmed = target.Trim();
        if (preferOfflineSandboxed)
        {
            var offlineMatch = FindByTargetCore(items, getGroupKey, getDisplayName, getSamplePath, isOfflineSandboxed, trimmed, requireOffline: true);
            if (offlineMatch is not null)
            {
                return offlineMatch;
            }
        }

        return FindByTargetCore(items, getGroupKey, getDisplayName, getSamplePath, isOfflineSandboxed, trimmed, requireOffline: false);
    }

    private static T? FindByTargetCore<T>(
        IReadOnlyList<T> items,
        Func<T, string> getGroupKey,
        Func<T, string> getDisplayName,
        Func<T, string> getSamplePath,
        Func<T, bool> isOfflineSandboxed,
        string target,
        bool requireOffline) where T : class
    {
        // Priority 1: exact GroupKey or exact DisplayName or exact SampleExecutablePath.
        foreach (var item in items)
        {
            if (requireOffline && !isOfflineSandboxed(item)) continue;
            if (string.Equals(getGroupKey(item), target, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(getDisplayName(item), target, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(getSamplePath(item), target, StringComparison.OrdinalIgnoreCase))
            {
                return item;
            }
        }

        // Priority 2: substring fallback (legacy events without GroupKey).
        foreach (var item in items)
        {
            if (requireOffline && !isOfflineSandboxed(item)) continue;
            if (getDisplayName(item).Contains(target, StringComparison.OrdinalIgnoreCase) ||
                getSamplePath(item).Contains(target, StringComparison.OrdinalIgnoreCase) ||
                getGroupKey(item).Contains(target, StringComparison.OrdinalIgnoreCase))
            {
                return item;
            }
        }

        return null;
    }
}
