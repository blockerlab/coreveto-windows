using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Service.Processes;
using CoreGuard.Service.Security;
using Microsoft.Extensions.Logging;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;

namespace CoreGuard.Service.Network;

public sealed record SandboxedAppRuntimeMeta(
    string GroupKey,
    string DisplayName,
    string ExecutablePath,
    string? SignerCn,
    string? ProductName,
    string? PackageFamilyName,
    SignatureVerificationStatus SignatureStatus,
    int? MotwZoneId,
    string? MotwHostUrl,
    string? Sha256Hash,
    int? LiveProcessId,
    long LiveCreateTimeTicks,
    string? ParentAppGroupKey,
    string? ParentDisplayName,
    bool CanTrustInstallFolder,
    string? InstallFolderRoot,
    bool RequiresMegaPublisherWarning,
    string? ShadowedByExplicitRuleWarning);

public sealed record SandboxNetworkDropEvent(
    string CanonicalPath,
    ulong FilterId,
    IPAddress? RemoteAddress,
    ushort RemotePort,
    byte IpProtocol,
    DateTimeOffset TimestampUtc);

/// <summary>
/// Manages CoreGuard's dedicated WFP Sublayer-2 (weight 0xFFFE) Signed-Only Offline Sandbox (Decisions Q3, Q4, Q7):
/// - Permits Loopback ONLY (127.0.0.0/8, ::1/128, ::ffff:127.0.0.0/104) at weight 15; blocks Internet + RFC1918 LAN + link-local/ULA.
/// - Commits 4 per-app ALE_APP_ID block filters (CONNECT V4/V6 + RECV_ACCEPT V4/V6) atomically before process resume (and on pre-emptive USN file-close),
///   triggering kernel ALE reauthorization on any active flows.
/// - Enforces a strict 512-app LRU cap + USN DELETE GC + startup persistent-filter GC.
/// - Subscribes to real-time WFP CLASSIFY_DROP net events (FwpmNetEventSubscribe4 / fallback Subscribe1) keyed O(1) by FilterId
///   so blocked connection attempts surface immediately in Inbox + Toast with LocalDnsServer hostname enrichment.
/// - Deletes the 4 WFP filters synchronously on live "Allow Internet Access" so live Retry succeeds immediately.
/// </summary>
public sealed class WfpOfflineSandboxManager : IDisposable
{
    internal static readonly Guid SandboxProviderKey = new("D0E70B15-6124-7F98-CE55-4C71BF3DA044");
    internal static readonly Guid SandboxSubLayerKey = new("C9D6FA04-5013-6E87-BD44-3B60AE2C9F33");

    public const int MaxSandboxedApps = 512;

    private readonly AuthenticodeVerifier authenticodeVerifier;
    private readonly ProcessOriginInspector originInspector;
    private readonly ILogger<WfpOfflineSandboxManager> logger;
    private readonly Guid _providerKey;
    private readonly Guid _subLayerKey;
    private readonly int _maxSandboxedApps;

    public WfpOfflineSandboxManager(
        AuthenticodeVerifier authenticodeVerifier,
        ProcessOriginInspector originInspector,
        ILogger<WfpOfflineSandboxManager> logger)
        : this(authenticodeVerifier, originInspector, logger, SandboxProviderKey, SandboxSubLayerKey, MaxSandboxedApps)
    {
    }

    internal WfpOfflineSandboxManager(
        AuthenticodeVerifier authenticodeVerifier,
        ProcessOriginInspector originInspector,
        ILogger<WfpOfflineSandboxManager> logger,
        Guid providerKey,
        Guid subLayerKey,
        int maxSandboxedApps = MaxSandboxedApps)
    {
        this.authenticodeVerifier = authenticodeVerifier;
        this.originInspector = originInspector;
        this.logger = logger;
        _providerKey = providerKey;
        _subLayerKey = subLayerKey;
        _maxSandboxedApps = Math.Max(1, maxSandboxedApps);
    }

    private const string FilterDescriptionPrefix = "CoreGuardSandbox|";
    private const uint ErrorSuccess = 0;
    private const uint ErrorInvalidParameter = 0x00000057;
    private const uint FwpEFilterNotFound = 0x80320003;
    private const uint FwpEProviderNotFound = 0x80320005;
    private const uint FwpESubLayerNotFound = 0x80320007;
    private const uint FwpEAlreadyExists = 0x80320009;
    private const uint FwpEInvalidNetMask = 0x80320023;
    private const uint FwpEInvalidParameter = 0x80320035;
    private const uint RpcCAuthnWinnt = 10;
    private const uint FwpmProviderFlagPersistent = 0x00000001;
    private const uint FwpmSubLayerFlagPersistent = 0x00000001;
    private const byte WeightLoopbackPermit = 15;
    private const byte WeightAppSandboxBlock = 10;

    private static readonly TimeSpan DismissMuteWindow = TimeSpan.FromMinutes(30);

    private sealed record OfflineDismissMute(int? LiveProcessId, DateTimeOffset ExpiresUtc);

    private sealed class SandboxedAppEntry
    {
        public required string CanonicalPath { get; init; }
        public required ulong[] FilterIds { get; set; }
        public uint? VolumeSerial { get; set; }
        public ulong? FileId { get; set; }
        public long LastTouchedTickMs { get; set; }
        public bool IsPreEmptive { get; set; }
        public SandboxedAppRuntimeMeta? RuntimeMeta { get; set; }
        public ConcurrentDictionary<int, long> LivePids { get; } = new();
    }

    private readonly object _gate = new();
    private readonly ConcurrentDictionary<string, SandboxedAppEntry> _entriesByPath = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<ulong, string> _pathByFilterId = new();
    private readonly ConcurrentDictionary<string, OfflineDismissMute> _dismissMuteByGroupKey = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<(uint VolumeSerial, ulong FileId), HashSet<string>> _pathsByFileId = new();
    private readonly Channel<SandboxNetworkDropEvent> _dropChannel = Channel.CreateBounded<SandboxNetworkDropEvent>(
        new BoundedChannelOptions(256)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.DropOldest
        });

    private FWPM_ENGINE_HANDLE _netEventEngineHandle;
    private HANDLE _netEventSubscriptionHandle;
    private FWPM_NET_EVENT_CALLBACK4? _pinnedCallback4;
    private FWPM_NET_EVENT_CALLBACK1? _pinnedCallback1;
    private volatile bool _netEventMonitorActive;
    private volatile bool _startupGcDone;
    private volatile bool _postUsnInitGcDone;
    private volatile bool _subLayerEnsured;
    private string? _lastTrustRulesSignature;
    private bool _disposed;

    public ChannelReader<SandboxNetworkDropEvent> NetworkDropEvents => _dropChannel.Reader;
    public bool IsNetEventMonitorActive => _netEventMonitorActive;
    public int SandboxedAppCount => _entriesByPath.Count;

    public bool IsPathSandboxed(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(executablePath);
        return _entriesByPath.ContainsKey(norm);
    }

    public SandboxedAppRuntimeMeta? TryGetRuntimeMeta(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return null;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(executablePath);
        return _entriesByPath.TryGetValue(norm, out var entry) ? entry.RuntimeMeta : null;
    }

    /// <summary>
    /// Caches fallback metadata resolved from a WFP NetEvent drop onto a pre-emptive/hydrated entry so
    /// repeat blocked connection attempts do not re-hash large executables every 10 seconds.
    /// </summary>
    public void TryCacheFallbackRuntimeMeta(string? executablePath, SandboxedAppRuntimeMeta meta)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(executablePath);
        if (_entriesByPath.TryGetValue(norm, out var entry))
        {
            entry.RuntimeMeta ??= meta;
            RecordLivePid(entry, meta);
        }
    }

    private static void RecordLivePid(SandboxedAppEntry entry, SandboxedAppRuntimeMeta? meta)
    {
        if (meta is not { LiveProcessId: > 4 } || meta.LiveCreateTimeTicks <= 0)
        {
            return;
        }

        entry.LivePids[meta.LiveProcessId.Value] = meta.LiveCreateTimeTicks;
        if (entry.LivePids.Count > 32)
        {
            foreach (var kv in entry.LivePids)
            {
                if (WindowsProcessEnforcer.TryQueryLiveProcessCreateTimeUtcTicks(kv.Key) != kv.Value)
                {
                    entry.LivePids.TryRemove(kv.Key, out _);
                }
            }
        }
    }

    /// <summary>
    /// Captures all verified STILL-ALIVE sandboxed (Pid, CreateTimeTicks) matching an approved Inbox entry BEFORE
    /// <see cref="ReleaseApprovedApp"/> removes the entries from <see cref="_entriesByPath"/>.
    /// Tracks multi-process apps/installers so a short-lived child PID exiting never hides a long-lived parent PID.
    /// </summary>
    public List<(int Pid, long CreateTimeTicks)> GetLiveSandboxedPidsForApprovedEntry(BlockedOrQuarantinedAppEntry approvedEntry)
    {
        var results = new List<(int Pid, long CreateTimeTicks)>();
        var seen = new HashSet<(int, long)>();

        void AddLivePids(SandboxedAppEntry entry)
        {
            foreach (var kv in entry.LivePids)
            {
                if (kv.Key <= 4 || kv.Value <= 0)
                {
                    entry.LivePids.TryRemove(kv.Key, out _);
                    continue;
                }

                if (WindowsProcessEnforcer.TryQueryLiveProcessCreateTimeUtcTicks(kv.Key) == kv.Value)
                {
                    if (seen.Add((kv.Key, kv.Value)))
                    {
                        results.Add((kv.Key, kv.Value));
                    }
                }
                else
                {
                    entry.LivePids.TryRemove(kv.Key, out _);
                }
            }

            if (entry.RuntimeMeta is { LiveProcessId: > 4 } meta &&
                meta.LiveCreateTimeTicks > 0 &&
                !seen.Contains((meta.LiveProcessId.Value, meta.LiveCreateTimeTicks)) &&
                WindowsProcessEnforcer.TryQueryLiveProcessCreateTimeUtcTicks(meta.LiveProcessId.Value) == meta.LiveCreateTimeTicks &&
                seen.Add((meta.LiveProcessId.Value, meta.LiveCreateTimeTicks)))
            {
                results.Add((meta.LiveProcessId.Value, meta.LiveCreateTimeTicks));
            }
        }

        if (!string.IsNullOrWhiteSpace(approvedEntry.SampleExecutablePath))
        {
            var norm = AppGroupKeyBuilder.NormalizePath(approvedEntry.SampleExecutablePath);
            if (_entriesByPath.TryGetValue(norm, out var bySample))
            {
                AddLivePids(bySample);
            }
        }

        foreach (var helper in approvedEntry.HelperExecutablePaths)
        {
            if (!string.IsNullOrWhiteSpace(helper))
            {
                var norm = AppGroupKeyBuilder.NormalizePath(helper);
                if (_entriesByPath.TryGetValue(norm, out var byHelper))
                {
                    AddLivePids(byHelper);
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(approvedEntry.GroupKey))
        {
            foreach (var entry in _entriesByPath.Values)
            {
                if (entry.RuntimeMeta is { } meta &&
                    string.Equals(meta.GroupKey, approvedEntry.GroupKey, StringComparison.OrdinalIgnoreCase))
                {
                    AddLivePids(entry);
                }
            }
        }

        return results;
    }

    /// <summary>
    /// Suppresses repeat Inbox re-insertion and toast spam after the user clicks "Keep Offline"
    /// for a running sandboxed app, while keeping its WFP Sublayer-2 filters active.
    /// </summary>
    public void MuteOfflineInboxResurface(string groupKey, int? liveProcessId, DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(groupKey))
        {
            return;
        }

        _dismissMuteByGroupKey[groupKey.Trim()] = new OfflineDismissMute(liveProcessId, nowUtc + DismissMuteWindow);
        if (_dismissMuteByGroupKey.Count > 256)
        {
            foreach (var kv in _dismissMuteByGroupKey)
            {
                if (kv.Value.ExpiresUtc <= nowUtc)
                {
                    _dismissMuteByGroupKey.TryRemove(kv.Key, out _);
                }
            }
        }
    }

    public void ClearOfflineDismissMute(string? groupKey)
    {
        if (!string.IsNullOrWhiteSpace(groupKey))
        {
            _dismissMuteByGroupKey.TryRemove(groupKey.Trim(), out _);
        }
    }

    public bool IsOfflineDismissMuted(string groupKey, int? currentLiveProcessId, DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(groupKey) ||
            !_dismissMuteByGroupKey.TryGetValue(groupKey.Trim(), out var mute))
        {
            return false;
        }

        if (mute.ExpiresUtc <= nowUtc)
        {
            _dismissMuteByGroupKey.TryRemove(groupKey.Trim(), out _);
            return false;
        }

        // If the user explicitly relaunched the app as a brand-new PID, allow it to surface again.
        if (mute.LiveProcessId is > 4 && currentLiveProcessId is > 4 && mute.LiveProcessId != currentLiveProcessId)
        {
            _dismissMuteByGroupKey.TryRemove(groupKey.Trim(), out _);
            return false;
        }

        return true;
    }

    public (int Pid, long CreateTimeTicks)? TryGetLiveSandboxedPid(string? executablePath, string? groupKey = null)
    {
        static (int Pid, long CreateTimeTicks)? PickFirstAlive(SandboxedAppEntry entry)
        {
            foreach (var kv in entry.LivePids)
            {
                if (kv.Key > 4 && kv.Value > 0 &&
                    WindowsProcessEnforcer.TryQueryLiveProcessCreateTimeUtcTicks(kv.Key) == kv.Value)
                {
                    return (kv.Key, kv.Value);
                }
            }

            if (entry.RuntimeMeta is { LiveProcessId: > 4 } meta &&
                meta.LiveCreateTimeTicks > 0 &&
                WindowsProcessEnforcer.TryQueryLiveProcessCreateTimeUtcTicks(meta.LiveProcessId.Value) == meta.LiveCreateTimeTicks)
            {
                return (meta.LiveProcessId.Value, meta.LiveCreateTimeTicks);
            }

            return null;
        }

        if (!string.IsNullOrWhiteSpace(executablePath))
        {
            var norm = AppGroupKeyBuilder.NormalizePath(executablePath);
            if (_entriesByPath.TryGetValue(norm, out var byPath) &&
                PickFirstAlive(byPath) is { } live)
            {
                return live;
            }
        }

        if (!string.IsNullOrWhiteSpace(groupKey))
        {
            foreach (var entry in _entriesByPath.Values)
            {
                if (entry.RuntimeMeta is { } meta &&
                    string.Equals(meta.GroupKey, groupKey, StringComparison.OrdinalIgnoreCase) &&
                    PickFirstAlive(entry) is { } live)
                {
                    return live;
                }
            }
        }

        return null;
    }

    /// <summary>
    /// Ensures Sublayer-2 WFP offline-sandbox filters (4 ALE filters) are committed atomically for
    /// <paramref name="executablePath"/> (and any NTFS hardlink aliases so ALE_APP_ID cannot be bypassed via hardlinks).
    /// Must be called BEFORE NtResumeProcess on unknown signed apps; returns false on WFP failure so caller fails closed.
    /// </summary>
    public bool EnsureAppSandboxed(
        string executablePath,
        IReadOnlyList<string>? hardlinkPaths,
        NtfsFileIdentity? fileIdentity,
        SandboxedAppRuntimeMeta? runtimeMeta,
        bool isPreEmptive = false)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        var targetPaths = new List<string>(1 + (hardlinkPaths?.Count ?? 0));
        var primaryNorm = AppGroupKeyBuilder.NormalizePath(executablePath);
        if (string.IsNullOrWhiteSpace(primaryNorm) || primaryNorm.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return false;
        }

        targetPaths.Add(primaryNorm);
        if (hardlinkPaths is { Count: > 1 })
        {
            foreach (var alias in hardlinkPaths)
            {
                var normAlias = AppGroupKeyBuilder.NormalizePath(alias);
                if (!string.IsNullOrWhiteSpace(normAlias) &&
                    !normAlias.StartsWith(@"\\", StringComparison.Ordinal) &&
                    !targetPaths.Contains(normAlias, StringComparer.OrdinalIgnoreCase))
                {
                    targetPaths.Add(normAlias);
                }
            }
        }

        var nowTick = Environment.TickCount64;

        // O(1) lock-free fast path if every target path is already sandboxed in Sublayer-2.
        var allPresent = true;
        foreach (var p in targetPaths)
        {
            if (!_entriesByPath.TryGetValue(p, out var existing))
            {
                allPresent = false;
                break;
            }

            existing.LastTouchedTickMs = nowTick;
            if (!isPreEmptive)
            {
                existing.IsPreEmptive = false;
            }

            if (runtimeMeta is not null)
            {
                var scopedMeta = string.Equals(p, primaryNorm, StringComparison.OrdinalIgnoreCase)
                    ? runtimeMeta
                    : runtimeMeta with { ExecutablePath = p };
                existing.RuntimeMeta = scopedMeta;
                RecordLivePid(existing, scopedMeta);
            }
        }

        if (allPresent)
        {
            if (fileIdentity is { VolumeSerial: > 0 } fiFast)
            {
                lock (_gate)
                {
                    foreach (var p in targetPaths)
                    {
                        if (_entriesByPath.TryGetValue(p, out var e))
                        {
                            TrackFileIdLocked(e, fiFast.VolumeSerial, fiFast.FileId);
                        }
                    }
                }
            }

            return true;
        }

        lock (_gate)
        {
            if (_disposed)
            {
                return false;
            }

            try
            {
                foreach (var p in targetPaths)
                {
                    if (_entriesByPath.TryGetValue(p, out var existing))
                    {
                        existing.LastTouchedTickMs = nowTick;
                        if (!isPreEmptive)
                        {
                            existing.IsPreEmptive = false;
                        }

                        if (runtimeMeta is not null)
                        {
                            var scopedMeta = string.Equals(p, primaryNorm, StringComparison.OrdinalIgnoreCase)
                                ? runtimeMeta
                                : runtimeMeta with { ExecutablePath = p };
                            existing.RuntimeMeta = scopedMeta;
                            RecordLivePid(existing, scopedMeta);
                        }

                        if (fileIdentity is { VolumeSerial: > 0 } fiEx)
                        {
                            TrackFileIdLocked(existing, fiEx.VolumeSerial, fiEx.FileId);
                        }

                        continue;
                    }

                    if (!EvictLruIfAtCapLocked(isPreEmptive))
                    {
                        return false;
                    }

                    var filterIds = AddFourSandboxFiltersForPathLocked(p);
                    if (filterIds is null || filterIds.Length == 0)
                    {
                        return false;
                    }

                    var entryMeta = runtimeMeta is null
                        ? null
                        : (string.Equals(p, primaryNorm, StringComparison.OrdinalIgnoreCase)
                            ? runtimeMeta
                            : runtimeMeta with { ExecutablePath = p });

                    var entry = new SandboxedAppEntry
                    {
                        CanonicalPath = p,
                        FilterIds = filterIds,
                        LastTouchedTickMs = nowTick,
                        IsPreEmptive = isPreEmptive,
                        RuntimeMeta = entryMeta
                    };
                    RecordLivePid(entry, entryMeta);

                    _entriesByPath[p] = entry;
                    foreach (var fid in filterIds)
                    {
                        _pathByFilterId[fid] = p;
                    }

                    if (fileIdentity is { VolumeSerial: > 0 } fiNew)
                    {
                        TrackFileIdLocked(entry, fiNew.VolumeSerial, fiNew.FileId);
                    }
                    else if (NtfsFileIdentityHelper.TryGetFileIdentity(p) is { VolumeSerial: > 0 } queriedFi)
                    {
                        TrackFileIdLocked(entry, queriedFi.VolumeSerial, queriedFi.FileId);
                    }

                    logger.LogInformation(
                        "WFP Offline Sandbox active ({Mode}) for '{Path}' ({Count} filters, active={Total}/{Cap}).",
                        isPreEmptive ? "pre-emptive USN" : "launch-suspend",
                        p,
                        filterIds.Length,
                        _entriesByPath.Count,
                        _maxSandboxedApps);
                }

                return true;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
            {
                logger.LogDebug(ex, "WFP Offline Sandbox unavailable on non-Windows host.");
                return false;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed to install WFP Offline Sandbox filters for '{Path}'.", primaryNorm);
                return false;
            }
        }
    }

    /// <summary>
    /// Synchronously deletes the 4 Sublayer-2 WFP block filters for <paramref name="executablePath"/>
    /// (triggering immediate ALE reauthorization so a live app's Retry succeeds immediately).
    /// </summary>
    public bool RemoveAppSandbox(string? executablePath, string reason)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(executablePath);
        if (!_entriesByPath.ContainsKey(norm))
        {
            return false;
        }

        lock (_gate)
        {
            if (!_entriesByPath.TryRemove(norm, out var entry))
            {
                return false;
            }

            UntrackFileIdLocked(entry);
            foreach (var fid in entry.FilterIds)
            {
                _pathByFilterId.TryRemove(fid, out _);
            }

            DeleteFilterIdsBestEffortLocked(entry.FilterIds);
            logger.LogInformation("Released WFP Offline Sandbox for '{Path}' ({Reason}).", norm, reason);
            return true;
        }
    }

    /// <summary>
    /// O(1) DELETE GC invoked by PreEmptiveUsnSandboxWatcher when an NTFS .exe file is deleted.
    /// </summary>
    public int ReleaseByFileId(uint volumeSerial, ulong fileId, string reason)
    {
        if (!OperatingSystem.IsWindows() || volumeSerial == 0 || fileId == 0)
        {
            return 0;
        }

        List<string>? pathsToRemove = null;
        lock (_gate)
        {
            if (!_pathsByFileId.TryGetValue((volumeSerial, fileId), out var set) || set.Count == 0)
            {
                return 0;
            }

            pathsToRemove = [.. set];
            _pathsByFileId.Remove((volumeSerial, fileId));
        }

        var removed = 0;
        foreach (var path in pathsToRemove)
        {
            if (RemoveAppSandbox(path, reason))
            {
                removed++;
            }
        }

        return removed;
    }

    public bool HasTrackedFileId(uint volumeSerial, ulong fileId)
    {
        if (volumeSerial == 0 || fileId == 0)
        {
            return false;
        }

        lock (_gate)
        {
            return _pathsByFileId.TryGetValue((volumeSerial, fileId), out var set) && set.Count > 0;
        }
    }

    /// <summary>
    /// Prunes stale Sublayer-2 filter paths for a tracked NTFS FileId after rename/move operations
    /// (e.g., foo.exe -> foo.exe.bak or foo.exe -> bar.exe), releasing ONLY paths that no longer exist on disk.
    /// </summary>
    public int PruneMissingPathsForFileId(uint volumeSerial, ulong fileId, string reason)
    {
        if (!OperatingSystem.IsWindows() || volumeSerial == 0 || fileId == 0)
        {
            return 0;
        }

        List<string>? trackedPaths;
        lock (_gate)
        {
            if (!_pathsByFileId.TryGetValue((volumeSerial, fileId), out var set) || set.Count == 0)
            {
                return 0;
            }

            trackedPaths = [.. set];
        }

        var removed = 0;
        foreach (var path in trackedPaths)
        {
            var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(path);
            if (!File.Exists(ioPath) && RemoveAppSandbox(path, reason))
            {
                removed++;
            }
        }

        return removed;
    }

    /// <summary>
    /// Decision Q7: Immediately deletes Sublayer-2 WFP filters for an approved Inbox app, its helpers,
    /// and any other currently sandboxed paths now trusted by updated AppTrustRules.
    /// </summary>
    public int ReleaseApprovedApp(BlockedOrQuarantinedAppEntry approvedEntry, PolicyConfiguration updatedConfig)
    {
        if (!OperatingSystem.IsWindows())
        {
            return 0;
        }

        var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(approvedEntry.SampleExecutablePath))
        {
            candidates.Add(AppGroupKeyBuilder.NormalizePath(approvedEntry.SampleExecutablePath));
        }

        foreach (var helper in approvedEntry.HelperExecutablePaths)
        {
            if (!string.IsNullOrWhiteSpace(helper))
            {
                candidates.Add(AppGroupKeyBuilder.NormalizePath(helper));
            }
        }

        // Also match any currently sandboxed entry sharing the same GroupKey or covered by the new AppTrustRules.
        foreach (var entry in _entriesByPath.Values)
        {
            if (entry.RuntimeMeta is { } meta)
            {
                if (string.Equals(meta.GroupKey, approvedEntry.GroupKey, StringComparison.OrdinalIgnoreCase))
                {
                    candidates.Add(entry.CanonicalPath);
                    continue;
                }

                var probe = BuildProbeFromMeta(meta);
                if (updatedConfig.AppBlocker.AppTrustRules.Any(r => ProcessPolicyEvaluator.MatchesAppTrustRule(probe, r)))
                {
                    candidates.Add(entry.CanonicalPath);
                }
            }
            else
            {
                // Release pre-emptive / startup-hydrated entries (RuntimeMeta == null) ONLY when genuinely matched
                // by updated AppTrustRules (ExactBinaryHash, PublisherGlobal, PublisherAndProduct, MsixPackage, or
                // InstallFolder with full PinnedSignerCn / ApprovedWatermarkUsn / VolumeUsnJournalId / hardlink checks).
                // Never blindly release by approvedEntry.InstallFolderRoot prefix when user approved ExactBinaryHash!
                if (updatedConfig.AppBlocker.AppTrustRules.Count > 0)
                {
                    var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(entry.CanonicalPath);
                    if (File.Exists(ioPath) && IsFileCoveredByAppTrustRules(entry.CanonicalPath, ioPath, null, updatedConfig))
                    {
                        candidates.Add(entry.CanonicalPath);
                    }
                }
            }
        }

        var released = 0;
        foreach (var path in candidates)
        {
            if (RemoveAppSandbox(path, $"Live Allow Internet Access ({approvedEntry.DisplayName})"))
            {
                released++;
            }
        }

        return released;
    }

    /// <summary>
    /// Reconciles Sublayer-2 state: performs startup persistent-filter hydration + GC, removes deleted/now-trusted entries,
    /// clears Sublayer-2 when Smart Protection Offline Sandbox is disabled, and removes Sublayer-2 + Provider on authorized uninstall.
    /// </summary>
    public int ReconcileAndGc(
        PolicyConfiguration config,
        NtfsUsnOriginTracker usnTracker,
        bool isUninstallAuthorized)
    {
        if (!OperatingSystem.IsWindows())
        {
            return 0;
        }

        if (isUninstallAuthorized)
        {
            // Stop and drain NetEvent subscription synchronously OUTSIDE _gate per MSDN contract.
            StopNetEventMonitor();
        }

        lock (_gate)
        {
            if (_disposed)
            {
                return 0;
            }

            try
            {
                if (isUninstallAuthorized)
                {
                    var (clearedOk, _) = ClearAllSandboxObjectsLocked(removeSubLayerAndProvider: true);
                    if (clearedOk)
                    {
                        _subLayerEnsured = false;
                        _startupGcDone = true;
                        _postUsnInitGcDone = true;
                    }
                    return 0;
                }

                var sandboxEnabled =
                    config.AppBlocker.EffectiveProtectionMode == AppProtectionMode.SmartProtection &&
                    config.AppBlocker.EffectiveUnknownSignedAppBehavior == UnknownSignedAppHandling.KeepOffline;

                if (!sandboxEnabled)
                {
                    var (clearedOk, cleared) = ClearAllSandboxObjectsLocked(removeSubLayerAndProvider: false);
                    if (clearedOk)
                    {
                        _startupGcDone = true;
                        _postUsnInitGcDone = true;
                    }
                    return cleared;
                }

                var trustRulesSig = BuildAppTrustRulesSignature(config.AppBlocker.AppTrustRules);
                if (!_startupGcDone)
                {
                    var hadPreExistingPreEmptive = _entriesByPath.Values.Any(e => e.IsPreEmptive && e.RuntimeMeta is null);
                    var gcCount = HydrateAndGcPersistedFiltersOnStartupLocked(config, usnTracker);
                    _startupGcDone = true;
                    _postUsnInitGcDone = usnTracker.IsInitialized && !hadPreExistingPreEmptive;
                    _lastTrustRulesSignature = trustRulesSig;
                    return gcCount;
                }

                // Periodic lightweight GC: prune deleted files, newly trusted apps, post-USN-warmup pre-baseline files,
                // or unlaunched unsigned non-MOTW Developer Workspace builds. NEVER bulk-wipe active sandboxed apps during
                // an Install Window (WindowsProcessEnforcer releases only apps actually launched during an unlocked Install Window),
                // and NEVER release signed or MOTW-tainted apps merely because they live inside a Developer Workspace.
                var runPostUsnBaselineGc = !_postUsnInitGcDone && usnTracker.IsInitialized;
                var trustRulesChanged = !string.Equals(_lastTrustRulesSignature, trustRulesSig, StringComparison.Ordinal);
                var toRemove = new List<(string Path, string Reason)>();

                foreach (var entry in _entriesByPath.Values)
                {
                    var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(entry.CanonicalPath);
                    if (!File.Exists(ioPath))
                    {
                        toRemove.Add((entry.CanonicalPath, "file deleted GC"));
                        continue;
                    }

                    if (entry.IsPreEmptive &&
                        entry.RuntimeMeta is null &&
                        ScriptAndLolBinInspector.IsPathInsideDeveloperWorkspaces(entry.CanonicalPath, config.AppBlocker.DeveloperWorkspaces) &&
                        IsExemptUnsignedNonMotwDevWorkspaceFile(entry.CanonicalPath, ioPath))
                    {
                        toRemove.Add((entry.CanonicalPath, "exempt unsigned non-MOTW dev workspace GC"));
                        continue;
                    }

                    if (runPostUsnBaselineGc && entry.IsPreEmptive && entry.RuntimeMeta is null)
                    {
                        var fi = NtfsFileIdentityHelper.TryGetFileIdentity(entry.CanonicalPath);
                        var motw = originInspector.ReadMarkOfTheWeb(entry.CanonicalPath, fi?.LastWriteTicks ?? 0);
                        if (PreEmptiveSandboxScopeEvaluator.ShouldReleaseOnPostUsnBaselineGc(
                                isPreEmptive: entry.IsPreEmptive,
                                hasRuntimeMeta: entry.RuntimeMeta is not null,
                                motwZoneId: motw.ZoneId,
                                hasMultipleHardlinks: fi is { NumberOfLinks: > 1 },
                                isPreBaselineVerified: usnTracker.IsPreBaselineVerified(entry.CanonicalPath, fi, motw.ZoneId)))
                        {
                            toRemove.Add((entry.CanonicalPath, "post-USN init pre-baseline GC"));
                            continue;
                        }
                    }

                    if (entry.RuntimeMeta is { } meta &&
                        config.AppBlocker.AppTrustRules.Any(r => ProcessPolicyEvaluator.MatchesAppTrustRule(BuildProbeFromMeta(meta), r)))
                    {
                        toRemove.Add((entry.CanonicalPath, "matched AppTrustRule GC"));
                    }
                    else if (entry.RuntimeMeta is null &&
                             trustRulesChanged &&
                             config.AppBlocker.AppTrustRules.Count > 0 &&
                             IsFileCoveredByAppTrustRules(entry.CanonicalPath, ioPath, null, config))
                    {
                        toRemove.Add((entry.CanonicalPath, "matched AppTrustRule (pre-emptive) GC"));
                    }
                }

                _lastTrustRulesSignature = trustRulesSig;
                if (runPostUsnBaselineGc)
                {
                    _postUsnInitGcDone = true;
                }

                foreach (var (path, reason) in toRemove)
                {
                    if (_entriesByPath.TryRemove(path, out var removedEntry))
                    {
                        UntrackFileIdLocked(removedEntry);
                        foreach (var fid in removedEntry.FilterIds)
                        {
                            _pathByFilterId.TryRemove(fid, out _);
                        }

                        DeleteFilterIdsBestEffortLocked(removedEntry.FilterIds);
                        logger.LogDebug("GC released WFP Offline Sandbox for '{Path}' ({Reason}).", path, reason);
                    }
                }

                return toRemove.Count;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
            {
                logger.LogDebug(ex, "WFP Offline Sandbox reconcile unavailable on non-Windows host.");
                return 0;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "WFP Offline Sandbox reconcile/GC encountered an error.");
                return 0;
            }
        }
    }

    public unsafe void EnsureNetEventMonitorRunning(bool shouldRun)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        if (!shouldRun)
        {
            StopNetEventMonitor();
            return;
        }

        if (_netEventMonitorActive)
        {
            var healthy = true;
            lock (_gate)
            {
                if (_disposed)
                {
                    return;
                }

                if (_netEventMonitorActive)
                {
                    healthy = IsNetEventSessionHealthyLocked();
                }
            }

            if (healthy)
            {
                return;
            }

            logger.LogWarning(
                "WFP NetEvent monitor health probe failed (BFE restart or FWPM_ENGINE_COLLECT_NET_EVENTS disabled); tearing down stale handle, resyncing Sublayer-2 FilterIds, and re-subscribing.");
            StopNetEventMonitor();
            lock (_gate)
            {
                if (_disposed)
                {
                    return;
                }

                _subLayerEnsured = false;
                ResyncFiltersAfterBfeRestartLocked();
            }
        }

        lock (_gate)
        {
            if (_disposed || _netEventMonitorActive)
            {
                return;
            }

            FWPM_ENGINE_HANDLE engine = default;
            try
            {
                var openRes = PInvoke.FwpmEngineOpen0(default(PCWSTR), RpcCAuthnWinnt, null, null, &engine);
                if (openRes != ErrorSuccess)
                {
                    logger.LogWarning("WFP NetEvent monitor: FwpmEngineOpen0 failed with 0x{Code:X8}.", openRes);
                    return;
                }

                // Enable CLASSIFY_DROP net-event collection in BFE (drops only — zero allow-event noise).
                var optVal = new FWP_VALUE0
                {
                    type = FWP_DATA_TYPE.FWP_UINT32,
                    Anonymous = new FWP_VALUE0._Anonymous_e__Union { uint32 = 1 }
                };
                var optRes = PInvoke.FwpmEngineSetOption0(engine, FWPM_ENGINE_OPTION.FWPM_ENGINE_COLLECT_NET_EVENTS, &optVal);
                if (optRes != ErrorSuccess)
                {
                    logger.LogWarning("WFP NetEvent monitor: FwpmEngineSetOption0(COLLECT_NET_EVENTS) returned 0x{Code:X8}.", optRes);
                }

                var subscription = new FWPM_NET_EVENT_SUBSCRIPTION0
                {
                    enumTemplate = null,
                    flags = 0
                };

                HANDLE subHandle = default;
                uint subRes = 1;
                try
                {
                    _pinnedCallback4 = OnNetEventCallback4;
                    subRes = PInvoke.FwpmNetEventSubscribe4(engine, &subscription, _pinnedCallback4, null, &subHandle);
                }
                catch (EntryPointNotFoundException)
                {
                    _pinnedCallback4 = null;
                    if (OperatingSystem.IsWindowsVersionAtLeast(8, 0))
                    {
                        _pinnedCallback1 = OnNetEventCallback1;
                        subRes = PInvoke.FwpmNetEventSubscribe1(engine, &subscription, _pinnedCallback1, null, &subHandle);
                    }
                }

                if (subRes != ErrorSuccess && _pinnedCallback4 is not null && OperatingSystem.IsWindowsVersionAtLeast(8, 0))
                {
                    // Fallback from Subscribe4 to Subscribe1 if Subscribe4 returned unsupported error code.
                    _pinnedCallback4 = null;
                    _pinnedCallback1 = OnNetEventCallback1;
                    subRes = PInvoke.FwpmNetEventSubscribe1(engine, &subscription, _pinnedCallback1, null, &subHandle);
                }

                if (subRes != ErrorSuccess)
                {
                    logger.LogWarning("WFP NetEvent monitor: FwpmNetEventSubscribe failed with 0x{Code:X8}.", subRes);
                    _pinnedCallback4 = null;
                    _pinnedCallback1 = null;
                    PInvoke.FwpmEngineClose0(engine);
                    return;
                }

                _netEventEngineHandle = engine;
                _netEventSubscriptionHandle = subHandle;
                _netEventMonitorActive = true;
                logger.LogInformation("Started WFP NetEvent CLASSIFY_DROP monitor for Offline Sandbox Inbox/Toast enrichment.");
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
            {
                if (!engine.IsNull)
                {
                    try { PInvoke.FwpmEngineClose0(engine); } catch { /* ignore */ }
                }

                logger.LogDebug(ex, "WFP NetEvent monitor unavailable on non-Windows host.");
            }
            catch (Exception ex)
            {
                if (!engine.IsNull)
                {
                    try { PInvoke.FwpmEngineClose0(engine); } catch { /* ignore */ }
                }

                logger.LogWarning(ex, "Failed to start WFP NetEvent monitor.");
            }
        }
    }

    public unsafe void StopNetEventMonitor()
    {
        FWPM_ENGINE_HANDLE engineToClose;
        HANDLE subToClose;
        FWPM_NET_EVENT_CALLBACK4? cb4ToRelease;
        FWPM_NET_EVENT_CALLBACK1? cb1ToRelease;
        lock (_gate)
        {
            if (!_netEventMonitorActive && _netEventEngineHandle.IsNull)
            {
                return;
            }

            engineToClose = _netEventEngineHandle;
            subToClose = _netEventSubscriptionHandle;
            cb4ToRelease = _pinnedCallback4;
            cb1ToRelease = _pinnedCallback1;
            _netEventEngineHandle = default;
            _netEventSubscriptionHandle = default;
            _netEventMonitorActive = false;
        }

        // Unsubscribe OUTSIDE _gate per MSDN contract so any in-flight callback drains cleanly without deadlock,
        // while keeping the delegate references alive on the stack until FwpmNetEventUnsubscribe0 returns!
        try
        {
            if (!engineToClose.IsNull)
            {
                if (!subToClose.IsNull)
                {
                    _ = PInvoke.FwpmNetEventUnsubscribe0(engineToClose, subToClose);
                }

                _ = PInvoke.FwpmEngineClose0(engineToClose);
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Error stopping WFP NetEvent monitor.");
        }
        finally
        {
            // Only clear pinned fields inside _gate if another EnsureNetEventMonitorRunning call did not install new delegates.
            lock (_gate)
            {
                if (ReferenceEquals(_pinnedCallback4, cb4ToRelease))
                {
                    _pinnedCallback4 = null;
                }

                if (ReferenceEquals(_pinnedCallback1, cb1ToRelease))
                {
                    _pinnedCallback1 = null;
                }
            }

            GC.KeepAlive(cb4ToRelease);
            GC.KeepAlive(cb1ToRelease);
        }
    }

    private unsafe bool IsNetEventSessionHealthyLocked()
    {
        if (_netEventEngineHandle.IsNull || _netEventSubscriptionHandle.IsNull)
        {
            return false;
        }

        FWP_VALUE0* optVal = null;
        try
        {
            var res = PInvoke.FwpmEngineGetOption0(
                _netEventEngineHandle,
                FWPM_ENGINE_OPTION.FWPM_ENGINE_COLLECT_NET_EVENTS,
                &optVal);
            if (res != ErrorSuccess || optVal is null)
            {
                logger.LogDebug("WFP NetEvent health probe: FwpmEngineGetOption0 returned 0x{Code:X8}.", res);
                return false;
            }

            var enabled = optVal->type == FWP_DATA_TYPE.FWP_UINT32 && optVal->Anonymous.uint32 != 0;
            if (!enabled)
            {
                logger.LogDebug("WFP NetEvent health probe: FWPM_ENGINE_COLLECT_NET_EVENTS was reset to 0.");
            }

            return enabled;
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "WFP NetEvent health probe threw an exception.");
            return false;
        }
        finally
        {
            if (optVal is not null)
            {
                var ptr = (void*)optVal;
                PInvoke.FwpmFreeMemory0(&ptr);
            }
        }
    }

    /// <summary>
    /// Strictly non-blocking, lock-free BFE RPC callback for FwpmNetEventSubscribe4.
    /// Filters O(1) against _pathByFilterId and enqueues into the bounded Channel.
    /// </summary>
    private unsafe void OnNetEventCallback4(void* context, FWPM_NET_EVENT5* @event)
    {
        try
        {
            if (@event is null ||
                @event->type != FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP ||
                @event->Anonymous.classifyDrop is null)
            {
                return;
            }

            var filterId = @event->Anonymous.classifyDrop->filterId;
            if (!_pathByFilterId.TryGetValue(filterId, out var canonicalPath))
            {
                return;
            }

            ref readonly var hdr = ref @event->header;
            var remoteIp = ExtractRemoteIp(hdr.flags, hdr.ipVersion, hdr.Anonymous2.remoteAddrV4, hdr.Anonymous2.remoteAddrV6);
            var remotePort = (hdr.flags & PInvoke.FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) != 0 ? hdr.remotePort : (ushort)0;
            var proto = (hdr.flags & PInvoke.FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) != 0 ? hdr.ipProtocol : (byte)0;

            _dropChannel.Writer.TryWrite(new SandboxNetworkDropEvent(
                canonicalPath,
                filterId,
                remoteIp,
                remotePort,
                proto,
                DateTimeOffset.UtcNow));
        }
        catch
        {
            // Never allow managed exceptions to escape a native BFE RPC callback thread.
        }
    }

    /// <summary>
    /// Strictly non-blocking, lock-free BFE RPC callback fallback for FwpmNetEventSubscribe1.
    /// </summary>
    private unsafe void OnNetEventCallback1(void* context, FWPM_NET_EVENT2* @event)
    {
        try
        {
            if (@event is null ||
                @event->type != FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP ||
                @event->Anonymous.classifyDrop is null)
            {
                return;
            }

            var filterId = @event->Anonymous.classifyDrop->filterId;
            if (!_pathByFilterId.TryGetValue(filterId, out var canonicalPath))
            {
                return;
            }

            ref readonly var hdr = ref @event->header;
            var remoteIp = ExtractRemoteIp(hdr.flags, hdr.ipVersion, hdr.Anonymous2.remoteAddrV4, hdr.Anonymous2.remoteAddrV6);
            var remotePort = (hdr.flags & PInvoke.FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) != 0 ? hdr.remotePort : (ushort)0;
            var proto = (hdr.flags & PInvoke.FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) != 0 ? hdr.ipProtocol : (byte)0;

            _dropChannel.Writer.TryWrite(new SandboxNetworkDropEvent(
                canonicalPath,
                filterId,
                remoteIp,
                remotePort,
                proto,
                DateTimeOffset.UtcNow));
        }
        catch
        {
            // Never allow managed exceptions to escape a native BFE RPC callback thread.
        }
    }

    private static IPAddress? ExtractRemoteIp(
        uint flags,
        FWP_IP_VERSION ipVersion,
        uint remoteAddrV4HostOrder,
        FWP_BYTE_ARRAY16 remoteAddrV6)
    {
        if ((flags & PInvoke.FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) == 0 ||
            (flags & PInvoke.FWPM_NET_EVENT_FLAG_IP_VERSION_SET) == 0)
        {
            return null;
        }

        if (ipVersion == FWP_IP_VERSION.FWP_IP_VERSION_V4)
        {
            Span<byte> v4Bytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(v4Bytes, remoteAddrV4HostOrder);
            return new IPAddress(v4Bytes);
        }

        if (ipVersion == FWP_IP_VERSION.FWP_IP_VERSION_V6)
        {
            Span<byte> v6Bytes = stackalloc byte[16];
            for (var i = 0; i < 16; i++)
            {
                v6Bytes[i] = remoteAddrV6.byteArray16[i];
            }

            var ip6 = new IPAddress(v6Bytes);
            return ip6.IsIPv4MappedToIPv6 ? ip6.MapToIPv4() : ip6;
        }

        return null;
    }

    private unsafe ulong[]? AddFourSandboxFiltersForPathLocked(string canonicalPath)
    {
        var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(canonicalPath);
        if (!File.Exists(ioPath))
        {
            return null;
        }

        FWPM_ENGINE_HANDLE engine = default;
        FWP_BYTE_BLOB* appBlob = null;
        try
        {
            var appIdRes = PInvoke.FwpmGetAppIdFromFileName0(canonicalPath, out appBlob);
            if (appIdRes != ErrorSuccess || appBlob is null)
            {
                logger.LogWarning("WFP Offline Sandbox: FwpmGetAppIdFromFileName0 failed (0x{Code:X8}) for '{Path}'.", appIdRes, canonicalPath);
                return null;
            }

            var openRes = PInvoke.FwpmEngineOpen0(default(PCWSTR), RpcCAuthnWinnt, null, null, &engine);
            if (openRes != ErrorSuccess)
            {
                throw new InvalidOperationException($"FwpmEngineOpen0 failed with 0x{openRes:X8}.");
            }

            var txRes = PInvoke.FwpmTransactionBegin0(engine, 0);
            if (txRes != ErrorSuccess)
            {
                throw new InvalidOperationException($"FwpmTransactionBegin0 failed with 0x{txRes:X8}.");
            }

            var ensuredSubLayerInTx = false;
            try
            {
                if (!_subLayerEnsured)
                {
                    EnsureSandboxProviderSubLayerAndLoopbackLocked(engine);
                    ensuredSubLayerInTx = true;
                }

                var shortName = AppGroupKeyBuilder.ExtractWindowsFileName(canonicalPath);
                var desc = FilterDescriptionPrefix + canonicalPath;

                // Before startup GC has hydrated persisted filters, sweep any pre-existing persisted filters for this
                // exact path inside the same transaction so rapid pre-GC restarts never accumulate duplicates.
                // Once startup GC has completed, _entriesByPath is authoritative and we skip 4 full-layer sweeps on the hot path.
                if (!_startupGcDone)
                {
                    DeleteExistingSandboxFiltersForPathLocked(engine, canonicalPath);
                }

                var f1 = AddAppSandboxBlockFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Sandbox Block V4 {shortName}", desc, appBlob);
                var f2 = AddAppSandboxBlockFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Sandbox Block V6 {shortName}", desc, appBlob);
                var f3 = AddAppSandboxBlockFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, $"CoreGuard Sandbox Block Inbound V4 {shortName}", desc, appBlob);
                var f4 = AddAppSandboxBlockFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, $"CoreGuard Sandbox Block Inbound V6 {shortName}", desc, appBlob);

                var commitRes = PInvoke.FwpmTransactionCommit0(engine);
                if (commitRes != ErrorSuccess)
                {
                    throw new InvalidOperationException($"FwpmTransactionCommit0 failed with 0x{commitRes:X8}.");
                }

                if (ensuredSubLayerInTx)
                {
                    _subLayerEnsured = true;
                    TryEnsureMappedLoopbackPermitsV6BestEffortLocked(engine);
                }

                return [f1, f2, f3, f4];
            }
            catch
            {
                PInvoke.FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            if (appBlob is not null)
            {
                var ptr = (void*)appBlob;
                PInvoke.FwpmFreeMemory0(&ptr);
            }

            if (!engine.IsNull)
            {
                PInvoke.FwpmEngineClose0(engine);
            }
        }
    }

    private unsafe void EnsureSandboxProviderSubLayerAndLoopbackLocked(FWPM_ENGINE_HANDLE engine)
    {
        fixed (char* pProvName = "CoreGuard Offline Sandbox Provider")
        fixed (char* pProvDesc = "CoreGuard Sublayer-2 WFP Offline Sandbox provider")
        {
            var provider = new FWPM_PROVIDER0
            {
                providerKey = _providerKey,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = new PWSTR(pProvName),
                    description = new PWSTR(pProvDesc)
                },
                flags = FwpmProviderFlagPersistent
            };

            var res = PInvoke.FwpmProviderAdd0(engine, &provider, default);
            if (res != ErrorSuccess && res != FwpEAlreadyExists)
            {
                throw new InvalidOperationException($"FwpmProviderAdd0(Sandbox) failed with 0x{res:X8}.");
            }
        }

        fixed (char* pSubName = "CoreGuard Offline Sandbox Sublayer")
        fixed (char* pSubDesc = "Loopback-only WFP Sublayer-2 isolating unknown signed apps from Internet and LAN")
        {
            var provKey = _providerKey;
            var subLayer = new FWPM_SUBLAYER0
            {
                subLayerKey = _subLayerKey,
                providerKey = &provKey,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = new PWSTR(pSubName),
                    description = new PWSTR(pSubDesc)
                },
                flags = FwpmSubLayerFlagPersistent,
                weight = 0xFFFE
            };

            var res = PInvoke.FwpmSubLayerAdd0(engine, &subLayer, default);
            if (res != ErrorSuccess && res != FwpEAlreadyExists)
            {
                throw new InvalidOperationException($"FwpmSubLayerAdd0(Sandbox) failed with 0x{res:X8}.");
            }
        }

        // Delete any duplicate loopback permits in Sublayer-2 before re-adding cleanly so loopback permits never accumulate.
        DeleteSandboxLoopbackPermitsOnly(engine);

        // Decision Q4: Permit Loopback ONLY — 127.0.0.0/8 and ::1/128 across all 4 ALE layers inside the critical transaction.
        // Optional ::ffff:127.0.0.0/104 permits are committed in a separate isolated best-effort transaction right afterward
        // so BFE builds that reject IPv4-mapped IPv6 masks can never abort or taint the core Sublayer-2 transaction.
        // Internet + RFC1918 LAN + IPv6 link-local/ULA are ALL blocked by per-app filters at weight 10.
        AddLoopbackPermitV4(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, "CoreGuard Sandbox Permit Loopback V4 Out");
        AddLoopbackPermitV4(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "CoreGuard Sandbox Permit Loopback V4 In");

        AddLoopbackPermitV6(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "CoreGuard Sandbox Permit Loopback ::1 Out");
        AddLoopbackPermitV6(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "CoreGuard Sandbox Permit Loopback ::1 In");
    }

    private unsafe void TryEnsureMappedLoopbackPermitsV6BestEffortLocked(FWPM_ENGINE_HANDLE engine)
    {
        var txRes = PInvoke.FwpmTransactionBegin0(engine, 0);
        if (txRes != ErrorSuccess)
        {
            logger.LogWarning("WFP Offline Sandbox: FwpmTransactionBegin0(MappedLoopbackV6) failed with 0x{Code:X8}.", txRes);
            return;
        }

        try
        {
            var outOk = TryAddMappedLoopbackPermitV6(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, "CoreGuard Sandbox Permit ::ffff:127.0.0.0/104 Out");
            var inOk = TryAddMappedLoopbackPermitV6(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "CoreGuard Sandbox Permit ::ffff:127.0.0.0/104 In");
            if (!outOk && !inOk)
            {
                PInvoke.FwpmTransactionAbort0(engine);
                return;
            }

            var commitRes = PInvoke.FwpmTransactionCommit0(engine);
            if (commitRes != ErrorSuccess)
            {
                PInvoke.FwpmTransactionAbort0(engine);
                logger.LogWarning(
                    "WFP Offline Sandbox: optional ::ffff:127.0.0.0/104 loopback permit transaction commit failed with 0x{Code:X8}; continuing with IPv4 127.0.0.0/8 and IPv6 ::1/128 permits.",
                    commitRes);
            }
        }
        catch (Exception ex)
        {
            PInvoke.FwpmTransactionAbort0(engine);
            logger.LogWarning(ex, "WFP Offline Sandbox: optional ::ffff:127.0.0.0/104 loopback permit installation failed; continuing with IPv4 127.0.0.0/8 and IPv6 ::1/128 permits.");
        }
    }

    private unsafe void ResyncFiltersAfterBfeRestartLocked()
    {
        FWPM_ENGINE_HANDLE engine = default;
        var openRes = PInvoke.FwpmEngineOpen0(default(PCWSTR), RpcCAuthnWinnt, null, null, &engine);
        if (openRes != ErrorSuccess)
        {
            logger.LogWarning("WFP Offline Sandbox BFE restart resync: FwpmEngineOpen0 failed with 0x{Code:X8}.", openRes);
            return;
        }

        try
        {
            var txRes = PInvoke.FwpmTransactionBegin0(engine, 0);
            if (txRes != ErrorSuccess)
            {
                logger.LogWarning("WFP Offline Sandbox BFE restart resync: FwpmTransactionBegin0 failed with 0x{Code:X8}.", txRes);
                return;
            }

            var reboundCount = 0;
            var rebuiltCount = 0;
            var prunedCount = 0;
            var pendingRebinds = new List<(SandboxedAppEntry Entry, ulong[] OldIds, ulong[] NewIds)>();
            var entriesToRemove = new List<string>();
            try
            {
                EnsureSandboxProviderSubLayerAndLoopbackLocked(engine);

                var liveByPath = new Dictionary<string, List<ulong>>(StringComparer.OrdinalIgnoreCase);
                foreach (var layer in AllSandboxLayers)
                {
                    EnumerateSandboxBlockFiltersInLayer(engine, layer, (filterId, canonicalPath) =>
                    {
                        if (string.IsNullOrWhiteSpace(canonicalPath))
                        {
                            return;
                        }

                        var normPath = AppGroupKeyBuilder.NormalizePath(canonicalPath);
                        if (!liveByPath.TryGetValue(normPath, out var list))
                        {
                            list = [];
                            liveByPath[normPath] = list;
                        }

                        list.Add(filterId);
                    });
                }

                foreach (var entry in _entriesByPath.Values)
                {
                    liveByPath.TryGetValue(entry.CanonicalPath, out var engineIds);
                    var plan = SandboxFilterResyncPlanner.PlanForLiveEntry(entry.FilterIds, engineIds ?? []);
                    switch (plan.Action)
                    {
                        case SandboxFilterResyncAction.KeepAndPruneExtras:
                            foreach (var extraId in plan.FilterIdsToDelete)
                            {
                                if (PInvoke.FwpmFilterDeleteById0(engine, extraId) == ErrorSuccess)
                                {
                                    prunedCount++;
                                }
                            }
                            break;

                        case SandboxFilterResyncAction.RebindToEngineFilters:
                            pendingRebinds.Add((entry, entry.FilterIds, [.. plan.FilterIdsToBind]));
                            reboundCount++;
                            break;

                        case SandboxFilterResyncAction.RebuildCleanFilters:
                            foreach (var staleId in plan.FilterIdsToDelete)
                            {
                                _ = PInvoke.FwpmFilterDeleteById0(engine, staleId);
                            }

                            var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(entry.CanonicalPath);
                            if (!File.Exists(ioPath))
                            {
                                entriesToRemove.Add(entry.CanonicalPath);
                                break;
                            }

                            var rebuiltIds = TryAddFourAppFiltersInTransactionLocked(engine, entry.CanonicalPath);
                            if (rebuiltIds is { Length: 4 })
                            {
                                pendingRebinds.Add((entry, entry.FilterIds, rebuiltIds));
                                rebuiltCount++;
                            }
                            else
                            {
                                entriesToRemove.Add(entry.CanonicalPath);
                            }
                            break;
                    }
                }

                var commitRes = PInvoke.FwpmTransactionCommit0(engine);
                if (commitRes != ErrorSuccess)
                {
                    throw new InvalidOperationException($"FwpmTransactionCommit0(BfeRestartResync) failed with 0x{commitRes:X8}.");
                }

                _subLayerEnsured = true;
                foreach (var (entry, oldIds, newIds) in pendingRebinds)
                {
                    RebindEntryFilterIdsLocked(entry, oldIds, newIds);
                }

                foreach (var removePath in entriesToRemove)
                {
                    if (_entriesByPath.TryRemove(removePath, out var removed))
                    {
                        UntrackFileIdLocked(removed);
                        foreach (var fid in removed.FilterIds)
                        {
                            _pathByFilterId.TryRemove(fid, out _);
                        }
                    }
                }
            }
            catch
            {
                PInvoke.FwpmTransactionAbort0(engine);
                throw;
            }

            TryEnsureMappedLoopbackPermitsV6BestEffortLocked(engine);

            if (reboundCount > 0 || rebuiltCount > 0 || prunedCount > 0 || entriesToRemove.Count > 0)
            {
                logger.LogInformation(
                    "WFP Offline Sandbox BFE restart resync complete: rebound={Rebound}, rebuilt={Rebuilt}, prunedExtras={Pruned}, removedMissing={Removed}.",
                    reboundCount, rebuiltCount, prunedCount, entriesToRemove.Count);
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "WFP Offline Sandbox BFE restart filter-ID resync failed.");
        }
        finally
        {
            PInvoke.FwpmEngineClose0(engine);
        }
    }

    private unsafe ulong[]? TryAddFourAppFiltersInTransactionLocked(FWPM_ENGINE_HANDLE engine, string canonicalPath)
    {
        FWP_BYTE_BLOB* appBlob = null;
        try
        {
            var appIdRes = PInvoke.FwpmGetAppIdFromFileName0(canonicalPath, out appBlob);
            if (appIdRes != ErrorSuccess || appBlob is null)
            {
                return null;
            }

            var shortName = AppGroupKeyBuilder.ExtractWindowsFileName(canonicalPath);
            var desc = FilterDescriptionPrefix + canonicalPath;
            var f1 = AddAppSandboxBlockFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, $"CoreGuard Sandbox Block V4 {shortName}", desc, appBlob);
            var f2 = AddAppSandboxBlockFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, $"CoreGuard Sandbox Block V6 {shortName}", desc, appBlob);
            var f3 = AddAppSandboxBlockFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, $"CoreGuard Sandbox Block Inbound V4 {shortName}", desc, appBlob);
            var f4 = AddAppSandboxBlockFilter(engine, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, $"CoreGuard Sandbox Block Inbound V6 {shortName}", desc, appBlob);
            return [f1, f2, f3, f4];
        }
        finally
        {
            if (appBlob is not null)
            {
                var ptr = (void*)appBlob;
                PInvoke.FwpmFreeMemory0(&ptr);
            }
        }
    }

    private void RebindEntryFilterIdsLocked(SandboxedAppEntry entry, ulong[] oldIds, ulong[] newIds)
    {
        foreach (var oldId in oldIds)
        {
            _pathByFilterId.TryRemove(oldId, out _);
        }

        entry.FilterIds = newIds;
        foreach (var newId in newIds)
        {
            _pathByFilterId[newId] = entry.CanonicalPath;
        }
    }

    private unsafe int HydrateAndGcPersistedFiltersOnStartupLocked(PolicyConfiguration config, NtfsUsnOriginTracker usnTracker)
    {
        FWPM_ENGINE_HANDLE engine = default;
        var openRes = PInvoke.FwpmEngineOpen0(default(PCWSTR), RpcCAuthnWinnt, null, null, &engine);
        if (openRes != ErrorSuccess)
        {
            return 0;
        }

        try
        {
            var txRes = PInvoke.FwpmTransactionBegin0(engine, 0);
            if (txRes != ErrorSuccess)
            {
                return 0;
            }

            var deletedFilters = 0;
            var pendingRebinds = new List<(SandboxedAppEntry Entry, ulong[] OldIds, ulong[] NewIds)>();
            var pendingHydrations = new List<(SandboxedAppEntry Entry, NtfsFileIdentity? FileIdentity)>();
            try
            {
                EnsureSandboxProviderSubLayerAndLoopbackLocked(engine);

                var persistedByPath = new Dictionary<string, List<ulong>>(StringComparer.OrdinalIgnoreCase);
                var orphanFilterIds = new List<ulong>();

                foreach (var layer in AllSandboxLayers)
                {
                    EnumerateSandboxBlockFiltersInLayer(engine, layer, (filterId, canonicalPath) =>
                    {
                        if (string.IsNullOrWhiteSpace(canonicalPath))
                        {
                            orphanFilterIds.Add(filterId);
                            return;
                        }

                        var normPath = AppGroupKeyBuilder.NormalizePath(canonicalPath);
                        if (!persistedByPath.TryGetValue(normPath, out var list))
                        {
                            list = [];
                            persistedByPath[normPath] = list;
                        }

                        list.Add(filterId);
                    });
                }

                foreach (var orphanId in orphanFilterIds)
                {
                    if (PInvoke.FwpmFilterDeleteById0(engine, orphanId) == ErrorSuccess)
                    {
                        deletedFilters++;
                    }
                }

                var nowTick = Environment.TickCount64;
                var kept = _entriesByPath.Count;
                foreach (var (path, fids) in persistedByPath)
                {
                    var norm = AppGroupKeyBuilder.NormalizePath(path);

                    // If an app already launched and populated rich RuntimeMeta before startup GC ran,
                    // reconcile via SandboxFilterResyncPlanner so BFE-reassigned IDs are rebound instead of deleted!
                    if (_entriesByPath.TryGetValue(norm, out var liveEntry))
                    {
                        var plan = SandboxFilterResyncPlanner.PlanForLiveEntry(liveEntry.FilterIds, fids);
                        if (plan.Action == SandboxFilterResyncAction.KeepAndPruneExtras)
                        {
                            foreach (var extraId in plan.FilterIdsToDelete)
                            {
                                if (PInvoke.FwpmFilterDeleteById0(engine, extraId) == ErrorSuccess)
                                {
                                    deletedFilters++;
                                }
                            }
                        }
                        else if (plan.Action == SandboxFilterResyncAction.RebindToEngineFilters)
                        {
                            pendingRebinds.Add((liveEntry, liveEntry.FilterIds, [.. plan.FilterIdsToBind]));
                        }
                        else
                        {
                            foreach (var staleId in plan.FilterIdsToDelete)
                            {
                                if (PInvoke.FwpmFilterDeleteById0(engine, staleId) == ErrorSuccess)
                                {
                                    deletedFilters++;
                                }
                            }

                            var rebuiltIds = TryAddFourAppFiltersInTransactionLocked(engine, norm);
                            if (rebuiltIds is { Length: 4 })
                            {
                                pendingRebinds.Add((liveEntry, liveEntry.FilterIds, rebuiltIds));
                            }
                        }

                        continue;
                    }

                    var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(norm);
                    var shouldGc =
                        !File.Exists(ioPath) ||
                        fids.Count != 4 ||
                        kept >= _maxSandboxedApps ||
                        ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(norm);

                    NtfsFileIdentity? fi = null;
                    if (!shouldGc)
                    {
                        fi = NtfsFileIdentityHelper.TryGetFileIdentity(norm);
                        var motw = originInspector.ReadMarkOfTheWeb(norm, fi?.LastWriteTicks ?? 0);
                        var hasMotw = motw.ZoneId >= 3;
                        var isHardlinked = fi is { NumberOfLinks: > 1 };

                        if (ScriptAndLolBinInspector.IsPathInsideDeveloperWorkspaces(norm, config.AppBlocker.DeveloperWorkspaces) &&
                            !hasMotw &&
                            !isHardlinked &&
                            IsExemptUnsignedNonMotwDevWorkspaceFile(norm, ioPath, fi))
                        {
                            shouldGc = true;
                        }
                        else if (!hasMotw &&
                                 !isHardlinked &&
                                 usnTracker.IsInitialized &&
                                 usnTracker.IsPreBaselineVerified(norm, fi, motw.ZoneId))
                        {
                            shouldGc = true;
                        }
                        else if (config.AppBlocker.AppTrustRules.Count > 0 && IsFileCoveredByAppTrustRules(norm, ioPath, fi, config))
                        {
                            shouldGc = true;
                        }
                    }

                    if (shouldGc)
                    {
                        foreach (var fid in fids)
                        {
                            if (PInvoke.FwpmFilterDeleteById0(engine, fid) == ErrorSuccess)
                            {
                                deletedFilters++;
                            }
                        }

                        continue;
                    }

                    var entry = new SandboxedAppEntry
                    {
                        CanonicalPath = norm,
                        FilterIds = [.. fids],
                        LastTouchedTickMs = nowTick,
                        IsPreEmptive = true
                    };
                    pendingHydrations.Add((entry, fi));
                    kept++;
                }

                var commitRes = PInvoke.FwpmTransactionCommit0(engine);
                if (commitRes != ErrorSuccess)
                {
                    throw new InvalidOperationException($"FwpmTransactionCommit0(StartupGC) failed with 0x{commitRes:X8}.");
                }

                _subLayerEnsured = true;
                foreach (var (entry, oldIds, newIds) in pendingRebinds)
                {
                    RebindEntryFilterIdsLocked(entry, oldIds, newIds);
                }

                foreach (var (entry, fi) in pendingHydrations)
                {
                    _entriesByPath[entry.CanonicalPath] = entry;
                    foreach (var fid in entry.FilterIds)
                    {
                        _pathByFilterId[fid] = entry.CanonicalPath;
                    }

                    if (fi is { VolumeSerial: > 0 } validFi)
                    {
                        TrackFileIdLocked(entry, validFi.VolumeSerial, validFi.FileId);
                    }
                }
            }
            catch
            {
                PInvoke.FwpmTransactionAbort0(engine);
                throw;
            }

            TryEnsureMappedLoopbackPermitsV6BestEffortLocked(engine);

            if (pendingHydrations.Count > 0 || deletedFilters > 0 || pendingRebinds.Count > 0)
            {
                logger.LogInformation(
                    "WFP Offline Sandbox startup GC complete: hydrated {Kept} persisted app(s), rebound {Rebound}, pruned {Deleted} stale filter(s).",
                    pendingHydrations.Count, pendingRebinds.Count, deletedFilters);
            }

            return deletedFilters;
        }
        finally
        {
            PInvoke.FwpmEngineClose0(engine);
        }
    }

    private unsafe (bool Succeeded, int DeletedCount) ClearAllSandboxObjectsLocked(bool removeSubLayerAndProvider)
    {
        FWPM_ENGINE_HANDLE engine = default;
        var openRes = PInvoke.FwpmEngineOpen0(default(PCWSTR), RpcCAuthnWinnt, null, null, &engine);
        if (openRes != ErrorSuccess)
        {
            return (false, 0);
        }

        try
        {
            var txRes = PInvoke.FwpmTransactionBegin0(engine, 0);
            if (txRes != ErrorSuccess)
            {
                return (false, 0);
            }

            var deleted = 0;
            try
            {
                foreach (var layer in AllSandboxLayers)
                {
                    deleted += DeleteAllSandboxProviderFiltersInLayer(engine, layer, deletePermitsToo: removeSubLayerAndProvider);
                }

                if (removeSubLayerAndProvider)
                {
                    var subKey = _subLayerKey;
                    var provKey = _providerKey;
                    var subDelRes = PInvoke.FwpmSubLayerDeleteByKey0(engine, &subKey);
                    if (subDelRes != ErrorSuccess && subDelRes != FwpESubLayerNotFound)
                    {
                        logger.LogWarning("WFP Offline Sandbox: FwpmSubLayerDeleteByKey0 returned 0x{Code:X8}.", subDelRes);
                    }

                    var provDelRes = PInvoke.FwpmProviderDeleteByKey0(engine, &provKey);
                    if (provDelRes != ErrorSuccess && provDelRes != FwpEProviderNotFound)
                    {
                        logger.LogWarning("WFP Offline Sandbox: FwpmProviderDeleteByKey0 returned 0x{Code:X8}.", provDelRes);
                    }
                }

                var commitRes = PInvoke.FwpmTransactionCommit0(engine);
                if (commitRes != ErrorSuccess)
                {
                    throw new InvalidOperationException($"FwpmTransactionCommit0(ClearSandbox) failed with 0x{commitRes:X8}.");
                }

                // Only clear in-memory tracking dictionaries AFTER BFE confirms the deletion transaction committed,
                // so a transient BFE failure never orphans persisted Sublayer-2 filters!
                _entriesByPath.Clear();
                _pathByFilterId.Clear();
                _pathsByFileId.Clear();
                return (true, deleted);
            }
            catch
            {
                PInvoke.FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            PInvoke.FwpmEngineClose0(engine);
        }
    }

    private bool EvictLruIfAtCapLocked(bool isPreEmptive)
    {
        while (_entriesByPath.Count >= _maxSandboxedApps)
        {
            SandboxedAppEntry? victim = null;
            var victimIsLive = true;

            foreach (var candidate in _entriesByPath.Values)
            {
                var isLive = IsEntryProcessAlive(candidate);
                if (victim is null ||
                    (victimIsLive && !isLive) ||
                    (victimIsLive == isLive && candidate.LastTouchedTickMs < victim.LastTouchedTickMs))
                {
                    victim = candidate;
                    victimIsLive = isLive;
                }
            }

            if (victim is null)
            {
                break;
            }

            // Never allow pre-emptive USN file-close entries to evict an actively running live sandboxed process.
            if (isPreEmptive && victimIsLive)
            {
                logger.LogDebug(
                    "WFP Offline Sandbox 512 cap reached with all entries live; skipping pre-emptive eviction.");
                return false;
            }

            if (_entriesByPath.TryRemove(victim.CanonicalPath, out var removed))
            {
                UntrackFileIdLocked(removed);
                foreach (var fid in removed.FilterIds)
                {
                    _pathByFilterId.TryRemove(fid, out _);
                }

                DeleteFilterIdsBestEffortLocked(removed.FilterIds);
                logger.LogDebug(
                    "WFP Offline Sandbox 512 LRU cap evicted '{Path}' (live={Live}).",
                    removed.CanonicalPath, victimIsLive);
            }
        }

        return true;
    }

    private static bool IsEntryProcessAlive(SandboxedAppEntry entry)
    {
        var anyAlive = false;
        foreach (var kv in entry.LivePids)
        {
            if (kv.Key <= 4 || kv.Value <= 0)
            {
                entry.LivePids.TryRemove(kv.Key, out _);
                continue;
            }

            try
            {
                if (WindowsProcessEnforcer.TryQueryLiveProcessCreateTimeUtcTicks(kv.Key) == kv.Value)
                {
                    anyAlive = true;
                }
                else
                {
                    entry.LivePids.TryRemove(kv.Key, out _);
                }
            }
            catch
            {
                // Ignore transient query errors.
            }
        }

        if (anyAlive)
        {
            return true;
        }

        if (entry.RuntimeMeta is not { LiveProcessId: > 4 } meta || meta.LiveCreateTimeTicks <= 0)
        {
            return false;
        }

        try
        {
            var actualCreateTicks = WindowsProcessEnforcer.TryQueryLiveProcessCreateTimeUtcTicks(meta.LiveProcessId.Value);
            return actualCreateTicks == meta.LiveCreateTimeTicks;
        }
        catch
        {
            return false;
        }
    }

    private static string BuildAppTrustRulesSignature(IReadOnlyList<AppTrustRule> rules)
    {
        if (rules.Count == 0)
        {
            return string.Empty;
        }

        return string.Join('|', rules.Select(r =>
            $"{r.CanonicalKey}:{r.PinnedSignerCn}:{r.ApprovedWatermarkUsn}:{r.VolumeUsnJournalId}:{r.OverridesUnsigned}:{r.OverridesHeuristicAndWebView}"));
    }

    private unsafe void DeleteFilterIdsBestEffortLocked(ulong[] filterIds)
    {
        if (filterIds.Length == 0)
        {
            return;
        }

        FWPM_ENGINE_HANDLE engine = default;
        var openRes = PInvoke.FwpmEngineOpen0(default(PCWSTR), RpcCAuthnWinnt, null, null, &engine);
        if (openRes != ErrorSuccess)
        {
            return;
        }

        try
        {
            var txRes = PInvoke.FwpmTransactionBegin0(engine, 0);
            if (txRes != ErrorSuccess)
            {
                return;
            }

            try
            {
                foreach (var fid in filterIds)
                {
                    var delRes = PInvoke.FwpmFilterDeleteById0(engine, fid);
                    if (delRes != ErrorSuccess && delRes != FwpEFilterNotFound)
                    {
                        logger.LogDebug("FwpmFilterDeleteById0({FilterId}) returned 0x{Code:X8}.", fid, delRes);
                    }
                }

                _ = PInvoke.FwpmTransactionCommit0(engine);
            }
            catch
            {
                PInvoke.FwpmTransactionAbort0(engine);
            }
        }
        finally
        {
            PInvoke.FwpmEngineClose0(engine);
        }
    }

    private void TrackFileIdLocked(SandboxedAppEntry entry, uint volumeSerial, ulong fileId)
    {
        if (volumeSerial == 0 || fileId == 0)
        {
            return;
        }

        if (entry.VolumeSerial == volumeSerial && entry.FileId == fileId)
        {
            return;
        }

        UntrackFileIdLocked(entry);
        entry.VolumeSerial = volumeSerial;
        entry.FileId = fileId;

        var key = (volumeSerial, fileId);
        if (!_pathsByFileId.TryGetValue(key, out var set))
        {
            set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            _pathsByFileId[key] = set;
        }

        set.Add(entry.CanonicalPath);
    }

    private void UntrackFileIdLocked(SandboxedAppEntry entry)
    {
        if (entry.VolumeSerial is not { } vs || entry.FileId is not { } fid)
        {
            return;
        }

        var key = (vs, fid);
        if (_pathsByFileId.TryGetValue(key, out var set))
        {
            set.Remove(entry.CanonicalPath);
            if (set.Count == 0)
            {
                _pathsByFileId.Remove(key);
            }
        }
    }

    private bool IsExemptUnsignedNonMotwDevWorkspaceFile(
        string normPath,
        string ioPath,
        NtfsFileIdentity? fileIdentity = null)
    {
        try
        {
            var fi = fileIdentity ?? NtfsFileIdentityHelper.TryGetFileIdentity(normPath);
            var motw = originInspector.ReadMarkOfTheWeb(normPath, fi?.LastWriteTicks ?? 0);
            if (motw.ZoneId >= 3)
            {
                return false;
            }

            if (fi is { NumberOfLinks: > 1 })
            {
                return false;
            }

            var pfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(null, normPath);
            var sig = authenticodeVerifier.VerifyFile(ioPath, pfn, fi);
            return sig.Status == SignatureVerificationStatus.Unsigned;
        }
        catch
        {
            return false;
        }
    }

    private bool IsFileCoveredByAppTrustRules(
        string normPath,
        string ioPath,
        NtfsFileIdentity? fileIdentity,
        PolicyConfiguration config)
    {
        try
        {
            var fi = fileIdentity ?? NtfsFileIdentityHelper.TryGetFileIdentity(normPath);
            var pfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(null, normPath);
            var sig = authenticodeVerifier.VerifyFile(ioPath, pfn, fi);
            string? productName = null;
            try { productName = FileVersionInfo.GetVersionInfo(ioPath).ProductName?.Trim(); } catch { /* ignore */ }
            string? sha256 = null;
            if (config.AppBlocker.AppTrustRules.Any(r => r.Scope == AppTrustScope.ExactBinaryHash))
            {
                try
                {
                    using var fs = new FileStream(ioPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    if (fs.Length is > 0 and <= 250L * 1024 * 1024)
                    {
                        sha256 = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(fs));
                    }
                }
                catch { /* ignore */ }
            }

            var probe = new ProcessInspectionInfo(
                ProcessId: 0,
                ProcessName: Path.GetFileNameWithoutExtension(normPath),
                ExecutablePath: normPath,
                ProductName: productName,
                AuthenticodeSigner: sig.SignerSubject,
                PackageFamilyName: pfn,
                Sha256Hash: sha256,
                SignatureStatus: sig.Status,
                FileUsn: fi is { HasUsn: true } validFi ? validFi.FileUsn : null,
                VolumeUsnJournalId: fi?.VolumeUsnJournalId,
                HasExternalHardlink: fi is { NumberOfLinks: > 1 },
                HasMultipleHardlinks: fi is { NumberOfLinks: > 1 });

            return config.AppBlocker.AppTrustRules.Any(r => ProcessPolicyEvaluator.MatchesAppTrustRule(probe, r));
        }
        catch
        {
            return false;
        }
    }

    private static ProcessInspectionInfo BuildProbeFromMeta(SandboxedAppRuntimeMeta meta)
    {
        var fi = OperatingSystem.IsWindows() && !string.IsNullOrWhiteSpace(meta.ExecutablePath)
            ? NtfsFileIdentityHelper.TryGetFileIdentity(meta.ExecutablePath)
            : null;

        return new(
            ProcessId: meta.LiveProcessId ?? 0,
            ProcessName: Path.GetFileNameWithoutExtension(meta.ExecutablePath),
            ExecutablePath: meta.ExecutablePath,
            ProductName: meta.ProductName,
            AuthenticodeSigner: meta.SignerCn,
            PackageFamilyName: meta.PackageFamilyName,
            Sha256Hash: meta.Sha256Hash,
            SignatureStatus: meta.SignatureStatus,
            MotwZoneId: meta.MotwZoneId,
            MotwHostUrl: meta.MotwHostUrl,
            FileUsn: fi is { HasUsn: true } validFi ? validFi.FileUsn : null,
            VolumeUsnJournalId: fi?.VolumeUsnJournalId,
            HasExternalHardlink: fi is { NumberOfLinks: > 1 },
            HasMultipleHardlinks: fi is { NumberOfLinks: > 1 });
    }

    private static readonly Guid[] AllSandboxLayers =
    [
        PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
    ];

    private unsafe void DeleteSandboxLoopbackPermitsOnly(FWPM_ENGINE_HANDLE engine)
    {
        foreach (var layer in AllSandboxLayers)
        {
            var provKey = _providerKey;
            var template = new FWPM_FILTER_ENUM_TEMPLATE0
            {
                providerKey = &provKey,
                layerKey = layer,
                enumType = FWP_FILTER_ENUM_TYPE.FWP_FILTER_ENUM_OVERLAPPING,
                flags = 0,
                numFilterConditions = 0,
                actionMask = 0xFFFFFFFF
            };

            FWPM_FILTER_ENUM_HANDLE enumHandle = default;
            if (PInvoke.FwpmFilterCreateEnumHandle0(engine, &template, &enumHandle) != ErrorSuccess)
            {
                continue;
            }

            try
            {
                while (true)
                {
                    FWPM_FILTER0** entries = null;
                    uint returned = 0;
                    if (PInvoke.FwpmFilterEnum0(engine, enumHandle, 128, &entries, &returned) != ErrorSuccess ||
                        returned == 0 || entries is null)
                    {
                        break;
                    }

                    try
                    {
                        for (uint i = 0; i < returned; i++)
                        {
                            var f = entries[i];
                            if (f->subLayerKey == _subLayerKey &&
                                f->action.type == FWP_ACTION_TYPE.FWP_ACTION_PERMIT)
                            {
                                _ = PInvoke.FwpmFilterDeleteById0(engine, f->filterId);
                            }
                        }
                    }
                    finally
                    {
                        var raw = (void*)entries;
                        PInvoke.FwpmFreeMemory0(&raw);
                    }
                }
            }
            finally
            {
                PInvoke.FwpmFilterDestroyEnumHandle0(engine, enumHandle);
            }
        }
    }

    private unsafe void DeleteExistingSandboxFiltersForPathLocked(FWPM_ENGINE_HANDLE engine, string canonicalPath)
    {
        foreach (var layer in AllSandboxLayers)
        {
            var staleIds = new List<ulong>();
            EnumerateSandboxBlockFiltersInLayer(engine, layer, (filterId, parsedPath) =>
            {
                if (!string.IsNullOrWhiteSpace(parsedPath) &&
                    string.Equals(AppGroupKeyBuilder.NormalizePath(parsedPath), canonicalPath, StringComparison.OrdinalIgnoreCase))
                {
                    staleIds.Add(filterId);
                }
            });

            foreach (var fid in staleIds)
            {
                _ = PInvoke.FwpmFilterDeleteById0(engine, fid);
            }
        }
    }

    private unsafe void EnumerateSandboxBlockFiltersInLayer(
        FWPM_ENGINE_HANDLE engine,
        Guid layerKey,
        Action<ulong, string?> onBlockFilter)
    {
        var provKey = _providerKey;
        var template = new FWPM_FILTER_ENUM_TEMPLATE0
        {
            providerKey = &provKey,
            layerKey = layerKey,
            enumType = FWP_FILTER_ENUM_TYPE.FWP_FILTER_ENUM_OVERLAPPING,
            flags = 0,
            numFilterConditions = 0,
            actionMask = 0xFFFFFFFF
        };

        FWPM_FILTER_ENUM_HANDLE enumHandle = default;
        if (PInvoke.FwpmFilterCreateEnumHandle0(engine, &template, &enumHandle) != ErrorSuccess)
        {
            return;
        }

        try
        {
            while (true)
            {
                FWPM_FILTER0** entries = null;
                uint returned = 0;
                if (PInvoke.FwpmFilterEnum0(engine, enumHandle, 128, &entries, &returned) != ErrorSuccess ||
                    returned == 0 || entries is null)
                {
                    break;
                }

                try
                {
                    for (uint i = 0; i < returned; i++)
                    {
                        var f = entries[i];
                        if (f->subLayerKey != _subLayerKey ||
                            f->action.type != FWP_ACTION_TYPE.FWP_ACTION_BLOCK)
                        {
                            continue;
                        }

                        string? parsedPath = null;
                        if (f->displayData.description.Value is not null)
                        {
                            var desc = new string(f->displayData.description.Value);
                            if (desc.StartsWith(FilterDescriptionPrefix, StringComparison.Ordinal))
                            {
                                parsedPath = desc[FilterDescriptionPrefix.Length..];
                            }
                        }

                        onBlockFilter(f->filterId, parsedPath);
                    }
                }
                finally
                {
                    var raw = (void*)entries;
                    PInvoke.FwpmFreeMemory0(&raw);
                }
            }
        }
        finally
        {
            PInvoke.FwpmFilterDestroyEnumHandle0(engine, enumHandle);
        }
    }

    private unsafe int DeleteAllSandboxProviderFiltersInLayer(
        FWPM_ENGINE_HANDLE engine,
        Guid layerKey,
        bool deletePermitsToo)
    {
        var provKey = _providerKey;
        var template = new FWPM_FILTER_ENUM_TEMPLATE0
        {
            providerKey = &provKey,
            layerKey = layerKey,
            enumType = FWP_FILTER_ENUM_TYPE.FWP_FILTER_ENUM_OVERLAPPING,
            flags = 0,
            numFilterConditions = 0,
            actionMask = 0xFFFFFFFF
        };

        FWPM_FILTER_ENUM_HANDLE enumHandle = default;
        if (PInvoke.FwpmFilterCreateEnumHandle0(engine, &template, &enumHandle) != ErrorSuccess)
        {
            return 0;
        }

        var deleted = 0;
        try
        {
            while (true)
            {
                FWPM_FILTER0** entries = null;
                uint returned = 0;
                if (PInvoke.FwpmFilterEnum0(engine, enumHandle, 128, &entries, &returned) != ErrorSuccess ||
                    returned == 0 || entries is null)
                {
                    break;
                }

                try
                {
                    for (uint i = 0; i < returned; i++)
                    {
                        var f = entries[i];
                        if (f->subLayerKey != _subLayerKey)
                        {
                            continue;
                        }

                        if (!deletePermitsToo && f->action.type != FWP_ACTION_TYPE.FWP_ACTION_BLOCK)
                        {
                            continue;
                        }

                        if (PInvoke.FwpmFilterDeleteById0(engine, f->filterId) == ErrorSuccess)
                        {
                            deleted++;
                        }
                    }
                }
                finally
                {
                    var raw = (void*)entries;
                    PInvoke.FwpmFreeMemory0(&raw);
                }
            }
        }
        finally
        {
            PInvoke.FwpmFilterDestroyEnumHandle0(engine, enumHandle);
        }

        return deleted;
    }

    private unsafe void AddLoopbackPermitV4(FWPM_ENGINE_HANDLE engine, Guid layerKey, string name)
    {
        var addrAndMask = new FWP_V4_ADDR_AND_MASK
        {
            addr = 0x7F000000, // 127.0.0.0/8 host byte order
            mask = 0xFF000000
        };

        var cond = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_V4_ADDR_MASK,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { v4AddrMask = &addrAndMask }
            }
        };

        _ = AddSandboxFilter(engine, layerKey, name, "CoreGuard Sandbox Loopback V4", &cond, 1, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightLoopbackPermit);
    }

    private unsafe void AddLoopbackPermitV6(FWPM_ENGINE_HANDLE engine, Guid layerKey, string name)
    {
        var addrAndMask = new FWP_V6_ADDR_AND_MASK { prefixLength = 128 };
        addrAndMask.addr[15] = 1; // ::1/128

        var cond = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_V6_ADDR_MASK,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { v6AddrMask = &addrAndMask }
            }
        };

        _ = AddSandboxFilter(engine, layerKey, name, "CoreGuard Sandbox Loopback ::1", &cond, 1, FWP_ACTION_TYPE.FWP_ACTION_PERMIT, WeightLoopbackPermit);
    }

    private unsafe bool TryAddMappedLoopbackPermitV6(FWPM_ENGINE_HANDLE engine, Guid layerKey, string name)
    {
        // ::ffff:127.0.0.0/104 (dual-stack IPv4-mapped IPv6 loopback, Decision Q4).
        // Executed in an isolated best-effort transaction after the critical Sublayer-2 transaction commits,
        // and guarded against FWP_E_INVALID_PARAMETER / ERROR_INVALID_PARAMETER / FWP_E_INVALID_NET_MASK.
        var addrAndMask = new FWP_V6_ADDR_AND_MASK { prefixLength = 104 };
        addrAndMask.addr[10] = 0xFF;
        addrAndMask.addr[11] = 0xFF;
        addrAndMask.addr[12] = 0x7F;

        var cond = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_V6_ADDR_MASK,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { v6AddrMask = &addrAndMask }
            }
        };

        var res = TryAddSandboxFilter(
            engine,
            layerKey,
            name,
            "CoreGuard Sandbox Loopback ::ffff:127.0.0.0/104",
            &cond,
            1,
            FWP_ACTION_TYPE.FWP_ACTION_PERMIT,
            WeightLoopbackPermit,
            out _);

        if (res == ErrorSuccess)
        {
            return true;
        }

        if (res is FwpEInvalidParameter or ErrorInvalidParameter or FwpEInvalidNetMask)
        {
            logger.LogWarning(
                "WFP Offline Sandbox: BFE rejected IPv4-mapped IPv6 loopback permit '{Name}' with 0x{Code:X8}; continuing with IPv4 127.0.0.0/8 and IPv6 ::1/128 permits.",
                name,
                res);
            return false;
        }

        logger.LogWarning(
            "WFP Offline Sandbox: optional mapped loopback permit '{Name}' returned 0x{Code:X8}; continuing with IPv4 127.0.0.0/8 and IPv6 ::1/128 permits.",
            name,
            res);
        return false;
    }

    private unsafe ulong AddAppSandboxBlockFilter(
        FWPM_ENGINE_HANDLE engine,
        Guid layerKey,
        string name,
        string description,
        FWP_BYTE_BLOB* appIdBlob)
    {
        var cond = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_ALE_APP_ID,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE,
                Anonymous = new FWP_CONDITION_VALUE0._Anonymous_e__Union { byteBlob = appIdBlob }
            }
        };

        return AddSandboxFilter(engine, layerKey, name, description, &cond, 1, FWP_ACTION_TYPE.FWP_ACTION_BLOCK, WeightAppSandboxBlock);
    }

    private unsafe ulong AddSandboxFilter(
        FWPM_ENGINE_HANDLE engine,
        Guid layerKey,
        string name,
        string description,
        FWPM_FILTER_CONDITION0* conditions,
        uint conditionCount,
        FWP_ACTION_TYPE actionType,
        byte weight)
    {
        var res = TryAddSandboxFilter(engine, layerKey, name, description, conditions, conditionCount, actionType, weight, out var filterId);
        if (res != ErrorSuccess)
        {
            throw new InvalidOperationException($"FwpmFilterAdd0(Sandbox:'{name}') failed with 0x{res:X8}.");
        }

        return filterId;
    }

    private unsafe uint TryAddSandboxFilter(
        FWPM_ENGINE_HANDLE engine,
        Guid layerKey,
        string name,
        string description,
        FWPM_FILTER_CONDITION0* conditions,
        uint conditionCount,
        FWP_ACTION_TYPE actionType,
        byte weight,
        out ulong filterId)
    {
        var provKey = _providerKey;
        fixed (char* pName = name)
        fixed (char* pDesc = description)
        {
            var filter = new FWPM_FILTER0
            {
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = new PWSTR(pName),
                    description = new PWSTR(pDesc)
                },
                flags = FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT,
                providerKey = &provKey,
                layerKey = layerKey,
                subLayerKey = _subLayerKey,
                weight = new FWP_VALUE0
                {
                    type = FWP_DATA_TYPE.FWP_UINT8,
                    Anonymous = new FWP_VALUE0._Anonymous_e__Union { uint8 = weight }
                },
                numFilterConditions = conditionCount,
                filterCondition = conditions,
                action = new FWPM_ACTION0 { type = actionType }
            };

            ulong addedId = 0;
            var res = PInvoke.FwpmFilterAdd0(engine, &filter, default, &addedId);
            filterId = addedId;
            return res;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
        }

        StopNetEventMonitor();
        _dropChannel.Writer.TryComplete();
    }
}
