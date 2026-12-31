using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Service.Network;
using CoreGuard.Service.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.System.Threading;

namespace CoreGuard.Service.Processes;

public sealed record PendingNewAppCandidate(string Token, string DisplayName, string ExecutablePath);

public sealed record ProcessEnforcementBatchResult(
    List<BlockedEventRecord> BlockedEvents,
    List<PendingNewAppCandidate> PendingNewApps,
    List<BlockedOrQuarantinedAppEntry> InboxEntries,
    List<int> IoErrorRetryPids,
    CircuitBreakerTripNotice? CircuitBreakerTrip,
    List<AppTrustRule>? AutoDiscoveredRules = null,
    List<AppTrustRule>? StrictAutoLearnRules = null);

/// <summary>
/// Scans running Windows processes (via real-time ETW triggers and a 1s sweep), captures ParentProcessId
/// before short-lived parents exit, inspects PE VersionInfo, 4-state Authenticode/Catalog/MSIX signatures,
/// Mark-of-the-Web (:Zone.Identifier), Hybrid MFT-USN pre-baseline identity, WoW64-aware PEB CommandLine +
/// CurrentDirectory, Safe Self-Update, Scoped Installer Inheritance, Hardened Install Window, bounded
/// NtSuspendProcess on unknown post-watermark binaries, and side-by-side DLL sideloads.
/// </summary>
public sealed class WindowsProcessEnforcer(
    ILogger<WindowsProcessEnforcer> logger,
    AuthenticodeVerifier authenticodeVerifier,
    ProcessArtifactInspector artifactInspector,
    ProcessOriginInspector originInspector,
    BootHealthCircuitBreaker circuitBreaker,
    NtfsUsnOriginTracker usnOriginTracker,
    ScopedInstallerTracker scopedInstallerTracker,
    WfpOfflineSandboxManager wfpOfflineSandboxManager)
{
    private sealed record CachedVersionInfo(
        string? FileDescription,
        string? ProductName,
        string? OriginalFilename,
        string? CompanyName);

    private sealed record CachedPidIdentity(
        string GroupKey,
        string DisplayName,
        string? ExecutablePath,
        string? SignerCn,
        string? ProductName,
        bool IsTrustedSignedApp,
        long CapturedTickMs);

    private readonly record struct FinalPathResolution(
        string Path,
        bool PathResolutionFailed,
        NtfsFileIdentity? FileIdentity,
        bool HasExternalHardlink,
        IReadOnlyList<string>? HardlinkPaths,
        bool HasMultipleHardlinks = false);

    private readonly record struct PebProcessParameters(
        string? CommandLine,
        string? CurrentDirectory);

    private readonly record struct Sha256CacheKey(
        uint VolumeSerial,
        ulong FileId,
        long FileUsn,
        string? FallbackPath,
        long FallbackWriteTicks,
        long Length);

    private static readonly ConcurrentDictionary<int, byte> ServiceOwnedChildPids = new();
    private static readonly ConcurrentDictionary<(string Path, DateTime LastWriteUtc), CachedVersionInfo> VersionInfoCache = new();
    private static readonly ConcurrentDictionary<Sha256CacheKey, string> Sha256Cache = new();
    private const long MaxHashableFileBytes = 250L * 1024 * 1024;
    private const int ErrorAccessDenied = 5;
    private const int ErrorSharingViolation = 32;
    private const int ErrorLockViolation = 33;
    private const int ErrorInsufficientBuffer = 122;
    private const int MaxCommandLineReadBytes = 32_768;
    private const int ProcessBasicInformationClass = 0;
    private const int ProcessWow64InformationClass = 26;
    private const int MaxBoundedSuspendTimeoutMs = 500;

    private readonly ConcurrentDictionary<int, int> _parentPidByPid = new();
    private readonly ConcurrentDictionary<int, long> _liveCreateTimeTicksByPid = new();
    private readonly ConcurrentDictionary<int, (long CreateTimeTicks, long ExitedFileTimeUtc, long ExitedTickMs)> _recentExitedCreateTimeByPid = new();
    private readonly ConcurrentDictionary<(int Pid, long CreateTimeTicks), CachedPidIdentity> _pidIdentityCache = new();
    private readonly ConcurrentDictionary<(int Pid, long StartTicks, string ExePath), byte> _staticPreResumeChecked = new();
    private readonly ConcurrentDictionary<int, long> _ioErrorRetriedPids = new();
    private readonly ConcurrentDictionary<(int Pid, string GroupKey), long> _recentDryRunAuditTick = new();
    private readonly ConcurrentDictionary<string, byte> _autoLearnedRuleKeys = new(StringComparer.OrdinalIgnoreCase);

    public static void RegisterServiceOwnedPid(int pid) => ServiceOwnedChildPids[pid] = 1;
    public static void UnregisterServiceOwnedPid(int pid) => ServiceOwnedChildPids.TryRemove(pid, out _);

    public void RecordEtwProcessStart(int pid, int parentPid)
    {
        if (pid > 4 && parentPid > 4)
        {
            if (_parentPidByPid.Count > 8192)
            {
                _parentPidByPid.Clear();
            }

            _parentPidByPid[pid] = parentPid;
        }
    }

    public void RecordEtwProcessStop(int pid)
    {
        _parentPidByPid.TryRemove(pid, out _);
        _ioErrorRetriedPids.TryRemove(pid, out _);
        if (_liveCreateTimeTicksByPid.TryRemove(pid, out var createTicks))
        {
            _pidIdentityCache.TryRemove((pid, createTicks), out _);
            var nowUtc = DateTimeOffset.UtcNow;
            _recentExitedCreateTimeByPid[pid] = (createTicks, nowUtc.ToFileTime(), Environment.TickCount64);
            scopedInstallerTracker.RecordProcessStop(pid, createTicks, nowUtc);
        }

        circuitBreaker.ObserveProcessExit(pid);
    }

    public ProcessEnforcementBatchResult EnforceOnce(
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        bool isCircuitBreakerTrippedPersisted,
        IReadOnlyDictionary<string, string>? dynamicBlockedApps = null)
    {
        var events = new List<BlockedEventRecord>();
        var pendingNewApps = new List<PendingNewAppCandidate>();
        var inboxEntries = new List<BlockedOrQuarantinedAppEntry>();
        var ioErrorRetryPids = new List<int>();
        var autoDiscoveredRules = new List<AppTrustRule>();
        var strictAutoLearnRules = new List<AppTrustRule>();
        CircuitBreakerTripNotice? tripNotice = null;
        var currentPid = Environment.ProcessId;
        var utcNow = DateTimeOffset.UtcNow;
        var demoteTier6 = isCircuitBreakerTrippedPersisted || circuitBreaker.ShouldDemoteTier6ToAudit(utcNow);

        PruneEphemeralCachesIfNeeded();

        Process[] processes;
        try
        {
            processes = Process.GetProcesses();
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Process.GetProcesses failed.");
            return new ProcessEnforcementBatchResult(events, pendingNewApps, inboxEntries, ioErrorRetryPids, tripNotice, autoDiscoveredRules, strictAutoLearnRules);
        }

        var livePids = new HashSet<int>(processes.Length);
        foreach (var p in processes)
        {
            livePids.Add(p.Id);
        }

        circuitBreaker.PruneExitedTrackedShells(livePids);

        foreach (var proc in processes)
        {
            using (proc)
            {
                if (proc.Id == currentPid || proc.Id <= 4 ||
                    ServiceOwnedChildPids.ContainsKey(proc.Id) ||
                    IsServiceChildProcess(proc.Id, currentPid))
                {
                    continue;
                }

                if (dynamicBlockedApps is { Count: > 0 })
                {
                    var procToken = PolicyConfiguration.CanonicalAppToken(proc.ProcessName);
                    if (!string.IsNullOrEmpty(procToken) &&
                        !PolicyConfiguration.IsProtectedFromBlocking(proc.ProcessName) &&
                        dynamicBlockedApps.TryGetValue(procToken, out var blockSetReason))
                    {
                        try
                        {
                            proc.Kill(entireProcessTree: true);
                            events.Add(new BlockedEventRecord(
                                Guid.NewGuid(),
                                localNow,
                                BlockedEventKind.ProcessTerminated,
                                proc.ProcessName,
                                blockSetReason));
                            continue;
                        }
                        catch (Exception ex)
                        {
                            logger.LogDebug(ex, "Could not terminate Block Set app {Proc} PID={Pid}.", proc.ProcessName, proc.Id);
                        }
                    }
                }

                EvaluateAndEnforceProcess(
                    proc,
                    config,
                    localNow,
                    utcNow,
                    remoteUnmanagedBrowserTokens,
                    ref demoteTier6,
                    isRetryAttempt: false,
                    allowBoundedSuspend: false,
                    events,
                    pendingNewApps,
                    inboxEntries,
                    ioErrorRetryPids,
                    autoDiscoveredRules,
                    strictAutoLearnRules,
                    ref tripNotice);
            }
        }

        return new ProcessEnforcementBatchResult(events, pendingNewApps, inboxEntries, ioErrorRetryPids, tripNotice, autoDiscoveredRules, strictAutoLearnRules);
    }

    public ProcessEnforcementBatchResult EnforceSinglePid(
        int pid,
        int etwParentPid,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        bool isCircuitBreakerTrippedPersisted,
        bool isRetryAttempt = false,
        IReadOnlyDictionary<string, string>? dynamicBlockedApps = null)
    {
        var events = new List<BlockedEventRecord>();
        var pendingNewApps = new List<PendingNewAppCandidate>();
        var inboxEntries = new List<BlockedOrQuarantinedAppEntry>();
        var ioErrorRetryPids = new List<int>();
        var autoDiscoveredRules = new List<AppTrustRule>();
        var strictAutoLearnRules = new List<AppTrustRule>();
        CircuitBreakerTripNotice? tripNotice = null;
        var currentPid = Environment.ProcessId;
        var utcNow = DateTimeOffset.UtcNow;
        var demoteTier6 = isCircuitBreakerTrippedPersisted || circuitBreaker.ShouldDemoteTier6ToAudit(utcNow);

        if (etwParentPid > 4)
        {
            RecordEtwProcessStart(pid, etwParentPid);
        }

        if (pid <= 4 || pid == currentPid || ServiceOwnedChildPids.ContainsKey(pid) || IsServiceChildProcess(pid, currentPid))
        {
            return new ProcessEnforcementBatchResult(events, pendingNewApps, inboxEntries, ioErrorRetryPids, tripNotice, autoDiscoveredRules, strictAutoLearnRules);
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            if (dynamicBlockedApps is { Count: > 0 })
            {
                var procToken = PolicyConfiguration.CanonicalAppToken(proc.ProcessName);
                if (!string.IsNullOrEmpty(procToken) &&
                    !PolicyConfiguration.IsProtectedFromBlocking(proc.ProcessName) &&
                    dynamicBlockedApps.TryGetValue(procToken, out var blockSetReason))
                {
                    proc.Kill(entireProcessTree: true);
                    events.Add(new BlockedEventRecord(
                        Guid.NewGuid(),
                        localNow,
                        BlockedEventKind.ProcessTerminated,
                        proc.ProcessName,
                        blockSetReason));
                    return new ProcessEnforcementBatchResult(events, pendingNewApps, inboxEntries, ioErrorRetryPids, tripNotice, autoDiscoveredRules, strictAutoLearnRules);
                }
            }

            EvaluateAndEnforceProcess(
                proc,
                config,
                localNow,
                utcNow,
                remoteUnmanagedBrowserTokens,
                ref demoteTier6,
                isRetryAttempt,
                allowBoundedSuspend: !isRetryAttempt && !demoteTier6,
                events,
                pendingNewApps,
                inboxEntries,
                ioErrorRetryPids,
                autoDiscoveredRules,
                strictAutoLearnRules,
                ref tripNotice);
        }
        catch (Exception)
        {
            // Short-lived process exited before evaluation.
        }

        return new ProcessEnforcementBatchResult(events, pendingNewApps, inboxEntries, ioErrorRetryPids, tripNotice, autoDiscoveredRules, strictAutoLearnRules);
    }

    /// <summary>
    /// Bounded NtSuspendProcess guard (Decision 9): suspends ONLY unknown post-watermark non-Tier-0, non-PPL binaries
    /// and script hosts during ETW inspection, with guaranteed try/finally NtResumeProcess and a 500ms hard watchdog timer.
    /// </summary>
    private sealed class BoundedProcessSuspendGuard : IDisposable
    {
        private readonly object _sync = new();
        private readonly Microsoft.Win32.SafeHandles.SafeFileHandle? _handle;
        private readonly Timer? _watchdogTimer;
        private int _resumedOrKilled;
        private bool _disposed;

        private BoundedProcessSuspendGuard(Microsoft.Win32.SafeHandles.SafeFileHandle? handle, Timer? watchdogTimer)
        {
            _handle = handle;
            _watchdogTimer = watchdogTimer;
            if (handle is null)
            {
                _resumedOrKilled = 1;
            }
        }

        public static BoundedProcessSuspendGuard TrySuspendIfEligible(
            int pid,
            string? processName,
            string? rawImagePath,
            NtfsFileIdentity? fastIdentity,
            PolicyConfiguration config,
            NtfsUsnOriginTracker usnTracker)
        {
            if (!OperatingSystem.IsWindows() || pid <= 4 || string.IsNullOrWhiteSpace(processName))
            {
                return new BoundedProcessSuspendGuard(null, null);
            }

            var protecting = config.AppBlocker.EffectiveProtectionMode != AppProtectionMode.Off ||
                             config.AppBlocker.EffectiveUnsignedGuardMode == GuardEnforcementMode.Enforce ||
                             config.AppBlocker.EffectiveNewAppGuardEnforcementMode == GuardEnforcementMode.Enforce;
            if (!protecting)
            {
                return new BoundedProcessSuspendGuard(null, null);
            }

            var procToken = PolicyConfiguration.CanonicalAppToken(processName);
            if (procToken.StartsWith("coreguard", StringComparison.OrdinalIgnoreCase) ||
                PolicyConfiguration.IsProtectedFromBlocking(procToken))
            {
                // Only skip bounded suspend for Tier 0 protected tokens when their image path is genuinely in an
                // authentic protected OS / CoreGuard / Defender location — never for malware named svchost.exe or empty paths!
                if (!string.IsNullOrWhiteSpace(rawImagePath) && IsAuthenticTier0PathForSuspendSkip(rawImagePath))
                {
                    return new BoundedProcessSuspendGuard(null, null);
                }
            }

            var isScriptHost = ScriptAndLolBinInspector.IsScriptHostOrLolBin(processName);
            if (!isScriptHost)
            {
                // Never suspend authentic %SystemRoot% binaries or known pre-baseline binaries.
                if (!string.IsNullOrWhiteSpace(rawImagePath) &&
                    ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(rawImagePath))
                {
                    return new BoundedProcessSuspendGuard(null, null);
                }

                if (usnTracker.IsKnownPreBaselineFastPath(rawImagePath, fastIdentity))
                {
                    return new BoundedProcessSuspendGuard(null, null);
                }
            }

            Microsoft.Win32.SafeHandles.SafeFileHandle? suspendHandle = null;
            var suspended = false;
            try
            {
                suspendHandle = PInvoke.OpenProcess_SafeHandle(
                    PROCESS_ACCESS_RIGHTS.PROCESS_SUSPEND_RESUME,
                    false,
                    (uint)pid);
                if (suspendHandle is null || suspendHandle.IsInvalid)
                {
                    suspendHandle?.Dispose();
                    return new BoundedProcessSuspendGuard(null, null);
                }

                if (NtSuspendProcess(suspendHandle.DangerousGetHandle()) != 0)
                {
                    suspendHandle.Dispose();
                    return new BoundedProcessSuspendGuard(null, null);
                }

                suspended = true;
                BoundedProcessSuspendGuard? guard = null;
                var timer = new Timer(_ => guard?.ResumeIfNeeded(), null, Timeout.Infinite, Timeout.Infinite);
                guard = new BoundedProcessSuspendGuard(suspendHandle, timer);
                timer.Change(MaxBoundedSuspendTimeoutMs, Timeout.Infinite);
                return guard;
            }
            catch
            {
                if (suspended && suspendHandle is not null && !suspendHandle.IsInvalid)
                {
                    try { _ = NtResumeProcess(suspendHandle.DangerousGetHandle()); } catch { /* best effort */ }
                }

                suspendHandle?.Dispose();
                return new BoundedProcessSuspendGuard(null, null);
            }
        }

        public void MarkTerminated() => Interlocked.Exchange(ref _resumedOrKilled, 1);

        public void ResumeIfNeeded()
        {
            if (Interlocked.Exchange(ref _resumedOrKilled, 1) != 0)
            {
                return;
            }

            lock (_sync)
            {
                if (_disposed || _handle is null || _handle.IsInvalid)
                {
                    return;
                }

                try
                {
                    _ = NtResumeProcess(_handle.DangerousGetHandle());
                }
                catch
                {
                    // Process exited.
                }
            }
        }

        public void Dispose()
        {
            try
            {
                _watchdogTimer?.Change(Timeout.Infinite, Timeout.Infinite);
            }
            catch { /* ignore */ }

            ResumeIfNeeded();

            lock (_sync)
            {
                if (_disposed) return;
                _disposed = true;
                _watchdogTimer?.Dispose();
                _handle?.Dispose();
            }
        }
    }

    private void EvaluateAndEnforceProcess(
        Process proc,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        DateTimeOffset utcNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        ref bool demoteTier6,
        bool isRetryAttempt,
        bool allowBoundedSuspend,
        List<BlockedEventRecord> events,
        List<PendingNewAppCandidate> pendingNewAppCandidates,
        List<BlockedOrQuarantinedAppEntry> inboxEntries,
        List<int> ioErrorRetryPids,
        List<AppTrustRule> autoDiscoveredRules,
        List<AppTrustRule> strictAutoLearnRules,
        ref CircuitBreakerTripNotice? tripNotice)
    {
        // Fast pre-check for Decision 9 bounded NtSuspendProcess on ETW ProcessStart.
        string? preName = null;
        string? prePath = null;
        FinalPathResolution? preResolved = null;
        BoundedProcessSuspendGuard? suspendGuard = null;
        try
        {
            if (allowBoundedSuspend)
            {
                try { preName = proc.ProcessName; } catch { return; }
                prePath = TryQueryProcessImagePath(proc.Id);
                if (!string.IsNullOrWhiteSpace(prePath))
                {
                    preResolved = TryResolveFinalPath(prePath);
                }

                suspendGuard = BoundedProcessSuspendGuard.TrySuspendIfEligible(
                    proc.Id,
                    preName,
                    preResolved?.Path ?? prePath,
                    preResolved?.FileIdentity,
                    config,
                    usnOriginTracker);
            }

            var info = InspectProcess(
                proc,
                config,
                localNow,
                utcNow,
                preName,
                preResolved,
                out var createTimeTicks,
                out var lastWriteUtc,
                out var ioPath,
                out var sigError,
                out var sigSource,
                out var fileIdentity,
                out var autoRegisterInstallerChild);
            if (info is null)
            {
                return;
            }

            if (!isRetryAttempt && !info.PathResolutionFailed)
            {
                var shellTrip = circuitBreaker.ObserveProcessStart(
                    proc.Id,
                    info.ProcessName,
                    utcNow,
                    info.ExecutablePath,
                    info.EffectiveSignatureStatus,
                    info.AuthenticodeSigner);
                if (shellTrip is not null)
                {
                    tripNotice ??= shellTrip;
                    demoteTier6 = true;
                }
            }

            // Handle IndeterminateIoError: NEVER kill, log diagnostic warning, and schedule at most 1 async retry.
            if (info.EffectiveSignatureStatus == SignatureVerificationStatus.IndeterminateIoError)
            {
                if (!isRetryAttempt && _ioErrorRetriedPids.TryAdd(proc.Id, Environment.TickCount64))
                {
                    logger.LogWarning(
                        "Signature verification returned IndeterminateIoError (hr=0x{Hr:X8}, src={Src}) for PID={Pid} ({Name}) at {Path}; sparing process and scheduling 1 async retry.",
                        sigError, sigSource ?? "unknown", proc.Id, info.ProcessName, info.ExecutablePath ?? "(unknown)");
                    ioErrorRetryPids.Add(proc.Id);
                }
                else
                {
                    logger.LogDebug(
                        "Signature verification still IndeterminateIoError for PID={Pid} ({Name}); continuing without killing.",
                        proc.Id, info.ProcessName);
                }
            }

            var groupKey = AppGroupKeyBuilder.ComputeGroupKey(info);
            var displayName = AppGroupKeyBuilder.ResolveFriendlyDisplayName(info);
            var signerCnForCache = info.EffectiveSignatureStatus == SignatureVerificationStatus.Valid
                ? AppGroupKeyBuilder.ExtractSignerCommonName(info.AuthenticodeSigner)
                : null;

            var decision = ProcessPolicyEvaluator.Evaluate(
                info,
                config,
                localNow,
                remoteUnmanagedBrowserTokens,
                tier6DemotedToAudit: demoteTier6);

            var isTrustedSignedApp = !decision.ShouldTerminate &&
                                     !decision.ShouldOfflineSandbox &&
                                     info.EffectiveSignatureStatus == SignatureVerificationStatus.Valid &&
                                     !string.IsNullOrWhiteSpace(signerCnForCache) &&
                                     (info.IsPreBaselineVerified || info.IsSafeSelfUpdate || decision.MatchedRule is ProcessRuleId.Tier5UnifiedTrustAllowlist or ProcessRuleId.Tier0OsSafetyWall);

            if (createTimeTicks > 0)
            {
                _liveCreateTimeTicksByPid[proc.Id] = createTimeTicks;
                _pidIdentityCache[(proc.Id, createTimeTicks)] = new CachedPidIdentity(
                    groupKey,
                    displayName,
                    info.ExecutablePath,
                    signerCnForCache,
                    info.ProductName?.Trim(),
                    isTrustedSignedApp,
                    Environment.TickCount64);
            }

            // Signed-Only WFP Offline Sandbox (Decisions Q1, Q3, Q4):
            // Commit the 4 Sublayer-2 WFP filters BEFORE calling NtResumeProcess so zero first-packet race can occur.
            // Fails closed to Process-Kill if WFP sandboxing fails for any reason.
            if (decision.ShouldOfflineSandbox && !decision.ShouldTerminate)
            {
                var sandboxInfo = info;
                if (string.IsNullOrWhiteSpace(sandboxInfo.Sha256Hash) &&
                    !string.IsNullOrWhiteSpace(ioPath) &&
                    !string.IsNullOrWhiteSpace(sandboxInfo.ExecutablePath) &&
                    lastWriteUtc != default)
                {
                    var computedHash = TryComputeCachedSha256(ioPath, sandboxInfo.ExecutablePath, lastWriteUtc);
                    if (!string.IsNullOrWhiteSpace(computedHash))
                    {
                        sandboxInfo = sandboxInfo with { Sha256Hash = computedHash };
                        groupKey = AppGroupKeyBuilder.ComputeGroupKey(sandboxInfo);
                    }
                }

                string? sandboxParentDisplay = null;
                if (sandboxInfo.ParentProcessId is { } sParentPid &&
                    TryGetVerifiedParentIdentity(sParentPid, createTimeTicks) is { } sParentIdent)
                {
                    sandboxParentDisplay = sParentIdent.DisplayName;
                }

                var sandboxSignerCn = AppGroupKeyBuilder.ExtractSignerCommonName(sandboxInfo.AuthenticodeSigner);
                var sandboxInstallRoot = AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(sandboxInfo.ExecutablePath);
                var sandboxCanTrustFolder = !string.IsNullOrWhiteSpace(sandboxInstallRoot) &&
                                            AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(sandboxInstallRoot) &&
                                            !sandboxInfo.HasExternalHardlink &&
                                            !sandboxInfo.PathResolutionFailed;
                var sandboxShadowWarn = ProcessPolicyEvaluator.DetectTier3ShadowingWarning(sandboxInfo, config, localNow);

                var runtimeMeta = new SandboxedAppRuntimeMeta(
                    GroupKey: groupKey,
                    DisplayName: displayName,
                    ExecutablePath: sandboxInfo.ExecutablePath ?? sandboxInfo.ProcessName,
                    SignerCn: sandboxSignerCn,
                    ProductName: sandboxInfo.ProductName?.Trim(),
                    PackageFamilyName: AppGroupKeyBuilder.TryResolvePackageFamilyName(sandboxInfo.PackageFamilyName, sandboxInfo.ExecutablePath),
                    SignatureStatus: sandboxInfo.EffectiveSignatureStatus,
                    MotwZoneId: sandboxInfo.MotwZoneId,
                    MotwHostUrl: sandboxInfo.MotwHostUrl,
                    Sha256Hash: sandboxInfo.Sha256Hash,
                    LiveProcessId: proc.Id,
                    LiveCreateTimeTicks: createTimeTicks,
                    ParentAppGroupKey: sandboxInfo.ParentAppGroupKey,
                    ParentDisplayName: sandboxParentDisplay,
                    CanTrustInstallFolder: sandboxCanTrustFolder,
                    InstallFolderRoot: sandboxCanTrustFolder ? sandboxInstallRoot : null,
                    RequiresMegaPublisherWarning: AppGroupKeyBuilder.IsMegaPublisher(sandboxSignerCn),
                    ShadowedByExplicitRuleWarning: sandboxShadowWarn);

                var sandboxCommitted = !string.IsNullOrWhiteSpace(sandboxInfo.ExecutablePath) &&
                                       wfpOfflineSandboxManager.EnsureAppSandboxed(
                                           sandboxInfo.ExecutablePath,
                                           sandboxInfo.HardlinkPaths,
                                           fileIdentity,
                                           runtimeMeta,
                                           isPreEmptive: false);

                if (sandboxCommitted)
                {
                    // Release bounded suspend ONLY AFTER Sublayer-2 WFP filters are committed in kernel BFE!
                    suspendGuard?.ResumeIfNeeded();

                    // Zero popups / zero Inbox noise while app stays offline (Decision Q1/Q4/Q6) when WFP NetEvent
                    // monitor is active. If NetEvent monitor failed to start on this host, surface once in Inbox so
                    // the user can still click "Allow Internet Access".
                    if (!wfpOfflineSandboxManager.IsNetEventMonitorActive)
                    {
                        var throttleKey = (proc.Id, groupKey);
                        var nowTick = Environment.TickCount64;
                        if (!_recentDryRunAuditTick.TryGetValue(throttleKey, out var prevTick) ||
                            nowTick - prevTick >= 300_000)
                        {
                            _recentDryRunAuditTick[throttleKey] = nowTick;
                            inboxEntries.Add(new BlockedOrQuarantinedAppEntry
                            {
                                GroupKey = groupKey,
                                DisplayName = displayName,
                                MatchedRule = ProcessRuleId.Tier6OfflineSandbox,
                                RuleBadge = "Blocked from internet",
                                RuleExplanation = decision.Reason ?? $"Kept offline in CoreGuard WFP Sandbox ({sandboxInfo.ProcessName}).",
                                WasDryRunAudit = false,
                                IsReversibleViaAllow = true,
                                SampleExecutablePath = sandboxInfo.ExecutablePath ?? sandboxInfo.ProcessName,
                                ParentAppGroupKey = sandboxInfo.ParentAppGroupKey,
                                ParentDisplayName = sandboxParentDisplay,
                                SignerCn = sandboxSignerCn,
                                ProductName = sandboxInfo.ProductName?.Trim(),
                                PackageFamilyName = runtimeMeta.PackageFamilyName,
                                SignatureStatus = sandboxInfo.EffectiveSignatureStatus,
                                MotwZoneId = sandboxInfo.MotwZoneId,
                                MotwHostUrl = sandboxInfo.MotwHostUrl,
                                Sha256Hash = sandboxInfo.Sha256Hash,
                                HitCount = 1,
                                FirstSeenUtc = utcNow,
                                LastSeenUtc = utcNow,
                                ReadyToAllowAtUtc = utcNow,
                                CanTrustInstallFolder = sandboxCanTrustFolder,
                                InstallFolderRoot = sandboxCanTrustFolder ? sandboxInstallRoot : null,
                                RequiresMegaPublisherWarning = runtimeMeta.RequiresMegaPublisherWarning,
                                ShadowedByExplicitRuleWarning = sandboxShadowWarn,
                                IsOfflineSandboxed = true,
                                LiveProcessId = proc.Id
                            });
                        }
                    }

                    return;
                }

                // Fail-closed: if WFP Offline Sandbox could not commit filters, fall back to Process-Kill!
                logger.LogWarning(
                    "WFP Offline Sandbox could not commit filters for PID={Pid} ({Name}); failing closed to Process-Kill.",
                    proc.Id, sandboxInfo.ProcessName);
                decision = new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: $"WFP Offline Sandbox unavailable for {sandboxInfo.ProcessName}; terminated fail-closed.",
                    EventKind: BlockedEventKind.ProcessTerminated,
                    MatchedRule: ProcessRuleId.Tier6NewAppQuarantine,
                    ShouldQueuePendingApproval: true,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: true,
                    RuleBadge: sandboxInfo.MotwZoneId >= 3 ? "Downloaded App" : "New App",
                    ShouldOfflineSandbox: false);
            }

            if (!decision.ShouldTerminate)
            {
                // If Pre-Emptive USN Watcher previously added Sublayer-2 filters for a file (or its hardlink aliases)
                // that turned out to be allowed (Scoped Installer child, Safe Self-Update, approved AppTrustRule,
                // Install Window, Dev Workspace), release those filters BEFORE resuming the process!
                if (!string.IsNullOrWhiteSpace(info.ExecutablePath) &&
                    wfpOfflineSandboxManager.IsPathSandboxed(info.ExecutablePath))
                {
                    wfpOfflineSandboxManager.RemoveAppSandbox(
                        info.ExecutablePath,
                        $"Allowed by policy ({decision.MatchedRule})");
                }

                if (info.HardlinkPaths is { Count: > 1 })
                {
                    foreach (var alias in info.HardlinkPaths)
                    {
                        if (!string.IsNullOrWhiteSpace(alias) &&
                            wfpOfflineSandboxManager.IsPathSandboxed(alias))
                        {
                            wfpOfflineSandboxManager.RemoveAppSandbox(
                                alias,
                                $"Allowed by policy hardlink ({decision.MatchedRule})");
                        }
                    }
                }

                // Release bounded suspend immediately once allowed!
                suspendGuard?.ResumeIfNeeded();

                if (info.IsPreBaselineVerified)
                {
                    usnOriginTracker.RecordVerifiedPreBaselineLaunch(info, fileIdentity);

                    // Strict Lockdown Auto-Learn (Decision 8): silently promote ONLY pre-existing verified apps!
                    if (config.AppBlocker.EffectiveProtectionMode == AppProtectionMode.StrictLockdown &&
                        config.AppBlocker.StrictAutoLearn.IsActive &&
                        !config.AppBlocker.StrictAutoLearn.IsPromotedToFullStrict &&
                        !string.IsNullOrWhiteSpace(info.ExecutablePath) &&
                        decision.MatchedRule != ProcessRuleId.Tier0OsSafetyWall &&
                        decision.MatchedRule != ProcessRuleId.Tier5UnifiedTrustAllowlist &&
                        _autoLearnedRuleKeys.TryAdd(groupKey, 1))
                    {
                        var rule = usnOriginTracker.BuildScopedTrustRuleForInstalledExecutable(
                            info.ExecutablePath,
                            fileIdentity is { HasUsn: true } fi ? fi.FileUsn : null,
                            fileIdentity?.VolumeUsnJournalId,
                            utcNow);
                        if (rule is not null)
                        {
                            strictAutoLearnRules.Add(rule);
                        }
                    }
                }

                // Scoped Installer Inheritance auto-registration (Decision 5)
                if (autoRegisterInstallerChild &&
                    !string.IsNullOrWhiteSpace(info.ExecutablePath) &&
                    !ProcessPolicyEvaluator.IsHighRiskDropZonePath(info.ExecutablePath) &&
                    !ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(info.ExecutablePath) &&
                    _autoLearnedRuleKeys.TryAdd("inst:" + groupKey, 1))
                {
                    var rule = usnOriginTracker.BuildScopedTrustRuleForInstalledExecutable(
                        info.ExecutablePath,
                        fileIdentity is { HasUsn: true } fi ? fi.FileUsn : null,
                        fileIdentity?.VolumeUsnJournalId,
                        utcNow);
                    if (rule is not null)
                    {
                        autoDiscoveredRules.Add(rule);
                    }
                }
            }

            if (!decision.ShouldTerminate && !decision.ShouldRecordInInbox)
            {
                return;
            }

            // Enrich SHA-256 on-demand when recording into Inbox or killing so binary:<sha256> grouping is exact.
            var enrichedInfo = info;
            if (string.IsNullOrWhiteSpace(enrichedInfo.Sha256Hash) &&
                !string.IsNullOrWhiteSpace(ioPath) &&
                !string.IsNullOrWhiteSpace(enrichedInfo.ExecutablePath) &&
                lastWriteUtc != default)
            {
                var computedHash = TryComputeCachedSha256(ioPath, enrichedInfo.ExecutablePath, lastWriteUtc);
                if (!string.IsNullOrWhiteSpace(computedHash))
                {
                    enrichedInfo = enrichedInfo with { Sha256Hash = computedHash };
                    groupKey = AppGroupKeyBuilder.ComputeGroupKey(enrichedInfo);
                    if (createTimeTicks > 0)
                    {
                        _pidIdentityCache[(proc.Id, createTimeTicks)] = new CachedPidIdentity(
                            groupKey,
                            displayName,
                            enrichedInfo.ExecutablePath,
                            signerCnForCache,
                            enrichedInfo.ProductName?.Trim(),
                            isTrustedSignedApp,
                            Environment.TickCount64);
                    }
                }
            }

            string? parentDisplayName = null;
            if (enrichedInfo.ParentProcessId is { } parentPid &&
                TryGetVerifiedParentIdentity(parentPid, createTimeTicks) is { } parentIdentity)
            {
                parentDisplayName = parentIdentity.DisplayName;
            }

            if (decision.ShouldRecordInInbox)
            {
                var shouldEmitInbox = true;
                if (decision.IsDryRunAudit)
                {
                    var throttleKey = (proc.Id, groupKey);
                    var nowTick = Environment.TickCount64;
                    if (_recentDryRunAuditTick.TryGetValue(throttleKey, out var prevTick) &&
                        nowTick - prevTick < 300_000)
                    {
                        shouldEmitInbox = false;
                    }
                    else
                    {
                        _recentDryRunAuditTick[throttleKey] = nowTick;
                    }
                }

                if (shouldEmitInbox)
                {
                    var signerCn = AppGroupKeyBuilder.ExtractSignerCommonName(enrichedInfo.AuthenticodeSigner);
                    var installRoot = AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(enrichedInfo.ExecutablePath);
                    var canTrustFolder = !string.IsNullOrWhiteSpace(installRoot) &&
                                         AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(installRoot) &&
                                         !enrichedInfo.HasExternalHardlink &&
                                         !enrichedInfo.PathResolutionFailed &&
                                         !(enrichedInfo.EffectiveSignatureStatus != SignatureVerificationStatus.Valid &&
                                           AppGroupKeyBuilder.IsUserWritableInstallFolder(installRoot));
                    var shadowWarning = decision.IsReversibleViaAllow
                        ? ProcessPolicyEvaluator.DetectTier3ShadowingWarning(enrichedInfo, config, localNow)
                        : null;

                    inboxEntries.Add(new BlockedOrQuarantinedAppEntry
                    {
                        GroupKey = groupKey,
                        DisplayName = displayName,
                        MatchedRule = decision.MatchedRule,
                        RuleBadge = decision.RuleBadge ?? decision.MatchedRule.ToString(),
                        RuleExplanation = decision.Reason ?? "Matched CoreGuard policy.",
                        WasDryRunAudit = decision.IsDryRunAudit,
                        IsReversibleViaAllow = decision.IsReversibleViaAllow,
                        DeepLinkSection = decision.DeepLinkSection,
                        SampleExecutablePath = enrichedInfo.ExecutablePath ?? enrichedInfo.ProcessName,
                        ParentAppGroupKey = enrichedInfo.ParentAppGroupKey,
                        ParentDisplayName = parentDisplayName,
                        SignerCn = signerCn,
                        ProductName = enrichedInfo.ProductName?.Trim(),
                        PackageFamilyName = AppGroupKeyBuilder.TryResolvePackageFamilyName(enrichedInfo.PackageFamilyName, enrichedInfo.ExecutablePath),
                        SignatureStatus = enrichedInfo.EffectiveSignatureStatus,
                        MotwZoneId = enrichedInfo.MotwZoneId,
                        MotwHostUrl = enrichedInfo.MotwHostUrl,
                        Sha256Hash = enrichedInfo.Sha256Hash,
                        HitCount = 1,
                        FirstSeenUtc = utcNow,
                        LastSeenUtc = utcNow,
                        ReadyToAllowAtUtc = utcNow,
                        CanTrustInstallFolder = canTrustFolder,
                        InstallFolderRoot = canTrustFolder ? installRoot : null,
                        RequiresMegaPublisherWarning = AppGroupKeyBuilder.IsMegaPublisher(signerCn),
                        ShadowedByExplicitRuleWarning = shadowWarning
                    });
                }
            }

            if (!decision.ShouldTerminate)
            {
                if (decision.IsDryRunAudit)
                {
                    logger.LogInformation("AuditLearning dry-run hit PID={Pid} ({Name}) [{GroupKey}]: {Reason}",
                        proc.Id, enrichedInfo.ProcessName, groupKey, decision.Reason);
                }

                return;
            }

            if (decision.ShouldQueuePendingApproval)
            {
                var token = PolicyConfiguration.CanonicalAppToken(enrichedInfo.ProcessName);
                if (!string.IsNullOrEmpty(token))
                {
                    pendingNewAppCandidates.Add(new PendingNewAppCandidate(
                        token,
                        enrichedInfo.ProcessName,
                        enrichedInfo.ExecutablePath ?? enrichedInfo.ProcessName));
                }
            }

            try
            {
                proc.Kill(entireProcessTree: true);
                suspendGuard?.MarkTerminated();
                var record = new BlockedEventRecord(
                    Guid.NewGuid(),
                    localNow,
                    decision.EventKind,
                    enrichedInfo.ProcessName,
                    decision.Reason ?? "Terminated by CoreGuard Process Enforcer.",
                    GroupKey: groupKey);
                events.Add(record);
                logger.LogInformation("Terminated process tree PID={Pid} ({Name}) [{Rule}]: {Reason}",
                    proc.Id, enrichedInfo.ProcessName, decision.MatchedRule, record.Reason);

                var killTrip = circuitBreaker.ObserveCoreGuardProcessKill(enrichedInfo, decision);
                if (killTrip is not null)
                {
                    tripNotice ??= killTrip;
                }
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Could not terminate PID={Pid} ({Name}).", proc.Id, enrichedInfo.ProcessName);
            }
        }
        finally
        {
            // Guaranteed NtResumeProcess on every non-killed exit path (Decision 9).
            suspendGuard?.Dispose();
        }
    }

    private ProcessInspectionInfo? InspectProcess(
        Process proc,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        DateTimeOffset utcNow,
        string? preQueriedName,
        FinalPathResolution? preResolvedPath,
        out long createTimeTicks,
        out DateTime lastWriteUtc,
        out string? ioPath,
        out int sigTrustError,
        out string? sigSource,
        out NtfsFileIdentity? fileIdentity,
        out bool autoRegisterInstallerChild)
    {
        createTimeTicks = TryQueryProcessCreateTimeUtcTicks(proc.Id);
        lastWriteUtc = default;
        ioPath = null;
        sigTrustError = 0;
        sigSource = null;
        fileIdentity = null;
        autoRegisterInstallerChild = false;

        string name;
        if (!string.IsNullOrWhiteSpace(preQueriedName))
        {
            name = preQueriedName;
        }
        else
        {
            try
            {
                name = proc.ProcessName;
            }
            catch (Exception)
            {
                return null;
            }
        }

        int? parentPid = null;
        if (_parentPidByPid.TryGetValue(proc.Id, out var cachedParentPid) && cachedParentPid > 4)
        {
            parentPid = cachedParentPid;
        }
        else if (TryQueryParentProcessId(proc.Id) is { } queriedParent && queriedParent > 4)
        {
            parentPid = queriedParent;
            _parentPidByPid[proc.Id] = queriedParent;
        }

        long parentCreateTimeTicks = 0;
        string? parentAppGroupKey = null;
        string? parentExecutablePath = null;
        string? parentSignerCn = null;
        string? parentProductName = null;
        var parentIsTrustedSignedApp = false;
        if (parentPid is { } ppid)
        {
            parentCreateTimeTicks = TryQueryProcessCreateTimeUtcTicks(ppid);
            if (parentCreateTimeTicks <= 0 &&
                createTimeTicks > 0 &&
                _recentExitedCreateTimeByPid.TryGetValue(ppid, out var exitedParent) &&
                exitedParent.CreateTimeTicks > 0 &&
                exitedParent.CreateTimeTicks <= createTimeTicks &&
                createTimeTicks <= exitedParent.ExitedFileTimeUtc + TimeSpan.FromSeconds(2).Ticks)
            {
                // Recover verified (ParentPid, ParentCreateTimeTicks) for short-lived installer parents that exited
                // immediately after spawning their child, enabling ScopedInstallerTracker._recentParentMembers grace.
                parentCreateTimeTicks = exitedParent.CreateTimeTicks;
            }

            var parentIdent = TryGetVerifiedParentIdentity(ppid, createTimeTicks) ??
                              TryResolveRunningParentIdentity(ppid, createTimeTicks);
            if (parentIdent is not null)
            {
                parentAppGroupKey = parentIdent.GroupKey;
                parentExecutablePath = parentIdent.ExecutablePath;
                parentSignerCn = parentIdent.SignerCn;
                parentProductName = parentIdent.ProductName;
                parentIsTrustedSignedApp = parentIdent.IsTrustedSignedApp;
            }
        }

        string? exePath = null;
        string? fileDesc = null;
        string? productName = null;
        string? origFile = null;
        string? company = null;
        bool? authenticodeValid = null;
        SignatureVerificationStatus sigStatus = SignatureVerificationStatus.Unknown;
        string? authenticodeSigner = null;
        string? authenticodeThumbprint = null;
        string? packageFamilyName = null;
        var hasBrowserEngine = false;
        var hasWebView2 = false;
        string? suspiciousSideloadDllPath = null;
        string? suspiciousSideloadReason = null;
        bool? isElevated = null;
        string? sha256Hash = null;
        string? commandLine = null;
        string? currentDirectory = null;
        string? scriptOrLolBinBlockReason = null;
        int? motwZoneId = null;
        string? motwHostUrl = null;
        var driveKind = ProcessDriveKind.Unknown;
        var hasExternalHardlink = false;
        var hasMultipleHardlinks = false;
        IReadOnlyList<string>? hardlinkPaths = null;
        var pathResolutionFailed = false;

        if (preResolvedPath is { } preRes)
        {
            exePath = preRes.Path;
            pathResolutionFailed = preRes.PathResolutionFailed;
            fileIdentity = preRes.FileIdentity;
            hasExternalHardlink = preRes.HasExternalHardlink;
            hasMultipleHardlinks = preRes.HasMultipleHardlinks;
            hardlinkPaths = preRes.HardlinkPaths;
            driveKind = originInspector.ResolveDriveKind(exePath);
        }
        else
        {
            var isWow64 = Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess;
            try
            {
                exePath = TryQueryProcessImagePath(proc.Id);
            }
            catch (Exception)
            {
                // Protected or exiting process.
            }

            if (string.IsNullOrEmpty(exePath) && !isWow64)
            {
                try
                {
                    exePath = proc.MainModule?.FileName;
                }
                catch (Exception)
                {
                    // Protected/exiting process where MainModule is inaccessible.
                }
            }

            if (!string.IsNullOrWhiteSpace(exePath))
            {
                var resolved = TryResolveFinalPath(exePath);
                exePath = resolved.Path;
                pathResolutionFailed = resolved.PathResolutionFailed;
                fileIdentity = resolved.FileIdentity;
                hasExternalHardlink = resolved.HasExternalHardlink;
                hasMultipleHardlinks = resolved.HasMultipleHardlinks;
                hardlinkPaths = resolved.HardlinkPaths;
                driveKind = originInspector.ResolveDriveKind(exePath);
            }
        }

        ioPath = ToLongFileIoPath(exePath);
        var fileExists = false;
        if (!string.IsNullOrEmpty(ioPath))
        {
            try
            {
                fileExists = File.Exists(ioPath);
                if (fileExists)
                {
                    lastWriteUtc = File.GetLastWriteTimeUtc(ioPath);
                }
            }
            catch (Exception)
            {
                fileExists = false;
            }
        }

        if (fileExists && exePath is not null && ioPath is not null)
        {
            try
            {
                var cacheKey = (exePath, lastWriteUtc);
                if (!VersionInfoCache.TryGetValue(cacheKey, out var cached))
                {
                    if (VersionInfoCache.Count > 4096)
                    {
                        VersionInfoCache.Clear();
                    }

                    var vi = FileVersionInfo.GetVersionInfo(ioPath);
                    cached = new CachedVersionInfo(vi.FileDescription, vi.ProductName, vi.OriginalFilename, vi.CompanyName);
                    VersionInfoCache[cacheKey] = cached;
                }

                fileDesc = cached.FileDescription;
                productName = cached.ProductName;
                origFile = cached.OriginalFilename;
                company = cached.CompanyName;
            }
            catch (Exception)
            {
                // Ignore version info read errors.
            }
        }

        var isSystemWindowsBinary = !string.IsNullOrEmpty(exePath) &&
                                    ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(exePath);

        if (ShouldInspectCommandLine(name, origFile, config))
        {
            try
            {
                var pebParams = TryReadProcessPebParameters(proc.Id);
                commandLine = pebParams.CommandLine;
                currentDirectory = pebParams.CurrentDirectory;
            }
            catch (Exception)
            {
                // Protected/exiting process where PEB memory cannot be read.
            }
        }

        var unifiedProtectionActive = config.AppBlocker.EffectiveProtectionMode is AppProtectionMode.SmartProtection or AppProtectionMode.StrictLockdown;
        var unsignedActive = config.AppBlocker.EffectiveUnsignedGuardMode != GuardEnforcementMode.Off;
        var newAppActive = config.AppBlocker.EffectiveNewAppGuardEnforcementMode != GuardEnforcementMode.Off;
        var webViewOrHeuristicActive =
            config.BrowserHardening.BlockEmbeddedWebViewApps ||
            (config.BrowserHardening.BlockUnmanagedBrowsers && config.BrowserHardening.AutoDetectHeuristicBrowsers);

        if (fileExists && exePath is not null && ioPath is not null)
        {
            if (!isSystemWindowsBinary && (unsignedActive || newAppActive || unifiedProtectionActive))
            {
                var motw = originInspector.ReadMarkOfTheWeb(exePath, lastWriteUtc.Ticks);
                motwZoneId = motw.ZoneId;
                motwHostUrl = motw.HostUrl;
            }

            var hasSigRule = NeedsSignatureRule(config);
            // ALWAYS verify signatures on %SystemRoot% and WindowsApps too (cached by VolumeSerial, FileId, FileUsn, Pfn)
            // so tampered, unsigned, or third-party-signed binaries can NEVER hide inside %SystemRoot% or WindowsApps.
            var needsSignatureCheck =
                hasSigRule ||
                unsignedActive ||
                newAppActive ||
                unifiedProtectionActive ||
                config.BrowserHardening.BlockUnmanagedBrowsers ||
                config.BrowserHardening.AutoDetectHeuristicBrowsers ||
                config.BrowserHardening.BlockEmbeddedWebViewApps ||
                (isSystemWindowsBinary && config.HasActiveRestrictions);
            if (needsSignatureCheck)
            {
                try
                {
                    var sig = authenticodeVerifier.VerifyFile(ioPath, packageFamilyName, fileIdentity);
                    sigStatus = sig.Status;
                    sigTrustError = sig.Win32TrustError;
                    sigSource = sig.VerificationSource;
                    authenticodeValid = sig.Status switch
                    {
                        SignatureVerificationStatus.Valid => true,
                        SignatureVerificationStatus.Unsigned or SignatureVerificationStatus.Tampered => false,
                        _ => null
                    };
                    authenticodeSigner = sig.SignerSubject;
                    authenticodeThumbprint = sig.ThumbprintSha1;
                }
                catch (Exception)
                {
                    sigStatus = SignatureVerificationStatus.IndeterminateIoError;
                }
            }

            var checkDllSideloads = unifiedProtectionActive && !isSystemWindowsBinary;
            var hostSignerCn = sigStatus == SignatureVerificationStatus.Valid
                ? AppGroupKeyBuilder.ExtractSignerCommonName(authenticodeSigner)
                : null;

            // Fail-closed elevation check (Decision Q1) for signed-only Offline Sandbox eligibility.
            if (!isSystemWindowsBinary &&
                unifiedProtectionActive &&
                sigStatus == SignatureVerificationStatus.Valid &&
                config.AppBlocker.EffectiveProtectionMode == AppProtectionMode.SmartProtection &&
                config.AppBlocker.EffectiveUnknownSignedAppBehavior == UnknownSignedAppHandling.KeepOffline)
            {
                isElevated = TryIsProcessElevated(proc.Id);
            }

            // Hybrid Pre-Resume Static DLL Sideload & Static Browser/WebView2 Gate (Decision Q2):
            // Runs once per (pid, startTicks, exePath) instead of re-enumerating up to 80 side-by-side DLLs every 1s.
            var staticKey = (proc.Id, createTimeTicks, exePath.ToLowerInvariant());
            if (!isSystemWindowsBinary && (checkDllSideloads || webViewOrHeuristicActive) && _staticPreResumeChecked.TryAdd(staticKey, 1))
            {
                if (_staticPreResumeChecked.Count > 2048)
                {
                    _staticPreResumeChecked.Clear();
                }
                try
                {
                    var staticArtifacts = artifactInspector.InspectStaticPreResumeArtifacts(
                        exePath,
                        lastWriteUtc,
                        isHostSigned: sigStatus == SignatureVerificationStatus.Valid,
                        hostSignerCn: hostSignerCn,
                        developerWorkspaces: config.AppBlocker.DeveloperWorkspaces);
                    if (staticArtifacts.HasEmbeddedBrowserEngine) hasBrowserEngine = true;
                    if (staticArtifacts.HasWebView2Engine) hasWebView2 = true;
                    if (checkDllSideloads && !string.IsNullOrWhiteSpace(staticArtifacts.SuspiciousSideloadDllPath))
                    {
                        suspiciousSideloadDllPath = staticArtifacts.SuspiciousSideloadDllPath;
                        suspiciousSideloadReason = staticArtifacts.SuspiciousSideloadReason;
                    }
                }
                catch (Exception)
                {
                    // Ignore static artifact probe errors.
                }
            }

            if (!isSystemWindowsBinary &&
                (webViewOrHeuristicActive || unsignedActive || newAppActive || unifiedProtectionActive ||
                 config.AppBlocker.AppTrustRules.Any(r => r.Scope == AppTrustScope.MsixPackage)))
            {
                try
                {
                    var artifacts = artifactInspector.InspectRuntimeArtifacts(
                        proc,
                        exePath,
                        checkDllSideloads: checkDllSideloads && suspiciousSideloadDllPath is null,
                        developerWorkspaces: config.AppBlocker.DeveloperWorkspaces,
                        hostSignerCn: hostSignerCn,
                        hostLastWriteUtc: lastWriteUtc == default ? null : lastWriteUtc,
                        isHostSigned: sigStatus == SignatureVerificationStatus.Valid);
                    packageFamilyName = artifacts.PackageFamilyName;
                    if (artifacts.HasEmbeddedBrowserEngine) hasBrowserEngine = true;
                    if (artifacts.HasWebView2Engine) hasWebView2 = true;
                    if (suspiciousSideloadDllPath is null && !string.IsNullOrWhiteSpace(artifacts.SuspiciousSideloadDllPath))
                    {
                        suspiciousSideloadDllPath = artifacts.SuspiciousSideloadDllPath;
                        suspiciousSideloadReason = artifacts.SuspiciousSideloadReason;
                    }

                    // If GetPackageFamilyName revealed a PFN for a WindowsApps binary and initial sig check missed it, re-verify with PFN.
                    if (!string.IsNullOrWhiteSpace(packageFamilyName) &&
                        sigStatus == SignatureVerificationStatus.Unsigned &&
                        ProcessPolicyEvaluator.IsCanonicalWindowsAppsPath(exePath))
                    {
                        var msixSig = authenticodeVerifier.VerifyFile(ioPath, packageFamilyName, fileIdentity);
                        sigStatus = msixSig.Status;
                        sigTrustError = msixSig.Win32TrustError;
                        sigSource = msixSig.VerificationSource;
                        authenticodeValid = msixSig.Status switch
                        {
                            SignatureVerificationStatus.Valid => true,
                            SignatureVerificationStatus.Unsigned or SignatureVerificationStatus.Tampered => false,
                            _ => null
                        };
                        authenticodeSigner = msixSig.SignerSubject;
                        authenticodeThumbprint = msixSig.ThumbprintSha1;

                        // Refresh hostSignerCn and run the fail-closed elevation check now that MSIX signature verified Valid,
                        // otherwise isElevated would remain null and cause signed Store apps to be killed instead of sandboxed!
                        if (sigStatus == SignatureVerificationStatus.Valid)
                        {
                            hostSignerCn = AppGroupKeyBuilder.ExtractSignerCommonName(authenticodeSigner);
                            if (isElevated is null &&
                                unifiedProtectionActive &&
                                config.AppBlocker.EffectiveProtectionMode == AppProtectionMode.SmartProtection &&
                                config.AppBlocker.EffectiveUnknownSignedAppBehavior == UnknownSignedAppHandling.KeepOffline)
                            {
                                isElevated = TryIsProcessElevated(proc.Id);
                            }
                        }
                    }
                }
                catch (Exception)
                {
                    // Ignore artifact inspection errors.
                }
            }

            if (!isSystemWindowsBinary && ProcessPolicyEvaluator.NeedsSha256Hashing(config))
            {
                try
                {
                    sha256Hash = TryComputeCachedSha256(ioPath, exePath, lastWriteUtc);
                }
                catch (Exception)
                {
                    // Ignore hashing errors.
                }
            }
        }

        // Evaluate Script Host / LOLBin referenced payload files (Decision 7)
        if (unifiedProtectionActive &&
            !string.IsNullOrWhiteSpace(commandLine) &&
            ScriptAndLolBinInspector.IsScriptHostOrLolBin(name, origFile))
        {
            var payloadPaths = ScriptAndLolBinInspector.ExtractReferencedPayloadPaths(
                name, origFile, commandLine, currentDirectory);
            if (payloadPaths.Count > 0)
            {
                var evidences = new List<PayloadOriginEvidence>(payloadPaths.Count);
                foreach (var candidatePath in payloadPaths)
                {
                    try
                    {
                        var ioCandidate = ToLongFileIoPath(candidatePath) ?? candidatePath;
                        if (!File.Exists(ioCandidate))
                        {
                            continue;
                        }

                        var resolvedPayload = TryResolveFinalPath(candidatePath);
                        var payloadPath = resolvedPayload.Path;
                        var payloadMotw = originInspector.ReadMarkOfTheWeb(
                            payloadPath,
                            resolvedPayload.FileIdentity?.LastWriteTicks ?? 0);
                        var payloadHasDropHardlink = resolvedPayload.HasExternalHardlink ||
                            (resolvedPayload.HardlinkPaths is { Count: > 1 } &&
                             resolvedPayload.HardlinkPaths.Any(ProcessPolicyEvaluator.IsHighRiskDropZonePath));
                        var payloadPreBaseline =
                            !resolvedPayload.PathResolutionFailed &&
                            !payloadHasDropHardlink &&
                            usnOriginTracker.IsPreBaselineVerified(
                                payloadPath,
                                resolvedPayload.FileIdentity,
                                payloadMotw.ZoneId);
                        var payloadDropZone = payloadHasDropHardlink ||
                            ProcessPolicyEvaluator.IsHighRiskDropZonePath(payloadPath);
                        var payloadDevWs =
                            !resolvedPayload.PathResolutionFailed &&
                            !resolvedPayload.HasExternalHardlink &&
                            ScriptAndLolBinInspector.IsPathInsideDeveloperWorkspaces(
                                payloadPath,
                                config.AppBlocker.DeveloperWorkspaces) &&
                            (resolvedPayload.HardlinkPaths is not { Count: > 1 } ||
                             resolvedPayload.HardlinkPaths.All(l =>
                                 ScriptAndLolBinInspector.IsPathInsideDeveloperWorkspaces(l, config.AppBlocker.DeveloperWorkspaces)));

                        evidences.Add(new PayloadOriginEvidence(
                            ResolvedPath: payloadPath,
                            MotwZoneId: payloadMotw.ZoneId,
                            IsPostWatermarkOrNew: !payloadPreBaseline,
                            IsInHighRiskDropZone: payloadDropZone,
                            IsInDeveloperWorkspace: payloadDevWs));
                    }
                    catch
                    {
                        // Ignore inaccessible payload path probes.
                    }
                }

                if (evidences.Count > 0)
                {
                    scriptOrLolBinBlockReason = ScriptAndLolBinInspector.EvaluatePayloadEvidence(name, evidences);
                }
            }
        }

        // Compute Hybrid MFT-USN Pre-Baseline, Safe Self-Update, Scoped Installer Inheritance, and Install Window flags.
        var hasDropZoneHardlink = hardlinkPaths is { Count: > 1 } &&
                                  hardlinkPaths.Any(ProcessPolicyEvaluator.IsHighRiskDropZonePath);
        var isPreBaselineVerified =
            !pathResolutionFailed &&
            !hasExternalHardlink &&
            !hasDropZoneHardlink &&
            !string.IsNullOrWhiteSpace(exePath) &&
            usnOriginTracker.IsPreBaselineVerified(exePath, fileIdentity, motwZoneId);

        var isInInstallWindow = ProcessPolicyEvaluator.IsProcessLaunchedDuringInstallWindow(
            config.AppBlocker.ActiveInstallWindow,
            utcNow,
            config.AppBlocker.IsLocked(localNow),
            createTimeTicks,
            isAlreadySandboxed: !string.IsNullOrWhiteSpace(exePath) && wfpOfflineSandboxManager.IsPathSandboxed(exePath));

        var baseInfo = new ProcessInspectionInfo(
            ProcessId: proc.Id,
            ProcessName: name,
            ExecutablePath: exePath,
            FileDescription: fileDesc,
            ProductName: productName,
            OriginalFileName: origFile,
            CompanyName: company,
            AuthenticodeValid: authenticodeValid,
            AuthenticodeSigner: authenticodeSigner,
            AuthenticodeThumbprint: authenticodeThumbprint,
            PackageFamilyName: packageFamilyName,
            HasEmbeddedBrowserEngine: hasBrowserEngine,
            HasWebView2Engine: hasWebView2,
            Sha256Hash: sha256Hash,
            CommandLine: commandLine,
            SignatureStatus: sigStatus,
            ParentProcessId: parentPid,
            ParentAppGroupKey: parentAppGroupKey,
            MotwZoneId: motwZoneId,
            MotwHostUrl: motwHostUrl,
            DriveKind: driveKind,
            FileUsn: fileIdentity is { HasUsn: true } fiUsn ? fiUsn.FileUsn : null,
            VolumeUsnJournalId: fileIdentity?.VolumeUsnJournalId,
            HasExternalHardlink: hasExternalHardlink,
            HardlinkPaths: hardlinkPaths,
            PathResolutionFailed: pathResolutionFailed,
            IsPreBaselineVerified: isPreBaselineVerified,
            IsSafeSelfUpdate: false,
            IsScopedInstallerChild: false,
            IsInInstallWindow: isInInstallWindow,
            CurrentDirectory: currentDirectory,
            ScriptOrLolBinBlockReason: scriptOrLolBinBlockReason,
            SuspiciousSideloadDllPath: suspiciousSideloadDllPath,
            ParentExecutablePath: parentExecutablePath,
            ParentSignerCn: parentSignerCn,
            ParentProductName: parentProductName,
            ParentIsTrustedSignedApp: parentIsTrustedSignedApp,
            IsElevated: isElevated,
            SuspiciousSideloadReason: suspiciousSideloadReason,
            HasMultipleHardlinks: hasMultipleHardlinks);

        var isSafeSelfUpdate =
            !isPreBaselineVerified &&
            SafeSelfUpdateEvaluator.Evaluate(baseInfo, config, usnOriginTracker.GetKnownSignedAppSnapshot()) != SafeSelfUpdateChannel.None;

        var isScopedInstallerChild = scopedInstallerTracker.TryMatchOrBind(
            baseInfo,
            createTimeTicks,
            parentPid,
            parentCreateTimeTicks,
            utcNow,
            out autoRegisterInstallerChild);

        return baseInfo with
        {
            IsSafeSelfUpdate = isSafeSelfUpdate,
            IsScopedInstallerChild = isScopedInstallerChild
        };
    }

    private CachedPidIdentity? TryGetVerifiedParentIdentity(int parentPid, long childCreateTimeTicks)
    {
        var liveParentCreateTime = TryQueryProcessCreateTimeUtcTicks(parentPid);
        if (liveParentCreateTime > 0)
        {
            // Anti-PID-reuse check: parent must have started at or before the child.
            if (childCreateTimeTicks > 0 && liveParentCreateTime > childCreateTimeTicks)
            {
                return null;
            }

            if (_pidIdentityCache.TryGetValue((parentPid, liveParentCreateTime), out var cached))
            {
                return cached;
            }
        }

        return null;
    }

    private CachedPidIdentity? TryResolveRunningParentIdentity(int parentPid, long childCreateTimeTicks)
    {
        try
        {
            var parentCreateTime = TryQueryProcessCreateTimeUtcTicks(parentPid);
            if (parentCreateTime <= 0 || (childCreateTimeTicks > 0 && parentCreateTime > childCreateTimeTicks))
            {
                return null;
            }

            var rawPath = TryQueryProcessImagePath(parentPid);
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                return null;
            }

            var resolved = TryResolveFinalPath(rawPath);
            if (resolved.PathResolutionFailed)
            {
                return null;
            }

            var parentName = Path.GetFileNameWithoutExtension(resolved.Path);
            if (string.IsNullOrWhiteSpace(parentName))
            {
                return null;
            }

            var ioParentPath = ToLongFileIoPath(resolved.Path) ?? resolved.Path;
            var parentSig = authenticodeVerifier.VerifyFile(ioParentPath, null, resolved.FileIdentity);
            var parentSignerCn = parentSig.Status == SignatureVerificationStatus.Valid
                ? AppGroupKeyBuilder.ExtractSignerCommonName(parentSig.SignerSubject)
                : null;
            string? parentProd = null;
            try { parentProd = FileVersionInfo.GetVersionInfo(ioParentPath).ProductName?.Trim(); } catch { /* ignore */ }
            var parentMotw = originInspector.ReadMarkOfTheWeb(resolved.Path, resolved.FileIdentity?.LastWriteTicks ?? 0);
            var parentPreBaseline = !resolved.HasExternalHardlink &&
                                    usnOriginTracker.IsPreBaselineVerified(resolved.Path, resolved.FileIdentity, parentMotw.ZoneId);
            var parentTrustedSigned = parentSig.Status == SignatureVerificationStatus.Valid &&
                                      !string.IsNullOrWhiteSpace(parentSignerCn) &&
                                      (parentPreBaseline ||
                                       (ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(resolved.Path) &&
                                        ProcessPolicyEvaluator.IsMicrosoftSigner(parentSignerCn)));

            var probe = new ProcessInspectionInfo(parentPid, parentName, resolved.Path, ProductName: parentProd, AuthenticodeSigner: parentSig.SignerSubject, SignatureStatus: parentSig.Status);
            var ident = new CachedPidIdentity(
                AppGroupKeyBuilder.ComputeGroupKey(probe),
                AppGroupKeyBuilder.ResolveFriendlyDisplayName(probe),
                resolved.Path,
                parentSignerCn,
                parentProd,
                parentTrustedSigned,
                Environment.TickCount64);
            _liveCreateTimeTicksByPid[parentPid] = parentCreateTime;
            _pidIdentityCache[(parentPid, parentCreateTime)] = ident;
            return ident;
        }
        catch
        {
            return null;
        }
    }

    internal static long TryQueryProcessCreateTimeUtcTicks(int pid) =>
        TryQueryProcessCreateTimeUtcTicks(pid, requireAlive: false);

    /// <summary>
    /// Returns the process creation time ONLY if the process is STILL ALIVE (GetProcessTimes exitTime == 0).
    /// Returns 0 for exited zombie processes whose kernel EPROCESS still exists due to lingering handles.
    /// </summary>
    internal static long TryQueryLiveProcessCreateTimeUtcTicks(int pid) =>
        TryQueryProcessCreateTimeUtcTicks(pid, requireAlive: true);

    private static long TryQueryProcessCreateTimeUtcTicks(int pid, bool requireAlive)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4)
        {
            return 0;
        }

        try
        {
            using var handle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                (uint)pid);
            if (handle is null || handle.IsInvalid)
            {
                return 0;
            }

            if (GetProcessTimes(handle.DangerousGetHandle(), out var createTime, out var exitTime, out _, out _))
            {
                if (requireAlive && exitTime != 0)
                {
                    return 0;
                }

                return createTime;
            }
        }
        catch
        {
            // Exiting or protected process.
        }

        return 0;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(
        nint hProcess,
        out long lpCreationTime,
        out long lpExitTime,
        out long lpKernelTime,
        out long lpUserTime);

    private void PruneEphemeralCachesIfNeeded()
    {
        var nowTick = Environment.TickCount64;
        if (_pidIdentityCache.Count > 4096)
        {
            foreach (var kv in _pidIdentityCache)
            {
                if (nowTick - kv.Value.CapturedTickMs > 300_000)
                {
                    _pidIdentityCache.TryRemove(kv.Key, out _);
                }
            }
        }

        if (_ioErrorRetriedPids.Count > 1024)
        {
            foreach (var kv in _ioErrorRetriedPids)
            {
                if (nowTick - kv.Value > 300_000)
                {
                    _ioErrorRetriedPids.TryRemove(kv.Key, out _);
                }
            }
        }

        if (_recentDryRunAuditTick.Count > 2048)
        {
            foreach (var kv in _recentDryRunAuditTick)
            {
                if (nowTick - kv.Value > 300_000)
                {
                    _recentDryRunAuditTick.TryRemove(kv.Key, out _);
                }
            }
        }

        if (_recentExitedCreateTimeByPid.Count > 2048)
        {
            foreach (var kv in _recentExitedCreateTimeByPid)
            {
                if (nowTick - kv.Value.ExitedTickMs > 180_000)
                {
                    _recentExitedCreateTimeByPid.TryRemove(kv.Key, out _);
                }
            }
        }
    }

    private static bool IsAuthenticTier0PathForSuspendSkip(string rawImagePath)
    {
        var norm = AppGroupKeyBuilder.NormalizePath(rawImagePath);
        try
        {
            if (File.Exists(norm) && (File.GetAttributes(norm) & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }
        }
        catch
        {
            return false;
        }

        if (ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(norm))
        {
            return true;
        }

        var appDir = AppContext.BaseDirectory?.Trim().Replace('/', '\\').TrimEnd('\\');
        if (!string.IsNullOrEmpty(appDir) && norm.StartsWith(appDir + @"\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var osDrive = winDir.Length >= 2 && char.IsAsciiLetter(winDir[0]) ? char.ToUpperInvariant(winDir[0]) : 'C';
        if (norm.Length < 4 || char.ToUpperInvariant(norm[0]) != osDrive || norm[1] != ':')
        {
            return false;
        }

        var rel = norm[2..];
        return rel.StartsWith(@"\Program Files\CoreGuard\", StringComparison.OrdinalIgnoreCase) ||
               rel.StartsWith(@"\Program Files (x86)\CoreGuard\", StringComparison.OrdinalIgnoreCase) ||
               rel.StartsWith(@"\ProgramData\Microsoft\Windows Defender\Platform\", StringComparison.OrdinalIgnoreCase) ||
               rel.StartsWith(@"\Program Files\Common Files\Microsoft Shared\", StringComparison.OrdinalIgnoreCase) ||
               rel.StartsWith(@"\Program Files (x86)\Common Files\Microsoft Shared\", StringComparison.OrdinalIgnoreCase);
    }

    private static bool NeedsSignatureRule(PolicyConfiguration config)
    {
        static bool HasSigRule(IEnumerable<string> items) =>
            items.Any(s =>
                s.StartsWith("signer:", StringComparison.OrdinalIgnoreCase) ||
                s.StartsWith("thumbprint:", StringComparison.OrdinalIgnoreCase) ||
                (s.StartsWith("auto:", StringComparison.OrdinalIgnoreCase) &&
                 s.Contains("signer=", StringComparison.OrdinalIgnoreCase)));

        return HasSigRule(config.AppBlocker.AlwaysBlockedAppIdentifiers) ||
               HasSigRule(config.AppBlocker.BlockedAppIdentifiers) ||
               HasSigRule(config.AppBlocker.ApprovedAppIdentifiers) ||
               config.AppBlocker.AppTrustRules.Any(r => r.Scope is AppTrustScope.PublisherAndProduct or AppTrustScope.PublisherGlobal) ||
               HasSigRule(config.Shields.OsTamperLocks.ExemptShellAndAdminTokens) ||
               HasSigRule(config.Shields.OsTamperLocks.CustomBlockedProcessTokens);
    }

    private static string? TryComputeCachedSha256(string ioPath, string exePath, DateTime lastWriteUtc)
    {
        try
        {
            var length = new FileInfo(ioPath).Length;
            if (length <= 0 || length > MaxHashableFileBytes)
            {
                return null;
            }

            var ntfsId = NtfsFileIdentityHelper.TryGetFileIdentity(ioPath);
            var key = ntfsId is { HasUsn: true } id
                ? new Sha256CacheKey(id.VolumeSerial, id.FileId, id.FileUsn, null, 0, length)
                : new Sha256CacheKey(0, 0, 0, exePath, lastWriteUtc.Ticks, length);
            if (Sha256Cache.TryGetValue(key, out var cached))
            {
                return cached;
            }

            using var stream = new FileStream(ioPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var hash = SHA256.HashData(stream);
            var hex = Convert.ToHexStringLower(hash);
            if (Sha256Cache.Count > 2048)
            {
                Sha256Cache.Clear();
            }

            Sha256Cache[key] = hex;
            return hex;
        }
        catch
        {
            return null;
        }
    }

    private static string? ToLongFileIoPath(string? exePath) =>
        string.IsNullOrWhiteSpace(exePath)
            ? null
            : AppGroupKeyBuilder.ToExtendedLengthIoPath(exePath);

    private static readonly HashSet<string> CommandLineInspectTargets = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "pwsh", "wt", "windowsterminal", "shutdown",
        "bcdedit", "reagentc", "w32tm", "tzutil", "reg", "sc", "net", "net1",
        "takeown", "icacls", "netsh", "control", "rundll32", "powershell_ise",
        "wmic", "fltmc", "pnputil",
        "cscript", "wscript", "mshta", "python", "python3", "pythonw", "py", "pyw",
        "node", "deno", "bun", "dotnet", "java", "javaw", "ruby", "perl", "bash", "sh", "mintty", "wsl",
        "regsvr32", "msiexec", "msbuild", "certutil", "bitsadmin", "forfiles", "pcalua",
        "schtasks", "wevtutil", "diskpart",
        "curl", "ssh", "autossh", "sshuttle", "hh", "winget", "appinstallercli"
    };

    private static bool ShouldInspectCommandLine(
        string processName,
        string? originalFilename,
        PolicyConfiguration config)
    {
        if (!config.HasActiveRestrictions)
        {
            return false;
        }

        if (CommandLineInspectTargets.Contains(processName))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(originalFilename))
        {
            var origStem = Path.GetFileNameWithoutExtension(originalFilename.Trim());
            if (!string.IsNullOrEmpty(origStem) && CommandLineInspectTargets.Contains(origStem))
            {
                return true;
            }
        }

        // Decision Q5: Managed Browser Launch-Flag Guard requires PEB CommandLine for Chrome/Edge/Brave/Firefox.
        if (BrowserLaunchFlagGuard.IsGuardActive(config) &&
            BrowserLaunchFlagGuard.IsBrowserFlagGuardTarget(processName, originalFilename))
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Locates ALL currently running processes matching <paramref name="executablePath"/> (used by Decision Q7
    /// live ScopedInstallerTracker PID attachment when approving an already-running multi-process signed installer).
    /// </summary>
    public List<(int Pid, long CreateTimeTicks)> TryFindLiveProcessesForExecutable(string? executablePath)
    {
        var results = new List<(int Pid, long CreateTimeTicks)>();
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(executablePath))
        {
            return results;
        }

        var seen = new HashSet<(int, long)>();
        var normTarget = AppGroupKeyBuilder.NormalizePath(executablePath);
        foreach (var kv in _pidIdentityCache)
        {
            if (!string.IsNullOrWhiteSpace(kv.Value.ExecutablePath) &&
                string.Equals(AppGroupKeyBuilder.NormalizePath(kv.Value.ExecutablePath), normTarget, StringComparison.OrdinalIgnoreCase))
            {
                var actualCreate = TryQueryLiveProcessCreateTimeUtcTicks(kv.Key.Pid);
                if (actualCreate > 0 && actualCreate == kv.Key.CreateTimeTicks && seen.Add((kv.Key.Pid, actualCreate)))
                {
                    results.Add((kv.Key.Pid, actualCreate));
                }
            }
        }

        try
        {
            var targetName = Path.GetFileNameWithoutExtension(normTarget);
            if (!string.IsNullOrWhiteSpace(targetName))
            {
                foreach (var p in Process.GetProcessesByName(targetName))
                {
                    using (p)
                    {
                        var rawPath = TryQueryProcessImagePath(p.Id);
                        if (!string.IsNullOrWhiteSpace(rawPath))
                        {
                            var resolved = TryResolveFinalPath(rawPath);
                            if (!resolved.PathResolutionFailed &&
                                string.Equals(AppGroupKeyBuilder.NormalizePath(resolved.Path), normTarget, StringComparison.OrdinalIgnoreCase))
                            {
                                var createTicks = TryQueryLiveProcessCreateTimeUtcTicks(p.Id);
                                if (createTicks > 0 && seen.Add((p.Id, createTicks)))
                                {
                                    results.Add((p.Id, createTicks));
                                }
                            }
                        }
                    }
                }
            }
        }
        catch
        {
            // Ignore transient process enumeration errors.
        }

        return results;
    }

    public (int Pid, long CreateTimeTicks)? TryFindLiveProcessForExecutable(string? executablePath)
    {
        var live = TryFindLiveProcessesForExecutable(executablePath);
        return live.Count > 0 ? live[0] : null;
    }

    private const uint TokenQueryAccess = 0x0008;
    private const int TokenElevationInfoClass = 20;
    private const int TokenIntegrityLevelInfoClass = 25;

    /// <summary>
    /// Fail-closed elevation + integrity level check (Decision Q1):
    /// Returns false ONLY when BOTH TokenElevation == 0 AND TokenIntegrityLevel &lt;= MEDIUM (0x2000).
    /// Returns true if elevated or MediumPlus/UIAccess (0x2100)+ / High / System IL; returns null if token cannot be queried (fails closed).
    /// </summary>
    internal static bool? TryIsProcessElevated(int pid)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4)
        {
            return null;
        }

        try
        {
            using var procHandle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                (uint)pid);
            if (procHandle is null || procHandle.IsInvalid)
            {
                return null;
            }

            if (!OpenProcessToken(procHandle.DangerousGetHandle(), TokenQueryAccess, out var tokenHandle) ||
                tokenHandle.IsInvalid)
            {
                return null;
            }

            using (tokenHandle)
            {
                var rawToken = tokenHandle.DangerousGetHandle();

                // 1. Check TokenElevation (20) -> DWORD TokenIsElevated
                var elevBuf = Marshal.AllocHGlobal(4);
                try
                {
                    if (!GetTokenInformation(rawToken, TokenElevationInfoClass, elevBuf, 4, out var retLen) || retLen < 4)
                    {
                        return null;
                    }

                    if (Marshal.ReadInt32(elevBuf) != 0)
                    {
                        return true;
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(elevBuf);
                }

                // 2. Check TokenIntegrityLevel (25) -> TOKEN_MANDATORY_LABEL { SID_AND_ATTRIBUTES Label { PSID Sid; DWORD Attributes; } }
                _ = GetTokenInformation(rawToken, TokenIntegrityLevelInfoClass, nint.Zero, 0, out var ilNeeded);
                if (ilNeeded < (uint)nint.Size || ilNeeded > 4096)
                {
                    return null;
                }

                var ilBuf = Marshal.AllocHGlobal((int)ilNeeded);
                try
                {
                    if (!GetTokenInformation(rawToken, TokenIntegrityLevelInfoClass, ilBuf, ilNeeded, out _))
                    {
                        return null;
                    }

                    var sidPtr = Marshal.ReadIntPtr(ilBuf, 0);
                    if (sidPtr == nint.Zero)
                    {
                        return null;
                    }

                    var subAuthCountPtr = GetSidSubAuthorityCount(sidPtr);
                    if (subAuthCountPtr == nint.Zero)
                    {
                        return null;
                    }

                    var subAuthCount = Marshal.ReadByte(subAuthCountPtr);
                    if (subAuthCount == 0)
                    {
                        return null;
                    }

                    var ridPtr = GetSidSubAuthority(sidPtr, (uint)(subAuthCount - 1));
                    if (ridPtr == nint.Zero)
                    {
                        return null;
                    }

                    var rid = unchecked((uint)Marshal.ReadInt32(ridPtr));
                    return PreEmptiveSandboxScopeEvaluator.IsIntegrityLevelElevated(rid);
                }
                finally
                {
                    Marshal.FreeHGlobal(ilBuf);
                }
            }
        }
        catch
        {
            return null;
        }
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(
        nint processHandle,
        uint desiredAccess,
        out SafeAccessTokenHandle tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        nint tokenHandle,
        int tokenInformationClass,
        nint tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern nint GetSidSubAuthorityCount(nint pSid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern nint GetSidSubAuthority(nint pSid, uint nSubAuthority);

    private static int? TryQueryParentProcessId(int pid)
    {
        try
        {
            using var handle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                (uint)pid);
            if (handle is null || handle.IsInvalid)
            {
                return null;
            }

            if (NtQueryInformationProcess(handle.DangerousGetHandle(), 0, out var pbi, Marshal.SizeOf<ProcessBasicInfo>(), out _) == 0)
            {
                var ppid = (long)pbi.InheritedFromUniqueProcessId;
                return ppid is > 0 and <= int.MaxValue ? (int)ppid : null;
            }
        }
        catch
        {
            // Ignore errors querying parent PID.
        }

        return null;
    }

    private static bool IsServiceChildProcess(int pid, int servicePid) =>
        TryQueryParentProcessId(pid) == servicePid;

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInfo
    {
        public nint ExitStatus;
        public nint PebBaseAddress;
        public nuint AffinityMask;
        public int BasePriority;
        public nuint UniqueProcessId;
        public nuint InheritedFromUniqueProcessId;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        nint processHandle,
        int processInformationClass,
        out ProcessBasicInfo processInformation,
        int processInformationLength,
        out int returnLength);

    [DllImport("ntdll.dll", EntryPoint = "NtQueryInformationProcess")]
    private static extern int NtQueryInformationProcessPtr(
        nint processHandle,
        int processInformationClass,
        out nint processInformation,
        int processInformationLength,
        out int returnLength);

    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(nint processHandle);

    [DllImport("ntdll.dll")]
    private static extern int NtResumeProcess(nint processHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(
        nint hProcess,
        nint lpBaseAddress,
        [Out] byte[] lpBuffer,
        nint nSize,
        out nint lpNumberOfBytesRead);

    /// <summary>
    /// WoW64-aware PEB reader extracting BOTH CommandLine and CurrentDirectory.DosPath
    /// for native 64-bit processes (PEB64) AND 32-bit WoW64 processes (PEB32 via ProcessWow64Information = 26).
    /// </summary>
    private static PebProcessParameters TryReadProcessPebParameters(int pid)
    {
        try
        {
            using var handle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_ACCESS_RIGHTS.PROCESS_VM_READ,
                false,
                (uint)pid);
            if (handle is null || handle.IsInvalid)
            {
                return default;
            }

            var rawHandle = handle.DangerousGetHandle();

            // Check ProcessWow64Information (26): non-zero means 32-bit WoW64 process running on 64-bit Windows!
            if (nint.Size == 8 &&
                NtQueryInformationProcessPtr(rawHandle, ProcessWow64InformationClass, out var wow64Peb, nint.Size, out _) == 0 &&
                wow64Peb != 0)
            {
                var ptr32Buf = new byte[4];
                if (!ReadProcessMemory(rawHandle, wow64Peb + 0x10, ptr32Buf, 4, out _))
                {
                    return default;
                }

                var procParams32 = (nint)(nuint)BitConverter.ToUInt32(ptr32Buf, 0);
                if (procParams32 == 0)
                {
                    return default;
                }

                var cwd32 = ReadRemoteUnicodeString32(rawHandle, procParams32 + 0x24);
                var cmd32 = ReadRemoteUnicodeString32(rawHandle, procParams32 + 0x40);
                return new PebProcessParameters(cmd32, cwd32);
            }

            if (NtQueryInformationProcess(rawHandle, ProcessBasicInformationClass, out var pbi, Marshal.SizeOf<ProcessBasicInfo>(), out _) != 0 ||
                pbi.PebBaseAddress == 0)
            {
                return default;
            }

            var ptrSize = nint.Size;
            var procParamsOffset = ptrSize == 8 ? 0x20 : 0x10;
            var ptrBuf = new byte[ptrSize];
            if (!ReadProcessMemory(rawHandle, pbi.PebBaseAddress + procParamsOffset, ptrBuf, ptrSize, out _))
            {
                return default;
            }

            var procParamsAddr = ptrSize == 8 ? (nint)BitConverter.ToInt64(ptrBuf, 0) : (nint)(nuint)BitConverter.ToUInt32(ptrBuf, 0);
            if (procParamsAddr == 0)
            {
                return default;
            }

            if (ptrSize == 8)
            {
                var cwd64 = ReadRemoteUnicodeString64(rawHandle, procParamsAddr + 0x38);
                var cmd64 = ReadRemoteUnicodeString64(rawHandle, procParamsAddr + 0x70);
                return new PebProcessParameters(cmd64, cwd64);
            }
            else
            {
                var cwd32 = ReadRemoteUnicodeString32(rawHandle, procParamsAddr + 0x24);
                var cmd32 = ReadRemoteUnicodeString32(rawHandle, procParamsAddr + 0x40);
                return new PebProcessParameters(cmd32, cwd32);
            }
        }
        catch
        {
            return default;
        }
    }

    private static string? ReadRemoteUnicodeString64(nint rawHandle, nint unicodeStringAddr)
    {
        var usBuf = new byte[16];
        if (!ReadProcessMemory(rawHandle, unicodeStringAddr, usBuf, 16, out _))
        {
            return null;
        }

        var length = BitConverter.ToUInt16(usBuf, 0);
        if (length == 0)
        {
            return null;
        }

        var bufferPtr = (nint)BitConverter.ToInt64(usBuf, 8);
        if (bufferPtr == 0)
        {
            return null;
        }

        var readBytes = Math.Min((int)length, MaxCommandLineReadBytes);
        var bytes = new byte[readBytes];
        if (!ReadProcessMemory(rawHandle, bufferPtr, bytes, readBytes, out _))
        {
            return null;
        }

        return System.Text.Encoding.Unicode.GetString(bytes).TrimEnd('\0');
    }

    private static string? ReadRemoteUnicodeString32(nint rawHandle, nint unicodeStringAddr)
    {
        var usBuf = new byte[8];
        if (!ReadProcessMemory(rawHandle, unicodeStringAddr, usBuf, 8, out _))
        {
            return null;
        }

        var length = BitConverter.ToUInt16(usBuf, 0);
        if (length == 0)
        {
            return null;
        }

        var bufferPtr = (nint)(nuint)BitConverter.ToUInt32(usBuf, 4);
        if (bufferPtr == 0)
        {
            return null;
        }

        var readBytes = Math.Min((int)length, MaxCommandLineReadBytes);
        var bytes = new byte[readBytes];
        if (!ReadProcessMemory(rawHandle, bufferPtr, bytes, readBytes, out _))
        {
            return null;
        }

        return System.Text.Encoding.Unicode.GetString(bytes).TrimEnd('\0');
    }

    internal static string? TryQueryProcessImagePath(int pid)
    {
        try
        {
            using var handle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                (uint)pid);

            if (handle is null || handle.IsInvalid)
            {
                return null;
            }

            var capacity = 1024;
            while (capacity <= 32768)
            {
                var rented = System.Buffers.ArrayPool<char>.Shared.Rent(capacity);
                try
                {
                    uint length = (uint)rented.Length;
                    if (PInvoke.QueryFullProcessImageName(handle, 0, rented, ref length) && length > 0)
                    {
                        return new string(rented, 0, (int)length);
                    }

                    if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer)
                    {
                        return null;
                    }

                    capacity *= 2;
                }
                finally
                {
                    System.Buffers.ArrayPool<char>.Shared.Return(rented);
                }
            }
        }
        catch
        {
            // Fall back to Process.MainModule on non-Windows or inaccessible PIDs.
        }

        return null;
    }

    private const uint FileReadAttributesFlag = 0x0080;
    private const uint FileFlagBackupSemanticsFlag = 0x02000000;
    private const uint OpenExistingDisposition = 3;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        Microsoft.Win32.SafeHandles.SafeFileHandle hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    private static FinalPathResolution TryResolveFinalPath(string rawPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new FinalPathResolution(rawPath, PathResolutionFailed: false, FileIdentity: null, HasExternalHardlink: false, HardlinkPaths: null);
        }

        try
        {
            var openPath = ToLongFileIoPath(rawPath) ?? rawPath;
            using var handle = CreateFileW(
                openPath,
                FileReadAttributesFlag,
                0x00000007, // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
                nint.Zero,
                OpenExistingDisposition,
                FileFlagBackupSemanticsFlag,
                nint.Zero);

            if (handle is null || handle.IsInvalid)
            {
                var err = Marshal.GetLastWin32Error();
                var isPplOrTransientIo = err is ErrorAccessDenied or ErrorSharingViolation or ErrorLockViolation;
                return new FinalPathResolution(
                    rawPath,
                    PathResolutionFailed: !isPplOrTransientIo,
                    FileIdentity: null,
                    HasExternalHardlink: false,
                    HardlinkPaths: null);
            }

            var buf = new char[1024];
            var len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, 0);
            if (len > buf.Length && len <= 32768)
            {
                buf = new char[len];
                len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, 0);
            }

            if (len == 0 || len > buf.Length)
            {
                return new FinalPathResolution(rawPath, PathResolutionFailed: true, FileIdentity: null, HasExternalHardlink: false, HardlinkPaths: null);
            }

            var finalPath = new string(buf, 0, (int)len);
            if (finalPath.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            {
                finalPath = @"\\" + finalPath[8..];
            }
            else if (finalPath.StartsWith(@"\\?\", StringComparison.Ordinal))
            {
                finalPath = finalPath[4..];
            }

            char? driveLetter = finalPath.Length >= 2 && char.IsAsciiLetter(finalPath[0]) && finalPath[1] == ':'
                ? char.ToUpperInvariant(finalPath[0])
                : null;
            var fileIdentity = NtfsFileIdentityHelper.TryGetFileIdentity(handle, driveLetter);

            var hasExternalHardlink = false;
            var hasMultipleHardlinks = false;
            IReadOnlyList<string>? hardlinkPaths = null;
            if (fileIdentity is { NumberOfLinks: > 1 } &&
                !ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(finalPath))
            {
                hasMultipleHardlinks = true;
                var (enumOk, links) = NtfsFileIdentityHelper.TryEnumerateHardlinks(finalPath);
                if (!enumOk || links.Count == 0)
                {
                    // Fail closed: cannot verify where external hardlinks live -> reject InstallFolder trust.
                    hasExternalHardlink = true;
                }
                else
                {
                    hardlinkPaths = links;
                    if (links.Any(ProcessPolicyEvaluator.IsHighRiskDropZonePath))
                    {
                        hasExternalHardlink = true;
                    }
                    else
                    {
                        var folderRoot = AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(finalPath) ??
                                         AppGroupKeyBuilder.TryGetSelfUpdateAppFolderRoot(finalPath);
                        if (!string.IsNullOrWhiteSpace(folderRoot))
                        {
                            var prefix = folderRoot.TrimEnd('\\') + @"\";
                            if (links.Any(l => !l.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
                            {
                                hasExternalHardlink = true;
                            }
                        }
                    }
                }
            }

            return new FinalPathResolution(
                finalPath,
                PathResolutionFailed: false,
                FileIdentity: fileIdentity,
                HasExternalHardlink: hasExternalHardlink,
                HardlinkPaths: hardlinkPaths,
                HasMultipleHardlinks: hasMultipleHardlinks);
        }
        catch
        {
            return new FinalPathResolution(rawPath, PathResolutionFailed: true, FileIdentity: null, HasExternalHardlink: false, HardlinkPaths: null);
        }
    }
}
