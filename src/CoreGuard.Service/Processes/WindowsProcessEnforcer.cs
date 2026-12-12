using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Service.Security;
using Microsoft.Extensions.Logging;
using Windows.Win32;
using Windows.Win32.System.Threading;

namespace CoreGuard.Service.Processes;

public sealed record PendingNewAppCandidate(string Token, string DisplayName, string ExecutablePath);

public sealed record ProcessEnforcementBatchResult(
    List<BlockedEventRecord> BlockedEvents,
    List<PendingNewAppCandidate> PendingNewApps,
    List<BlockedOrQuarantinedAppEntry> InboxEntries,
    List<int> IoErrorRetryPids,
    CircuitBreakerTripNotice? CircuitBreakerTrip);

/// <summary>
/// Scans running Windows processes (via real-time ETW triggers and a 1s sweep), captures ParentProcessId
/// before short-lived parents exit, inspects PE VersionInfo, 4-state Authenticode/Catalog/MSIX signatures,
/// Mark-of-the-Web (:Zone.Identifier), volume drive types, and loaded browser/WebView modules,
/// enforces the unified Tier 0-6 policy with BootHealthCircuitBreaker safety, and routes blocks &amp;
/// AuditLearning dry-run hits into the unified Inbox.
/// </summary>
public sealed class WindowsProcessEnforcer(
    ILogger<WindowsProcessEnforcer> logger,
    AuthenticodeVerifier authenticodeVerifier,
    ProcessArtifactInspector artifactInspector,
    ProcessOriginInspector originInspector,
    BootHealthCircuitBreaker circuitBreaker)
{
    private sealed record CachedVersionInfo(
        string? FileDescription,
        string? ProductName,
        string? OriginalFilename,
        string? CompanyName);

    private sealed record CachedPidIdentity(
        string GroupKey,
        string DisplayName,
        long CapturedTickMs);

    private static readonly ConcurrentDictionary<int, byte> ServiceOwnedChildPids = new();
    private static readonly ConcurrentDictionary<(string Path, DateTime LastWriteUtc), CachedVersionInfo> VersionInfoCache = new();
    private static readonly ConcurrentDictionary<(string Path, DateTime LastWriteUtc, long Length), string> Sha256Cache = new();
    private const long MaxHashableFileBytes = 250L * 1024 * 1024;
    private const int ErrorInsufficientBuffer = 122;
    private const int MaxCommandLineReadBytes = 32_768;

    private readonly ConcurrentDictionary<int, int> _parentPidByPid = new();
    private readonly ConcurrentDictionary<int, CachedPidIdentity> _pidIdentityCache = new();
    private readonly ConcurrentDictionary<int, long> _ioErrorRetriedPids = new();
    private readonly ConcurrentDictionary<(int Pid, string GroupKey), long> _recentDryRunAuditTick = new();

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
        circuitBreaker.ObserveProcessExit(pid);
    }

    public ProcessEnforcementBatchResult EnforceOnce(
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        bool isCircuitBreakerTrippedPersisted)
    {
        var events = new List<BlockedEventRecord>();
        var pendingNewApps = new List<PendingNewAppCandidate>();
        var inboxEntries = new List<BlockedOrQuarantinedAppEntry>();
        var ioErrorRetryPids = new List<int>();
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
            return new ProcessEnforcementBatchResult(events, pendingNewApps, inboxEntries, ioErrorRetryPids, tripNotice);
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

                try
                {
                    var shellTrip = circuitBreaker.ObserveProcessStart(proc.Id, proc.ProcessName, utcNow);
                    if (shellTrip is not null)
                    {
                        tripNotice ??= shellTrip;
                        demoteTier6 = true;
                    }
                }
                catch
                {
                    // Process exited during snapshot iteration.
                }

                EvaluateAndEnforceProcess(
                    proc,
                    config,
                    localNow,
                    utcNow,
                    remoteUnmanagedBrowserTokens,
                    demoteTier6,
                    isRetryAttempt: false,
                    events,
                    pendingNewApps,
                    inboxEntries,
                    ioErrorRetryPids,
                    ref tripNotice);
            }
        }

        return new ProcessEnforcementBatchResult(events, pendingNewApps, inboxEntries, ioErrorRetryPids, tripNotice);
    }

    public ProcessEnforcementBatchResult EnforceSinglePid(
        int pid,
        int etwParentPid,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        bool isCircuitBreakerTrippedPersisted,
        bool isRetryAttempt = false)
    {
        var events = new List<BlockedEventRecord>();
        var pendingNewApps = new List<PendingNewAppCandidate>();
        var inboxEntries = new List<BlockedOrQuarantinedAppEntry>();
        var ioErrorRetryPids = new List<int>();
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
            return new ProcessEnforcementBatchResult(events, pendingNewApps, inboxEntries, ioErrorRetryPids, tripNotice);
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            if (!isRetryAttempt)
            {
                var shellTrip = circuitBreaker.ObserveProcessStart(pid, proc.ProcessName, utcNow);
                if (shellTrip is not null)
                {
                    tripNotice = shellTrip;
                    demoteTier6 = true;
                }
            }

            EvaluateAndEnforceProcess(
                proc,
                config,
                localNow,
                utcNow,
                remoteUnmanagedBrowserTokens,
                demoteTier6,
                isRetryAttempt,
                events,
                pendingNewApps,
                inboxEntries,
                ioErrorRetryPids,
                ref tripNotice);
        }
        catch (Exception)
        {
            // Short-lived process exited before evaluation.
        }

        return new ProcessEnforcementBatchResult(events, pendingNewApps, inboxEntries, ioErrorRetryPids, tripNotice);
    }

    private void EvaluateAndEnforceProcess(
        Process proc,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        DateTimeOffset utcNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        bool demoteTier6,
        bool isRetryAttempt,
        List<BlockedEventRecord> events,
        List<PendingNewAppCandidate> pendingNewAppCandidates,
        List<BlockedOrQuarantinedAppEntry> inboxEntries,
        List<int> ioErrorRetryPids,
        ref CircuitBreakerTripNotice? tripNotice)
    {
        var info = InspectProcess(proc, config, out var lastWriteUtc, out var ioPath, out var sigError, out var sigSource);
        if (info is null)
        {
            return;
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
        _pidIdentityCache[proc.Id] = new CachedPidIdentity(groupKey, displayName, Environment.TickCount64);

        var decision = ProcessPolicyEvaluator.Evaluate(
            info,
            config,
            localNow,
            remoteUnmanagedBrowserTokens,
            tier6DemotedToAudit: demoteTier6);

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
                _pidIdentityCache[proc.Id] = new CachedPidIdentity(groupKey, displayName, Environment.TickCount64);
            }
        }

        string? parentDisplayName = null;
        if (enrichedInfo.ParentProcessId is { } parentPid &&
            _pidIdentityCache.TryGetValue(parentPid, out var parentIdentity))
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
                                     AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(installRoot);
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
            var record = new BlockedEventRecord(
                Guid.NewGuid(),
                localNow,
                decision.EventKind,
                enrichedInfo.ProcessName,
                decision.Reason ?? "Terminated by CoreGuard Process Enforcer.");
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

    private ProcessInspectionInfo? InspectProcess(
        Process proc,
        PolicyConfiguration config,
        out DateTime lastWriteUtc,
        out string? ioPath,
        out int sigTrustError,
        out string? sigSource)
    {
        lastWriteUtc = default;
        ioPath = null;
        sigTrustError = 0;
        sigSource = null;

        string name;
        try
        {
            name = proc.ProcessName;
        }
        catch (Exception)
        {
            return null;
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

        string? parentAppGroupKey = null;
        if (parentPid is { } ppid)
        {
            if (!_pidIdentityCache.TryGetValue(ppid, out var parentIdent))
            {
                parentIdent = TryResolveRunningParentIdentity(ppid);
            }

            if (parentIdent is not null)
            {
                parentAppGroupKey = parentIdent.GroupKey;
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
        string? sha256Hash = null;
        string? commandLine = null;
        int? motwZoneId = null;
        string? motwHostUrl = null;
        var driveKind = ProcessDriveKind.Unknown;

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
            exePath = TryResolveFinalPath(exePath);
            driveKind = originInspector.ResolveDriveKind(exePath);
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
                commandLine = TryReadProcessCommandLine(proc.Id);
            }
            catch (Exception)
            {
                // Protected/exiting process where PEB memory cannot be read.
            }
        }

        var unsignedActive = config.AppBlocker.EffectiveUnsignedGuardMode != GuardEnforcementMode.Off;
        var newAppActive = config.AppBlocker.EffectiveNewAppGuardEnforcementMode != GuardEnforcementMode.Off;
        var webViewOrHeuristicActive =
            config.BrowserHardening.BlockEmbeddedWebViewApps ||
            (config.BrowserHardening.BlockUnmanagedBrowsers && config.BrowserHardening.AutoDetectHeuristicBrowsers);

        if (fileExists && exePath is not null && ioPath is not null)
        {
            if (!isSystemWindowsBinary &&
                (webViewOrHeuristicActive || unsignedActive || newAppActive ||
                 config.AppBlocker.AppTrustRules.Any(r => r.Scope == AppTrustScope.MsixPackage)))
            {
                try
                {
                    var artifacts = artifactInspector.InspectRuntimeArtifacts(proc, exePath);
                    packageFamilyName = artifacts.PackageFamilyName;
                    hasBrowserEngine = artifacts.HasEmbeddedBrowserEngine;
                    hasWebView2 = artifacts.HasWebView2Engine;
                }
                catch (Exception)
                {
                    // Ignore artifact inspection errors.
                }
            }

            if (!isSystemWindowsBinary && (unsignedActive || newAppActive))
            {
                var motw = originInspector.ReadMarkOfTheWeb(exePath, lastWriteUtc.Ticks);
                motwZoneId = motw.ZoneId;
                motwHostUrl = motw.HostUrl;
            }

            var hasSigRule = NeedsSignatureRule(config);
            var needsSignatureCheck =
                hasSigRule ||
                (!isSystemWindowsBinary &&
                 (unsignedActive ||
                  newAppActive ||
                  config.BrowserHardening.BlockUnmanagedBrowsers ||
                  config.BrowserHardening.AutoDetectHeuristicBrowsers ||
                  config.BrowserHardening.BlockEmbeddedWebViewApps));
            if (needsSignatureCheck)
            {
                try
                {
                    var sig = authenticodeVerifier.VerifyFile(ioPath, packageFamilyName);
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

        return new ProcessInspectionInfo(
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
            DriveKind: driveKind);
    }

    private CachedPidIdentity? TryResolveRunningParentIdentity(int parentPid)
    {
        try
        {
            var rawPath = TryQueryProcessImagePath(parentPid);
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                return null;
            }

            var resolvedPath = TryResolveFinalPath(rawPath);
            var parentName = Path.GetFileNameWithoutExtension(resolvedPath);
            if (string.IsNullOrWhiteSpace(parentName))
            {
                return null;
            }

            var probe = new ProcessInspectionInfo(parentPid, parentName, resolvedPath);
            var ident = new CachedPidIdentity(
                AppGroupKeyBuilder.ComputeGroupKey(probe),
                AppGroupKeyBuilder.ResolveFriendlyDisplayName(probe),
                Environment.TickCount64);
            _pidIdentityCache[parentPid] = ident;
            return ident;
        }
        catch
        {
            return null;
        }
    }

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

            var key = (exePath, lastWriteUtc, length);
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
        "cscript", "wscript", "mshta", "python", "python3", "py", "node", "ruby", "bash", "wsl",
        "schtasks", "wevtutil", "diskpart"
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

        return false;
    }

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

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public nint Buffer;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        nint processHandle,
        int processInformationClass,
        out ProcessBasicInfo processInformation,
        int processInformationLength,
        out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(
        nint hProcess,
        nint lpBaseAddress,
        [Out] byte[] lpBuffer,
        nint nSize,
        out nint lpNumberOfBytesRead);

    private static string? TryReadProcessCommandLine(int pid)
    {
        try
        {
            using var handle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_ACCESS_RIGHTS.PROCESS_VM_READ,
                false,
                (uint)pid);
            if (handle is null || handle.IsInvalid)
            {
                return null;
            }

            if (NtQueryInformationProcess(handle.DangerousGetHandle(), 0, out var pbi, Marshal.SizeOf<ProcessBasicInfo>(), out _) != 0 ||
                pbi.PebBaseAddress == 0)
            {
                return null;
            }

            var ptrSize = nint.Size;
            var procParamsOffset = ptrSize == 8 ? 0x20 : 0x10;
            var ptrBuf = new byte[ptrSize];
            if (!ReadProcessMemory(handle.DangerousGetHandle(), pbi.PebBaseAddress + procParamsOffset, ptrBuf, ptrSize, out _))
            {
                return null;
            }

            var procParamsAddr = ptrSize == 8 ? (nint)BitConverter.ToInt64(ptrBuf, 0) : (nint)BitConverter.ToInt32(ptrBuf, 0);
            if (procParamsAddr == 0)
            {
                return null;
            }

            var cmdLineOffset = ptrSize == 8 ? 0x70 : 0x40;
            var usSize = Marshal.SizeOf<UnicodeString>();
            var usBuf = new byte[usSize];
            if (!ReadProcessMemory(handle.DangerousGetHandle(), procParamsAddr + cmdLineOffset, usBuf, usSize, out _))
            {
                return null;
            }

            var length = BitConverter.ToUInt16(usBuf, 0);
            if (length == 0)
            {
                return null;
            }

            var bufferPtr = ptrSize == 8 ? (nint)BitConverter.ToInt64(usBuf, 8) : (nint)BitConverter.ToInt32(usBuf, 4);
            if (bufferPtr == 0)
            {
                return null;
            }

            var readBytes = Math.Min((int)length, MaxCommandLineReadBytes);
            var cmdBytes = new byte[readBytes];
            if (!ReadProcessMemory(handle.DangerousGetHandle(), bufferPtr, cmdBytes, readBytes, out _))
            {
                return null;
            }

            return System.Text.Encoding.Unicode.GetString(cmdBytes).TrimEnd('\0');
        }
        catch
        {
            return null;
        }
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

    private static string TryResolveFinalPath(string rawPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            return rawPath;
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
                return rawPath;
            }

            var buf = new char[1024];
            var len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, 0);
            if (len > buf.Length)
            {
                buf = new char[len];
                len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, 0);
            }

            if (len > 0 && len <= buf.Length)
            {
                var finalPath = new string(buf, 0, (int)len);
                if (finalPath.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                {
                    return @"\\" + finalPath[8..];
                }

                if (finalPath.StartsWith(@"\\?\", StringComparison.Ordinal))
                {
                    return finalPath[4..];
                }

                return finalPath;
            }
        }
        catch
        {
            // Fall back to queried process path if file handle is inaccessible.
        }

        return rawPath;
    }
}
