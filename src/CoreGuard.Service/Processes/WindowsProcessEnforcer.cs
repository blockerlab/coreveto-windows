using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Service.Security;
using Microsoft.Extensions.Logging;
using Windows.Win32;
using Windows.Win32.System.Threading;

namespace CoreGuard.Service.Processes;

public sealed record PendingNewAppCandidate(string Token, string DisplayName, string ExecutablePath);

/// <summary>
/// Scans running Windows processes (via real-time ETW triggers and a 1s sweep), inspects PE VersionInfo metadata,
/// Authenticode signatures, and loaded browser/WebView modules to defeat renamed/edited-.exe bypasses,
/// exempts CoreGuard.Service's own helper children, and terminates disallowed process trees.
/// </summary>
public sealed class WindowsProcessEnforcer(
    ILogger<WindowsProcessEnforcer> logger,
    AuthenticodeVerifier authenticodeVerifier,
    ProcessArtifactInspector artifactInspector)
{
    private sealed record CachedVersionInfo(
        string? FileDescription,
        string? ProductName,
        string? OriginalFilename,
        string? CompanyName);

    private static readonly ConcurrentDictionary<int, byte> ServiceOwnedChildPids = new();
    private static readonly ConcurrentDictionary<(string Path, DateTime LastWriteUtc), CachedVersionInfo> VersionInfoCache = new();
    private static readonly ConcurrentDictionary<(string Path, DateTime LastWriteUtc, long Length), string> Sha256Cache = new();
    private const long MaxHashableFileBytes = 250L * 1024 * 1024;

    public static void RegisterServiceOwnedPid(int pid) => ServiceOwnedChildPids[pid] = 1;
    public static void UnregisterServiceOwnedPid(int pid) => ServiceOwnedChildPids.TryRemove(pid, out _);

    public List<BlockedEventRecord> EnforceOnce(
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens = null) =>
        EnforceOnce(config, localNow, remoteUnmanagedBrowserTokens, out _);

    public List<BlockedEventRecord> EnforceOnce(
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        out List<PendingNewAppCandidate> pendingNewAppCandidates)
    {
        var events = new List<BlockedEventRecord>();
        pendingNewAppCandidates = [];
        var currentPid = Environment.ProcessId;

        Process[] processes;
        try
        {
            processes = Process.GetProcesses();
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Process.GetProcesses failed.");
            return events;
        }

        foreach (var proc in processes)
        {
            using (proc)
            {
                if (proc.Id == currentPid || proc.Id <= 4 || ServiceOwnedChildPids.ContainsKey(proc.Id))
                {
                    continue;
                }

                EvaluateAndEnforceProcess(
                    proc,
                    config,
                    localNow,
                    remoteUnmanagedBrowserTokens,
                    events,
                    pendingNewAppCandidates);
            }
        }

        return events;
    }

    public List<BlockedEventRecord> EnforceSinglePid(
        int pid,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        out List<PendingNewAppCandidate> pendingNewAppCandidates)
    {
        var events = new List<BlockedEventRecord>();
        pendingNewAppCandidates = [];
        if (pid <= 4 || pid == Environment.ProcessId || ServiceOwnedChildPids.ContainsKey(pid))
        {
            return events;
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            EvaluateAndEnforceProcess(
                proc,
                config,
                localNow,
                remoteUnmanagedBrowserTokens,
                events,
                pendingNewAppCandidates);
        }
        catch (Exception)
        {
            // Short-lived process exited before evaluation.
        }

        return events;
    }

    private void EvaluateAndEnforceProcess(
        Process proc,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        List<BlockedEventRecord> events,
        List<PendingNewAppCandidate> pendingNewAppCandidates)
    {
        var info = InspectProcess(proc, config);
        if (info is null)
        {
            return;
        }

        var decision = ProcessPolicyEvaluator.Evaluate(info, config, localNow, remoteUnmanagedBrowserTokens);
        if (!decision.ShouldTerminate)
        {
            return;
        }

        if (decision.ShouldQueuePendingApproval)
        {
            var token = PolicyConfiguration.CanonicalAppToken(info.ProcessName);
            if (!string.IsNullOrEmpty(token))
            {
                pendingNewAppCandidates.Add(new PendingNewAppCandidate(
                    token,
                    info.ProcessName,
                    info.ExecutablePath ?? info.ProcessName));
            }
        }

        try
        {
            proc.Kill(entireProcessTree: true);
            var record = new BlockedEventRecord(
                Guid.NewGuid(),
                localNow,
                decision.EventKind,
                info.ProcessName,
                decision.Reason ?? "Terminated by CoreGuard Process Enforcer.");
            events.Add(record);
            logger.LogInformation("Terminated process tree PID={Pid} ({Name}): {Reason}",
                proc.Id, info.ProcessName, record.Reason);
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not terminate PID={Pid} ({Name}).", proc.Id, info.ProcessName);
        }
    }

    private ProcessInspectionInfo? InspectProcess(Process proc, PolicyConfiguration config)
    {
        string name;
        try
        {
            name = proc.ProcessName;
        }
        catch (Exception)
        {
            return null;
        }

        string? exePath = null;
        string? fileDesc = null;
        string? productName = null;
        string? origFile = null;
        string? company = null;
        bool? authenticodeValid = null;
        string? authenticodeSigner = null;
        string? authenticodeThumbprint = null;
        string? packageFamilyName = null;
        var hasBrowserEngine = false;
        var hasWebView2 = false;
        string? sha256Hash = null;

        try
        {
            var isWow64 = Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess;
            exePath = TryQueryProcessImagePath(proc.Id) ?? (isWow64 ? null : proc.MainModule?.FileName);
            if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
            {
                var lastWrite = File.GetLastWriteTimeUtc(exePath);
                var cacheKey = (exePath, lastWrite);
                if (!VersionInfoCache.TryGetValue(cacheKey, out var cached))
                {
                    if (VersionInfoCache.Count > 4096)
                    {
                        VersionInfoCache.Clear();
                    }

                    var vi = FileVersionInfo.GetVersionInfo(exePath);
                    cached = new CachedVersionInfo(vi.FileDescription, vi.ProductName, vi.OriginalFilename, vi.CompanyName);
                    VersionInfoCache[cacheKey] = cached;
                }

                fileDesc = cached.FileDescription;
                productName = cached.ProductName;
                origFile = cached.OriginalFilename;
                company = cached.CompanyName;

                var isNonTempWindows = IsNonTempWindowsBinary(exePath);
                if (!isNonTempWindows)
                {
                    var needsSignatureCheck =
                        config.AppBlocker.BlockUnsignedOrTamperedApps ||
                        NeedsSignatureRule(config);
                    if (needsSignatureCheck)
                    {
                        var sig = authenticodeVerifier.VerifyFile(exePath);
                        authenticodeValid = sig.IsValidSignature;
                        authenticodeSigner = sig.SignerSubject;
                        authenticodeThumbprint = sig.ThumbprintSha1;
                    }

                    if (ProcessPolicyEvaluator.NeedsSha256Hashing(config))
                    {
                        sha256Hash = TryComputeCachedSha256(exePath, lastWrite);
                    }

                    if (config.BrowserHardening.BlockEmbeddedWebViewApps ||
                        (config.BrowserHardening.BlockUnmanagedBrowsers && config.BrowserHardening.AutoDetectHeuristicBrowsers))
                    {
                        var artifacts = artifactInspector.InspectRuntimeArtifacts(proc, exePath);
                        packageFamilyName = artifacts.PackageFamilyName;
                        hasBrowserEngine = artifacts.HasEmbeddedBrowserEngine;
                        hasWebView2 = artifacts.HasWebView2Engine;
                    }
                }
            }
        }
        catch (Exception)
        {
            // Protected/exiting process where MainModule is inaccessible — fall back to ProcessName.
        }

        return new ProcessInspectionInfo(
            proc.Id,
            name,
            exePath,
            fileDesc,
            productName,
            origFile,
            company,
            authenticodeValid,
            authenticodeSigner,
            authenticodeThumbprint,
            packageFamilyName,
            hasBrowserEngine,
            hasWebView2,
            sha256Hash);
    }

    private static bool NeedsSignatureRule(PolicyConfiguration config)
    {
        static bool HasSigPrefix(IEnumerable<string> items) =>
            items.Any(s =>
                s.StartsWith("signer:", StringComparison.OrdinalIgnoreCase) ||
                s.StartsWith("thumbprint:", StringComparison.OrdinalIgnoreCase));

        return HasSigPrefix(config.AppBlocker.AlwaysBlockedAppIdentifiers) ||
               HasSigPrefix(config.AppBlocker.BlockedAppIdentifiers) ||
               HasSigPrefix(config.AppBlocker.ApprovedAppIdentifiers);
    }

    private static string? TryComputeCachedSha256(string exePath, DateTime lastWriteUtc)
    {
        try
        {
            var length = new FileInfo(exePath).Length;
            if (length <= 0 || length > MaxHashableFileBytes)
            {
                return null;
            }

            var key = (exePath, lastWriteUtc, length);
            if (Sha256Cache.TryGetValue(key, out var cached))
            {
                return cached;
            }

            using var stream = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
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

    private static bool IsNonTempWindowsBinary(string exePath)
    {
        var norm = exePath.Trim().Replace('/', '\\');
        if (!norm.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return !norm.StartsWith(@"C:\Windows\Temp\", StringComparison.OrdinalIgnoreCase) &&
               !norm.StartsWith(@"C:\Windows\Tasks\", StringComparison.OrdinalIgnoreCase) &&
               !norm.StartsWith(@"C:\Windows\Tracing\", StringComparison.OrdinalIgnoreCase);
    }

    private static string? TryQueryProcessImagePath(int pid)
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

            Span<char> buffer = stackalloc char[1024];
            uint length = (uint)buffer.Length;
            if (PInvoke.QueryFullProcessImageName(handle, 0, buffer, ref length) && length > 0)
            {
                return new string(buffer[..(int)length]);
            }
        }
        catch
        {
            // Fall back to Process.MainModule on non-Windows or inaccessible PIDs.
        }

        return null;
    }
}
