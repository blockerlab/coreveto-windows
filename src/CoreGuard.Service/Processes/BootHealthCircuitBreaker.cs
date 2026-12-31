using System.Collections.Concurrent;
using System.Diagnostics;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Processes;

public sealed record CircuitBreakerTripNotice(
    string Reason,
    IReadOnlyList<string> OffendingProcesses);

/// <summary>
/// Anti-Brick Fail-Safe Circuit Breaker for Tier 6 behavioral &amp; unsigned guards.
/// Enforces:
/// 1) 90-second OS boot &amp; first interactive-logon grace window where ONLY Tier 6 runs in AuditLearning.
/// 2) Shell-survival &amp; crash-loop detection on explorer.exe, LogonUI.exe, sihost.exe, StartMenuExperienceHost.exe,
///    ShellHost.exe, and TextInputHost.exe.
/// 3) Immediate trip if CoreGuard itself ever kills a SystemApps/WindowsApps binary or if explorer/sihost
///    respawns &gt;= 3 times within 60s of interactive logon.
/// Core DNS, WFP, Hosts, Browser Hardening, Tier 2 Anti-Tamper, Tier 3 Explicit Blocks, and Tier 4 Tampered
/// ALWAYS remain 100% enforced even when Softened Safe Mode is active.
/// </summary>
public sealed class BootHealthCircuitBreaker(ILogger<BootHealthCircuitBreaker> logger)
{
    private const long BootGraceWindowMs = 90_000;
    private static readonly TimeSpan LogonGraceWindow = TimeSpan.FromSeconds(90);
    private static readonly TimeSpan ShellCrashLoopWindow = TimeSpan.FromSeconds(60);

    private static readonly HashSet<string> WatchedShellProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer",
        "LogonUI",
        "sihost",
        "StartMenuExperienceHost",
        "ShellHost",
        "TextInputHost"
    };

    private static readonly HashSet<string> CriticalRespawnProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer",
        "sihost"
    };

    private readonly object _sync = new();
    private readonly ConcurrentDictionary<int, string> _trackedShellPids = new();
    private readonly Dictionary<string, List<DateTimeOffset>> _shellStartTimestamps = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _recentWatchedShellExits = [];
    private DateTimeOffset? _firstInteractiveLogonUtc;
    private volatile bool _isTripped;
    private string? _tripReason;

    public bool IsTripped => _isTripped;
    public string? TripReason => _tripReason;

    public void HydrateFromState(BootCircuitBreakerState? persisted)
    {
        if (persisted is null)
        {
            return;
        }

        _isTripped = persisted.IsTripped;
        _tripReason = persisted.TripReason;
    }

    public void ClearTrippedState()
    {
        lock (_sync)
        {
            _isTripped = false;
            _tripReason = null;
            _shellStartTimestamps.Clear();
            _recentWatchedShellExits.Clear();
        }
    }

    public void RecordInteractiveLogonObserved(DateTimeOffset nowUtc)
    {
        lock (_sync)
        {
            _firstInteractiveLogonUtc ??= nowUtc;
        }
    }

    public bool IsBootOrLogonGraceActive(DateTimeOffset nowUtc) =>
        GetBootGraceRemainingSeconds(nowUtc) > 0;

    public double GetBootGraceRemainingSeconds(DateTimeOffset nowUtc)
    {
        var uptimeRemaining = Math.Max(0.0, (BootGraceWindowMs - Environment.TickCount64) / 1000.0);
        var logonRemaining = 0.0;
        lock (_sync)
        {
            if (_firstInteractiveLogonUtc is { } logonUtc && nowUtc >= logonUtc)
            {
                logonRemaining = Math.Max(0.0, (LogonGraceWindow - (nowUtc - logonUtc)).TotalSeconds);
            }
        }

        return Math.Max(uptimeRemaining, logonRemaining);
    }

    public bool ShouldDemoteTier6ToAudit(DateTimeOffset nowUtc) =>
        _isTripped || IsBootOrLogonGraceActive(nowUtc);

    public void PruneExitedTrackedShells(IReadOnlySet<int> livePids)
    {
        if (_trackedShellPids.IsEmpty)
        {
            return;
        }

        foreach (var kv in _trackedShellPids)
        {
            if (!livePids.Contains(kv.Key))
            {
                ObserveProcessExit(kv.Key);
            }
        }
    }

    public CircuitBreakerTripNotice? ObserveProcessStart(
        int pid,
        string? processName,
        DateTimeOffset nowUtc,
        string? executablePath = null,
        SignatureVerificationStatus? signatureStatus = null,
        string? signerSubject = null)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return null;
        }

        var trimmedName = Path.GetFileNameWithoutExtension(processName.Trim());
        if (!WatchedShellProcessNames.Contains(trimmedName))
        {
            return null;
        }

        // Anti-spoof verification: watched Windows shell processes MUST originate from canonical OS-drive %SystemRoot%
        // (outside writable drop zones) or canonical %ProgramFiles%\WindowsApps, and if signature status was verified,
        // MUST be a valid Microsoft-signed binary. Never let C:\Users\...\explorer.exe trip the breaker!
        if (!IsAuthenticOsShellOrInboxBinary(executablePath, signatureStatus, signerSubject))
        {
            return null;
        }

        lock (_sync)
        {
            if (_trackedShellPids.ContainsKey(pid))
            {
                return null;
            }

            if (CriticalRespawnProcesses.Contains(trimmedName))
            {
                // Prune any previously tracked PID of the same shell process that has already exited
                // (handles out-of-order ETW ProcessStart/ProcessStop or non-ETW polling).
                foreach (var kv in _trackedShellPids)
                {
                    if (kv.Key != pid &&
                        kv.Value.Equals(trimmedName, StringComparison.OrdinalIgnoreCase) &&
                        !IsProcessStillAlive(kv.Key))
                    {
                        if (_trackedShellPids.TryRemove(kv.Key, out var exitedName))
                        {
                            RecordWatchedShellExitLocked(exitedName);
                        }
                    }
                }
            }

            var hasOtherLiveInstance = CriticalRespawnProcesses.Contains(trimmedName) &&
                _trackedShellPids.Any(kv =>
                    kv.Key != pid &&
                    kv.Value.Equals(trimmedName, StringComparison.OrdinalIgnoreCase));

            if (_trackedShellPids.Count > 256)
            {
                _trackedShellPids.Clear();
            }

            _trackedShellPids[pid] = trimmedName;

            if (CriticalRespawnProcesses.Contains(trimmedName) && _firstInteractiveLogonUtc is null)
            {
                _firstInteractiveLogonUtc = nowUtc;
                logger.LogInformation("BootHealthCircuitBreaker observed first interactive logon ({Process}.exe PID={Pid}); 90s Tier 6 logon grace active.", trimmedName, pid);
            }

            if (!CriticalRespawnProcesses.Contains(trimmedName))
            {
                return null;
            }

            // Launching a secondary explorer.exe window (e.g. `explorer.exe C:\Folder`) while the
            // primary desktop shell explorer.exe stays alive is NOT a shell crash-respawn.
            if (hasOtherLiveInstance)
            {
                return null;
            }

            if (!_shellStartTimestamps.TryGetValue(trimmedName, out var list))
            {
                list = [];
                _shellStartTimestamps[trimmedName] = list;
            }

            list.Add(nowUtc);
            var cutoff = nowUtc - ShellCrashLoopWindow;
            list.RemoveAll(t => t < cutoff);

            var withinFirst60sOfLogon =
                _firstInteractiveLogonUtc is { } logonUtc &&
                (nowUtc - logonUtc) <= TimeSpan.FromSeconds(75);
            var withinBootWindow = Environment.TickCount64 <= 180_000;

            if (list.Count >= 3 && (withinFirst60sOfLogon || withinBootWindow) && !_isTripped)
            {
                var reason = $"Shell crash-loop detected: {trimmedName}.exe respawned {list.Count} times within 60s of logon — demoting Tier 6 app guards to Learning Mode.";
                _isTripped = true;
                _tripReason = reason;
                logger.LogError("BOOT HEALTH CIRCUIT BREAKER TRIPPED: {Reason}", reason);
                var offenders = new List<string> { $"{trimmedName}.exe" };
                offenders.AddRange(_recentWatchedShellExits);
                return new CircuitBreakerTripNotice(reason, offenders.Distinct(StringComparer.OrdinalIgnoreCase).ToList());
            }
        }

        return null;
    }

    public void ObserveProcessExit(int pid)
    {
        if (_trackedShellPids.TryRemove(pid, out var name))
        {
            lock (_sync)
            {
                RecordWatchedShellExitLocked(name);
            }
        }
    }

    private void RecordWatchedShellExitLocked(string name)
    {
        _recentWatchedShellExits.Add($"{name}.exe");
        if (_recentWatchedShellExits.Count > 12)
        {
            _recentWatchedShellExits.RemoveRange(0, _recentWatchedShellExits.Count - 12);
        }
    }

    private static bool IsProcessStillAlive(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch
        {
            // Access denied / protected process -> conservatively treat as alive.
            return true;
        }
    }

    private static bool IsAuthenticOsShellOrInboxBinary(
        string? executablePath,
        SignatureVerificationStatus? signatureStatus,
        string? signerSubject)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(executablePath);
        var inCanonicalOsRoot =
            ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(norm) ||
            ProcessPolicyEvaluator.IsCanonicalWindowsAppsPath(norm);
        if (!inCanonicalOsRoot)
        {
            return false;
        }

        if (signatureStatus is not SignatureVerificationStatus.Valid)
        {
            return false;
        }

        return ProcessPolicyEvaluator.IsMicrosoftSigner(signerSubject);
    }

    /// <summary>
    /// Called immediately after CoreGuard terminates a process. If CoreGuard itself ever kills an authentic,
    /// Microsoft-signed SystemApps, WindowsApps, or watched Windows shell binary from the canonical OS drive,
    /// trip immediately into Softened Safe Mode so a misconfiguration can never brick Windows shell/logon.
    /// Spoofed paths or non-Microsoft/unsigned/tampered binaries NEVER trip the circuit breaker.
    /// </summary>
    public CircuitBreakerTripNotice? ObserveCoreGuardProcessKill(ProcessInspectionInfo killedProc, ProcessEnforcementDecision decision)
    {
        if (!decision.ShouldTerminate)
        {
            return null;
        }

        // Only Tier 6 behavioral/unsigned kills should trigger the Tier 6 anti-brick breaker
        // (an explicit user block or Tampered signature kill is intentional security enforcement).
        var isTier6 = decision.MatchedRule is ProcessRuleId.Tier6HeuristicBrowser
            or ProcessRuleId.Tier6EmbeddedWebView
            or ProcessRuleId.Tier6UnsignedInScope
            or ProcessRuleId.Tier6NewAppQuarantine;
        if (!isTier6)
        {
            return null;
        }

        if (killedProc.PathResolutionFailed || string.IsNullOrWhiteSpace(killedProc.ExecutablePath))
        {
            return null;
        }

        var path = AppGroupKeyBuilder.NormalizePath(killedProc.ExecutablePath);
        var procToken = Path.GetFileNameWithoutExtension(killedProc.ProcessName ?? string.Empty);

        // Must be verified valid Microsoft signature AND on canonical OS-drive %SystemRoot% / %ProgramFiles%\WindowsApps!
        if (killedProc.EffectiveSignatureStatus != SignatureVerificationStatus.Valid ||
            !ProcessPolicyEvaluator.IsMicrosoftSigner(killedProc.AuthenticodeSigner))
        {
            return null;
        }

        var isCanonicalSystemApp =
            ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(path) &&
            (path.Contains(@"\SystemApps\", StringComparison.OrdinalIgnoreCase) ||
             WatchedShellProcessNames.Contains(procToken));
        var isCanonicalWindowsApp = ProcessPolicyEvaluator.IsCanonicalWindowsAppsPath(path);

        if (!isCanonicalSystemApp && !isCanonicalWindowsApp)
        {
            return null;
        }

        lock (_sync)
        {
            var reason = $"CoreGuard Tier 6 guard terminated protected Windows/Store binary '{killedProc.ProcessName}' ({path}) — automatically demoted Tier 6 guards to Learning Mode.";
            _isTripped = true;
            _tripReason = reason;
            logger.LogError("BOOT HEALTH CIRCUIT BREAKER TRIPPED: {Reason}", reason);
            return new CircuitBreakerTripNotice(reason, [path]);
        }
    }
}
