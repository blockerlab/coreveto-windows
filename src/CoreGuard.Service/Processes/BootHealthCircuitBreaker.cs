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

    public bool IsBootOrLogonGraceActive(DateTimeOffset nowUtc)
    {
        if (Environment.TickCount64 < BootGraceWindowMs)
        {
            return true;
        }

        lock (_sync)
        {
            if (_firstInteractiveLogonUtc is { } logonUtc &&
                nowUtc >= logonUtc &&
                (nowUtc - logonUtc) < LogonGraceWindow)
            {
                return true;
            }
        }

        return false;
    }

    public bool ShouldDemoteTier6ToAudit(DateTimeOffset nowUtc) =>
        _isTripped || IsBootOrLogonGraceActive(nowUtc);

    public CircuitBreakerTripNotice? ObserveProcessStart(int pid, string? processName, DateTimeOffset nowUtc)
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

        var isNewPid = _trackedShellPids.TryAdd(pid, trimmedName);
        if (_trackedShellPids.Count > 256)
        {
            _trackedShellPids.Clear();
            _trackedShellPids[pid] = trimmedName;
        }

        if (!isNewPid)
        {
            return null;
        }

        lock (_sync)
        {
            if (CriticalRespawnProcesses.Contains(trimmedName) && _firstInteractiveLogonUtc is null)
            {
                _firstInteractiveLogonUtc = nowUtc;
                logger.LogInformation("BootHealthCircuitBreaker observed first interactive logon ({Process}.exe PID={Pid}); 90s Tier 6 logon grace active.", trimmedName, pid);
            }

            if (!CriticalRespawnProcesses.Contains(trimmedName))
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
                _recentWatchedShellExits.Add($"{name}.exe");
                if (_recentWatchedShellExits.Count > 12)
                {
                    _recentWatchedShellExits.RemoveRange(0, _recentWatchedShellExits.Count - 12);
                }
            }
        }
    }

    /// <summary>
    /// Called immediately after CoreGuard terminates a process. If CoreGuard itself ever kills a
    /// SystemApps or WindowsApps binary (or any watched Windows shell process), trip immediately into
    /// Softened Safe Mode so a misconfiguration can never brick Windows shell/logon.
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

        var path = killedProc.ExecutablePath is { Length: > 0 } ep ? AppGroupKeyBuilder.NormalizePath(ep) : string.Empty;
        var procToken = Path.GetFileNameWithoutExtension(killedProc.ProcessName ?? string.Empty);
        var isSystemOrWindowsApp =
            path.Contains(@"\Windows\SystemApps\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\Program Files\WindowsApps\", StringComparison.OrdinalIgnoreCase) ||
            WatchedShellProcessNames.Contains(procToken);

        if (!isSystemOrWindowsApp)
        {
            return null;
        }

        lock (_sync)
        {
            var reason = $"CoreGuard Tier 6 guard terminated protected Windows/Store binary '{killedProc.ProcessName}' ({path}) — automatically demoted Tier 6 guards to Learning Mode.";
            _isTripped = true;
            _tripReason = reason;
            logger.LogError("BOOT HEALTH CIRCUIT BREAKER TRIPPED: {Reason}", reason);
            return new CircuitBreakerTripNotice(reason, [string.IsNullOrWhiteSpace(path) ? (killedProc.ProcessName ?? "unknown") : path]);
        }
    }
}
