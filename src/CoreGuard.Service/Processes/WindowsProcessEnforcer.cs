using System.Collections.Concurrent;
using System.Diagnostics;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Processes;

/// <summary>
/// Scans running Windows processes every 1s, inspects PE VersionInfo metadata
/// (OriginalFileName, ProductName, FileDescription) to defeat renamed-.exe bypasses,
/// exempts CoreGuard.Service's own short-lived helper child processes (netsh/powershell/sc),
/// and terminates entire process trees for disallowed browsers, VPNs, shells, and focus-blocked apps.
/// </summary>
public sealed class WindowsProcessEnforcer(ILogger<WindowsProcessEnforcer> logger)
{
    private static readonly ConcurrentDictionary<int, byte> ServiceOwnedChildPids = new();

    public static void RegisterServiceOwnedPid(int pid) => ServiceOwnedChildPids[pid] = 1;
    public static void UnregisterServiceOwnedPid(int pid) => ServiceOwnedChildPids.TryRemove(pid, out _);

    public List<BlockedEventRecord> EnforceOnce(
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens = null)
    {
        var events = new List<BlockedEventRecord>();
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

                var info = InspectProcess(proc);
                if (info is null)
                {
                    continue;
                }

                var decision = ProcessPolicyEvaluator.Evaluate(info, config, localNow, remoteUnmanagedBrowserTokens);
                if (!decision.ShouldTerminate)
                {
                    continue;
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
        }

        return events;
    }

    private static ProcessInspectionInfo? InspectProcess(Process proc)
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

        try
        {
            exePath = proc.MainModule?.FileName;
            if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
            {
                var vi = FileVersionInfo.GetVersionInfo(exePath);
                fileDesc = vi.FileDescription;
                productName = vi.ProductName;
                origFile = vi.OriginalFilename;
                company = vi.CompanyName;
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
            company);
    }
}
