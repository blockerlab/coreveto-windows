using System.Diagnostics;
using System.Runtime.InteropServices;
using CoreGuard.Core.Security;
using CoreGuard.Service.Platform;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace CoreGuard.Service.Security;

/// <summary>
/// Keeps Windows automatic NTP time synchronization healthy when System Time protection hides
/// the Windows Date &amp; Time Settings page, and exposes on-demand internet clock synchronization.
/// </summary>
public sealed class WindowsTimeSyncManager(
    HttpClient httpClient,
    ILogger<WindowsTimeSyncManager> logger)
{
    private const string W32TimeRootKey = @"SYSTEM\CurrentControlSet\Services\W32Time";
    private static readonly TimeSpan AutoReconcileInterval = TimeSpan.FromMinutes(15);
    private DateTimeOffset _lastAutoSyncAttemptUtc = DateTimeOffset.MinValue;
    private bool _hasBootSynced;

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemTime
    {
        public ushort Year;
        public ushort Month;
        public ushort DayOfWeek;
        public ushort Day;
        public ushort Hour;
        public ushort Minute;
        public ushort Second;
        public ushort Milliseconds;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetSystemTime(in SystemTime systemTime);

    public async Task ReconcileIfDueAsync(bool protectionEnabled, bool isUninstallAuthorized, CancellationToken cancellationToken)
    {
        if (!protectionEnabled || isUninstallAuthorized)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (_hasBootSynced && now - _lastAutoSyncAttemptUtc < AutoReconcileInterval)
        {
            return;
        }

        _hasBootSynced = true;
        _lastAutoSyncAttemptUtc = now;

        try
        {
            EnsureW32TimeConfiguredAndRunning();
            if (!TryW32TmResync())
            {
                await TrySyncClockFromHttpConsensusAsync(cancellationToken);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogDebug(ex, "Background Windows time sync check skipped.");
        }
    }

    public async Task<(bool Succeeded, string Message)> SyncNowAsync(CancellationToken cancellationToken)
    {
        try
        {
            EnsureW32TimeConfiguredAndRunning();
            if (TryW32TmResync())
            {
                return (true, $"System clock synchronized via Windows Time NTP ({DateTimeOffset.Now:g}).");
            }

            var httpResult = await TrySyncClockFromHttpConsensusAsync(cancellationToken);
            if (httpResult.Synced)
            {
                return (true, $"System clock synchronized via online consensus ({DateTimeOffset.Now:g}).");
            }

            if (httpResult.InTolerance)
            {
                return (true, $"System clock is already accurate within tolerance ({DateTimeOffset.Now:g}).");
            }

            return (false, "Could not reach NTP or HTTPS time servers. Check internet connectivity and try again.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Manual system clock synchronization failed.");
            return (false, $"System clock sync failed: {ex.Message}");
        }
    }

    private void EnsureW32TimeConfiguredAndRunning()
    {
        try
        {
            using var w32Key = NativeRegistry.LocalMachine().OpenSubKey(W32TimeRootKey, writable: true);
            if (w32Key is not null)
            {
                if (w32Key.GetValue("Start") is not int startVal || startVal != 2)
                {
                    w32Key.SetValue("Start", 2, RegistryValueKind.DWord);
                }

                using var paramsKey = w32Key.CreateSubKey("Parameters", writable: true);
                paramsKey?.SetValue("Type", "NTP", RegistryValueKind.String);
                paramsKey?.SetValue("NtpServer", "time.windows.com,0x9 time.cloudflare.com,0x9", RegistryValueKind.String);
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not update W32Time registry keys.");
        }

        var sysDir = Environment.SystemDirectory;
        RunTool(Path.Combine(sysDir, "sc.exe"), "config w32time start= auto");
        RunTool(Path.Combine(sysDir, "sc.exe"), "start w32time");
    }

    private bool TryW32TmResync()
    {
        var w32tm = Path.Combine(Environment.SystemDirectory, "w32tm.exe");
        RunTool(w32tm, "/config /manualpeerlist:\"time.windows.com,0x9 time.cloudflare.com,0x9\" /syncfromflags:manual /reliable:yes /update");
        var (ok, _, _) = RunTool(w32tm, "/resync /force");
        return ok;
    }

    private async Task<(bool Synced, bool InTolerance)> TrySyncClockFromHttpConsensusAsync(CancellationToken cancellationToken)
    {
        var probe = await OnlineClockVerifier.ProbeAsync(httpClient, DateTimeOffset.UtcNow, cancellationToken);
        if (!probe.Verified || probe.ConsensusUtc is not { } consensusUtc)
        {
            return (false, false);
        }

        if (probe.SkewFromLocalWall.Duration() <= TimeSpan.FromSeconds(15))
        {
            return (false, true);
        }

        var st = new SystemTime
        {
            Year = (ushort)consensusUtc.Year,
            Month = (ushort)consensusUtc.Month,
            Day = (ushort)consensusUtc.Day,
            DayOfWeek = (ushort)consensusUtc.DayOfWeek,
            Hour = (ushort)consensusUtc.Hour,
            Minute = (ushort)consensusUtc.Minute,
            Second = (ushort)consensusUtc.Second,
            Milliseconds = 0
        };

        if (SetSystemTime(in st))
        {
            logger.LogInformation("Adjusted system clock via online consensus to {Utc:O}.", consensusUtc);
            return (true, true);
        }

        return (false, false);
    }

    private static (bool Ok, string Stdout, string Stderr) RunTool(string filePath, string args)
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = filePath,
                Arguments = args,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            });
            if (proc is null)
            {
                return (false, string.Empty, "Failed to start tool.");
            }

            CoreGuard.Service.Processes.WindowsProcessEnforcer.RegisterServiceOwnedPid(proc.Id);
            var outTask = proc.StandardOutput.ReadToEndAsync();
            var errTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(10_000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
                return (false, string.Empty, "Timed out.");
            }

            Task.WaitAll([outTask, errTask], millisecondsTimeout: 1_500);
            return (proc.ExitCode == 0,
                outTask.IsCompletedSuccessfully ? outTask.Result : string.Empty,
                errTask.IsCompletedSuccessfully ? errTask.Result : string.Empty);
        }
        catch (Exception ex)
        {
            return (false, string.Empty, ex.Message);
        }
    }
}
