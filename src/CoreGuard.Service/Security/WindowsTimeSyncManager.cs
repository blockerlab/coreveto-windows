using System.Diagnostics;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text.Json;
using CoreGuard.Core.Security;
using CoreGuard.Service.Platform;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace CoreGuard.Service.Security;

public readonly record struct TimeSyncOutcome(
    bool Succeeded,
    bool ClockAdjusted,
    DateTimeOffset BeforeUtc,
    DateTimeOffset AfterUtc,
    string Message);

/// <summary>
/// Keeps Windows automatic NTP time synchronization healthy (Settings -> "Set time automatically")
/// even when the Date &amp; Time Settings page is hidden or toggled off, and exposes on-demand internet clock synchronization.
/// </summary>
public sealed class WindowsTimeSyncManager(
    HttpClient httpClient,
    ILogger<WindowsTimeSyncManager> logger)
{
    private const string W32TimeRootKey = @"SYSTEM\CurrentControlSet\Services\W32Time";
    private const string NtpClientKeyPath = @"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient";
    private const string NtpServers = "time.windows.com,0x9 time.cloudflare.com,0x9";
    private static readonly TimeSpan AutoReconcileInterval = TimeSpan.FromMinutes(5);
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

    private string? _expectedWindowsTimeZoneId;

    public async Task<TimeSyncOutcome?> ReconcileIfDueAsync(
        bool protectionEnabled,
        bool isUninstallAuthorized,
        CancellationToken cancellationToken)
    {
        if (!protectionEnabled || isUninstallAuthorized)
        {
            _expectedWindowsTimeZoneId = null;
            return null;
        }

        ReconcileTimeZoneIntegrity();

        var drifted = HasW32TimeDrift();
        var now = DateTimeOffset.UtcNow;
        var periodicDue = !_hasBootSynced || now - _lastAutoSyncAttemptUtc >= AutoReconcileInterval;
        if (!drifted && !periodicDue)
        {
            return null;
        }

        _hasBootSynced = true;
        _lastAutoSyncAttemptUtc = now;

        var sw = Stopwatch.StartNew();
        var beforeUtc = DateTimeOffset.UtcNow;
        try
        {
            if (drifted)
            {
                EnsureW32TimeConfiguredAndRunning();
            }

            var synced = TryW32TmResync();
            if (!synced)
            {
                var http = await TrySyncClockFromHttpConsensusAsync(cancellationToken);
                synced = http.Synced || http.InTolerance;
            }

            var afterUtc = DateTimeOffset.UtcNow;
            var clockAdjusted = ((afterUtc - beforeUtc) - sw.Elapsed).Duration() > TimeSpan.FromSeconds(15);
            return new TimeSyncOutcome(
                synced,
                clockAdjusted,
                beforeUtc,
                afterUtc,
                synced ? "Automatic Windows time sync verified." : "Background time resync skipped.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogDebug(ex, "Background Windows time sync check skipped.");
            return null;
        }
    }

    public async Task<TimeSyncOutcome> SyncNowAsync(CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        var beforeUtc = DateTimeOffset.UtcNow;
        try
        {
            EnsureW32TimeConfiguredAndRunning();
            if (TryW32TmResync())
            {
                var afterUtc = DateTimeOffset.UtcNow;
                var adjusted = ((afterUtc - beforeUtc) - sw.Elapsed).Duration() > TimeSpan.FromSeconds(15);
                return new TimeSyncOutcome(
                    true,
                    adjusted,
                    beforeUtc,
                    afterUtc,
                    $"System clock synchronized via Windows Time NTP ({DateTimeOffset.Now:g}).");
            }

            var httpResult = await TrySyncClockFromHttpConsensusAsync(cancellationToken);
            if (httpResult.Synced)
            {
                var afterUtc = DateTimeOffset.UtcNow;
                var adjusted = ((afterUtc - beforeUtc) - sw.Elapsed).Duration() > TimeSpan.FromSeconds(15);
                return new TimeSyncOutcome(
                    true,
                    adjusted,
                    beforeUtc,
                    afterUtc,
                    $"System clock synchronized via online consensus ({DateTimeOffset.Now:g}).");
            }

            if (httpResult.InTolerance)
            {
                var afterUtc = DateTimeOffset.UtcNow;
                return new TimeSyncOutcome(
                    true,
                    false,
                    beforeUtc,
                    afterUtc,
                    $"System clock is already accurate within tolerance ({DateTimeOffset.Now:g}).");
            }

            return new TimeSyncOutcome(
                false,
                false,
                beforeUtc,
                DateTimeOffset.UtcNow,
                "Could not reach NTP or HTTPS time servers. Check internet connectivity and try again.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Manual system clock synchronization failed.");
            return new TimeSyncOutcome(false, false, beforeUtc, DateTimeOffset.UtcNow, $"System clock sync failed: {ex.Message}");
        }
    }

    public async Task<TimeSyncOutcome> SyncTimeZoneNowAsync(CancellationToken cancellationToken)
    {
        var beforeUtc = DateTimeOffset.UtcNow;
        try
        {
            // Enable Windows Auto Time Zone Updater service (Manual trigger start + running).
            try
            {
                var hklm = NativeRegistry.LocalMachine();
                using var tzAuto = hklm.CreateSubKey(@"SYSTEM\CurrentControlSet\Services\tzautoupdate", writable: true);
                if (tzAuto is not null && (tzAuto.GetValue("Start") is not int s || (s != 2 && s != 3)))
                {
                    tzAuto.SetValue("Start", 3, RegistryValueKind.DWord);
                }
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Could not update tzautoupdate registry key.");
            }

            var sysDir = Environment.SystemDirectory;
            RunTool(Path.Combine(sysDir, "sc.exe"), "config tzautoupdate start= demand");
            RunTool(Path.Combine(sysDir, "sc.exe"), "start tzautoupdate");

            var iana = await ProbeOnlineTimeZoneIanaAsync(cancellationToken);
            if (!string.IsNullOrWhiteSpace(iana) &&
                TimeZoneInfo.TryConvertIanaIdToWindowsId(iana, out var winTzId) &&
                !string.IsNullOrWhiteSpace(winTzId))
            {
                var (ok, _, err) = RunTool(Path.Combine(sysDir, "tzutil.exe"), $"/s \"{winTzId}\"");
                TimeZoneInfo.ClearCachedData();
                if (ok)
                {
                    _expectedWindowsTimeZoneId = winTzId;
                    return new TimeSyncOutcome(
                        true,
                        false,
                        beforeUtc,
                        DateTimeOffset.UtcNow,
                        $"Time zone updated to {winTzId} ({iana}) and Windows Automatic Time Zone enabled.");
                }

                return new TimeSyncOutcome(
                    false,
                    false,
                    beforeUtc,
                    DateTimeOffset.UtcNow,
                    $"Resolved timezone {winTzId} ({iana}), but tzutil failed: {err}".Trim());
            }

            TimeZoneInfo.ClearCachedData();
            return new TimeSyncOutcome(
                false,
                false,
                beforeUtc,
                DateTimeOffset.UtcNow,
                "Enabled Windows Automatic Time Zone service, but could not resolve online geolocation timezone.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Automatic time zone sync failed.");
            return new TimeSyncOutcome(false, false, beforeUtc, DateTimeOffset.UtcNow, $"Time zone sync failed: {ex.Message}");
        }
    }

    private async Task<string?> ProbeOnlineTimeZoneIanaAsync(CancellationToken cancellationToken)
    {
        var endpoints = new (string Url, string Property)[]
        {
            ("https://ipwho.is/", "timezone"),
            ("https://worldtimeapi.org/api/ip", "timezone"),
            ("https://ipapi.co/json/", "timezone")
        };

        foreach (var (url, prop) in endpoints)
        {
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(TimeSpan.FromSeconds(5));
                using var resp = await httpClient.GetAsync(url, cts.Token);
                if (!resp.IsSuccessStatusCode)
                {
                    continue;
                }

                var json = await resp.Content.ReadAsStringAsync(cts.Token);
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.TryGetProperty(prop, out var tzEl))
                {
                    if (tzEl.ValueKind == JsonValueKind.String)
                    {
                        var val = tzEl.GetString()?.Trim();
                        if (!string.IsNullOrWhiteSpace(val)) return val;
                    }
                    else if (tzEl.ValueKind == JsonValueKind.Object &&
                             tzEl.TryGetProperty("id", out var nestedId) &&
                             nestedId.ValueKind == JsonValueKind.String)
                    {
                        var val = nestedId.GetString()?.Trim();
                        if (!string.IsNullOrWhiteSpace(val)) return val;
                    }
                }
            }
            catch
            {
                // Try next timezone provider.
            }
        }

        return null;
    }

    private static bool HasW32TimeDrift()
    {
        try
        {
            var hklm = NativeRegistry.LocalMachine();
            using var w32Key = hklm.OpenSubKey(W32TimeRootKey, writable: false);
            if (w32Key?.GetValue("Start") is not int startVal || startVal != 2)
            {
                return true;
            }

            using var paramsKey = w32Key.OpenSubKey("Parameters", writable: false);
            var typeVal = paramsKey?.GetValue("Type") as string;
            if (!string.Equals(typeVal, "NTP", StringComparison.OrdinalIgnoreCase) && !IsDomainSyncType(typeVal))
            {
                return true;
            }

            using var ntpClientKey = hklm.OpenSubKey(NtpClientKeyPath, writable: false);
            if (ntpClientKey?.GetValue("Enabled") is not int enabledVal || enabledVal != 1)
            {
                return true;
            }

            using var sc = new ServiceController("w32time");
            return sc.Status != ServiceControllerStatus.Running;
        }
        catch
        {
            return true;
        }
    }

    private void EnsureW32TimeConfiguredAndRunning()
    {
        try
        {
            var hklm = NativeRegistry.LocalMachine();
            using var w32Key = hklm.OpenSubKey(W32TimeRootKey, writable: true);
            if (w32Key is not null)
            {
                if (w32Key.GetValue("Start") is not int startVal || startVal != 2)
                {
                    w32Key.SetValue("Start", 2, RegistryValueKind.DWord);
                }

                using var paramsKey = w32Key.CreateSubKey("Parameters", writable: true);
                if (paramsKey is not null)
                {
                    var currentType = paramsKey.GetValue("Type") as string;
                    if (!IsDomainSyncType(currentType))
                    {
                        if (!string.Equals(currentType, "NTP", StringComparison.OrdinalIgnoreCase))
                        {
                            paramsKey.SetValue("Type", "NTP", RegistryValueKind.String);
                        }

                        if (string.IsNullOrWhiteSpace(paramsKey.GetValue("NtpServer") as string))
                        {
                            paramsKey.SetValue("NtpServer", NtpServers, RegistryValueKind.String);
                        }
                    }
                }
            }

            using var ntpClientKey = hklm.CreateSubKey(NtpClientKeyPath, writable: true);
            if (ntpClientKey is not null && (ntpClientKey.GetValue("Enabled") is not int enabledVal || enabledVal != 1))
            {
                ntpClientKey.SetValue("Enabled", 1, RegistryValueKind.DWord);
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

    private static bool IsDomainSyncType(string? w32TimeType) =>
        string.Equals(w32TimeType, "NT5DS", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(w32TimeType, "AllSync", StringComparison.OrdinalIgnoreCase);

    private static bool IsDomainJoinedTimeSync()
    {
        try
        {
            using var key = NativeRegistry.LocalMachine().OpenSubKey($@"{W32TimeRootKey}\Parameters", writable: false);
            return IsDomainSyncType(key?.GetValue("Type") as string);
        }
        catch
        {
            return false;
        }
    }

    private void ReconcileTimeZoneIntegrity()
    {
        try
        {
            TimeZoneInfo.ClearCachedData();
            var currentId = TimeZoneInfo.Local.Id;
            if (string.IsNullOrEmpty(_expectedWindowsTimeZoneId))
            {
                _expectedWindowsTimeZoneId = currentId;
                return;
            }

            if (!string.Equals(currentId, _expectedWindowsTimeZoneId, StringComparison.OrdinalIgnoreCase))
            {
                logger.LogWarning("Detected timezone drift ({Current} != {Expected}) while time lock is active; restoring.",
                    currentId, _expectedWindowsTimeZoneId);
                RunTool(Path.Combine(Environment.SystemDirectory, "tzutil.exe"), $"/s \"{_expectedWindowsTimeZoneId}\"");
                TimeZoneInfo.ClearCachedData();
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Skipping timezone integrity check.");
        }
    }

    private bool TryW32TmResync()
    {
        var w32tm = Path.Combine(Environment.SystemDirectory, "w32tm.exe");
        if (!IsDomainJoinedTimeSync())
        {
            RunTool(w32tm, $"/config /manualpeerlist:\"{NtpServers}\" /syncfromflags:manual /reliable:yes /update");
        }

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
            try
            {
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
            finally
            {
                CoreGuard.Service.Processes.WindowsProcessEnforcer.UnregisterServiceOwnedPid(proc.Id);
            }
        }
        catch (Exception ex)
        {
            return (false, string.Empty, ex.Message);
        }
    }
}
