using CoreGuard.Core;
using CoreGuard.Service.Platform;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Registry;

namespace CoreGuard.Service.Workers;

/// <summary>
/// Real-time (~150ms debounced) file and HKLM registry tamper watcher mirroring coreguard-mac's
/// kqueue FileTamperWatcher.swift. Watches hosts, Firefox policies.json, and HKLM browser/explorer policies
/// and fires an immediate self-healing reconciliation signal on unexpected edits.
/// </summary>
public sealed class TamperWatcherService(ILogger<TamperWatcherService> logger) : IDisposable
{
    private static readonly string[] WatchedHklmKeys =
    [
        @"SOFTWARE\Policies\Google\Chrome",
        @"SOFTWARE\Policies\Microsoft\Edge",
        @"SOFTWARE\Policies\BraveSoftware\Brave",
        @"SOFTWARE\Policies\Mozilla\Firefox",
        @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        @"SOFTWARE\Policies\Microsoft\Windows\System",
        @"SOFTWARE\Policies\Microsoft\Windows\SrpV2",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        $@"SYSTEM\CurrentControlSet\Services\{CoreGuardConstants.ServiceName}",
        $@"SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\{CoreGuardConstants.ServiceName}",
        $@"SYSTEM\CurrentControlSet\Control\SafeBoot\Network\{CoreGuardConstants.ServiceName}",
        @"SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
        @"SYSTEM\CurrentControlSet\Services\W32Time\Parameters",
        @"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient"
    ];

    private static readonly string[] WatchedUserHiveSuffixes =
    [
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        @"SOFTWARE\Policies\Microsoft\Windows\System"
    ];

    private readonly List<FileSystemWatcher> _fileWatchers = [];
    private readonly List<Task> _watcherTasks = [];
    private readonly SemaphoreSlim _signal = new(0, 1);
    private CancellationTokenSource? _internalCts;
    private long _lastSignalTickMs;
    private int _pendingDeferredSignal;

    public Task<bool> WaitForTamperSignalAsync(TimeSpan timeout, CancellationToken cancellationToken) =>
        _signal.WaitAsync(timeout, cancellationToken);

    public void RequestImmediateReconcile(string reason) => RaiseDebouncedSignal(reason);

    public void Start(CancellationToken stoppingToken)
    {
        _internalCts?.Dispose();
        _internalCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var ct = _internalCts.Token;

        TryWatchFile(Path.GetDirectoryName(CoreGuardConstants.Paths.HostsFile)!, "hosts");
        TryWatchFile(@"C:\Program Files\Mozilla Firefox\distribution", "policies.json");
        TryWatchFile(@"C:\Program Files (x86)\Mozilla Firefox\distribution", "policies.json");

        foreach (var subKey in WatchedHklmKeys)
        {
            _watcherTasks.Add(Task.Run(() => RunRegistryWatcherLoopAsync(useUsersHive: false, subKey, ct), ct));
        }

        _watcherTasks.Add(Task.Run(() => RunLoadedUserHivesWatcherLoopAsync(ct), ct));
    }

    private void TryWatchFile(string directory, string filter)
    {
        try
        {
            if (!Directory.Exists(directory))
            {
                return;
            }

            var watcher = new FileSystemWatcher(directory, filter)
            {
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName | NotifyFilters.Security,
                EnableRaisingEvents = true
            };

            watcher.Changed += (_, _) => RaiseDebouncedSignal($"File modified: {filter}");
            watcher.Deleted += (_, _) => RaiseDebouncedSignal($"File deleted: {filter}");
            watcher.Renamed += (_, _) => RaiseDebouncedSignal($"File renamed: {filter}");
            watcher.Error += (_, args) =>
            {
                logger.LogWarning(args.GetException(), "FileSystemWatcher error on {Dir}\\{Filter}; triggering self-heal.", directory, filter);
                RaiseDebouncedSignal($"FileSystemWatcher overflow/error: {filter}");
            };

            _fileWatchers.Add(watcher);
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Skipping FileSystemWatcher on {Dir}\\{Filter}.", directory, filter);
        }
    }

    private async Task RunLoadedUserHivesWatcherLoopAsync(CancellationToken ct)
    {
        var activeKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                foreach (var name in NativeRegistry.Users().GetSubKeyNames())
                {
                    if (name.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)) continue;
                    if (!name.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) &&
                        !name.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase)) continue;

                    foreach (var suffix in WatchedUserHiveSuffixes)
                    {
                        var path = $@"{name}\{suffix}";
                        if (activeKeys.Add(path))
                        {
                            _watcherTasks.Add(Task.Run(() => RunRegistryWatcherLoopAsync(useUsersHive: true, path, ct), ct));
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                // Ignore enumeration errors on non-Windows hosts or logoff transitions.
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
        }
    }

    private async Task RunRegistryWatcherLoopAsync(bool useUsersHive, string subKeyPath, CancellationToken ct)
    {
        var hiveLabel = useUsersHive ? "HKEY_USERS" : "HKLM";
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var root = useUsersHive ? NativeRegistry.Users() : NativeRegistry.LocalMachine();
                using var key = root.OpenSubKey(subKeyPath, writable: false);
                if (key is null)
                {
                    await Task.Delay(TimeSpan.FromSeconds(30), ct);
                    continue;
                }

                using var waitEvent = new AutoResetEvent(false);
                var filter = REG_NOTIFY_FILTER.REG_NOTIFY_CHANGE_NAME |
                             REG_NOTIFY_FILTER.REG_NOTIFY_CHANGE_LAST_SET |
                             REG_NOTIFY_FILTER.REG_NOTIFY_CHANGE_SECURITY;

                var err = PInvoke.RegNotifyChangeKeyValue(
                    key.Handle,
                    bWatchSubtree: true,
                    filter,
                    waitEvent.SafeWaitHandle,
                    fAsynchronous: true);

                if (err != WIN32_ERROR.ERROR_SUCCESS)
                {
                    await Task.Delay(TimeSpan.FromSeconds(15), ct);
                    continue;
                }

                await WaitHandleAsync(waitEvent, ct);
                RaiseDebouncedSignal($"Registry modified: {hiveLabel}\\{subKeyPath}");
                await Task.Delay(150, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Registry tamper watcher loop error for {Hive}\\{Path}.", hiveLabel, subKeyPath);
                await Task.Delay(TimeSpan.FromSeconds(10), ct);
            }
        }
    }

    private void RaiseDebouncedSignal(string reason)
    {
        var nowMs = Environment.TickCount64;
        var prev = Interlocked.Read(ref _lastSignalTickMs);
        if (nowMs - prev < 150)
        {
            // Schedule a trailing flush once the debounce window expires so the tail event in a burst is never dropped.
            if (Interlocked.CompareExchange(ref _pendingDeferredSignal, 1, 0) == 0)
            {
                _ = Task.Delay(160).ContinueWith(_ =>
                {
                    Interlocked.Exchange(ref _pendingDeferredSignal, 0);
                    ReleaseSignal($"Deferred tail after burst ({reason})");
                }, TaskScheduler.Default);
            }

            return;
        }

        ReleaseSignal(reason);
    }

    private void ReleaseSignal(string reason)
    {
        Interlocked.Exchange(ref _lastSignalTickMs, Environment.TickCount64);
        logger.LogDebug("TamperWatcher triggered immediate self-heal: {Reason}", reason);

        if (_signal.CurrentCount == 0)
        {
            try
            {
                _signal.Release();
            }
            catch (SemaphoreFullException)
            {
                // Already signaled.
            }
        }
    }

    private static async Task WaitHandleAsync(WaitHandle handle, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var reg = ThreadPool.RegisterWaitForSingleObject(
            handle,
            static (state, _) => ((TaskCompletionSource)state!).TrySetResult(),
            tcs,
            Timeout.Infinite,
            executeOnlyOnce: true);

        using var ctReg = ct.Register(
            static state =>
            {
                var (source, token) = ((TaskCompletionSource, CancellationToken))state!;
                source.TrySetCanceled(token);
            },
            (tcs, ct));

        try
        {
            await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            reg.Unregister(null);
        }
    }

    public void Dispose()
    {
        try
        {
            _internalCts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed.
        }

        if (_watcherTasks.Count > 0)
        {
            try
            {
                Task.WhenAll(_watcherTasks).Wait(TimeSpan.FromSeconds(1));
            }
            catch
            {
                // Ignore cancellation / timeout during disposal.
            }

            _watcherTasks.Clear();
        }

        _internalCts?.Dispose();
        _internalCts = null;

        foreach (var w in _fileWatchers)
        {
            w.Dispose();
        }

        _fileWatchers.Clear();
        _signal.Dispose();
    }
}
