using CoreGuard.Core;
using CoreGuard.Service.Platform;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Registry;

namespace CoreGuard.Service.Workers;

[Flags]
public enum TamperSubsystem
{
    None = 0,
    ServiceDacl = 1 << 0,
    BrowserOrDns = 1 << 1,
    Hosts = 1 << 2,
    OsPolicy = 1 << 3,
    AppLocker = 1 << 4,
    SettingsVisibility = 1 << 5,
    TimeSync = 1 << 6,
    All = ~0
}

/// <summary>
/// Real-time (~150ms debounced) file and HKLM registry tamper watcher mirroring coreguard-mac's
/// kqueue FileTamperWatcher.swift. Watches hosts, Firefox policies.json, and HKLM browser/explorer policies
/// and fires an immediate self-healing reconciliation signal on unexpected edits.
/// </summary>
public sealed class TamperWatcherService(ILogger<TamperWatcherService> logger) : IDisposable
{
    private sealed class SelfMutationSuppressionScope(TamperWatcherService owner, int postGraceMs) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                owner.EndSelfMutationSuppression(postGraceMs);
            }
        }
    }

    private static readonly (string KeyPath, TamperSubsystem Subsystem)[] WatchedHklmKeys =
    [
        (@"SOFTWARE\Policies\Google\Chrome", TamperSubsystem.BrowserOrDns),
        (@"SOFTWARE\Policies\Chromium", TamperSubsystem.BrowserOrDns),
        (@"SOFTWARE\Policies\Microsoft\Edge", TamperSubsystem.BrowserOrDns),
        (@"SOFTWARE\Policies\BraveSoftware\Brave", TamperSubsystem.BrowserOrDns),
        (@"SOFTWARE\Policies\Mozilla\Firefox", TamperSubsystem.BrowserOrDns),
        (@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", TamperSubsystem.BrowserOrDns),
        (@"SOFTWARE\Policies\Microsoft\Windows\System", TamperSubsystem.OsPolicy | TamperSubsystem.SettingsVisibility),
        (@"SOFTWARE\Policies\Microsoft\Windows\SrpV2", TamperSubsystem.AppLocker),
        (@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", TamperSubsystem.OsPolicy | TamperSubsystem.SettingsVisibility),
        (@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", TamperSubsystem.OsPolicy | TamperSubsystem.SettingsVisibility),
        ($@"SYSTEM\CurrentControlSet\Services\{CoreGuardConstants.ServiceName}", TamperSubsystem.ServiceDacl),
        ($@"SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\{CoreGuardConstants.ServiceName}", TamperSubsystem.ServiceDacl),
        ($@"SYSTEM\CurrentControlSet\Control\SafeBoot\Network\{CoreGuardConstants.ServiceName}", TamperSubsystem.ServiceDacl),
        (@"SYSTEM\CurrentControlSet\Control\TimeZoneInformation", TamperSubsystem.TimeSync),
        (@"SYSTEM\CurrentControlSet\Services\W32Time\Parameters", TamperSubsystem.TimeSync),
        (@"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient", TamperSubsystem.TimeSync)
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
    private int _selfMutationDepth;
    private long _suppressUntilTickMs;
    private int _pendingSubsystems;

    public Task<bool> WaitForTamperSignalAsync(TimeSpan timeout, CancellationToken cancellationToken) =>
        _signal.WaitAsync(timeout, cancellationToken);

    public IDisposable SuppressDuringSelfMutation(int postGraceMs = 400)
    {
        Interlocked.Increment(ref _selfMutationDepth);
        return new SelfMutationSuppressionScope(this, postGraceMs);
    }

    private void EndSelfMutationSuppression(int postGraceMs)
    {
        var until = Environment.TickCount64 + Math.Max(0, postGraceMs);
        while (true)
        {
            var current = Interlocked.Read(ref _suppressUntilTickMs);
            if (until <= current || Interlocked.CompareExchange(ref _suppressUntilTickMs, until, current) == current)
            {
                break;
            }
        }

        Interlocked.Decrement(ref _selfMutationDepth);
    }

    public TamperSubsystem ConsumePendingSubsystems() =>
        (TamperSubsystem)Interlocked.Exchange(ref _pendingSubsystems, 0);

    public void RequestImmediateReconcile(string reason, TamperSubsystem subsystems = TamperSubsystem.None) =>
        RaiseDebouncedSignal(reason, subsystems, bypassSuppression: true);

    public void Start(CancellationToken stoppingToken)
    {
        _internalCts?.Dispose();
        _internalCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var ct = _internalCts.Token;

        TryWatchFile(Path.GetDirectoryName(CoreGuardConstants.Paths.HostsFile)!, "hosts", TamperSubsystem.Hosts);
        TryWatchFile(@"C:\Program Files\Mozilla Firefox\distribution", "policies.json", TamperSubsystem.BrowserOrDns);
        TryWatchFile(@"C:\Program Files (x86)\Mozilla Firefox\distribution", "policies.json", TamperSubsystem.BrowserOrDns);

        foreach (var (subKey, subsystem) in WatchedHklmKeys)
        {
            _watcherTasks.Add(Task.Run(() => RunRegistryWatcherLoopAsync(useUsersHive: false, subKey, subsystem, ct), ct));
        }

        _watcherTasks.Add(Task.Run(() => RunLoadedUserHivesWatcherLoopAsync(ct), ct));
    }

    private void TryWatchFile(string directory, string filter, TamperSubsystem subsystem)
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

            watcher.Changed += (_, _) => RaiseDebouncedSignal($"File modified: {filter}", subsystem);
            watcher.Deleted += (_, _) => RaiseDebouncedSignal($"File deleted: {filter}", subsystem);
            watcher.Renamed += (_, _) => RaiseDebouncedSignal($"File renamed: {filter}", subsystem);
            watcher.Error += (_, args) =>
            {
                logger.LogWarning(args.GetException(), "FileSystemWatcher error on {Dir}\\{Filter}; triggering self-heal.", directory, filter);
                RaiseDebouncedSignal($"FileSystemWatcher overflow/error: {filter}", subsystem);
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
                            _watcherTasks.Add(Task.Run(
                                () => RunRegistryWatcherLoopAsync(
                                    useUsersHive: true,
                                    path,
                                    TamperSubsystem.OsPolicy | TamperSubsystem.SettingsVisibility,
                                    ct),
                                ct));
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

    private async Task RunRegistryWatcherLoopAsync(bool useUsersHive, string subKeyPath, TamperSubsystem subsystem, CancellationToken ct)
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
                RaiseDebouncedSignal($"Registry modified: {hiveLabel}\\{subKeyPath}", subsystem);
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

    private void RaiseDebouncedSignal(string reason, TamperSubsystem subsystem, bool bypassSuppression = false)
    {
        if (!bypassSuppression &&
            (Volatile.Read(ref _selfMutationDepth) > 0 ||
             Environment.TickCount64 < Interlocked.Read(ref _suppressUntilTickMs)))
        {
            return;
        }

        if (subsystem != TamperSubsystem.None)
        {
            Interlocked.Or(ref _pendingSubsystems, (int)subsystem);
        }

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
