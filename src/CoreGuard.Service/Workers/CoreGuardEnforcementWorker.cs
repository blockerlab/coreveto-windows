using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using CoreGuard.Core;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Core.Security;
using CoreGuard.Service.Browsers;
using CoreGuard.Service.Ipc;
using CoreGuard.Service.Network;
using CoreGuard.Service.Platform;
using CoreGuard.Service.Processes;
using CoreGuard.Service.Security;
using CoreGuard.Service.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Windows.Win32;

namespace CoreGuard.Service.Workers;

/// <summary>
/// Primary Session 0 LocalSystem background worker.
/// Mirrors coreguardd's 1-second process enforcement loop, 15-second full reconciliation loop,
/// and ~150ms tamper-watcher self-healing trigger.
/// Never invoke UI Automation or interactive desktop APIs from this Session 0 service.
/// </summary>
public sealed class CoreGuardEnforcementWorker(
    StateStore stateStore,
    NamedPipeIpcServer ipcServer,
    ILocalDnsServer localDnsServer,
    WindowsInterfaceDnsManager interfaceDnsManager,
    IWfpFirewallManager wfpFirewallManager,
    WfpOfflineSandboxManager wfpOfflineSandboxManager,
    PreEmptiveUsnSandboxWatcher preEmptiveUsnWatcher,
    AuthenticodeVerifier authenticodeVerifier,
    ProcessOriginInspector originInspector,
    CaptivePortalDetector captivePortalDetector,
    IBrowserPolicyWriter browserPolicyWriter,
    BrowserExtensionWatchdogService browserExtensionWatchdog,
    WindowsHostsFileManager hostsFileManager,
    RemoteBlocklistSyncManager remoteSyncManager,
    WindowsProcessEnforcer processEnforcer,
    WindowsSettingsVisibilityWriter settingsVisibilityWriter,
    WindowsOsPolicyHardener osPolicyHardener,
    WindowsAppLockerManager appLockerManager,
    SessionAgentWatchdog agentWatchdog,
    ServiceDaclHardener serviceDaclHardener,
    WindowsAdminDemotionManager adminDemotionManager,
    NtfsResourceProtector ntfsResourceProtector,
    WindowsTimeSyncManager timeSyncManager,
    TamperWatcherService tamperWatcher,
    EtwProcessStartMonitor etwProcessMonitor,
    BootHealthCircuitBreaker bootCircuitBreaker,
    NtfsUsnOriginTracker usnOriginTracker,
    VerifiedUpdateManager verifiedUpdateManager,
    WitnessNotifier witnessNotifier,
    HttpClient httpClient,
    ILogger<CoreGuardEnforcementWorker> logger) : BackgroundService
{
    private static readonly TimeSpan FastLoopInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan ReconcileInterval = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan ClockAnchorPersistInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan StrictAutoLearnPersistInterval = TimeSpan.FromMinutes(5);
    private DateTimeOffset _lastOnlineClockCheckUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _lastClockAnchorPersistUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _lastStrictAutoLearnTickUtc = DateTimeOffset.UtcNow;
    private DateTimeOffset _lastStrictAutoLearnPersistUtc = DateTimeOffset.MinValue;
    private long _bufferedStrictAutoLearnSeconds;
    private bool _pendingOnlineClockVerification;
    private bool _watchdogDeletedForUninstall;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recentDnsBlockLogUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recentSandboxInboxDropUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recentSandboxToastUtc = new(StringComparer.OrdinalIgnoreCase);
    private long _lastExtensionWatchdogTickMs;
    private long _lastBlockSetTickMs = Environment.TickCount64;
    private long _lastBlockSetPersistTickMs = Environment.TickCount64;
    private bool _blockSetUsageDirty;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("CoreGuard.Service starting in Session 0.");

        await stateStore.InitializeAsync(stoppingToken);
        var persistedBreaker = await stateStore.MutateAsync(
            engine =>
            {
                var tripped = engine.RecordServiceBootStart(
                    stateStore.BootSessionId,
                    DateTimeOffset.UtcNow,
                    Environment.TickCount64);
                return (engine.BootCircuitBreaker, tripped);
            },
            stoppingToken);
        bootCircuitBreaker.HydrateFromState(persistedBreaker.BootCircuitBreaker);
        if (persistedBreaker.tripped)
        {
            logger.LogError("BOOT HEALTH CIRCUIT BREAKER TRIPPED on startup: {Reason}",
                persistedBreaker.BootCircuitBreaker.TripReason);
        }

        verifiedUpdateManager.CleanupStaleStaging();
        _pendingOnlineClockVerification = stateStore.PendingOnlineClockVerification;
        localDnsServer.OnAllowlistIpsChanged = () => tamperWatcher.RequestImmediateReconcile("Allowlist IP resolved", TamperSubsystem.BrowserOrDns);
        localDnsServer.OnQueryBlocked = (domain, reason) => RecordDnsBlockSafely(domain, reason);

        // Start LocalDnsServer and bind loopback interfaces BEFORE any HTTP/DoH/remote-sync calls run
        // so strict WFP port-53 blocks never cause boot-time DNS deadlocks.
        await EnsureLocalDnsStartedEarlyAsync(stoppingToken);

        // Start WFP Offline Sandbox startup GC & NetEvent monitor early so real-time blocked connection
        // events are captured immediately after service startup.
        RunIsolated("WfpOfflineSandboxManager(EarlyStartup)", () =>
        {
            var snap = stateStore.CurrentSnapshot;
            if (!snap.IsUninstallAuthorized &&
                snap.Configuration.AppBlocker.EffectiveProtectionMode == AppProtectionMode.SmartProtection &&
                snap.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior == UnknownSignedAppHandling.KeepOffline)
            {
                wfpOfflineSandboxManager.ReconcileAndGc(snap.Configuration, usnOriginTracker, isUninstallAuthorized: false);
                wfpOfflineSandboxManager.EnsureNetEventMonitorRunning(shouldRun: true);
            }
        });

        // Initialize Hybrid MFT-USN pre-baseline tracker in background so Smart Protection works day-1
        // without blocking Session 0 service startup.
        _ = Task.Run(() => EnsureUsnOriginTrackerInitializedAsync(stoppingToken), stoppingToken);

        tamperWatcher.Start(stoppingToken);
        etwProcessMonitor.Start(stoppingToken);
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;

        var ipcTask = ipcServer.RunAsync(stoppingToken);
        var processLoopTask = RunProcessLoopAsync(stoppingToken);
        var etwConsumerTask = RunEtwProcessWorkerPoolAsync(stoppingToken);
        var reconcileLoopTask = RunReconcileLoopAsync(stoppingToken);
        var usnPreEmptiveTask = preEmptiveUsnWatcher.RunAsync(stoppingToken);
        var sandboxDropConsumerTask = RunSandboxNetEventConsumerAsync(stoppingToken);

        try
        {
            await Task.WhenAll(processLoopTask, etwConsumerTask, reconcileLoopTask, usnPreEmptiveTask, sandboxDropConsumerTask);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            logger.LogInformation("CoreGuard.Service shutting down cleanly.");
        }
        finally
        {
            NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
            RunIsolated("WfpOfflineSandboxManager(StopNetEvents)", wfpOfflineSandboxManager.StopNetEventMonitor);
            RunIsolated("NtfsUsnOriginTracker(FlushOnShutdown)", usnOriginTracker.FlushPersistedIndex);
        }

        if (_blockSetUsageDirty)
        {
            await RunIsolatedAsync("BlockSetUsage(FlushOnShutdown)", async () =>
            {
                _blockSetUsageDirty = false;
                await stateStore.MutateAsync(_ => true, _ => true, CancellationToken.None);
            }, CancellationToken.None);
        }

        await RunIsolatedAsync("StrictAutoLearn(FlushOnShutdown)", async () =>
        {
            var buffered = Interlocked.Exchange(ref _bufferedStrictAutoLearnSeconds, 0);
            if (buffered > 0)
            {
                var utcNow = DateTimeOffset.UtcNow;
                await stateStore.MutateAsync(
                    engine => engine.AdvanceStrictAutoLearn(utcNow, buffered, !bootCircuitBreaker.IsTripped && !engine.BootCircuitBreaker.IsTripped),
                    res => res.Updated || res.PromotedNow,
                    CancellationToken.None);
            }
        }, CancellationToken.None);

        await RunIsolatedAsync("StateStore(FlushStatsOnShutdown)",
            () => stateStore.FlushPendingStatsAsync(CancellationToken.None),
            CancellationToken.None);

        try
        {
            var (config, isUninstallAuthorized) = await stateStore.ReadAsync(
                e => (e.Configuration, e.IsUninstallAuthorized),
                CancellationToken.None);

            PublishUninstallAuthorizedMarker(isUninstallAuthorized);

            if (isUninstallAuthorized)
            {
                await PerformFullAuthorizedUninstallCleanupAsync(config);
            }
            // Note: on normal service stop/restart while protections are active and NOT uninstall-authorized,
            // persistent/boot-time WFP and interface DNS bindings intentionally remain fail-closed until SCM/watchdog restarts the service.
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Error checking uninstall state during shutdown cleanup.");
        }

        await localDnsServer.StopAsync(CancellationToken.None);
        await ipcTask;
    }

    private async Task EnsureLocalDnsStartedEarlyAsync(CancellationToken stoppingToken)
    {
        try
        {
            var (config, isUninstallAuthorized) = await stateStore.ReadAsync(
                e => (e.Configuration, e.IsUninstallAuthorized),
                stoppingToken);

            PublishUninstallAuthorizedMarker(isUninstallAuthorized);
            if (!config.Dns.Enabled || isUninstallAuthorized)
            {
                return;
            }

            if (!localDnsServer.IsRunning)
            {
                await localDnsServer.StartAsync(config, remoteSyncManager.CurrentSnapshot.RuleBundle.Domains, stoppingToken);
            }

            localDnsServer.ApplyPolicy(config, remoteSyncManager.CurrentSnapshot.RuleBundle.Domains, captivePortalGraceActive: false);
            stateStore.LocalDnsActive = localDnsServer.IsRunning;

            var ipv4Running = localDnsServer is LocalDnsServer concreteDns ? concreteDns.IsIpv4Running : localDnsServer.IsRunning;
            var ipv6Running = localDnsServer is LocalDnsServer concreteDns6 ? concreteDns6.IsIpv6Running : localDnsServer.IsRunning;
            RunIsolated("WindowsInterfaceDnsManager(Startup)", () =>
                interfaceDnsManager.Reconcile(
                    config.Dns,
                    captivePortalGraceActive: false,
                    isUninstallAuthorized: false,
                    ipv4DnsActive: ipv4Running,
                    ipv6DnsActive: ipv6Running));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogDebug(ex, "Early LocalDnsServer startup failed; reconcile loop will retry.");
        }
    }

    private async Task PerformFullAuthorizedUninstallCleanupAsync(PolicyConfiguration config)
    {
        logger.LogInformation("Authorized uninstall active: restoring all OS/network/service permissions cleanly.");
        var emptyConfig = new PolicyConfiguration();

        RunIsolated("ServiceDaclHardener(Uninstall)", () =>
            serviceDaclHardener.Reconcile(emptyConfig.Shields, isUninstallAuthorized: true));
        RunIsolated("DeleteWatchdogTask(Uninstall)", DeleteWatchdogScheduledTask);
        RunIsolated("WindowsOsPolicyHardener(Uninstall)", () =>
        {
            osPolicyHardener.Reconcile(emptyConfig.Shields.OsTamperLocks, isUninstallAuthorized: true);
            osPolicyHardener.ReconcileHardwareAntiBypass(emptyConfig.Shields, shieldsLocked: false, isUninstallAuthorized: true);
        });
        RunIsolated("WindowsAppLockerManager(Uninstall)", () =>
            appLockerManager.Reconcile(config, isUninstallAuthorized: true));
        await RunIsolatedAsync("WindowsAdminDemotionManager(Uninstall)",
            () => adminDemotionManager.ReconcileAsync(DateTimeOffset.UtcNow, CancellationToken.None),
            CancellationToken.None);
        RunIsolated("NtfsResourceProtector(Uninstall)", () =>
            ntfsResourceProtector.Reconcile(config.ResourceProtection, DateTimeOffset.UtcNow, isUninstallAuthorized: true));
        RunIsolated("WindowsSettingsVisibilityWriter(Uninstall)", () =>
            settingsVisibilityWriter.Reconcile(emptyConfig));
        await RunIsolatedAsync("WindowsBrowserPolicyWriter(Uninstall)",
            () => browserPolicyWriter.ApplyAsync(emptyConfig, CancellationToken.None),
            CancellationToken.None);
        await RunIsolatedAsync("WindowsHostsFileManager(Uninstall)",
            () => hostsFileManager.ReconcileAsync(
                config.WebFilter,
                remoteDomains: null,
                CancellationToken.None,
                localDnsActive: false,
                highPriorityRemoteDomains: null,
                customOverrides: null,
                lockImmutable: false,
                isUninstallAuthorized: true),
            CancellationToken.None);
        RunIsolated("WindowsInterfaceDnsManager(ShutdownUninstall)", () =>
            interfaceDnsManager.Reconcile(
                config.Dns,
                captivePortalGraceActive: false,
                isUninstallAuthorized: true,
                ipv4DnsActive: false,
                ipv6DnsActive: false));
        await RunIsolatedAsync("WfpFirewallManager(ShutdownUninstall)", async () =>
        {
            wfpOfflineSandboxManager.ReconcileAndGc(config, usnOriginTracker, isUninstallAuthorized: true);
            await wfpFirewallManager.ClearAllFiltersAsync(CancellationToken.None);
            stateStore.WfpActive = false;
        }, CancellationToken.None);
        RunIsolated("UnlockProgramData(Uninstall)", stateStore.UnlockDataDirectoryForUninstall);
    }

    private void DeleteWatchdogScheduledTask()
    {
        foreach (var taskName in new[] { "CoreGuardServiceWatchdog", "CoreGuardWatchdog" })
        {
            try
            {
                var schtasks = Path.Combine(Environment.SystemDirectory, "schtasks.exe");
                using var proc = Process.Start(new ProcessStartInfo
                {
                    FileName = schtasks,
                    Arguments = $"/Delete /TN {taskName} /F",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                });
                proc?.WaitForExit(5000);
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Could not delete {TaskName} scheduled task during uninstall.", taskName);
            }
        }
    }

    private void PublishUninstallAuthorizedMarker(bool isUninstallAuthorized)
    {
        try
        {
            using var key = NativeRegistry.LocalMachine().CreateSubKey(@"SOFTWARE\CoreGuard", writable: true);
            if (key is null) return;

            var desired = isUninstallAuthorized ? 1 : 0;
            if (key.GetValue("UninstallAuthorized") is not int current || current != desired)
            {
                key.SetValue("UninstallAuthorized", desired, RegistryValueKind.DWord);
            }

            var sec = key.GetAccessControl();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (RegistryAccessRule existing in sec.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                sec.RemoveAccessRule(existing);
            }

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            sec.SetAccessRule(new RegistryAccessRule(systemSid, RegistryRights.FullControl, AccessControlType.Allow));
            sec.SetAccessRule(new RegistryAccessRule(adminSid, RegistryRights.ReadKey, AccessControlType.Allow));
            sec.SetAccessRule(new RegistryAccessRule(usersSid, RegistryRights.ReadKey, AccessControlType.Allow));
            key.SetAccessControl(sec);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException)
        {
            // Non-Windows or non-SYSTEM test host.
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not update HKLM\\SOFTWARE\\CoreGuard\\UninstallAuthorized.");
        }
    }

    private async Task RunProcessLoopAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(FastLoopInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                await EnforceProcessesTickAsync(DateTimeOffset.Now, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Clean shutdown.
        }
    }

    private async Task RunReconcileLoopAsync(CancellationToken stoppingToken)
    {
        var firstRun = true;
        while (!stoppingToken.IsCancellationRequested)
        {
            var tamperTriggered = false;
            if (!firstRun)
            {
                try
                {
                    tamperTriggered = await tamperWatcher.WaitForTamperSignalAsync(ReconcileInterval, stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
            }

            firstRun = false;
            try
            {
                var triggeredSubsystems = tamperTriggered
                    ? tamperWatcher.ConsumePendingSubsystems()
                    : TamperSubsystem.None;
                await ReconcileAllAsync(DateTimeOffset.UtcNow, DateTimeOffset.Now, triggeredSubsystems, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Unexpected error in reconciliation loop; continuing.");
            }
        }
    }

    private async Task EnsureUsnOriginTrackerInitializedAsync(CancellationToken stoppingToken)
    {
        try
        {
            var snap = stateStore.CurrentSnapshot;
            var newWatermarks = usnOriginTracker.EnsureInitialized(snap.Configuration.AppBlocker.VolumeWatermarks);
            if (newWatermarks.Count > 0)
            {
                var nowUtc = DateTimeOffset.UtcNow;
                await stateStore.MutateAsync(
                    engine => engine.RecordVolumeWatermarks(newWatermarks, nowUtc),
                    changed => changed,
                    stoppingToken);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Hybrid MFT-USN tracker initialization encountered an error; will retry in reconcile loop.");
        }
    }

    /// <summary>
    /// Runs a 4-8 concurrent ETW process enforcement worker pool reading lock-free PolicySnapshot
    /// so parallel child spawns never serialize behind StateStore._gate or slow Authenticode checks.
    /// </summary>
    private async Task RunEtwProcessWorkerPoolAsync(CancellationToken stoppingToken)
    {
        var workerCount = Math.Clamp(Environment.ProcessorCount, 4, 8);
        logger.LogInformation("Starting {WorkerCount}-worker ETW process enforcement pool (lock-free PolicySnapshot).", workerCount);
        var workers = new Task[workerCount];
        for (var i = 0; i < workerCount; i++)
        {
            workers[i] = RunSingleEtwWorkerAsync(stoppingToken);
        }

        await Task.WhenAll(workers);
    }

    private async Task RunSingleEtwWorkerAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var evt in etwProcessMonitor.ProcessEvents.ReadAllAsync(stoppingToken))
            {
                if (!evt.IsStart)
                {
                    processEnforcer.RecordEtwProcessStop(evt.ProcessId);
                    continue;
                }

                try
                {
                    // Lock-free PolicySnapshot read on the hot path (zero SemaphoreSlim contention!).
                    var snap = stateStore.CurrentSnapshot;
                    var localNow = DateTimeOffset.Now;
                    var batch = processEnforcer.EnforceSinglePid(
                        evt.ProcessId,
                        evt.ParentProcessId,
                        snap.Configuration,
                        localNow,
                        remoteSyncManager.CurrentSnapshot.UnmanagedBrowserTokens,
                        snap.BootCircuitBreakerTripped,
                        isRetryAttempt: false,
                        dynamicBlockedApps: stateStore.ActiveDynamicBlockedApps);

                    await PersistProcessEnforcementResultsAsync(batch, localNow, stoppingToken);
                    ScheduleIoErrorRetries(batch.IoErrorRetryPids, stoppingToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogDebug(ex, "ETW immediate process enforcement failed for PID={Pid}.", evt.ProcessId);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Clean shutdown.
        }
    }

    private async Task EnforceProcessesTickAsync(DateTimeOffset localNow, CancellationToken cancellationToken)
    {
        try
        {
            var snap = stateStore.CurrentSnapshot;
            var nowUtc = DateTimeOffset.UtcNow;
            var tickNowMs = Environment.TickCount64;
            var deltaSeconds = (int)Math.Clamp((tickNowMs - _lastBlockSetTickMs) / 1000L, 0L, 5L);
            if (deltaSeconds > 0)
            {
                _lastBlockSetTickMs = tickNowMs;
            }

            Dictionary<string, string>? dynamicBlockedApps = null;
            if (snap.Configuration.AppBlocker.IndependentBlockSets.Count > 0)
            {
                var monoSeconds = tickNowMs / 1000.0;
                var fgReport = stateStore.LatestForegroundActivity;
                var runningTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                // Only fall back to running process scan when Agent is disconnected (never double-scan or charge idle users).
                if ((fgReport is null || (nowUtc - fgReport.ObservedAtUtc).TotalSeconds > 4.0) &&
                    !stateStore.IsAgentConnected(nowUtc))
                {
                    try
                    {
                        foreach (var p in Process.GetProcesses())
                        {
                            using (p)
                            {
                                var tok = PolicyConfiguration.CanonicalAppToken(p.ProcessName);
                                if (!string.IsNullOrEmpty(tok))
                                {
                                    runningTokens.Add(tok);
                                }
                            }
                        }
                    }
                    catch
                    {
                        // Best-effort fallback when Agent is offline.
                    }
                }

                var prevStatuses = stateStore.BlockSetStatuses;
                var prevExhaustedIds = prevStatuses.Where(s => s.IsBudgetExhausted).Select(s => s.BlockSetId).ToHashSet();
                if (deltaSeconds > 0)
                {
                    _blockSetUsageDirty = true;
                }

                var forcePersist = false;
                var (statuses, enforcingDomains, enforcingApps) = await stateStore.MutateVolatileAsync(engine =>
                {
                    if (deltaSeconds > 0)
                    {
                        engine.RecordBlockSetForegroundActivity(fgReport, runningTokens, deltaSeconds, monoSeconds, localNow, stateStore.BootSessionId);
                    }

                    var curStatuses = engine.ComputeBlockSetStatuses(monoSeconds, localNow, stateStore.BootSessionId);
                    forcePersist = curStatuses.Any(s => s.IsBudgetExhausted && !prevExhaustedIds.Contains(s.BlockSetId));
                    return (
                        curStatuses,
                        engine.ActiveEnforcingBlockSetDomains(monoSeconds, localNow, stateStore.BootSessionId),
                        engine.ActiveEnforcingBlockSetApps(monoSeconds, localNow, stateStore.BootSessionId));
                }, _ =>
                {
                    var shouldPersist = forcePersist || (_blockSetUsageDirty && (tickNowMs - _lastBlockSetPersistTickMs) >= 60_000);
                    if (shouldPersist)
                    {
                        _blockSetUsageDirty = false;
                        _lastBlockSetPersistTickMs = tickNowMs;
                    }

                    return shouldPersist;
                }, cancellationToken);

                stateStore.BlockSetStatuses = statuses;
                stateStore.ActiveDynamicBlockedApps = enforcingApps;
                localDnsServer.UpdateDynamicBlockedDomains(enforcingDomains);
                if (enforcingApps.Count > 0)
                {
                    dynamicBlockedApps = enforcingApps;
                }
            }
            else if (stateStore.BlockSetStatuses.Count > 0 || stateStore.ActiveDynamicBlockedApps.Count > 0)
            {
                stateStore.BlockSetStatuses = [];
                stateStore.ActiveDynamicBlockedApps = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                localDnsServer.UpdateDynamicBlockedDomains([]);
            }

            // Keep Frozen Screen crash-loop watchdog updated even if CoreGuard.App never polls GetStatus.
            var breakerTripped = snap.BootCircuitBreakerTripped || bootCircuitBreaker.IsTripped;
            var frozenActive = !breakerTripped &&
                               !stateStore.FrozenScreenCrashLoopPausedForBoot &&
                               bootCircuitBreaker.GetBootGraceRemainingSeconds(nowUtc) <= 0 &&
                               await stateStore.ReadAsync(e => e.RawFrozenScreenDemand(localNow).IsActive, cancellationToken);
            stateStore.LastKnownFrozenScreenActive = frozenActive;

            var batch = processEnforcer.EnforceOnce(
                snap.Configuration,
                localNow,
                remoteSyncManager.CurrentSnapshot.UnmanagedBrowserTokens,
                snap.BootCircuitBreakerTripped,
                dynamicBlockedApps);

            await PersistProcessEnforcementResultsAsync(batch, localNow, cancellationToken);
            ScheduleIoErrorRetries(batch.IoErrorRetryPids, cancellationToken);

            if (tickNowMs - _lastExtensionWatchdogTickMs >= 3000)
            {
                _lastExtensionWatchdogTickMs = tickNowMs;
                var bh = snap.Configuration.BrowserHardening;
                if (bh.ManagedBrowsersEnabled && bh.ProtectForcedExtensionSettingsOnDisk && bh.ForcedExtensions.Count > 0)
                {
                    var wdResult = browserExtensionWatchdog.Sweep(snap.Configuration, nowUtc);
                    stateStore.ActiveExtensionTamperAlerts = wdResult.ActiveAlerts;
                    if (wdResult.BrowserKindsToTerminate.Count > 0)
                    {
                        browserExtensionWatchdog.TerminateBrowsers(wdResult.BrowserKindsToTerminate);
                    }

                    if (wdResult.NewlyExpiredAlerts.Count > 0)
                    {
                        await stateStore.MutateAsync(engine =>
                        {
                            foreach (var alert in wdResult.NewlyExpiredAlerts)
                            {
                                engine.Stats.Record(new BlockedEventRecord(
                                    Guid.NewGuid(),
                                    localNow,
                                    BlockedEventKind.TamperAttempt,
                                    alert.BrowserDisplayName,
                                    alert.Detail));
                                engine.AuditLog.Add(new AuditEntry(
                                    Guid.NewGuid(),
                                    nowUtc,
                                    AuditActionKind.TamperAttempt,
                                    $"Closed {alert.BrowserDisplayName}: forced extension tampered",
                                    alert.Detail));
                            }

                            if (engine.AuditLog.Count > CoreGuard.Core.Engine.PolicyEngine.MaxAuditEntries)
                            {
                                engine.AuditLog.RemoveRange(0, engine.AuditLog.Count - CoreGuard.Core.Engine.PolicyEngine.MaxAuditEntries);
                            }

                            return true;
                        }, cancellationToken);

                        var acct = snap.Configuration.Accountability;
                        if (acct is { HasWitnessWebhook: true, WitnessNotifyOnTamper: true })
                        {
                            var summary = string.Join("; ", wdResult.NewlyExpiredAlerts.Select(a => $"{a.BrowserDisplayName}: {a.ExtensionDisplayName}"));
                            _ = witnessNotifier.SendEventAsync(acct, "Extension Tamper", summary, "high", CancellationToken.None);
                        }
                    }
                }
                else if (stateStore.ActiveExtensionTamperAlerts.Count > 0)
                {
                    stateStore.ActiveExtensionTamperAlerts = [];
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogDebug(ex, "1s process enforcement tick failed.");
        }
    }

    private void ScheduleIoErrorRetries(List<int> pids, CancellationToken stoppingToken)
    {
        if (pids.Count == 0)
        {
            return;
        }

        foreach (var retryPid in pids)
        {
            var capturedPid = retryPid;
            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(500, stoppingToken);
                    var snap = stateStore.CurrentSnapshot;
                    var localNow = DateTimeOffset.Now;
                    var retryBatch = processEnforcer.EnforceSinglePid(
                        capturedPid,
                        etwParentPid: 0,
                        snap.Configuration,
                        localNow,
                        remoteSyncManager.CurrentSnapshot.UnmanagedBrowserTokens,
                        snap.BootCircuitBreakerTripped,
                        isRetryAttempt: true);
                    await PersistProcessEnforcementResultsAsync(retryBatch, localNow, stoppingToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogDebug(ex, "Async IndeterminateIoError retry failed for PID={Pid}.", capturedPid);
                }
            }, stoppingToken);
        }
    }

    private async Task RunSandboxNetEventConsumerAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var drop in wfpOfflineSandboxManager.NetworkDropEvents.ReadAllAsync(stoppingToken))
            {
                try
                {
                    await HandleSandboxNetworkDropAsync(drop, stoppingToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogDebug(ex, "Failed handling WFP Offline Sandbox drop event for {Path}.", drop.CanonicalPath);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Clean shutdown.
        }
    }

    private async Task HandleSandboxNetworkDropAsync(SandboxNetworkDropEvent drop, CancellationToken stoppingToken)
    {
        var snap = stateStore.CurrentSnapshot;
        if (snap.IsUninstallAuthorized)
        {
            return;
        }

        var nowUtc = drop.TimestampUtc;
        var localNow = DateTimeOffset.Now;

        // Enrich blocked destination using LocalDnsServer's reverse IP->hostname cache (Decision Q4).
        var destLabel = FormatSandboxDropDestination(drop);
        var dedupKey = $"{drop.CanonicalPath}|{destLabel}";
        if (_recentSandboxInboxDropUtc.TryGetValue(dedupKey, out var prevInboxUtc) &&
            nowUtc - prevInboxUtc < TimeSpan.FromSeconds(10))
        {
            return;
        }

        _recentSandboxInboxDropUtc[dedupKey] = nowUtc;
        if (_recentSandboxInboxDropUtc.Count > 512)
        {
            foreach (var old in _recentSandboxInboxDropUtc.Where(kv => nowUtc - kv.Value > TimeSpan.FromMinutes(5)).Select(kv => kv.Key).ToList())
            {
                _recentSandboxInboxDropUtc.TryRemove(old, out _);
            }
        }

        var meta = wfpOfflineSandboxManager.TryGetRuntimeMeta(drop.CanonicalPath);
        if (meta is null)
        {
            meta = TryBuildFallbackSandboxMeta(drop.CanonicalPath, snap.Configuration, localNow);
            if (meta is not null)
            {
                wfpOfflineSandboxManager.TryCacheFallbackRuntimeMeta(drop.CanonicalPath, meta);
            }
        }
        if (meta is null)
        {
            return;
        }

        // If the user explicitly clicked "Keep Offline", keep WFP filters active without nagging in Inbox/Toast.
        if (wfpOfflineSandboxManager.IsOfflineDismissMuted(meta.GroupKey, meta.LiveProcessId, nowUtc))
        {
            return;
        }

        var emitToastEvent = !_recentSandboxToastUtc.TryGetValue(meta.GroupKey, out var prevToastUtc) ||
                             nowUtc - prevToastUtc >= TimeSpan.FromMinutes(2);
        if (emitToastEvent)
        {
            _recentSandboxToastUtc[meta.GroupKey] = nowUtc;
            if (_recentSandboxToastUtc.Count > 256)
            {
                foreach (var old in _recentSandboxToastUtc.Where(kv => nowUtc - kv.Value > TimeSpan.FromMinutes(10)).Select(kv => kv.Key).ToList())
                {
                    _recentSandboxToastUtc.TryRemove(old, out _);
                }
            }
        }

        var inboxEntry = new BlockedOrQuarantinedAppEntry
        {
            GroupKey = meta.GroupKey,
            DisplayName = meta.DisplayName,
            MatchedRule = ProcessRuleId.Tier6OfflineSandbox,
            RuleBadge = "Blocked from internet",
            RuleExplanation = $"Running offline in CoreVeto WFP Sandbox — blocked attempt to contact {destLabel}.",
            WasDryRunAudit = false,
            IsReversibleViaAllow = true,
            SampleExecutablePath = meta.ExecutablePath,
            ParentAppGroupKey = meta.ParentAppGroupKey,
            ParentDisplayName = meta.ParentDisplayName,
            SignerCn = meta.SignerCn,
            ProductName = meta.ProductName,
            PackageFamilyName = meta.PackageFamilyName,
            SignatureStatus = meta.SignatureStatus,
            MotwZoneId = meta.MotwZoneId,
            MotwHostUrl = meta.MotwHostUrl,
            Sha256Hash = meta.Sha256Hash,
            HitCount = 1,
            FirstSeenUtc = nowUtc,
            LastSeenUtc = nowUtc,
            ReadyToAllowAtUtc = nowUtc,
            CanTrustInstallFolder = meta.CanTrustInstallFolder,
            InstallFolderRoot = meta.InstallFolderRoot,
            RequiresMegaPublisherWarning = meta.RequiresMegaPublisherWarning,
            ShadowedByExplicitRuleWarning = meta.ShadowedByExplicitRuleWarning,
            IsOfflineSandboxed = true,
            BlockedNetworkDestinations = [destLabel],
            LiveProcessId = meta.LiveProcessId
        };

        var toastReason = FormatSandboxDropToastReason(drop);

        await stateStore.MutateAsync(
            engine =>
            {
                var updated = engine.RecordBlockedOrQuarantinedApp(inboxEntry, nowUtc);
                if (emitToastEvent)
                {
                    engine.Stats.Record(new BlockedEventRecord(
                        Guid.NewGuid(),
                        localNow,
                        BlockedEventKind.AppNetworkBlocked,
                        meta.DisplayName,
                        toastReason,
                        GroupKey: meta.GroupKey));
                    updated = true;
                }

                return updated;
            },
            changed => changed,
            stoppingToken);
    }

    private string FormatSandboxDropDestination(SandboxNetworkDropEvent drop)
    {
        if (drop.RemoteAddress is null)
        {
            return "external network";
        }

        var baseHost = ResolveSandboxDropHost(drop);
        return drop.RemotePort > 0 ? $"{baseHost}:{drop.RemotePort}" : baseHost;
    }

    private string FormatSandboxDropToastReason(SandboxNetworkDropEvent drop)
    {
        if (drop.RemoteAddress is null)
        {
            return "Blocked external network connection — app is still running locally.";
        }

        var baseHost = ResolveSandboxDropHost(drop);
        return drop.RemotePort > 0
            ? $"Blocked connection to {baseHost} (port {drop.RemotePort}) — app is still running locally."
            : $"Blocked connection to {baseHost} — app is still running locally.";
    }

    private string ResolveSandboxDropHost(SandboxNetworkDropEvent drop)
    {
        var host = localDnsServer.TryResolveRecentHostname(drop.RemoteAddress!);
        return !string.IsNullOrWhiteSpace(host)
            ? host
            : (drop.RemoteAddress!.AddressFamily == AddressFamily.InterNetworkV6
                ? $"[{drop.RemoteAddress}]"
                : drop.RemoteAddress.ToString());
    }

    private SandboxedAppRuntimeMeta? TryBuildFallbackSandboxMeta(
        string canonicalPath,
        PolicyConfiguration config,
        DateTimeOffset localNow)
    {
        try
        {
            var norm = AppGroupKeyBuilder.NormalizePath(canonicalPath);
            var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(norm);
            var fi = NtfsFileIdentityHelper.TryGetFileIdentity(norm);
            var pfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(null, norm);
            var sig = File.Exists(ioPath)
                ? authenticodeVerifier.VerifyFile(ioPath, pfn, fi)
                : new AuthenticodeCheckResult(SignatureVerificationStatus.Unknown, null, null, 0, "Missing");
            var signerCn = sig.Status == SignatureVerificationStatus.Valid
                ? AppGroupKeyBuilder.ExtractSignerCommonName(sig.SignerSubject)
                : null;
            var motw = originInspector.ReadMarkOfTheWeb(norm, fi?.LastWriteTicks ?? 0);

            string? fileDesc = null;
            string? productName = null;
            if (File.Exists(ioPath))
            {
                try
                {
                    var vi = FileVersionInfo.GetVersionInfo(ioPath);
                    fileDesc = vi.FileDescription;
                    productName = vi.ProductName?.Trim();
                }
                catch { /* ignore */ }
            }

            string? sha256 = null;
            if (File.Exists(ioPath))
            {
                try
                {
                    using var fs = new FileStream(ioPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    if (fs.Length is > 0 and <= 250L * 1024 * 1024)
                    {
                        sha256 = Convert.ToHexStringLower(SHA256.HashData(fs));
                    }
                }
                catch { /* ignore */ }
            }

            var procName = Path.GetFileNameWithoutExtension(norm);
            var probe = new ProcessInspectionInfo(
                ProcessId: 0,
                ProcessName: procName,
                ExecutablePath: norm,
                FileDescription: fileDesc,
                ProductName: productName,
                AuthenticodeSigner: sig.SignerSubject,
                PackageFamilyName: pfn,
                Sha256Hash: sha256,
                SignatureStatus: sig.Status,
                MotwZoneId: motw.ZoneId,
                MotwHostUrl: motw.HostUrl);
            var groupKey = AppGroupKeyBuilder.ComputeGroupKey(probe);
            var displayName = AppGroupKeyBuilder.ResolveFriendlyDisplayName(probe);
            var installRoot = AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(norm);
            var canTrustFolder = !string.IsNullOrWhiteSpace(installRoot) &&
                                 AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(installRoot);
            var liveProc = processEnforcer.TryFindLiveProcessForExecutable(norm);

            return new SandboxedAppRuntimeMeta(
                GroupKey: groupKey,
                DisplayName: displayName,
                ExecutablePath: norm,
                SignerCn: signerCn,
                ProductName: productName,
                PackageFamilyName: pfn,
                SignatureStatus: sig.Status,
                MotwZoneId: motw.ZoneId,
                MotwHostUrl: motw.HostUrl,
                Sha256Hash: sha256,
                LiveProcessId: liveProc?.Pid,
                LiveCreateTimeTicks: liveProc?.CreateTimeTicks ?? 0,
                ParentAppGroupKey: null,
                ParentDisplayName: null,
                CanTrustInstallFolder: canTrustFolder,
                InstallFolderRoot: canTrustFolder ? installRoot : null,
                RequiresMegaPublisherWarning: AppGroupKeyBuilder.IsMegaPublisher(signerCn),
                ShadowedByExplicitRuleWarning: ProcessPolicyEvaluator.DetectTier3ShadowingWarning(probe, config, localNow));
        }
        catch
        {
            return null;
        }
    }

    private void RecordDnsBlockSafely(string domain, string reason)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return;
        }

        var nowUtc = DateTimeOffset.UtcNow;
        if (_recentDnsBlockLogUtc.TryGetValue(domain, out var lastLog) && (nowUtc - lastLog) < TimeSpan.FromSeconds(10))
        {
            return;
        }
        _recentDnsBlockLogUtc[domain] = nowUtc;
        if (_recentDnsBlockLogUtc.Count > 512)
        {
            foreach (var old in _recentDnsBlockLogUtc.Where(kv => (nowUtc - kv.Value) > TimeSpan.FromMinutes(5)).Select(kv => kv.Key).ToList())
            {
                _recentDnsBlockLogUtc.TryRemove(old, out _);
            }
        }

        _ = Task.Run(async () =>
        {
            try
            {
                var record = new BlockedEventRecord(
                    Guid.NewGuid(),
                    DateTimeOffset.Now,
                    BlockedEventKind.DnsBlocked,
                    domain.Length > 256 ? domain[..256] : domain.Trim(),
                    string.IsNullOrWhiteSpace(reason) ? "Blocked by CoreVeto local DNS filter" : (reason.Length > 512 ? reason[..512] : reason));
                await stateStore.RecordBlockedEventAsync(record, CancellationToken.None);
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Failed persisting DNS block record for {Domain}.", domain);
            }
        }, CancellationToken.None);
    }

    private async Task PersistProcessEnforcementResultsAsync(
        ProcessEnforcementBatchResult batch,
        DateTimeOffset localNow,
        CancellationToken cancellationToken)
    {
        var hasAutoRules = batch.AutoDiscoveredRules is { Count: > 0 };
        var hasStrictLearnRules = batch.StrictAutoLearnRules is { Count: > 0 };
        if (batch.BlockedEvents.Count == 0 &&
            batch.PendingNewApps.Count == 0 &&
            batch.InboxEntries.Count == 0 &&
            batch.CircuitBreakerTrip is null &&
            !hasAutoRules &&
            !hasStrictLearnRules)
        {
            return;
        }

        var utcNow = DateTimeOffset.UtcNow;
        var changed = false;
        await stateStore.MutateAsync(
            engine =>
            {
                foreach (var evt in batch.BlockedEvents)
                {
                    engine.Stats.Record(evt);
                    changed = true;
                }

                foreach (var candidate in batch.PendingNewApps)
                {
                    if (engine.RecordPendingNewApp(candidate.Token, candidate.DisplayName, candidate.ExecutablePath, localNow))
                    {
                        changed = true;
                    }
                }

                foreach (var inboxEntry in batch.InboxEntries)
                {
                    if (engine.RecordBlockedOrQuarantinedApp(inboxEntry, utcNow))
                    {
                        changed = true;
                    }
                }

                if (hasAutoRules && batch.AutoDiscoveredRules is not null)
                {
                    if (engine.RegisterScopedAutoDiscoveredRules(batch.AutoDiscoveredRules, utcNow, "Scoped Installer Inheritance") > 0)
                    {
                        changed = true;
                    }
                }

                if (hasStrictLearnRules && batch.StrictAutoLearnRules is not null)
                {
                    if (engine.RegisterScopedAutoDiscoveredRules(batch.StrictAutoLearnRules, utcNow, "Strict Lockdown Auto-Learn", isStrictAutoLearnPreBaseline: true) > 0)
                    {
                        changed = true;
                    }
                }

                if (batch.CircuitBreakerTrip is { } trip)
                {
                    if (engine.TripBootCircuitBreaker(stateStore.BootSessionId, trip.Reason, trip.OffendingProcesses, utcNow))
                    {
                        changed = true;
                    }
                }

                return true;
            },
            _ => changed,
            cancellationToken);
    }

    private async Task ReconcileAllAsync(
        DateTimeOffset now,
        DateTimeOffset localNow,
        TamperSubsystem triggeredSubsystems,
        CancellationToken cancellationToken)
    {
        if (triggeredSubsystems != TamperSubsystem.None)
        {
            if (triggeredSubsystems.HasFlag(TamperSubsystem.ServiceDacl))
            {
                serviceDaclHardener.InvalidateCache();
            }

            if (triggeredSubsystems.HasFlag(TamperSubsystem.OsPolicy))
            {
                osPolicyHardener.InvalidateCache();
            }

            if (triggeredSubsystems.HasFlag(TamperSubsystem.AppLocker))
            {
                appLockerManager.InvalidateCache();
            }

            if (triggeredSubsystems.HasFlag(TamperSubsystem.SettingsVisibility))
            {
                settingsVisibilityWriter.InvalidateCache();
            }

            if (triggeredSubsystems.HasFlag(TamperSubsystem.BrowserOrDns))
            {
                interfaceDnsManager.InvalidateCache();
                if (wfpFirewallManager is WfpFirewallManager concreteWfp)
                {
                    concreteWfp.InvalidateCache();
                }
            }
        }

        PolicyConfiguration config;
        ClockTamperEvaluation clockEval;
        bool isUninstallAuthorized;

        try
        {
            var tick64 = checked((long)PInvoke.GetTickCount64());
            var shouldPersistClockAnchor = false;
            (config, clockEval, isUninstallAuthorized) = await stateStore.MutateAsync(
                engine =>
                {
                    var prevAnchor = engine.ClockAnchor;
                    var bootChanged = prevAnchor is null ||
                                      !string.Equals(prevAnchor.BootSessionId, stateStore.BootSessionId, StringComparison.Ordinal);
                    var eval = engine.DefendClockTamper(new SystemBootClockReading(stateStore.BootSessionId, tick64, now));
                    shouldPersistClockAnchor = bootChanged ||
                                             eval.TamperDetected ||
                                             eval.RequiresOnlineVerification ||
                                             now - _lastClockAnchorPersistUtc >= ClockAnchorPersistInterval;
                    return (engine.Configuration, eval, engine.IsUninstallAuthorized);
                },
                _ => shouldPersistClockAnchor,
                cancellationToken);

            if (shouldPersistClockAnchor)
            {
                _lastClockAnchorPersistUtc = now;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Failed to read/update StateStore during reconciliation.");
            return;
        }

        if (clockEval.RequiresOnlineVerification)
        {
            if (!_pendingOnlineClockVerification || clockEval.TamperDetected)
            {
                // Run online verification immediately on newly detected forward skew / boot anomaly.
                _lastOnlineClockCheckUtc = DateTimeOffset.MinValue;
            }

            _pendingOnlineClockVerification = true;
            await stateStore.SetPendingOnlineClockVerificationAsync(true, cancellationToken);
        }

        // Start/update LocalDnsServer BEFORE OnlineClockVerifier, CaptivePortalDetector, and RemoteBlocklistSyncManager
        // so outbound DNS queries inside those HTTPS probes never deadlock against WFP port-53 blocks.
        if (!isUninstallAuthorized)
        {
            await RunIsolatedAsync("LocalDnsServer(Early)", async () =>
            {
                var snap = remoteSyncManager.CurrentSnapshot;
                if (config.Dns.Enabled)
                {
                    // Pass the exact same domain set as the main reconcile pass so LocalDnsServer.ApplyPolicy's
                    // fingerprint guard doesn't oscillate A->B->A and wipe the DNS cache twice every 15s.
                    var dnsBlockedDomains = snap.GetDnsBlockedDomains(config.Dns.BlockQuicAndDohBypassIps);
                    if (!localDnsServer.IsRunning)
                    {
                        await localDnsServer.StartAsync(config, dnsBlockedDomains, cancellationToken);
                    }

                    localDnsServer.ApplyPolicy(config, dnsBlockedDomains, captivePortalGraceActive: false, snap.LastSyncedUtc);
                    stateStore.LocalDnsActive = localDnsServer.IsRunning;
                }
            }, cancellationToken);
        }

        // Hybrid cross-reboot & VM-sleep clock-tamper verification via multi-source HTTPS Date headers.
        // Runs immediately on anomaly and retries every 20s if offline until consensus confirms or rolls back tentative shifts.
        if (_pendingOnlineClockVerification && now - _lastOnlineClockCheckUtc > TimeSpan.FromSeconds(20))
        {
            _lastOnlineClockCheckUtc = now;
            await RunIsolatedAsync("OnlineClockVerifier", async () =>
            {
                var onlineResult = await OnlineClockVerifier.ProbeAsync(httpClient, DateTimeOffset.UtcNow, cancellationToken);
                if (onlineResult.ConsensusUtc is { } realUtc)
                {
                    _pendingOnlineClockVerification = false;
                    await stateStore.SetPendingOnlineClockVerificationAsync(false, cancellationToken);
                    var tickNow = checked((long)PInvoke.GetTickCount64());
                    var tamperConfirmed = await stateStore.MutateAsync(engine =>
                    {
                        var confirmed = engine.ReconcileOnlineClockConsensus(
                            DateTimeOffset.UtcNow,
                            realUtc,
                            tickNow,
                            stateStore.BootSessionId);
                        config = engine.Configuration;
                        return confirmed;
                    }, cancellationToken);

                    if (tamperConfirmed &&
                        config.Shields.SystemTimeAndAuthProtectionEnabled &&
                        (DateTimeOffset.UtcNow - realUtc).Duration() > TimeSpan.FromSeconds(120))
                    {
                        var syncOutcome = await timeSyncManager.SyncNowAsync(cancellationToken);
                        if (syncOutcome.ClockAdjusted || syncOutcome.Succeeded)
                        {
                            var postSyncTick = checked((long)PInvoke.GetTickCount64());
                            await stateStore.MutateAsync(engine =>
                            {
                                engine.ReconcileAuthorizedClockSync(
                                    syncOutcome.BeforeUtc,
                                    syncOutcome.AfterUtc,
                                    postSyncTick,
                                    stateStore.BootSessionId);
                                return true;
                            }, cancellationToken);
                        }
                    }

                    now = DateTimeOffset.UtcNow;
                }
            }, cancellationToken);
        }

        // Apply ready auto-apply changes (e.g. temporary admin/update windows) & prune expired cooldowns
        // only once online clock consensus is verified.
        if (!_pendingOnlineClockVerification)
        {
            await RunIsolatedAsync("PrunePendingChanges", async () =>
            {
                var changedCount = 0;
                (config, isUninstallAuthorized) = await stateStore.MutateAsync(
                    engine =>
                    {
                        var utcNow = DateTimeOffset.UtcNow;
                        changedCount = engine.ApplyReadyAutoPendingChanges(utcNow);
                        changedCount += engine.PruneExpiredPendingChanges(utcNow);
                        return (engine.Configuration, engine.IsUninstallAuthorized);
                    },
                    _ => changedCount > 0,
                    cancellationToken);
            }, cancellationToken);
        }

        // Reconcile expired Hardened Install Window (FSCTL_READ_USN_JOURNAL delta auto-registration)
        // and advance Strict Lockdown Auto-Learn interactive desktop timer.
        await RunIsolatedAsync("ReconcileInstallWindowAndStrictAutoLearn", async () =>
        {
            var utcNow = DateTimeOffset.UtcNow;

            if (!usnOriginTracker.IsInitialized &&
                config.AppBlocker.EffectiveProtectionMode != CoreGuard.Core.Processes.AppProtectionMode.Off)
            {
                await EnsureUsnOriginTrackerInitializedAsync(cancellationToken);
            }

            if (config.AppBlocker.ActiveInstallWindow.ActiveUntilUtc is { } winUntil && utcNow >= winUntil)
            {
                var (ended, startUsns) = await stateStore.MutateAsync(
                    engine => engine.EndInstallWindowEarly(utcNow),
                    res => res.Ended,
                    cancellationToken);
                if (ended && startUsns.Count > 0)
                {
                    var newRules = await Task.Run(() => usnOriginTracker.CollectInstallWindowNewAppRules(startUsns, utcNow), cancellationToken);
                    if (newRules.Count > 0)
                    {
                        await stateStore.MutateAsync(
                            engine => engine.RegisterScopedAutoDiscoveredRules(newRules, utcNow, "Install New App Window"),
                            added => added > 0,
                            cancellationToken);
                    }
                }
            }

            var elapsedSec = (long)Math.Clamp((utcNow - _lastStrictAutoLearnTickUtc).TotalSeconds, 0, 120);
            _lastStrictAutoLearnTickUtc = utcNow;
            if (config.AppBlocker.EffectiveProtectionMode == CoreGuard.Core.Processes.AppProtectionMode.StrictLockdown &&
                config.AppBlocker.StrictAutoLearn.IsActive &&
                !config.AppBlocker.StrictAutoLearn.IsPromotedToFullStrict)
            {
                if (stateStore.IsAgentConnected(utcNow) &&
                    WindowsSessionLockInspector.IsActiveConsoleSessionUnlocked() &&
                    elapsedSec > 0)
                {
                    Interlocked.Add(ref _bufferedStrictAutoLearnSeconds, elapsedSec);
                }

                var autoLearn = config.AppBlocker.StrictAutoLearn;
                var projectedActive = autoLearn.ActiveInteractiveSeconds + Interlocked.Read(ref _bufferedStrictAutoLearnSeconds);
                var startedAt = autoLearn.StartedAtUtc ?? utcNow;
                var lastNewAt = autoLearn.LastNewPreBaselineAppSeenUtc ?? startedAt;
                var readyToPromote =
                    (utcNow - startedAt >= TimeSpan.FromDays(7)) ||
                    (utcNow - startedAt >= TimeSpan.FromHours(48) &&
                     projectedActive >= 8 * 3600 &&
                     utcNow - lastNewAt >= TimeSpan.FromHours(6));
                var dueForPersist =
                    autoLearn.StartedAtUtc is null ||
                    readyToPromote ||
                    (Interlocked.Read(ref _bufferedStrictAutoLearnSeconds) > 0 &&
                     utcNow - _lastStrictAutoLearnPersistUtc >= StrictAutoLearnPersistInterval);

                if (dueForPersist)
                {
                    var deltaToFlush = Interlocked.Exchange(ref _bufferedStrictAutoLearnSeconds, 0);
                    _lastStrictAutoLearnPersistUtc = utcNow;
                    await stateStore.MutateAsync(
                        engine => engine.AdvanceStrictAutoLearn(
                            utcNow,
                            deltaToFlush,
                            !bootCircuitBreaker.IsTripped && !engine.BootCircuitBreaker.IsTripped),
                        res => res.Updated || res.PromotedNow,
                        cancellationToken);
                }
            }
            else
            {
                Interlocked.Exchange(ref _bufferedStrictAutoLearnSeconds, 0);
            }
        }, cancellationToken);

        var autoTimeEnforced = config.Shields.SystemTimeAndAuthProtectionEnabled ||
                               (config.Shields.ProtectSensitiveSettingsPanesWhenLocked &&
                                SettingsGuardRules.HasLockOnTimeRule(config.Shields));

        using var selfMutationGuard = tamperWatcher.SuppressDuringSelfMutation(postGraceMs: 400);

        await RunIsolatedAsync("WindowsTimeSyncManager", async () =>
        {
            var outcome = await timeSyncManager.ReconcileIfDueAsync(autoTimeEnforced, isUninstallAuthorized, cancellationToken);
            if (outcome is { } res && (res.ClockAdjusted || res.Succeeded))
            {
                _pendingOnlineClockVerification = false;
                await stateStore.SetPendingOnlineClockVerificationAsync(false, cancellationToken);
                var postSyncTick = checked((long)PInvoke.GetTickCount64());
                await stateStore.MutateAsync(engine =>
                {
                    engine.ReconcileAuthorizedClockSync(res.BeforeUtc, res.AfterUtc, postSyncTick, stateStore.BootSessionId);
                    return true;
                }, cancellationToken);
            }
        }, cancellationToken);

        // Milestone 5 anti-tamper & safety reconciliation (each isolated so one failure never skips another).
        PublishUninstallAuthorizedMarker(isUninstallAuthorized);
        var shieldsLocked = config.AppBlocker.IsLocked(localNow) || config.Shields.ServiceDaclHardeningEnabled;
        RunIsolated("ServiceDaclHardener", () => serviceDaclHardener.Reconcile(config.Shields, isUninstallAuthorized));
        RunIsolated("WindowsOsPolicyHardener", () =>
        {
            osPolicyHardener.Reconcile(config.Shields.OsTamperLocks, isUninstallAuthorized);
            osPolicyHardener.ReconcileHardwareAntiBypass(config.Shields, shieldsLocked, isUninstallAuthorized);
        });
        RunIsolated("WindowsAppLockerManager", () => appLockerManager.Reconcile(config, isUninstallAuthorized));
        await RunIsolatedAsync("WindowsAdminDemotionManager", () => adminDemotionManager.ReconcileAsync(now, cancellationToken), cancellationToken);
        var appVerifications = new List<(string AppId, string? PinnedThumb, string? Warning, string? PublisherCn)>();
        var resourceTamperEvents = new List<BlockedEventRecord>();
        RunIsolated("NtfsResourceProtector", () => ntfsResourceProtector.Reconcile(
            config.ResourceProtection,
            now,
            isUninstallAuthorized,
            (appId, thumb, warn, pubCn) => appVerifications.Add((appId, thumb, warn, pubCn)),
            evt => resourceTamperEvents.Add(evt)));

        if (appVerifications.Count > 0 || resourceTamperEvents.Count > 0)
        {
            await RunIsolatedAsync("StateStore(ProtectedApps)", async () =>
            {
                var updated = false;
                await stateStore.MutateAsync(
                    engine =>
                    {
                        foreach (var (appId, thumb, warn, pubCn) in appVerifications)
                        {
                            if (engine.UpdateProtectedAppVerification(appId, thumb, warn, pubCn))
                            {
                                updated = true;
                            }
                        }

                        foreach (var evt in resourceTamperEvents)
                        {
                            engine.Stats.Record(evt);
                            updated = true;
                        }

                        return true;
                    },
                    _ => updated,
                    cancellationToken);

                if (resourceTamperEvents.Count > 0)
                {
                    var acct = stateStore.CurrentSnapshot.Configuration.Accountability;
                    if (acct is { HasWitnessWebhook: true, WitnessNotifyOnTamper: true })
                    {
                        var first = resourceTamperEvents[0];
                        _ = witnessNotifier.SendTamperEventThrottledAsync(
                            acct,
                            first.Target,
                            first.Reason,
                            CancellationToken.None);
                    }
                }
            }, cancellationToken);
        }

        if (isUninstallAuthorized)
        {
            if (!_watchdogDeletedForUninstall)
            {
                RunIsolated("DeleteWatchdogTask(UninstallAuthorized)", DeleteWatchdogScheduledTask);
                _watchdogDeletedForUninstall = true;
            }

            var emptyConfig = new PolicyConfiguration();
            RunIsolated("WindowsSettingsVisibilityWriter(Uninstall)", () =>
                settingsVisibilityWriter.Reconcile(emptyConfig));
            await RunIsolatedAsync("WindowsBrowserPolicyWriter(Uninstall)", () =>
                browserPolicyWriter.ApplyAsync(emptyConfig, cancellationToken), cancellationToken);
            await RunIsolatedAsync("WindowsHostsFileManager(Uninstall)", () =>
                hostsFileManager.ReconcileAsync(
                    config.WebFilter,
                    remoteDomains: null,
                    cancellationToken,
                    localDnsActive: false,
                    highPriorityRemoteDomains: null,
                    customOverrides: null,
                    lockImmutable: false,
                    isUninstallAuthorized: true), cancellationToken);
            RunIsolated("WindowsInterfaceDnsManager(Uninstall)", () =>
                interfaceDnsManager.Reconcile(config.Dns, captivePortalGraceActive: false, isUninstallAuthorized: true, ipv4DnsActive: false, ipv6DnsActive: false));
            await RunIsolatedAsync("WfpFirewallManager(Clear)", async () =>
            {
                wfpOfflineSandboxManager.ReconcileAndGc(config, usnOriginTracker, isUninstallAuthorized: true);
                await wfpFirewallManager.ClearAllFiltersAsync(cancellationToken);
                stateStore.WfpActive = false;
            }, cancellationToken);
            await RunIsolatedAsync("LocalDnsServer(Stop)", async () =>
            {
                if (localDnsServer.IsRunning)
                {
                    await localDnsServer.StopAsync(cancellationToken);
                }

                stateStore.LocalDnsActive = false;
            }, cancellationToken);
            return;
        }

        _watchdogDeletedForUninstall = false;

        var captiveGraceActive = false;
        await RunIsolatedAsync("CaptivePortalDetector", async () =>
        {
            var captiveState = await captivePortalDetector.CheckIfDueAsync(
                config.Dns.CaptivePortalBypassAllowed, now, cancellationToken);
            captiveGraceActive = captiveState.GraceActive;
        }, cancellationToken);

        var remoteSnapshot = remoteSyncManager.CurrentSnapshot;
        await RunIsolatedAsync("RemoteBlocklistSyncManager", async () =>
        {
            remoteSnapshot = await remoteSyncManager.SyncIfDueAsync(
                config.RemoteLists, forceRefresh: false, cancellationToken);
        }, cancellationToken);

        await RunIsolatedAsync("VerifiedUpdateManager", async () =>
        {
            await verifiedUpdateManager.CheckIfDueAsync(config, cancellationToken);
        }, cancellationToken);

        // Start/update LocalDnsServer BEFORE binding network interfaces to 127.0.0.1 / ::1
        // so a port-53 bind failure can never blackhole the host's DNS.
        await RunIsolatedAsync("LocalDnsServer", async () =>
        {
            var dnsBlockedDomains = remoteSnapshot.GetDnsBlockedDomains(config.Dns.BlockQuicAndDohBypassIps);
            if (config.Dns.Enabled)
            {
                if (!localDnsServer.IsRunning)
                {
                    await localDnsServer.StartAsync(config, dnsBlockedDomains, cancellationToken);
                }
                else
                {
                    await localDnsServer.EnsureAllSocketsBoundAsync(cancellationToken);
                }

                localDnsServer.ApplyPolicy(config, dnsBlockedDomains, captiveGraceActive, remoteSnapshot.LastSyncedUtc);
                stateStore.LocalDnsActive = localDnsServer.IsRunning;
            }
            else
            {
                if (localDnsServer.IsRunning)
                {
                    await localDnsServer.StopAsync(cancellationToken);
                }

                stateStore.LocalDnsActive = false;
            }
        }, cancellationToken);

        var ipv4Running = localDnsServer is LocalDnsServer concreteDns ? concreteDns.IsIpv4Running : localDnsServer.IsRunning;
        var ipv6Running = localDnsServer is LocalDnsServer concreteDns6 ? concreteDns6.IsIpv6Running : localDnsServer.IsRunning;

        RunIsolated("WindowsInterfaceDnsManager", () =>
            interfaceDnsManager.Reconcile(
                config.Dns,
                captiveGraceActive,
                isUninstallAuthorized: false,
                ipv4DnsActive: ipv4Running,
                ipv6DnsActive: ipv6Running));

        await RunIsolatedAsync("WfpFirewallManager", async () =>
        {
            var scheduleBlackout = config.AppBlocker.DailySchedule.IsActive(localNow) &&
                                   config.AppBlocker.DailySchedule.EnforcesInternetBlackout;

            var youTubeSplitDns = config.Dns.Enabled &&
                                  config.BrowserHardening.YouTubeMode == YouTubeRestrictionMode.Unrestricted;
            await wfpFirewallManager.ReconcileAsync(
                config.Dns,
                remoteSnapshot.DohBypassIps,
                captiveGraceActive,
                scheduleBlackout,
                cancellationToken,
                localDnsServer.GetAllowlistResolvedIps(),
                youTubeSplitDns);
            stateStore.WfpActive = wfpFirewallManager.IsActive;

            // Reconcile WFP Sublayer-2 Offline Sandbox (startup GC, deleted/trusted app GC, and real-time NetEvent monitor).
            var sandboxActive =
                config.AppBlocker.EffectiveProtectionMode == AppProtectionMode.SmartProtection &&
                config.AppBlocker.EffectiveUnknownSignedAppBehavior == UnknownSignedAppHandling.KeepOffline;

            // Security ordering invariant: when tightening KeepOffline -> BlockCompletely or StrictLockdown,
            // run an immediate process enforcement pass to terminate previously sandboxed apps BEFORE deleting
            // their Sublayer-2 WFP filters (eliminating any 2-second internet-leak window).
            if (!sandboxActive &&
                wfpOfflineSandboxManager.SandboxedAppCount > 0 &&
                config.AppBlocker.EffectiveProtectionMode != AppProtectionMode.Off)
            {
                await EnforceProcessesTickAsync(localNow, cancellationToken);
            }

            wfpOfflineSandboxManager.ReconcileAndGc(config, usnOriginTracker, isUninstallAuthorized: false);
            wfpOfflineSandboxManager.EnsureNetEventMonitorRunning(sandboxActive);
        }, cancellationToken);

        await RunIsolatedAsync(
            "WindowsBrowserPolicyWriter",
            () => browserPolicyWriter.ApplyAsync(
                config,
                cancellationToken,
                remoteSnapshot.RuleBundle.Keywords,
                remoteSnapshot.RuleBundle.Domains),
            cancellationToken);
        await RunIsolatedAsync("WindowsHostsFileManager", () =>
            hostsFileManager.ReconcileAsync(
                config.WebFilter,
                remoteSnapshot.RuleBundle.Domains,
                cancellationToken,
                localDnsActive: localDnsServer.IsRunning,
                highPriorityRemoteDomains: remoteSnapshot.RuleBundle.HighPriorityDomains,
                customOverrides: config.Dns.CustomOverrides,
                lockImmutable: config.Shields.LockEnforcementFilesImmutable,
                isUninstallAuthorized: isUninstallAuthorized,
                dnsEnabled: config.Dns.Enabled), cancellationToken);
        RunIsolated("WindowsSettingsVisibilityWriter", () => settingsVisibilityWriter.Reconcile(config));

        RunIsolated("SessionAgentWatchdog", () =>
        {
            var agentRequired = config.Shields.ProtectSensitiveSettingsPanesWhenLocked ||
                                config.WebFilter.BlockedKeywords.Count > 0 ||
                                config.WebFilter.ContextBrainEnabled ||
                                (config.RemoteLists.Enabled && remoteSnapshot.RuleBundle.Keywords.Count > 0) ||
                                config.AppBlocker.IndependentBlockSets.Any(bs => bs.Enabled) ||
                                config.AppBlocker.DailySchedule.EnforcesScreenLock ||
                                config.AppBlocker.FrozenScreenLockedUntilUtc is not null;
            agentWatchdog.EnsureAgentRunningIfNeeded(now, agentRequired);
        });

        await RunIsolatedAsync("StateStore(FlushStats)",
            () => stateStore.FlushPendingStatsAsync(cancellationToken),
            cancellationToken);
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        tamperWatcher.RequestImmediateReconcile("Network address/adapter changed", TamperSubsystem.BrowserOrDns);
    }

    private void RunIsolated(string component, Action action)
    {
        try
        {
            action();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Reconcile step '{Component}' failed; continuing remaining subsystems.", component);
        }
    }

    private async Task RunIsolatedAsync(string component, Func<Task> action, CancellationToken ct)
    {
        try
        {
            await action();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Reconcile step '{Component}' failed; continuing remaining subsystems.", component);
        }
    }
}
