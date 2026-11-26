using CoreGuard.Core.Models;
using CoreGuard.Service.Browsers;
using CoreGuard.Service.Ipc;
using CoreGuard.Service.Network;
using CoreGuard.Service.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Windows.Win32;

namespace CoreGuard.Service.Workers;

/// <summary>
/// Primary Session 0 LocalSystem background worker.
/// Mirrors coreguardd's 1-second process enforcement loop and 15-second full reconciliation loop.
/// Never invoke UI Automation or interactive desktop APIs from this Session 0 service.
/// </summary>
public sealed class CoreGuardEnforcementWorker(
    StateStore stateStore,
    NamedPipeIpcServer ipcServer,
    ILocalDnsServer localDnsServer,
    IBrowserPolicyWriter browserPolicyWriter,
    WindowsHostsFileManager hostsFileManager,
    RemoteBlocklistSyncManager remoteSyncManager,
    ILogger<CoreGuardEnforcementWorker> logger) : BackgroundService
{
    private static readonly TimeSpan FastLoopInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan ReconcileInterval = TimeSpan.FromSeconds(15);
    private readonly string _bootSessionId = Guid.NewGuid().ToString("N");

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("CoreGuard.Service starting in Session 0.");

        await stateStore.InitializeAsync(stoppingToken);

        var ipcTask = ipcServer.RunAsync(stoppingToken);
        var lastReconcileUtc = DateTimeOffset.MinValue;

        using var timer = new PeriodicTimer(FastLoopInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                var now = DateTimeOffset.UtcNow;

                // M3: Fast 1s loop for blocked processes, unmanaged browsers, VPN apps, and Smart Quarantine.

                if (now - lastReconcileUtc >= ReconcileInterval)
                {
                    lastReconcileUtc = now;
                    await ReconcileAllAsync(now, stoppingToken);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            logger.LogInformation("CoreGuard.Service shutting down cleanly.");
        }

        await localDnsServer.StopAsync(CancellationToken.None);
        await ipcTask;
    }

    private async Task ReconcileAllAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        try
        {
            var tick64 = checked((long)PInvoke.GetTickCount64());
            var config = await stateStore.MutateAsync(engine =>
            {
                engine.DefendClockTamper(new SystemBootClockReading(_bootSessionId, tick64, now));
                engine.PruneExpiredPendingChanges(now);
                return engine.Configuration;
            }, cancellationToken);

            var remoteSnapshot = await remoteSyncManager.SyncIfDueAsync(
                config.RemoteLists, forceRefresh: false, cancellationToken);

            if (config.Dns.Enabled)
            {
                if (!localDnsServer.IsRunning)
                {
                    await localDnsServer.StartAsync(config, remoteSnapshot.RuleBundle.Domains, cancellationToken);
                }
                else
                {
                    localDnsServer.ApplyPolicy(config, remoteSnapshot.RuleBundle.Domains);
                }

                stateStore.LocalDnsActive = localDnsServer.IsRunning;
            }
            else if (localDnsServer.IsRunning)
            {
                await localDnsServer.StopAsync(cancellationToken);
                stateStore.LocalDnsActive = false;
            }

            await browserPolicyWriter.ApplyAsync(config, cancellationToken);
            await hostsFileManager.ReconcileAsync(config.WebFilter, remoteSnapshot.RuleBundle.Domains, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Reconciliation pass failed; will retry on next 15s tick.");
        }
    }
}
