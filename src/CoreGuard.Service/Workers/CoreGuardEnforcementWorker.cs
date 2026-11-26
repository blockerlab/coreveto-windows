using CoreGuard.Service.Ipc;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Workers;

/// <summary>
/// Primary Session 0 LocalSystem background worker.
/// Mirrors coreguardd's 1-second process enforcement loop and 15-second full reconciliation loop.
/// Never invoke UI Automation or interactive desktop APIs from this Session 0 service.
/// </summary>
public sealed class CoreGuardEnforcementWorker(
    NamedPipeIpcServer ipcServer,
    ILogger<CoreGuardEnforcementWorker> logger) : BackgroundService
{
    private static readonly TimeSpan FastLoopInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan ReconcileInterval = TimeSpan.FromSeconds(15);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("CoreGuard.Service starting in Session 0.");

        var ipcTask = ipcServer.RunAsync(stoppingToken);
        var lastReconcileUtc = DateTimeOffset.MinValue;

        using var timer = new PeriodicTimer(FastLoopInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                // M3: Enforce blocked processes, unmanaged browsers, VPN apps, and Smart Quarantine.
                var now = DateTimeOffset.UtcNow;
                if (now - lastReconcileUtc >= ReconcileInterval)
                {
                    lastReconcileUtc = now;
                    // M2–M5: Reconcile WFP filters, local DNS, HKLM browser policies, hosts,
                    // clock-tamper defense, Session 1+ Agent heartbeat, and Admin Demotion state.
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            logger.LogInformation("CoreGuard.Service shutting down cleanly.");
        }

        await ipcTask;
    }
}
