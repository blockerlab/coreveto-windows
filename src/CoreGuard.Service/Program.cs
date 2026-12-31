using CoreGuard.Core;
using CoreGuard.Service.Browsers;
using CoreGuard.Service.Ipc;
using CoreGuard.Service.Network;
using CoreGuard.Service.Processes;
using CoreGuard.Service.Security;
using CoreGuard.Service.Storage;
using CoreGuard.Service.Workers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

if (args.Length > 0 && string.Equals(args[0], "--apply-staged-update", StringComparison.Ordinal))
{
    return StagedUpdateApplier.Run(args);
}

if (args.Length > 0 && string.Equals(args[0], "--ensure-running", StringComparison.Ordinal))
{
    return StagedUpdateApplier.EnsureServiceRunning();
}

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = CoreGuardConstants.ServiceName;
});

builder.Services.AddSingleton<DohBootstrapResolver>();
builder.Services.AddSingleton(sp =>
{
    var bootstrapResolver = sp.GetRequiredService<DohBootstrapResolver>();
    return new HttpClient(bootstrapResolver.CreateSocketsHttpHandler())
    {
        Timeout = TimeSpan.FromSeconds(20)
    };
});

builder.Services.AddSingleton<StateStore>();
builder.Services.AddSingleton<NamedPipeIpcServer>();
builder.Services.AddSingleton<ILocalDnsServer, LocalDnsServer>();
builder.Services.AddSingleton<WindowsInterfaceDnsManager>();
builder.Services.AddSingleton<IWfpFirewallManager, WfpFirewallManager>();
builder.Services.AddSingleton<CaptivePortalDetector>();
builder.Services.AddSingleton<IBrowserPolicyWriter, WindowsBrowserPolicyWriter>();
builder.Services.AddSingleton<BrowserExtensionWatchdogService>();
builder.Services.AddSingleton<WindowsHostsFileManager>();
builder.Services.AddSingleton<RemoteBlocklistSyncManager>();
builder.Services.AddSingleton<AuthenticodeVerifier>();
builder.Services.AddSingleton<ProcessOriginInspector>();
builder.Services.AddSingleton<NtfsUsnOriginTracker>();
builder.Services.AddSingleton<ScopedInstallerTracker>();
builder.Services.AddSingleton<ProcessArtifactInspector>();
builder.Services.AddSingleton<BootHealthCircuitBreaker>();
builder.Services.AddSingleton<SystemMachineBaselineBuilder>();
builder.Services.AddSingleton<WfpOfflineSandboxManager>();
builder.Services.AddSingleton<PreEmptiveUsnSandboxWatcher>();
builder.Services.AddSingleton<EtwProcessStartMonitor>();
builder.Services.AddSingleton<WindowsProcessEnforcer>();
builder.Services.AddSingleton<WindowsSettingsVisibilityWriter>();
builder.Services.AddSingleton<WindowsOsPolicyHardener>();
builder.Services.AddSingleton<WindowsAppLockerManager>();
builder.Services.AddSingleton<SessionAgentWatchdog>();
builder.Services.AddSingleton<ServiceDaclHardener>();
builder.Services.AddSingleton<WindowsAdminDemotionManager>();
builder.Services.AddSingleton<IAdminDemotionManager>(sp => sp.GetRequiredService<WindowsAdminDemotionManager>());
builder.Services.AddSingleton<HardwareSecurityAuditor>();
builder.Services.AddSingleton<WindowsTimeSyncManager>();
builder.Services.AddSingleton<NtfsResourceProtector>();
builder.Services.AddSingleton<VerifiedUpdateManager>();
builder.Services.AddSingleton<WitnessNotifier>();
builder.Services.AddSingleton<TamperWatcherService>();
builder.Services.AddHostedService<CoreGuardEnforcementWorker>();

var host = builder.Build();
await host.RunAsync();
return 0;
