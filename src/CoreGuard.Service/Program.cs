using System.Net;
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

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = CoreGuardConstants.ServiceName;
});

builder.Services.AddSingleton(_ =>
{
    var handler = new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        AutomaticDecompression = DecompressionMethods.All,
        EnableMultipleHttp2Connections = true
    };
    return new HttpClient(handler)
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
builder.Services.AddSingleton<WindowsHostsFileManager>();
builder.Services.AddSingleton<RemoteBlocklistSyncManager>();
builder.Services.AddSingleton<WindowsProcessEnforcer>();
builder.Services.AddSingleton<WindowsSettingsVisibilityWriter>();
builder.Services.AddSingleton<WindowsOsPolicyHardener>();
builder.Services.AddSingleton<WindowsAppLockerManager>();
builder.Services.AddSingleton<SessionAgentWatchdog>();
builder.Services.AddSingleton<ServiceDaclHardener>();
builder.Services.AddSingleton<WindowsAdminDemotionManager>();
builder.Services.AddSingleton<IAdminDemotionManager>(sp => sp.GetRequiredService<WindowsAdminDemotionManager>());
builder.Services.AddSingleton<NtfsResourceProtector>();
builder.Services.AddSingleton<TamperWatcherService>();
builder.Services.AddHostedService<CoreGuardEnforcementWorker>();

var host = builder.Build();
await host.RunAsync();
