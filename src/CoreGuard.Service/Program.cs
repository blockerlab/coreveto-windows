using CoreGuard.Core;
using CoreGuard.Service.Ipc;
using CoreGuard.Service.Workers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = CoreGuardConstants.ServiceName;
});

builder.Services.AddSingleton<NamedPipeIpcServer>();
builder.Services.AddHostedService<CoreGuardEnforcementWorker>();

var host = builder.Build();
await host.RunAsync();
