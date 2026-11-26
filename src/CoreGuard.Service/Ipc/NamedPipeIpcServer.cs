using CoreGuard.Core;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Ipc;

/// <summary>
/// Hardened Named Pipe IPC server (\\.\pipe\CoreGuard.IPC).
/// Milestone 2 implementation must enforce explicit PipeSecurity ACLs and verify every caller
/// via GetNamedPipeClientProcessId + installed executable path + Authenticode/SHA-256 parity.
/// </summary>
public sealed class NamedPipeIpcServer(ILogger<NamedPipeIpcServer> logger)
{
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        logger.LogInformation("IPC server registered for pipe \\\\.\\pipe\\{PipeName} (M2 implementation pending).",
            CoreGuardConstants.IpcPipeName);

        try
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Clean shutdown.
        }
    }
}
