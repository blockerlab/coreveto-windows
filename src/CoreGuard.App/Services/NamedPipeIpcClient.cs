using System.IO;
using System.IO.Pipes;
using System.Text.Json;
using CoreGuard.Core;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;

namespace CoreGuard.App.Services;

/// <summary>
/// Thin async Named Pipe IPC client connecting CoreGuard.App to CoreGuard.Service (\\.\pipe\CoreGuard.IPC).
/// Enforces bounded connect + read/write timeouts and transient retry so the WPF UI never hangs.
/// </summary>
public sealed class NamedPipeIpcClient
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan IoTimeout = TimeSpan.FromSeconds(8);
    private static readonly TimeSpan LongIoTimeout = TimeSpan.FromSeconds(45);

    public async Task<ServiceStatusSnapshot?> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        var resp = await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.GetStatus), cancellationToken);
        if (!resp.Ok || string.IsNullOrWhiteSpace(resp.PayloadJson))
        {
            return null;
        }

        return JsonSerializer.Deserialize<ServiceStatusSnapshot>(resp.PayloadJson, PolicyEngineJson.Options);
    }

    public async Task<PolicyEngine?> GetPolicySnapshotAsync(CancellationToken cancellationToken = default)
    {
        var resp = await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.GetPolicySnapshot), cancellationToken);
        if (!resp.Ok || string.IsNullOrWhiteSpace(resp.PayloadJson))
        {
            return null;
        }

        return PolicyEngineJson.DeserializeState(resp.PayloadJson);
    }

    public async Task<HardwareSecurityAuditDto?> GetHardwareSecurityAuditAsync(CancellationToken cancellationToken = default)
    {
        var resp = await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.GetHardwareSecurityAudit), cancellationToken);
        if (!resp.Ok || string.IsNullOrWhiteSpace(resp.PayloadJson))
        {
            return null;
        }

        return JsonSerializer.Deserialize<HardwareSecurityAuditDto>(resp.PayloadJson, PolicyEngineJson.Options);
    }

    public async Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default)
    {
        Exception? lastError = null;
        for (var attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                return await SendOnceAsync(request, cancellationToken);
            }
            catch (Exception ex) when (ex is TimeoutException or IOException && !cancellationToken.IsCancellationRequested)
            {
                lastError = ex;
                if (attempt == 0)
                {
                    await Task.Delay(250, cancellationToken);
                }
            }
        }

        return new IpcResponse(request.RequestId, Ok: false, Message: lastError?.Message ?? "CoreGuard.Service unreachable.");
    }

    private static async Task<IpcResponse> SendOnceAsync(IpcRequest request, CancellationToken cancellationToken)
    {
        await using var pipe = new NamedPipeClientStream(
            serverName: ".",
            pipeName: CoreGuardConstants.IpcPipeName,
            direction: PipeDirection.InOut,
            options: PipeOptions.Asynchronous);

        await pipe.ConnectAsync((int)ConnectTimeout.TotalMilliseconds, cancellationToken);

        var effectiveTimeout = request.Command is
            IpcCommandType.ForceSyncRemoteLists or
            IpcCommandType.TestDnsProvider or
            IpcCommandType.SyncSystemClock or
            IpcCommandType.SyncTimeZone
            ? LongIoTimeout
            : IoTimeout;

        using var ioCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        ioCts.CancelAfter(effectiveTimeout);

        try
        {
            await IpcFraming.WriteFrameAsync(pipe, request, ioCts.Token);
            var response = await IpcFraming.ReadFrameAsync<IpcResponse>(pipe, ioCts.Token);
            return response ?? new IpcResponse(
                request.RequestId,
                Ok: false,
                Message: "CoreGuard.Service closed the IPC pipe (caller unauthorized or service restarting).");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new IpcResponse(
                request.RequestId,
                Ok: false,
                Message: $"IPC request '{request.Command}' timed out after {(int)IoTimeout.TotalSeconds}s.");
        }
    }
}
