using System.IO.Pipes;
using System.Text.Json;
using CoreGuard.Core;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;

namespace CoreGuard.App.Services;

/// <summary>
/// Thin async Named Pipe IPC client connecting CoreGuard.App to CoreGuard.Service (\\.\pipe\CoreGuard.IPC).
/// </summary>
public sealed class NamedPipeIpcClient
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(3);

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

    public async Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default)
    {
        await using var pipe = new NamedPipeClientStream(
            serverName: ".",
            pipeName: CoreGuardConstants.IpcPipeName,
            direction: PipeDirection.InOut,
            options: PipeOptions.Asynchronous);

        await pipe.ConnectAsync((int)ConnectTimeout.TotalMilliseconds, cancellationToken);
        await IpcFraming.WriteFrameAsync(pipe, request, cancellationToken);

        var response = await IpcFraming.ReadFrameAsync<IpcResponse>(pipe, cancellationToken);
        return response ?? new IpcResponse(request.RequestId, Ok: false, Message: "Empty response from CoreGuard.Service.");
    }
}
