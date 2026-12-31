using System.IO.Pipes;
using System.Text.Json;
using CoreGuard.Core;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;

namespace CoreGuard.Agent;

/// <summary>
/// Named Pipe IPC client used by Session 1+ CoreGuard.Agent to emit 15s heartbeats,
/// fetch live policy snapshots, and report keyword/settings tamper events to CoreGuard.Service.
/// </summary>
public sealed class AgentIpcClient
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(2);

    public async Task<bool> SendHeartbeatAsync(CancellationToken cancellationToken)
    {
        try
        {
            var resp = await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.AgentHeartbeat), cancellationToken);
            return resp.Ok;
        }
        catch (Exception)
        {
            return false;
        }
    }

    public async Task<PolicyEngine?> FetchPolicySnapshotAsync(CancellationToken cancellationToken)
    {
        try
        {
            var resp = await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.GetPolicySnapshot), cancellationToken);
            return resp.Ok && !string.IsNullOrWhiteSpace(resp.PayloadJson)
                ? PolicyEngineJson.DeserializeState(resp.PayloadJson)
                : null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    public async Task<ServiceStatusSnapshot?> FetchServiceStatusAsync(CancellationToken cancellationToken)
    {
        try
        {
            var resp = await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.GetStatus), cancellationToken);
            return resp.Ok && !string.IsNullOrWhiteSpace(resp.PayloadJson)
                ? JsonSerializer.Deserialize<ServiceStatusSnapshot>(resp.PayloadJson, PolicyEngineJson.Options)
                : null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    public async Task<string[]?> FetchRemoteKeywordsAsync(CancellationToken cancellationToken)
    {
        try
        {
            var resp = await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.GetRemoteKeywords), cancellationToken);
            return resp.Ok && !string.IsNullOrWhiteSpace(resp.PayloadJson)
                ? JsonSerializer.Deserialize<string[]>(resp.PayloadJson, PolicyEngineJson.Options) ?? []
                : null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    public async Task ReportBlockedEventAsync(BlockedEventRecord record, CancellationToken cancellationToken)
    {
        try
        {
            var payload = JsonSerializer.Serialize(record, PolicyEngineJson.Options);
            await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.ReportBlockedEvent, payload), cancellationToken);
        }
        catch (Exception)
        {
            // Service may be restarting; never crash the interactive agent.
        }
    }

    public async Task ReportForegroundActivityAsync(ForegroundActivityReport report, CancellationToken cancellationToken)
    {
        try
        {
            var payload = JsonSerializer.Serialize(report, PolicyEngineJson.Options);
            await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.ReportForegroundActivity, payload), cancellationToken);
        }
        catch (Exception)
        {
            // Best-effort telemetry for rolling Block Set budgets.
        }
    }

    public async Task<(bool Ok, string? Message)> UnlockFrozenScreenAsync(string passcode, CancellationToken cancellationToken)
    {
        try
        {
            var payload = JsonSerializer.Serialize(new UnlockFrozenScreenDto(passcode), PolicyEngineJson.Options);
            var resp = await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.UnlockFrozenScreen, payload), cancellationToken);
            return (resp.Ok, resp.Message);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private static readonly TimeSpan IoTimeout = TimeSpan.FromSeconds(8);

    private static async Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(IoTimeout);

        await using var pipe = new NamedPipeClientStream(
            serverName: ".",
            pipeName: CoreGuardConstants.IpcPipeName,
            direction: PipeDirection.InOut,
            options: PipeOptions.Asynchronous);

        await pipe.ConnectAsync((int)ConnectTimeout.TotalMilliseconds, timeoutCts.Token);
        await IpcFraming.WriteFrameAsync(pipe, request, timeoutCts.Token);
        return await IpcFraming.ReadFrameAsync<IpcResponse>(pipe, timeoutCts.Token)
            ?? new IpcResponse(request.RequestId, false, "Empty IPC response.");
    }
}
