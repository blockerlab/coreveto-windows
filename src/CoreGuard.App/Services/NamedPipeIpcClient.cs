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
    private static readonly TimeSpan UpdateIoTimeout = TimeSpan.FromMinutes(5);

    public string? LastErrorMessage { get; private set; }

    public async Task<UpdateStatusDto?> CheckForUpdatesAsync(CancellationToken cancellationToken = default)
    {
        var resp = await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.CheckForUpdates), cancellationToken);
        if (string.IsNullOrWhiteSpace(resp.PayloadJson))
        {
            return null;
        }

        return JsonSerializer.Deserialize<UpdateStatusDto>(resp.PayloadJson, PolicyEngineJson.Options);
    }

    public Task<IpcResponse> InstallVerifiedUpdateAsync(CancellationToken cancellationToken = default) =>
        SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.InstallVerifiedUpdate), cancellationToken);

    public Task<IpcResponse> InstallOfflineVerifiedUpdateAsync(
        string signatureEnvelopePath,
        string zipPackagePath,
        CancellationToken cancellationToken = default)
    {
        var payload = JsonSerializer.Serialize(
            new InstallOfflineUpdateDto(signatureEnvelopePath, zipPackagePath),
            PolicyEngineJson.Options);
        return SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.InstallOfflineVerifiedUpdate, payload), cancellationToken);
    }

    public Task<IpcResponse> UnlockFrozenScreenAsync(string passcode, CancellationToken cancellationToken = default)
    {
        var payload = JsonSerializer.Serialize(new UnlockFrozenScreenDto(passcode), PolicyEngineJson.Options);
        return SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.UnlockFrozenScreen, payload), cancellationToken);
    }

    public async Task<ServiceStatusSnapshot?> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        var resp = await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.GetStatus), cancellationToken);
        LastErrorMessage = resp.Ok ? null : resp.Message;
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

    public async Task<SystemBaselineScanResultDto?> ScanSystemBaselineAsync(CancellationToken cancellationToken = default)
    {
        var resp = await SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.ScanSystemBaseline), cancellationToken);
        LastErrorMessage = resp.Ok ? null : resp.Message;
        if (!resp.Ok || string.IsNullOrWhiteSpace(resp.PayloadJson))
        {
            return null;
        }

        return JsonSerializer.Deserialize<SystemBaselineScanResultDto>(resp.PayloadJson, PolicyEngineJson.Options);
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

        var effectiveTimeout = request.Command switch
        {
            IpcCommandType.InstallVerifiedUpdate or IpcCommandType.InstallOfflineVerifiedUpdate => UpdateIoTimeout,
            IpcCommandType.ForceSyncRemoteLists or IpcCommandType.TestDnsProvider or
            IpcCommandType.SyncSystemClock or IpcCommandType.SyncTimeZone or
            IpcCommandType.CheckForUpdates or IpcCommandType.ScanSystemBaseline => LongIoTimeout,
            _ => IoTimeout
        };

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
                Message: $"IPC request '{request.Command}' timed out after {(int)effectiveTimeout.TotalSeconds}s.");
        }
    }
}
