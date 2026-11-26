using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using CoreGuard.Core;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Service.Storage;
using CoreGuard.Service.Workers;
using Microsoft.Extensions.Logging;
using Windows.Win32;

namespace CoreGuard.Service.Ipc;

/// <summary>
/// Hardened Named Pipe IPC server (\\.\pipe\CoreGuard.IPC) secured with explicit PipeSecurity ACLs
/// and Win32 GetNamedPipeClientProcessId executable path verification.
/// </summary>
public sealed class NamedPipeIpcServer(
    StateStore stateStore,
    TamperWatcherService tamperWatcher,
    ILogger<NamedPipeIpcServer> logger)
{
    private static readonly string[] AllowedClientBinaries = ["CoreGuard.App.exe", "CoreGuard.Agent.exe"];
    private static readonly string[] RejectedPathFragments = [@"\temp\", @"\downloads\", @"\appdata\local\temp\"];

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        logger.LogInformation("Starting hardened Named Pipe IPC server at \\\\.\\pipe\\{PipeName}.",
            CoreGuardConstants.IpcPipeName);

        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = CreateHardenedPipeStream();
                await pipe.WaitForConnectionAsync(cancellationToken);

                var connectedPipe = pipe;
                pipe = null;
                _ = Task.Run(() => HandleClientAsync(connectedPipe, cancellationToken), cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                pipe?.Dispose();
                break;
            }
            catch (Exception ex)
            {
                pipe?.Dispose();
                logger.LogError(ex, "Named Pipe accept loop encountered an error; retrying in 500ms.");
                await Task.Delay(500, cancellationToken);
            }
        }
    }

    private static NamedPipeServerStream CreateHardenedPipeStream()
    {
        var pipeSecurity = new PipeSecurity();
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var authenticatedUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);

        pipeSecurity.AddAccessRule(new PipeAccessRule(
            systemSid,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        pipeSecurity.AddAccessRule(new PipeAccessRule(
            authenticatedUsersSid,
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));

        return NamedPipeServerStreamAcl.Create(
            CoreGuardConstants.IpcPipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            inBufferSize: 64 * 1024,
            outBufferSize: 64 * 1024,
            pipeSecurity);
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        await using (pipe)
        {
            if (!TryAuthorizeClient(pipe, out var clientProcessId, out var rejectReason))
            {
                logger.LogWarning("Rejected unauthorized IPC connection (PID={Pid}): {Reason}", clientProcessId, rejectReason);
                return;
            }

            try
            {
                while (pipe.IsConnected && !cancellationToken.IsCancellationRequested)
                {
                    var request = await IpcFraming.ReadFrameAsync<IpcRequest>(pipe, cancellationToken);
                    if (request is null)
                    {
                        break;
                    }

                    var response = await DispatchAsync(request, cancellationToken);
                    await IpcFraming.WriteFrameAsync(pipe, response, cancellationToken);
                }
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException)
            {
                logger.LogDebug(ex, "IPC client disconnected (PID={Pid}).", clientProcessId);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Unhandled error handling IPC request from PID={Pid}.", clientProcessId);
            }
        }
    }

    private bool TryAuthorizeClient(NamedPipeServerStream pipe, out uint clientPid, out string? rejectReason)
    {
        clientPid = 0;
        rejectReason = null;

        if (!PInvoke.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out clientPid) || clientPid == 0)
        {
            rejectReason = "GetNamedPipeClientProcessId failed.";
            return false;
        }

        try
        {
            using var proc = Process.GetProcessById((int)clientPid);
            var exePath = proc.MainModule?.FileName;
            if (string.IsNullOrWhiteSpace(exePath))
            {
                rejectReason = "Unable to resolve client executable path.";
                return false;
            }

            var lowerPath = exePath.ToLowerInvariant();
            if (RejectedPathFragments.Any(f => lowerPath.Contains(f, StringComparison.Ordinal)))
            {
                rejectReason = $"Client running from rejected transient location: {exePath}";
                return false;
            }

            var fileName = Path.GetFileName(exePath);
            if (!AllowedClientBinaries.Any(b => string.Equals(b, fileName, StringComparison.OrdinalIgnoreCase)))
            {
                rejectReason = $"Unexpected client executable name: {fileName}";
                return false;
            }

            var serviceRoot = Directory.GetParent(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar))?.FullName;
            if (!string.IsNullOrEmpty(serviceRoot) &&
                !exePath.StartsWith(serviceRoot, StringComparison.OrdinalIgnoreCase))
            {
                rejectReason = $"Client outside CoreGuard install root ({serviceRoot}): {exePath}";
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            rejectReason = $"Failed to inspect client process {clientPid}: {ex.Message}";
            return false;
        }
    }

    private async Task<IpcResponse> DispatchAsync(IpcRequest request, CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        try
        {
            switch (request.Command)
            {
                case IpcCommandType.GetStatus:
                {
                    var status = await stateStore.ReadAsync(engine => new ServiceStatusSnapshot(
                        Version: typeof(NamedPipeIpcServer).Assembly.GetName().Version?.ToString(3) ?? "0.1.0",
                        ServiceHealthy: true,
                        WfpActive: stateStore.WfpActive,
                        LocalDnsActive: stateStore.LocalDnsActive,
                        AgentConnected: stateStore.IsAgentConnected(now),
                        PendingChangeCount: engine.PendingChanges.Count,
                        LockedUntil: engine.Configuration.AppBlocker.LockedUntil,
                        TimestampUtc: now), cancellationToken);

                    return new IpcResponse(
                        request.RequestId,
                        Ok: true,
                        PayloadJson: JsonSerializer.Serialize(status, PolicyEngineJson.Options));
                }

                case IpcCommandType.GetPolicySnapshot:
                {
                    var json = await stateStore.ReadAsync(PolicyEngineJson.SerializeState, cancellationToken);
                    return new IpcResponse(request.RequestId, Ok: true, PayloadJson: json);
                }

                case IpcCommandType.AgentHeartbeat:
                {
                    stateStore.RecordAgentHeartbeat(now);
                    return new IpcResponse(request.RequestId, Ok: true, Message: "Heartbeat recorded.");
                }

                case IpcCommandType.SubmitPolicyChange:
                {
                    var dto = DeserializePayload<SubmitGenericChangeDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        engine => engine.SubmitChange(
                            dto.DeduplicationKey, dto.Summary, dto.Direction, dto.Severity, dto.PayloadJson, now),
                        cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SubmitPolicyChange");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetDnsEnabled:
                {
                    var enabled = DeserializePayload<bool>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetDnsEnabled(enabled, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetDnsEnabled");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetFirewallMode:
                {
                    var mode = DeserializePayload<FirewallMode>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetFirewallMode(mode, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetFirewallMode");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetDnsProvider:
                {
                    var provider = DeserializePayload<DnsProvider>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetDnsProvider(provider, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetDnsProvider");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.LockFocusSession:
                {
                    var until = DeserializePayload<DateTimeOffset>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.LockFocusSession(until, now), cancellationToken);
                    tamperWatcher.RequestImmediateReconcile("IPC LockFocusSession");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetPasscode:
                {
                    var dto = DeserializePayload<SetPasscodeDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        e => e.SetPasscode(dto.NewPasscode, dto.CurrentPasscode, now), cancellationToken);
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetDemoteAdminWhileLocked:
                {
                    var enabled = DeserializePayload<bool>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetDemoteAdminWhileLocked(enabled, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetDemoteAdminWhileLocked");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetOsTamperLocks:
                {
                    var opts = DeserializePayload<OsTamperLockOptions>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetOsTamperLocks(opts, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetOsTamperLocks");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetAppLockerOptions:
                {
                    var opts = DeserializePayload<AppLockerOptions>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetAppLockerOptions(opts, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetAppLockerOptions");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.ProtectFolder:
                {
                    var dto = DeserializePayload<ProtectFolderDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        e => e.ProtectFolder(dto.FolderPath, dto.DisplayName, dto.Mode, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC ProtectFolder");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.RequestUninstall:
                {
                    var res = await stateStore.MutateAsync(e => e.RequestUninstall(now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC RequestUninstall");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.ImportBackup:
                {
                    var backup = DeserializePayload<CoreGuardBackupPayload>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.ImportBackup(backup, now), cancellationToken);
                    if (res.AppliedCount > 0) tamperWatcher.RequestImmediateReconcile("IPC ImportBackup");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: true,
                        Message: $"Backup imported ({res.AppliedCount} tightened immediately, {res.QueuedCount} queued).",
                        PayloadJson: JsonSerializer.Serialize(res, PolicyEngineJson.Options));
                }

                case IpcCommandType.ConfirmPendingChange:
                {
                    var changeId = DeserializePayload<Guid>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.ConfirmPendingChange(changeId, now), cancellationToken);
                    if (res.Succeeded) tamperWatcher.RequestImmediateReconcile("IPC ConfirmPendingChange");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: res.Succeeded,
                        Message: res.Message,
                        PayloadJson: JsonSerializer.Serialize(res, PolicyEngineJson.Options));
                }

                case IpcCommandType.CancelPendingChange:
                {
                    var changeId = DeserializePayload<Guid>(request.PayloadJson);
                    var cancelled = await stateStore.MutateAsync(e => e.CancelPendingChange(changeId, now), cancellationToken);
                    return new IpcResponse(
                        request.RequestId,
                        Ok: cancelled,
                        Message: cancelled ? "Pending change cancelled." : "Pending change not found.");
                }

                case IpcCommandType.OverridePendingChange:
                {
                    var dto = DeserializePayload<OverridePendingChangeDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        e => e.OverridePendingChangeWithPasscode(dto.ChangeId, dto.Passcode, now), cancellationToken);
                    if (res.Succeeded) tamperWatcher.RequestImmediateReconcile("IPC OverridePendingChange");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: res.Succeeded,
                        Message: res.Message,
                        PayloadJson: JsonSerializer.Serialize(res, PolicyEngineJson.Options));
                }

                case IpcCommandType.ReportBlockedEvent:
                {
                    var record = DeserializePayload<BlockedEventRecord>(request.PayloadJson);
                    await stateStore.MutateAsync(engine =>
                    {
                        engine.Stats.Record(record);
                        return true;
                    }, cancellationToken);
                    return new IpcResponse(request.RequestId, Ok: true, Message: "Event recorded.");
                }

                case IpcCommandType.RequestTemporaryAdminWindow:
                {
                    var durationMinutes = DeserializePayload<int>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        e => e.RequestTemporaryAdminWindow(durationMinutes, now), cancellationToken);
                    return BuildChangeResponse(request.RequestId, res);
                }

                default:
                    return new IpcResponse(request.RequestId, Ok: false, Message: $"Unsupported command: {request.Command}");
            }
        }
        catch (Exception ex)
        {
            return new IpcResponse(request.RequestId, Ok: false, Message: ex.Message);
        }
    }

    private static IpcResponse BuildChangeResponse(Guid requestId, ChangeSubmissionResult res) =>
        new(
            requestId,
            Ok: true,
            Message: res.Message,
            PayloadJson: JsonSerializer.Serialize(res, PolicyEngineJson.Options));

    private static T DeserializePayload<T>(string? payloadJson)
    {
        if (string.IsNullOrWhiteSpace(payloadJson))
        {
            throw new ArgumentException($"Missing IPC payload for {typeof(T).Name}.");
        }

        return JsonSerializer.Deserialize<T>(payloadJson, PolicyEngineJson.Options)
            ?? throw new ArgumentException($"Invalid IPC payload for {typeof(T).Name}.");
    }
}
