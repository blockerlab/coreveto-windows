using CoreGuard.Core.Models;

namespace CoreGuard.Core.Ipc;

public enum IpcCommandType
{
    GetStatus,
    GetPolicySnapshot,
    SubmitPolicyChange,
    ConfirmPendingChange,
    CancelPendingChange,
    OverridePendingChange,
    AgentHeartbeat,
    ReportBlockedEvent,
    RequestTemporaryAdminWindow
}

public sealed record IpcRequest(
    Guid RequestId,
    IpcCommandType Command,
    string? PayloadJson = null);

public sealed record IpcResponse(
    Guid RequestId,
    bool Ok,
    string? Message = null,
    string? PayloadJson = null);

public sealed record ServiceStatusSnapshot(
    string Version,
    bool ServiceHealthy,
    bool WfpActive,
    bool LocalDnsActive,
    bool AgentConnected,
    int PendingChangeCount,
    DateTimeOffset? LockedUntil,
    DateTimeOffset TimestampUtc);
