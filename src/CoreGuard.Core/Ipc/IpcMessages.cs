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
    RequestTemporaryAdminWindow,
    SetDnsEnabled,
    SetFirewallMode,
    SetDnsProvider,
    LockFocusSession,
    SetPasscode,
    SetDemoteAdminWhileLocked,
    ProtectFolder,
    RequestUninstall,
    ImportBackup,
    SetOsTamperLocks,
    SetAppLockerOptions
}

public sealed record SubmitGenericChangeDto(
    string DeduplicationKey,
    string Summary,
    ChangeDirection Direction,
    PolicyChangeSeverity Severity,
    string PayloadJson);

public sealed record OverridePendingChangeDto(Guid ChangeId, string Passcode);

public sealed record SetPasscodeDto(string NewPasscode, string? CurrentPasscode);

public sealed record ProtectFolderDto(string FolderPath, string DisplayName, FolderProtectionMode Mode);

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
