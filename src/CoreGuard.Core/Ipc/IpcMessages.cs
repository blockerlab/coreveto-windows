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
    SetAppLockerOptions,
    SetCooldownSettings,
    SetDnsOptions,
    SetBrowserHardening,
    SetWebFilter,
    SetAppBlocker,
    SetShieldsCore,
    SetDailyAllowance,
    StartAllowanceBreak,
    EndAllowanceBreakEarly,
    ClearPasscode,
    SetDailySchedule,
    UnprotectFolder,
    TestDnsProvider,
    ForceSyncRemoteLists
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

public sealed record DnsOptionsDto(
    bool DisableSmartMultiHomedNameResolution,
    bool CaptivePortalBypassAllowed,
    bool AutoBindInterfaceDns,
    bool EnforceSafeSearchAtDns,
    bool RemoteListsEnabled,
    bool BlockQuicAndDohBypassIps = false);

public sealed record DnsProviderProbeDto(
    string ProviderName,
    bool Reachable,
    long LatencyMs,
    string Message);

public sealed record AppBlockerUpdateDto(
    NewAppGuardMode NewAppGuard,
    IReadOnlyList<string> AlwaysBlockedAppIdentifiers,
    IReadOnlyList<string> BlockedAppIdentifiers,
    IReadOnlyList<string> ApprovedAppIdentifiers,
    bool FocusModeEnabled);

public sealed record ShieldsCoreUpdateDto(
    bool ServiceDaclHardeningEnabled,
    bool SafeModeRegistrationEnabled,
    bool SystemTimeAndAuthProtectionEnabled,
    bool BlockShellsAndAdminToolsWhenLocked,
    bool LockEnforcementFilesImmutable,
    bool BlockVpnAndProxyAppsWhenLocked,
    bool ProtectSensitiveSettingsPanesWhenLocked,
    IReadOnlyList<string> BlockedSettingsItems);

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
    DateTimeOffset TimestampUtc,
    long LastDnsLatencyMs = 0,
    bool DnsUpstreamHealthy = true,
    int RemoteDomainCount = 0,
    DateTimeOffset? LastRemoteSyncUtc = null);
