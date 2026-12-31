using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;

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
    ForceSyncRemoteLists,
    SetDnsCustomOverrides,
    SetDnsAllowedDomains,
    SetNetworkBlockedApps,
    ProtectApp,
    UnprotectApp,
    GrantAppUpdateWindow,
    ApprovePendingNewApp,
    DismissPendingNewApp,
    GetRemoteKeywords,
    GetHardwareSecurityAudit,
    SyncSystemClock,
    SyncTimeZone,
    GrantFolderUpdateWindow,
    SetBlockNotificationMode,
    EvaluateUrlWithRemote,
    CheckForUpdates,
    InstallVerifiedUpdate,
    InstallOfflineVerifiedUpdate,
    ApproveInboxApp,
    DismissInboxApp,
    RearmBootCircuitBreaker,
    ScanSystemBaseline,
    ApplyBaselineTrustRules,
    RemoveAppTrustRule,
    SetAppProtectionMode,
    RequestInstallWindow,
    EndInstallWindowEarly,
    AddDeveloperWorkspace,
    RemoveDeveloperWorkspace,
    PromoteStrictLockdownNow,
    SetUnknownSignedAppBehavior,
    SetSmartQuarantineScope,
    SetDnsProtectionBundle,
    SetUnifiedCooldownDelay,
    SetAccountabilitySettings,
    OverridePendingChangeWithCustodian,
    RecordLocalReflectionNote,
    SendWitnessTestPing,
    SetRemoteCommunityFeeds,
    UpsertIndependentBlockSet,
    RemoveIndependentBlockSet,
    ReportForegroundActivity,
    LockFrozenScreen,
    UnlockFrozenScreen
}

public sealed record SetRemoteCommunityFeedsDto(
    bool SyncHageziMultiPro,
    bool SyncHageziGambling,
    bool SyncHageziThreatIntel,
    bool SyncOisdBig);

public sealed record UpsertIndependentBlockSetDto(IndependentBlockSet BlockSet);

public sealed record RemoveIndependentBlockSetDto(Guid BlockSetId);

public sealed record LockFrozenScreenDto(DateTimeOffset UntilUtc);

public sealed record UnlockFrozenScreenDto(string Passcode);

public sealed record FrozenScreenSnapshot(
    bool IsActive,
    string? ReasonText = null,
    DateTimeOffset? LockedUntilUtc = null,
    bool CanEmergencyUnlockWithPasscode = false,
    double? BootGraceRemainingSeconds = null)
{
    public static FrozenScreenSnapshot Inactive { get; } = new(false);
}

public sealed record SubmitGenericChangeDto(
    string DeduplicationKey,
    string Summary,
    ChangeDirection Direction,
    PolicyChangeSeverity Severity,
    string PayloadJson);

public sealed record OverridePendingChangeDto(Guid ChangeId, string Passcode);

public sealed record SetAccountabilitySettingsDto(CoreGuard.Core.Security.AccountabilitySettings Accountability);

public sealed record OverridePendingChangeWithCustodianDto(Guid ChangeId, string Token);

public sealed record RecordLocalReflectionNoteDto(Guid ChangeId, string Note);

public sealed record SendWitnessTestPingDto(string WebhookUrl);

public sealed record SetPasscodeDto(string NewPasscode, string? CurrentPasscode);

public sealed record ProtectFolderDto(string FolderPath, string DisplayName, FolderProtectionMode Mode);

public sealed record ProtectAppDto(
    string ExecutablePath,
    string DisplayName,
    bool ProtectExecutableImmutable = true,
    string? PinnedAuthenticodeThumbprint = null);

public sealed record GrantAppUpdateWindowDto(string AppId, int DurationMinutes = 15);

public sealed record GrantFolderUpdateWindowDto(string Path, int DurationMinutes = 15);

public sealed record DnsOptionsDto(
    bool DisableSmartMultiHomedNameResolution,
    bool CaptivePortalBypassAllowed,
    bool AutoBindInterfaceDns,
    bool EnforceSafeSearchAtDns,
    bool RemoteListsEnabled,
    bool BlockQuicAndDohBypassIps = false,
    bool BlockVpnTunnelPorts = false,
    bool? AllowQuicCompatibilityOptOut = null);

public sealed record SetDnsProtectionBundleDto(bool Enabled);

public sealed record SetUnifiedCooldownDelayDto(int DelayMinutes, double? DelaySeconds = null);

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
    bool FocusModeEnabled,
    bool BlockUnsignedOrTamperedApps = false,
    GuardEnforcementMode? UnsignedGuardMode = null,
    UnsignedEnforcementScope? UnsignedScope = null,
    GuardEnforcementMode? NewAppGuardEnforcementMode = null,
    AuditLearningWindowPreset? LearningWindowPreset = null,
    IReadOnlyList<AppTrustRule>? AppTrustRules = null);

public sealed record ApproveInboxAppDto(
    string GroupKey,
    AppTrustScope Scope,
    bool ConfirmedMegaPublisher = false);

public sealed record SetAppProtectionModeDto(AppProtectionMode Mode);

public sealed record BackupCustomDelaysDto(
    TimeSpan? AdminPrivilegeCustomDelay,
    IReadOnlyDictionary<string, TimeSpan> SettingsRuleCustomDelays);

public sealed record SetUnknownSignedAppBehaviorDto(UnknownSignedAppHandling Behavior);
public sealed record SetSmartQuarantineScopeDto(SmartQuarantineScope Scope);

public sealed record RequestInstallWindowDto(int DurationMinutes = 15);

public sealed record DeveloperWorkspaceDto(string FolderPath, string? DisplayName = null);

public sealed record ApplyBaselineTrustRulesDto(
    IReadOnlyList<AppTrustRule> Rules,
    GuardEnforcementMode? TargetUnsignedMode = null,
    GuardEnforcementMode? TargetNewAppMode = null,
    NewAppGuardMode? TargetNewAppGuard = null,
    UnsignedEnforcementScope? TargetUnsignedScope = null,
    AuditLearningWindowPreset? LearningWindowPreset = null);

public sealed record SystemBaselineScanResultDto(
    IReadOnlyList<BaselineAppCandidate> Candidates,
    int ServicesScanned,
    int MsixScanned,
    int ProgramFilesScanned,
    int ScheduledTasksScanned,
    DateTimeOffset ScannedAtUtc);

public sealed record ShieldsCoreUpdateDto(
    bool ServiceDaclHardeningEnabled,
    bool SafeModeRegistrationEnabled,
    bool SystemTimeAndAuthProtectionEnabled,
    bool BlockShellsAndAdminToolsWhenLocked,
    bool LockEnforcementFilesImmutable,
    bool BlockVpnAndProxyAppsWhenLocked,
    bool ProtectSensitiveSettingsPanesWhenLocked,
    IReadOnlyList<string> BlockedSettingsItems,
    bool BlockVirtualizationAndWslWhenLocked = false,
    CliSelfProtectionLevel CliSelfProtectionLevel = CliSelfProtectionLevel.Balanced,
    bool BlockUsbBootAndDiskToolsWhenLocked = false,
    bool BlockRemovableUsbStorageWhenLocked = false,
    bool ProtectRecoveryAndBootEntryWhenLocked = false,
    bool BlockRemoteDesktopWhenLocked = false,
    bool BlockSshTunnelsWhenLocked = false);

public sealed record HardwareSecurityAuditDto(
    string SecureBootStatus,
    string TpmStatus,
    string BitLockerStatus,
    bool SafeBootRegistered,
    string WinReStatus,
    bool UsbStorageLockActive,
    string Summary,
    string BootMode = "Unknown",
    string MemoryIntegrityStatus = "Unknown",
    bool SafeBootAclHardened = false,
    string ActionableRecommendations = "");

public sealed record IpcRequest(
    Guid RequestId,
    IpcCommandType Command,
    string? PayloadJson = null);

public sealed record IpcResponse(
    Guid RequestId,
    bool Ok,
    string? Message = null,
    string? PayloadJson = null);

public sealed record InstallOfflineUpdateDto(string SignatureEnvelopePath, string ZipPackagePath);

public sealed record UpdateStatusDto(
    string CurrentVersion,
    string RuntimeIdentifier,
    bool UpdateAvailable,
    string? LatestVersion = null,
    int? LatestBuildNumber = null,
    string? ReleaseUrl = null,
    DateTimeOffset? LastCheckedUtc = null,
    DateTimeOffset? PublishedAtUtc = null,
    bool IsBusy = false,
    string State = "Idle",
    string? StatusMessage = null,
    int? ProgressPercent = null,
    long? DownloadedBytes = null,
    long? TotalBytes = null);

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
    DateTimeOffset? LastRemoteSyncUtc = null,
    bool EtwProcessMonitorActive = false,
    bool AppLockerSupported = false,
    bool AppLockerActive = false,
    bool HostsFileLockedImmutable = false,
    string WindowsEdition = "",
    int CustomDnsOverrideCount = 0,
    int NetworkBlockedAppCount = 0,
    int RemoteKeywordCount = 0,
    bool UpdateAvailable = false,
    string? AvailableUpdateVersion = null,
    DateTimeOffset? LastUpdateCheckUtc = null,
    string? UpdateState = null,
    string? UpdateStatusMessage = null,
    long RemoteKeywordsVersion = 0,
    bool BootCircuitBreakerTripped = false,
    string? BootCircuitBreakerReason = null,
    bool BootGraceWindowActive = false,
    int InboxAppCount = 0,
    AppProtectionMode EffectiveAppProtectionMode = AppProtectionMode.Off,
    DateTimeOffset? InstallWindowActiveUntilUtc = null,
    bool StrictAutoLearnActive = false,
    bool StrictAutoLearnPromoted = false,
    long StrictAutoLearnActiveSeconds = 0,
    DateTimeOffset? StrictAutoLearnStartedAtUtc = null,
    int ActiveScopedInstallerCount = 0,
    int PreBaselineIndexedFileCount = 0,
    UnknownSignedAppHandling EffectiveUnknownSignedAppBehavior = UnknownSignedAppHandling.KeepOffline,
    int OfflineSandboxedAppCount = 0,
    bool WfpNetEventMonitorActive = false,
    bool PreEmptiveUsnWatcherActive = false,
    bool UpdateIsBusy = false,
    int? UpdateProgressPercent = null,
    long? UpdateDownloadedBytes = null,
    long? UpdateTotalBytes = null,
    IReadOnlyList<BrowserExtensionTamperAlert>? ActiveExtensionTamperAlerts = null,
    IReadOnlyList<BlockSetRuntimeStatus>? BlockSetStatuses = null,
    FrozenScreenSnapshot? FrozenScreen = null);
