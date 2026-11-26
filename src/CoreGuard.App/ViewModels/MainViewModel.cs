using System.Collections.ObjectModel;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CoreGuard.App.Services;
using CoreGuard.Core;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;

namespace CoreGuard.App.ViewModels;

public sealed partial class MainViewModel : ObservableObject
{
    private readonly NamedPipeIpcClient _ipcClient = new();
    private PolicyEngine _localPolicy = new();

    public ObservableCollection<string> NavigationTabs { get; } =
    [
        "Dashboard",
        "Cooldown & Anti-Tampering",
        "Settings & System Locks",
        "Element Picker",
        "DNS & Firewall",
        "Web & Keyword Filter",
        "Browser Hardening",
        "App Blocker",
        "Focus & Schedules",
        "App & Folder Protector",
        "Recovery & Backups",
        "Audit Log"
    ];

    public IReadOnlyList<DnsProvider> DnsPresets => DnsProvider.BuiltInPresets;
    public IReadOnlyList<FirewallMode> FirewallModes { get; } = Enum.GetValues<FirewallMode>();
    public IReadOnlyList<YouTubeRestrictionMode> YouTubeModes { get; } = Enum.GetValues<YouTubeRestrictionMode>();
    public IReadOnlyList<NewAppGuardMode> NewAppGuardModes { get; } = Enum.GetValues<NewAppGuardMode>();
    public IReadOnlyList<CommandPromptLockMode> CommandPromptLockModes { get; } = Enum.GetValues<CommandPromptLockMode>();
    public IReadOnlyList<AppLockerEnforcementMode> AppLockerModes { get; } = Enum.GetValues<AppLockerEnforcementMode>();
    public IReadOnlyList<FolderProtectionMode> FolderProtectionModes { get; } = Enum.GetValues<FolderProtectionMode>();
    public IReadOnlyList<RemoteBlocklistFeed> RemoteFeeds => RemoteBlocklistCatalog.AllFeeds;
    public IReadOnlyList<BlocklistCategoryPack> CategoryPacks { get; } = Enum.GetValues<BlocklistCategoryPack>();
    public IReadOnlyList<MixedService> MixedServices { get; } = Enum.GetValues<MixedService>();

    public ObservableCollection<PendingChange> PendingChanges { get; } = [];
    public ObservableCollection<AuditEntry> AuditEntries { get; } = [];
    public ObservableCollection<BlockedEventRecord> RecentBlockedEvents { get; } = [];
    public ObservableCollection<string> BlockedSettingsItems { get; } = new(ShieldProtectionPolicy.DefaultBlockedSettingsItems);
    public ObservableCollection<ProtectedFolderEntry> ProtectedFolders { get; } = [];

    [ObservableProperty]
    private int _selectedTabIndex;

    [ObservableProperty]
    private string _selectedTab = "Dashboard";

    [ObservableProperty]
    private bool _isServiceConnected;

    [ObservableProperty]
    private string _serviceStatusBadge = "Connecting to service...";

    [ObservableProperty]
    private string _serviceStatusSummary =
        $"IPC Target: \\\\.\\pipe\\{CoreGuardConstants.IpcPipeName} | Shared Blocklists: {CoreGuardConstants.DefaultRemoteListsBaseUrl}";

    [ObservableProperty]
    private string _wfpStatusText = "Inactive";

    [ObservableProperty]
    private string _dnsStatusText = "Inactive";

    [ObservableProperty]
    private string _agentStatusText = "Idle";

    [ObservableProperty]
    private string _commitmentLockStatusText = "Unlocked";

    [ObservableProperty]
    private int _totalProcessBlocks;

    [ObservableProperty]
    private int _totalKeywordBlocks;

    [ObservableProperty]
    private int _totalTamperBlocks;

    // Cooldown & Override state
    [ObservableProperty]
    private double _standardDelayMinutes = 15;

    [ObservableProperty]
    private double _criticalDelayHours = 4;

    [ObservableProperty]
    private bool _permitDirectTightening = true;

    [ObservableProperty]
    private bool _demoteAdminWhileLocked;

    [ObservableProperty]
    private bool _hasEmergencyPasscode;

    [ObservableProperty]
    private string _passcodeStatusText = "No emergency passcode configured";

    // Optional & customizable OS Tamper Locks + AppLocker
    [ObservableProperty]
    private bool _disableTaskManager;

    [ObservableProperty]
    private bool _disableRegistryTools;

    [ObservableProperty]
    private CommandPromptLockMode _selectedCommandPromptLock = CommandPromptLockMode.Off;

    [ObservableProperty]
    private bool _hideRunDialog;

    [ObservableProperty]
    private bool _disableControlPanelAndSettings;

    [ObservableProperty]
    private string _exemptShellTokensInput = string.Empty;

    [ObservableProperty]
    private AppLockerEnforcementMode _selectedAppLockerMode = AppLockerEnforcementMode.Off;

    [ObservableProperty]
    private bool _appLockerBlockUnmanagedBrowsers = true;

    [ObservableProperty]
    private bool _appLockerBlockAlwaysBlockedApps = true;

    [ObservableProperty]
    private bool _appLockerBlockShells;

    [ObservableProperty]
    private string _appLockerCustomDenyPathsInput = string.Empty;

    [ObservableProperty]
    private string _appLockerCustomAllowPathsInput = string.Empty;

    [ObservableProperty]
    private string _overridePasscodeInput = string.Empty;

    [ObservableProperty]
    private string _newPasscodeInput = string.Empty;

    [ObservableProperty]
    private PendingChange? _selectedPendingChange;

    [ObservableProperty]
    private string _actionFeedbackMessage = "Ready. Connect or modify any policy below.";

    // System Shields & Settings Guard (Tab 2)
    [ObservableProperty]
    private bool _serviceDaclHardeningEnabled;

    [ObservableProperty]
    private bool _safeModeRegistrationEnabled;

    [ObservableProperty]
    private bool _systemTimeAndAuthProtectionEnabled;

    [ObservableProperty]
    private bool _blockShellsAndAdminToolsWhenLocked;

    [ObservableProperty]
    private bool _lockEnforcementFilesImmutable;

    [ObservableProperty]
    private bool _blockVpnAndProxyAppsWhenLocked;

    [ObservableProperty]
    private bool _protectSensitiveSettingsPanesWhenLocked;

    [ObservableProperty]
    private string _blockedSettingsItemsInput = string.Join(", ", ShieldProtectionPolicy.DefaultBlockedSettingsItems);

    // DNS & Firewall (Tab 4)
    [ObservableProperty]
    private DnsProvider _selectedDnsProvider = DnsProvider.CleanBrowsingFamily;

    [ObservableProperty]
    private FirewallMode _selectedFirewallMode = FirewallMode.Standard;

    [ObservableProperty]
    private bool _dnsEnforcementEnabled;

    [ObservableProperty]
    private bool _autoBindInterfaceDns = true;

    [ObservableProperty]
    private bool _enforceSafeSearchAtDns = true;

    [ObservableProperty]
    private bool _disableSmhnr = true;

    [ObservableProperty]
    private bool _captivePortalBypassAllowed = true;

    [ObservableProperty]
    private bool _remoteListsEnabled;

    // Web & Keyword Filter (Tab 5)
    [ObservableProperty]
    private string _urlTestInput = "https://www.google.com/search?q=test&safe=off";

    [ObservableProperty]
    private string _urlTestResultSummary = "Click 'Test URL' to evaluate across Firewall, Hosts, Browser, SafeSearch, and Keyword rules.";

    [ObservableProperty]
    private string _blockedDomainsInput = string.Empty;

    [ObservableProperty]
    private string _allowedWebPatternsInput = string.Empty;

    [ObservableProperty]
    private string _blockedKeywordsInput = string.Empty;

    [ObservableProperty]
    private bool _safeSearchEnforced;

    [ObservableProperty]
    private bool _hostsProtectionEnabled;

    // Browser Hardening (Tab 6)
    [ObservableProperty]
    private bool _managedBrowsersEnabled;

    [ObservableProperty]
    private bool _disableIncognito;

    [ObservableProperty]
    private bool _disableHistoryDeletion;

    [ObservableProperty]
    private bool _disableGuestAndProfileCreation;

    [ObservableProperty]
    private bool _disableDeveloperTools;

    [ObservableProperty]
    private bool _blockInternalEscapeRoutes;

    [ObservableProperty]
    private bool _blockUnmanagedBrowsers;

    [ObservableProperty]
    private bool _textOnlyNoImagesMode;

    [ObservableProperty]
    private bool _forceBrowserDoH;

    [ObservableProperty]
    private YouTubeRestrictionMode _selectedYouTubeMode = YouTubeRestrictionMode.Unrestricted;

    [ObservableProperty]
    private string _extensionRuleInput = string.Empty;

    [ObservableProperty]
    private string _forcedExtensionsInput = string.Empty;

    [ObservableProperty]
    private string _extensionParsePreview = "Paste a Chrome Web Store URL, Edge Add-ons URL, Firefox ID, or preset ('uBlock Origin Lite', 'Plucky Lite').";

    // App Blocker & Schedules (Tabs 7 & 8)
    [ObservableProperty]
    private NewAppGuardMode _selectedNewAppGuard = NewAppGuardMode.Off;

    [ObservableProperty]
    private bool _focusModeEnabled;

    [ObservableProperty]
    private string _alwaysBlockedAppsInput = string.Empty;

    [ObservableProperty]
    private string _focusBlockedAppsInput = string.Empty;

    [ObservableProperty]
    private string _approvedAppsInput = string.Empty;

    [ObservableProperty]
    private bool _dailyAllowanceEnabled;

    [ObservableProperty]
    private int _dailyAllowanceBudgetMinutes = 15;

    [ObservableProperty]
    private string _dailyAllowanceEligibleAppsInput = string.Empty;

    // Folder Protector (Tab 9)
    [ObservableProperty]
    private string _folderPathInput = @"C:\Users\Public\ProtectedVault";

    [ObservableProperty]
    private FolderProtectionMode _selectedFolderProtectionMode = FolderProtectionMode.StrictImmutableVault;

    [ObservableProperty]
    private string _folderValidationMessage = "Valid protectable path (safe for NTFS protection).";

    // Recovery & Backups (Tab 10)
    [ObservableProperty]
    private string _backupPreviewJson = string.Empty;

    partial void OnSelectedTabIndexChanged(int value)
    {
        if (value >= 0 && value < NavigationTabs.Count)
        {
            SelectedTab = NavigationTabs[value];
        }
    }

    partial void OnExtensionRuleInputChanged(string value)
    {
        var parsed = BrowserExtensionParser.Parse(value);
        ExtensionParsePreview = parsed is null
            ? "Paste a Chrome Web Store URL, Edge Add-ons URL, Firefox ID, or preset."
            : $"Store: {parsed.Store} | Normalized: {parsed.NormalizedRule}";
    }

    partial void OnFolderPathInputChanged(string value)
    {
        var safe = ResourceProtectionPolicy.IsSafeProtectableFolderPath(value);
        FolderValidationMessage = safe
            ? "Valid protectable path (safe for NTFS protection)."
            : "Blocked for safety: OS roots, C:\\Windows\\*, and bare C:\\Users\\<name> cannot be locked.";
    }

    [RelayCommand]
    private async Task RefreshStatusAsync(CancellationToken cancellationToken)
    {
        try
        {
            var status = await _ipcClient.GetStatusAsync(cancellationToken);
            if (status is null)
            {
                IsServiceConnected = false;
                ServiceStatusBadge = "Service Offline";
                ServiceStatusSummary = "CoreGuard.Service returned an empty status payload.";
                return;
            }

            IsServiceConnected = status.ServiceHealthy;
            ServiceStatusBadge = status.ServiceHealthy ? $"Connected (v{status.Version})" : "Degraded";
            WfpStatusText = status.WfpActive ? "Active (IPv4 + IPv6)" : "Inactive";
            DnsStatusText = status.LocalDnsActive ? "Listening (127.0.0.1:53 & [::1]:53)" : "Off";
            AgentStatusText = status.AgentConnected ? "Connected (Session 1+)" : "Idle";
            CommitmentLockStatusText = status.LockedUntil is { } until && until > DateTimeOffset.UtcNow
                ? $"Locked until {until.ToLocalTime():g}"
                : "Unlocked";

            ServiceStatusSummary =
                $"CoreGuard v{status.Version} | DNS: {DnsStatusText} | WFP: {WfpStatusText} | Pending: {status.PendingChangeCount}";

            var snapshot = await _ipcClient.GetPolicySnapshotAsync(cancellationToken);
            if (snapshot is not null)
            {
                ApplyPolicySnapshot(snapshot);
            }
        }
        catch (Exception ex)
        {
            IsServiceConnected = false;
            ServiceStatusBadge = "Service Offline (Local Preview)";
            ServiceStatusSummary = $"CoreGuard.Service unreachable ({ex.Message}).";
        }
    }

    [RelayCommand]
    private void TestUrl()
    {
        var effectiveConfig = _localPolicy.Configuration with
        {
            Dns = _localPolicy.Configuration.Dns with
            {
                Enabled = DnsEnforcementEnabled,
                Provider = SelectedDnsProvider,
                FirewallMode = SelectedFirewallMode
            },
            WebFilter = _localPolicy.Configuration.WebFilter with
            {
                SafeSearchEnforced = SafeSearchEnforced || _localPolicy.Configuration.WebFilter.SafeSearchEnforced,
                BlockedDomains = SplitTokens(BlockedDomainsInput),
                AllowedWebPatterns = SplitTokens(AllowedWebPatternsInput),
                BlockedKeywords = SplitTokens(BlockedKeywordsInput)
            },
            BrowserHardening = _localPolicy.Configuration.BrowserHardening with
            {
                ManagedBrowsersEnabled = true,
                LockSafeSearchUrlParameters = true,
                BlockInstallerDownloads = true,
                YouTubeMode = SelectedYouTubeMode
            }
        };

        var result = RuleEvaluator.EvaluateUrl(UrlTestInput, effectiveConfig, DateTimeOffset.Now);
        UrlTestResultSummary = result.IsBlocked
            ? $"BLOCKED — {result.Summary}"
            : $"ALLOWED — {result.Summary}";
    }

    [RelayCommand]
    private void AddParsedExtension()
    {
        var parsed = BrowserExtensionParser.Parse(ExtensionRuleInput);
        if (parsed is null)
        {
            ActionFeedbackMessage = "Could not parse extension URL/ID. Try a Chrome/Edge/Firefox store link or preset name.";
            return;
        }

        var current = SplitTokens(ForcedExtensionsInput);
        current.Add(parsed.NormalizedRule);
        ForcedExtensionsInput = string.Join(", ", current.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        ExtensionRuleInput = string.Empty;
        ActionFeedbackMessage = $"Added '{parsed.NormalizedRule}' to Forced Extensions (click Apply Browser Hardening to save).";
    }

    [RelayCommand]
    private void GenerateBackupPreview()
    {
        var backup = _localPolicy.ExportBackup(DateTimeOffset.UtcNow);
        BackupPreviewJson = PolicyEngineJson.SerializeBackup(backup);
        ActionFeedbackMessage = "Generated secret-free JSON backup preview (passcodes & lockbox excluded).";
    }

    [RelayCommand]
    private async Task ImportBackupJsonAsync(CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(BackupPreviewJson))
        {
            ActionFeedbackMessage = "Paste a CoreGuard JSON backup payload before importing.";
            return;
        }

        try
        {
            var payload = PolicyEngineJson.DeserializeBackup(BackupPreviewJson);
            await SendMutationAsync(IpcCommandType.ImportBackup, payload, cancellationToken);
        }
        catch (Exception ex)
        {
            ActionFeedbackMessage = $"Invalid backup JSON: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task ApplyCooldownSettingsAsync(CancellationToken cancellationToken)
    {
        var settings = new CooldownSettings
        {
            StandardDelay = CooldownSettings.Clamp(TimeSpan.FromMinutes(Math.Max(1, StandardDelayMinutes))),
            CriticalMinimumDelay = CooldownSettings.Clamp(TimeSpan.FromHours(Math.Max(1, CriticalDelayHours))),
            PermitDirectTightening = PermitDirectTightening
        };
        await SendMutationAsync(IpcCommandType.SetCooldownSettings, settings, cancellationToken);
    }

    [RelayCommand]
    private async Task ConfirmSelectedPendingAsync(CancellationToken cancellationToken)
    {
        if (SelectedPendingChange is null)
        {
            ActionFeedbackMessage = "Select a pending change to confirm.";
            return;
        }

        await SendMutationAsync(IpcCommandType.ConfirmPendingChange, SelectedPendingChange.Id, cancellationToken);
    }

    [RelayCommand]
    private async Task CancelSelectedPendingAsync(CancellationToken cancellationToken)
    {
        if (SelectedPendingChange is null)
        {
            ActionFeedbackMessage = "Select a pending change to cancel.";
            return;
        }

        await SendMutationAsync(IpcCommandType.CancelPendingChange, SelectedPendingChange.Id, cancellationToken);
    }

    [RelayCommand]
    private async Task ApplyDnsAndFirewallAsync(CancellationToken cancellationToken)
    {
        var messages = new List<string>();
        try
        {
            // Order matters: set provider BEFORE enabling DNS so initial provider choice applies immediately without cooldown!
            var providerResp = await SendSingleAsync(IpcCommandType.SetDnsProvider, SelectedDnsProvider, cancellationToken);
            if (!string.IsNullOrWhiteSpace(providerResp.Message)) messages.Add(providerResp.Message);

            var optionsDto = new DnsOptionsDto(
                DisableSmartMultiHomedNameResolution: DisableSmhnr,
                CaptivePortalBypassAllowed: CaptivePortalBypassAllowed,
                AutoBindInterfaceDns: AutoBindInterfaceDns,
                EnforceSafeSearchAtDns: EnforceSafeSearchAtDns,
                RemoteListsEnabled: RemoteListsEnabled);
            var optResp = await SendSingleAsync(IpcCommandType.SetDnsOptions, optionsDto, cancellationToken);
            if (!string.IsNullOrWhiteSpace(optResp.Message)) messages.Add(optResp.Message);

            var enableResp = await SendSingleAsync(IpcCommandType.SetDnsEnabled, DnsEnforcementEnabled, cancellationToken);
            if (!string.IsNullOrWhiteSpace(enableResp.Message)) messages.Add(enableResp.Message);

            var fwResp = await SendSingleAsync(IpcCommandType.SetFirewallMode, SelectedFirewallMode, cancellationToken);
            if (!string.IsNullOrWhiteSpace(fwResp.Message)) messages.Add(fwResp.Message);

            ActionFeedbackMessage = string.Join(" | ", messages.Distinct());
            await RefreshStatusAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            ActionFeedbackMessage = $"IPC error: {ex.Message}";
        }
    }

    [RelayCommand]
    private Task ApplyWebFilterAsync(CancellationToken cancellationToken)
    {
        var next = _localPolicy.Configuration.WebFilter with
        {
            BlockedDomains = SplitTokens(BlockedDomainsInput),
            AllowedWebPatterns = SplitTokens(AllowedWebPatternsInput),
            BlockedKeywords = SplitTokens(BlockedKeywordsInput),
            SafeSearchEnforced = SafeSearchEnforced,
            HostsProtectionEnabled = HostsProtectionEnabled
        };
        return SendMutationAsync(IpcCommandType.SetWebFilter, next, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyBrowserHardeningAsync(CancellationToken cancellationToken)
    {
        var forced = SplitTokens(ForcedExtensionsInput);
        var autoEnableManaged = ManagedBrowsersEnabled ||
                                DisableIncognito ||
                                DisableHistoryDeletion ||
                                DisableGuestAndProfileCreation ||
                                DisableDeveloperTools ||
                                BlockInternalEscapeRoutes ||
                                TextOnlyNoImagesMode ||
                                ForceBrowserDoH ||
                                SelectedYouTubeMode != YouTubeRestrictionMode.Unrestricted ||
                                forced.Count > 0;

        var next = _localPolicy.Configuration.BrowserHardening with
        {
            ManagedBrowsersEnabled = autoEnableManaged,
            DisableIncognito = DisableIncognito,
            DisableHistoryDeletion = DisableHistoryDeletion,
            DisableGuestAndProfileCreation = DisableGuestAndProfileCreation,
            DisableDeveloperTools = DisableDeveloperTools,
            BlockInternalBrowserEscapeRoutes = BlockInternalEscapeRoutes,
            BlockUnmanagedBrowsers = BlockUnmanagedBrowsers,
            TextOnlyNoImagesMode = TextOnlyNoImagesMode,
            ForceBrowserDoH = ForceBrowserDoH,
            YouTubeMode = SelectedYouTubeMode,
            ForcedExtensions = forced
        };
        return SendMutationAsync(IpcCommandType.SetBrowserHardening, next, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyAppBlockerAsync(CancellationToken cancellationToken)
    {
        var dto = new AppBlockerUpdateDto(
            NewAppGuard: SelectedNewAppGuard,
            AlwaysBlockedAppIdentifiers: [.. SplitTokens(AlwaysBlockedAppsInput)],
            BlockedAppIdentifiers: [.. SplitTokens(FocusBlockedAppsInput)],
            ApprovedAppIdentifiers: [.. SplitTokens(ApprovedAppsInput)],
            FocusModeEnabled: FocusModeEnabled);
        return SendMutationAsync(IpcCommandType.SetAppBlocker, dto, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyShieldsCoreAsync(CancellationToken cancellationToken)
    {
        var dto = new ShieldsCoreUpdateDto(
            ServiceDaclHardeningEnabled: ServiceDaclHardeningEnabled,
            SafeModeRegistrationEnabled: SafeModeRegistrationEnabled,
            SystemTimeAndAuthProtectionEnabled: SystemTimeAndAuthProtectionEnabled,
            BlockShellsAndAdminToolsWhenLocked: BlockShellsAndAdminToolsWhenLocked,
            LockEnforcementFilesImmutable: LockEnforcementFilesImmutable,
            BlockVpnAndProxyAppsWhenLocked: BlockVpnAndProxyAppsWhenLocked,
            ProtectSensitiveSettingsPanesWhenLocked: ProtectSensitiveSettingsPanesWhenLocked,
            BlockedSettingsItems: [.. SplitTokens(BlockedSettingsItemsInput)]);
        return SendMutationAsync(IpcCommandType.SetShieldsCore, dto, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyDailyAllowanceAsync(CancellationToken cancellationToken)
    {
        var cfg = _localPolicy.Configuration.AppBlocker.DailyAllowance with
        {
            Enabled = DailyAllowanceEnabled,
            DailyBudgetMinutes = Math.Clamp(DailyAllowanceBudgetMinutes, 1, 240),
            EligibleAppIdentifiers = SplitTokens(DailyAllowanceEligibleAppsInput)
        };
        return SendMutationAsync(IpcCommandType.SetDailyAllowance, cfg, cancellationToken);
    }

    [RelayCommand]
    private Task StartAllowanceBreakTenMinAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.StartAllowanceBreak, 10, cancellationToken);

    [RelayCommand]
    private Task EndAllowanceBreakEarlyAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.EndAllowanceBreakEarly, true, cancellationToken);

    [RelayCommand]
    private Task LockFocusOneHourAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.LockFocusSession, DateTimeOffset.UtcNow.AddHours(1), cancellationToken);

    [RelayCommand]
    private Task LockFocusFourHoursAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.LockFocusSession, DateTimeOffset.UtcNow.AddHours(4), cancellationToken);

    [RelayCommand]
    private Task ApplyAdminDemotionAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.SetDemoteAdminWhileLocked, DemoteAdminWhileLocked, cancellationToken);

    [RelayCommand]
    private Task ApplyOsTamperLocksAsync(CancellationToken cancellationToken)
    {
        var opts = new OsTamperLockOptions
        {
            DisableTaskManager = DisableTaskManager,
            DisableRegistryTools = DisableRegistryTools,
            CommandPromptLock = SelectedCommandPromptLock,
            HideRunDialog = HideRunDialog,
            DisableControlPanelAndSettings = DisableControlPanelAndSettings,
            ExemptShellAndAdminTokens = SplitTokens(ExemptShellTokensInput)
        };
        return SendMutationAsync(IpcCommandType.SetOsTamperLocks, opts, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyAppLockerOptionsAsync(CancellationToken cancellationToken)
    {
        var opts = new AppLockerOptions
        {
            Mode = SelectedAppLockerMode,
            BlockUnmanagedBrowsers = AppLockerBlockUnmanagedBrowsers,
            BlockAlwaysBlockedApps = AppLockerBlockAlwaysBlockedApps,
            BlockShellsAndAdminTools = AppLockerBlockShells,
            CustomDenyPaths = SplitTokens(AppLockerCustomDenyPathsInput),
            CustomAllowPaths = SplitTokens(AppLockerCustomAllowPathsInput)
        };
        return SendMutationAsync(IpcCommandType.SetAppLockerOptions, opts, cancellationToken);
    }

    [RelayCommand]
    private Task RequestTemporaryAdminWindowAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.RequestTemporaryAdminWindow, 15, cancellationToken);

    [RelayCommand]
    private Task RequestUninstallAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.RequestUninstall, true, cancellationToken);

    [RelayCommand]
    private Task ProtectFolderAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(
            IpcCommandType.ProtectFolder,
            new ProtectFolderDto(
                FolderPathInput,
                System.IO.Path.GetFileName(FolderPathInput.TrimEnd('\\')) ?? "Protected Folder",
                SelectedFolderProtectionMode),
            cancellationToken);

    [RelayCommand]
    private async Task SetEmergencyPasscodeAsync(CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(NewPasscodeInput) || NewPasscodeInput.Trim().Length < 4)
        {
            ActionFeedbackMessage = "Enter a new emergency passcode of at least 4 characters.";
            return;
        }

        await SendMutationAsync(
            IpcCommandType.SetPasscode,
            new SetPasscodeDto(NewPasscodeInput, string.IsNullOrWhiteSpace(OverridePasscodeInput) ? null : OverridePasscodeInput),
            cancellationToken);
        NewPasscodeInput = string.Empty;
    }

    [RelayCommand]
    private async Task OverrideSelectedPendingAsync(CancellationToken cancellationToken)
    {
        if (SelectedPendingChange is null)
        {
            ActionFeedbackMessage = "Select a pending change to override.";
            return;
        }

        await SendMutationAsync(
            IpcCommandType.OverridePendingChange,
            new OverridePendingChangeDto(SelectedPendingChange.Id, OverridePasscodeInput),
            cancellationToken);
    }

    private Task<IpcResponse> SendSingleAsync<T>(IpcCommandType command, T payload, CancellationToken cancellationToken) =>
        _ipcClient.SendAsync(
            new IpcRequest(Guid.NewGuid(), command, JsonSerializer.Serialize(payload, PolicyEngineJson.Options)),
            cancellationToken);

    private async Task SendMutationAsync<T>(IpcCommandType command, T payload, CancellationToken cancellationToken)
    {
        try
        {
            var resp = await SendSingleAsync(command, payload, cancellationToken);
            ActionFeedbackMessage = resp.Message ?? (resp.Ok ? "Applied." : "Failed.");
            await RefreshStatusAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            ActionFeedbackMessage = $"IPC error: {ex.Message}";
        }
    }

    private static HashSet<string> SplitTokens(string raw) =>
        raw.Split([',', ';', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

    private void ApplyPolicySnapshot(PolicyEngine snapshot)
    {
        _localPolicy = snapshot;
        StandardDelayMinutes = snapshot.Cooldown.StandardDelay.TotalMinutes;
        CriticalDelayHours = snapshot.Cooldown.CriticalMinimumDelay.TotalHours;
        PermitDirectTightening = snapshot.Cooldown.PermitDirectTightening;

        HasEmergencyPasscode = snapshot.PasscodeDigest is not null;
        PasscodeStatusText = HasEmergencyPasscode
            ? "Emergency passcode is configured (required to override cooldowns)"
            : "No emergency passcode configured yet";

        var shields = snapshot.Configuration.Shields;
        DemoteAdminWhileLocked = shields.DemoteAdminWhileLocked;
        ServiceDaclHardeningEnabled = shields.ServiceDaclHardeningEnabled;
        SafeModeRegistrationEnabled = shields.SafeModeRegistrationEnabled;
        SystemTimeAndAuthProtectionEnabled = shields.SystemTimeAndAuthProtectionEnabled;
        BlockShellsAndAdminToolsWhenLocked = shields.BlockShellsAndAdminToolsWhenLocked;
        LockEnforcementFilesImmutable = shields.LockEnforcementFilesImmutable;
        BlockVpnAndProxyAppsWhenLocked = shields.BlockVpnAndProxyAppsWhenLocked;
        ProtectSensitiveSettingsPanesWhenLocked = shields.ProtectSensitiveSettingsPanesWhenLocked;

        BlockedSettingsItems.Clear();
        foreach (var item in shields.BlockedSettingsItems.OrderBy(s => s, StringComparer.OrdinalIgnoreCase))
        {
            BlockedSettingsItems.Add(item);
        }
        BlockedSettingsItemsInput = string.Join(", ", BlockedSettingsItems);

        var osLocks = shields.OsTamperLocks;
        DisableTaskManager = osLocks.DisableTaskManager;
        DisableRegistryTools = osLocks.DisableRegistryTools;
        SelectedCommandPromptLock = osLocks.CommandPromptLock;
        HideRunDialog = osLocks.HideRunDialog;
        DisableControlPanelAndSettings = osLocks.DisableControlPanelAndSettings;
        ExemptShellTokensInput = string.Join(", ", osLocks.ExemptShellAndAdminTokens);

        var appLocker = shields.AppLocker;
        SelectedAppLockerMode = appLocker.Mode;
        AppLockerBlockUnmanagedBrowsers = appLocker.BlockUnmanagedBrowsers;
        AppLockerBlockAlwaysBlockedApps = appLocker.BlockAlwaysBlockedApps;
        AppLockerBlockShells = appLocker.BlockShellsAndAdminTools;
        AppLockerCustomDenyPathsInput = string.Join(", ", appLocker.CustomDenyPaths);
        AppLockerCustomAllowPathsInput = string.Join(", ", appLocker.CustomAllowPaths);

        var dns = snapshot.Configuration.Dns;
        DnsEnforcementEnabled = dns.Enabled;
        SelectedDnsProvider = DnsPresets.FirstOrDefault(p => p.Kind == dns.Provider.Kind) ?? dns.Provider;
        SelectedFirewallMode = dns.FirewallMode;
        AutoBindInterfaceDns = dns.AutoBindInterfaceDns;
        EnforceSafeSearchAtDns = dns.EnforceSafeSearchAtDns;
        DisableSmhnr = dns.DisableSmartMultiHomedNameResolution;
        CaptivePortalBypassAllowed = dns.CaptivePortalBypassAllowed;
        RemoteListsEnabled = snapshot.Configuration.RemoteLists.Enabled;

        var wf = snapshot.Configuration.WebFilter;
        BlockedDomainsInput = string.Join(", ", wf.BlockedDomains.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        AllowedWebPatternsInput = string.Join(", ", wf.AllowedWebPatterns.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        BlockedKeywordsInput = string.Join(", ", wf.BlockedKeywords.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        SafeSearchEnforced = wf.SafeSearchEnforced;
        HostsProtectionEnabled = wf.HostsProtectionEnabled;

        var bh = snapshot.Configuration.BrowserHardening;
        ManagedBrowsersEnabled = bh.ManagedBrowsersEnabled;
        DisableIncognito = bh.DisableIncognito;
        DisableHistoryDeletion = bh.DisableHistoryDeletion;
        DisableGuestAndProfileCreation = bh.DisableGuestAndProfileCreation;
        DisableDeveloperTools = bh.DisableDeveloperTools;
        BlockInternalEscapeRoutes = bh.BlockInternalBrowserEscapeRoutes;
        BlockUnmanagedBrowsers = bh.BlockUnmanagedBrowsers;
        TextOnlyNoImagesMode = bh.TextOnlyNoImagesMode;
        ForceBrowserDoH = bh.ForceBrowserDoH;
        SelectedYouTubeMode = bh.YouTubeMode;
        ForcedExtensionsInput = string.Join(", ", bh.ForcedExtensions.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));

        var ab = snapshot.Configuration.AppBlocker;
        SelectedNewAppGuard = ab.NewAppGuard;
        FocusModeEnabled = ab.FocusModeEnabled;
        AlwaysBlockedAppsInput = string.Join(", ", ab.AlwaysBlockedAppIdentifiers.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        FocusBlockedAppsInput = string.Join(", ", ab.BlockedAppIdentifiers.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        ApprovedAppsInput = string.Join(", ", ab.ApprovedAppIdentifiers.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        DailyAllowanceEnabled = ab.DailyAllowance.Enabled;
        DailyAllowanceBudgetMinutes = ab.DailyAllowance.DailyBudgetMinutes;
        DailyAllowanceEligibleAppsInput = string.Join(", ", ab.DailyAllowance.EligibleAppIdentifiers.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));

        ProtectedFolders.Clear();
        foreach (var f in snapshot.Configuration.ResourceProtection.ProtectedFolders)
        {
            ProtectedFolders.Add(f);
        }

        TotalProcessBlocks = snapshot.Stats.TotalProcessBlocks;
        TotalKeywordBlocks = snapshot.Stats.TotalKeywordBlocks;
        TotalTamperBlocks = snapshot.Stats.TotalTamperBlocks;

        PendingChanges.Clear();
        foreach (var item in snapshot.PendingChanges)
        {
            PendingChanges.Add(item);
        }

        AuditEntries.Clear();
        foreach (var entry in snapshot.AuditLog.AsEnumerable().Reverse())
        {
            AuditEntries.Add(entry);
        }

        RecentBlockedEvents.Clear();
        foreach (var evt in snapshot.Stats.RecentBlockedEvents.AsEnumerable().Reverse())
        {
            RecentBlockedEvents.Add(evt);
        }
    }
}
