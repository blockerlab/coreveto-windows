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
    public IReadOnlyList<RemoteBlocklistFeed> RemoteFeeds => RemoteBlocklistCatalog.AllFeeds;
    public IReadOnlyList<BlocklistCategoryPack> CategoryPacks { get; } = Enum.GetValues<BlocklistCategoryPack>();
    public IReadOnlyList<MixedService> MixedServices { get; } = Enum.GetValues<MixedService>();

    public ObservableCollection<PendingChange> PendingChanges { get; } = [];
    public ObservableCollection<AuditEntry> AuditEntries { get; } = [];
    public ObservableCollection<BlockedEventRecord> RecentBlockedEvents { get; } = [];
    public ObservableCollection<string> BlockedSettingsItems { get; } = new(ShieldProtectionPolicy.DefaultBlockedSettingsItems);

    [ObservableProperty]
    private int _selectedTabIndex;

    [ObservableProperty]
    private string _selectedTab = "Dashboard";

    [ObservableProperty]
    private bool _isServiceConnected;

    [ObservableProperty]
    private string _serviceStatusBadge = "Service Offline (Local Preview)";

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
    private string _actionFeedbackMessage = string.Empty;

    // DNS & Firewall
    [ObservableProperty]
    private DnsProvider _selectedDnsProvider = DnsProvider.CleanBrowsingFamily;

    [ObservableProperty]
    private FirewallMode _selectedFirewallMode = FirewallMode.StrictAntiBypass;

    [ObservableProperty]
    private bool _dnsEnforcementEnabled = true;

    [ObservableProperty]
    private bool _disableSmhnr = true;

    [ObservableProperty]
    private bool _captivePortalBypassAllowed = true;

    // Web & Live URL Tester
    [ObservableProperty]
    private string _urlTestInput = "https://www.google.com/search?q=test&safe=off";

    [ObservableProperty]
    private string _urlTestResultSummary = "Click 'Test URL' to evaluate across Firewall, Hosts, Browser, SafeSearch, and Keyword rules.";

    // Browser Hardening
    [ObservableProperty]
    private bool _disableIncognito = true;

    [ObservableProperty]
    private bool _blockInternalEscapeRoutes = true;

    [ObservableProperty]
    private bool _blockUnmanagedBrowsers = true;

    [ObservableProperty]
    private bool _textOnlyNoImagesMode;

    [ObservableProperty]
    private YouTubeRestrictionMode _selectedYouTubeMode = YouTubeRestrictionMode.Moderate;

    [ObservableProperty]
    private string _extensionRuleInput = string.Empty;

    [ObservableProperty]
    private string _extensionParsePreview = "Paste a Chrome Web Store URL, Edge Add-ons URL, Firefox ID, or preset ('uBlock Origin Lite', 'Plucky Lite').";

    // App Blocker & Schedules
    [ObservableProperty]
    private NewAppGuardMode _selectedNewAppGuard = NewAppGuardMode.Off;

    [ObservableProperty]
    private int _dailyAllowanceBudgetMinutes = 15;

    // Folder Protector validation preview
    [ObservableProperty]
    private string _folderPathInput = @"C:\Users\Public\ProtectedVault";

    [ObservableProperty]
    private string _folderValidationMessage = "Enter a non-system Windows folder path to lock with SYSTEM NTFS ACLs.";

    // Recovery & Backups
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
            WfpStatusText = status.WfpActive ? "Active (IPv4+IPv6)" : "Inactive";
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
                SafeSearchEnforced = true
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
    private void GenerateBackupPreview()
    {
        var backup = _localPolicy.ExportBackup(DateTimeOffset.UtcNow);
        BackupPreviewJson = PolicyEngineJson.SerializeBackup(backup);
        ActionFeedbackMessage = "Generated secret-free JSON backup preview (passcodes & lockbox excluded).";
    }

    [RelayCommand]
    private async Task ConfirmPendingChangeAsync(Guid changeId, CancellationToken cancellationToken)
    {
        try
        {
            var resp = await _ipcClient.SendAsync(
                new IpcRequest(Guid.NewGuid(), IpcCommandType.ConfirmPendingChange, JsonSerializer.Serialize(changeId, PolicyEngineJson.Options)),
                cancellationToken);
            ActionFeedbackMessage = resp.Message ?? (resp.Ok ? "Confirmed." : "Confirmation failed.");
            await RefreshStatusAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            ActionFeedbackMessage = $"IPC error: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task CancelPendingChangeAsync(Guid changeId, CancellationToken cancellationToken)
    {
        try
        {
            var resp = await _ipcClient.SendAsync(
                new IpcRequest(Guid.NewGuid(), IpcCommandType.CancelPendingChange, JsonSerializer.Serialize(changeId, PolicyEngineJson.Options)),
                cancellationToken);
            ActionFeedbackMessage = resp.Message ?? (resp.Ok ? "Cancelled." : "Cancel failed.");
            await RefreshStatusAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            ActionFeedbackMessage = $"IPC error: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task ApplyDnsAndFirewallAsync(CancellationToken cancellationToken)
    {
        await SendMutationAsync(IpcCommandType.SetDnsEnabled, DnsEnforcementEnabled, cancellationToken);
        await SendMutationAsync(IpcCommandType.SetDnsProvider, SelectedDnsProvider, cancellationToken);
        await SendMutationAsync(IpcCommandType.SetFirewallMode, SelectedFirewallMode, cancellationToken);
    }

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
        var exempt = ExemptShellTokensInput
            .Split([',', ';', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var opts = new OsTamperLockOptions
        {
            DisableTaskManager = DisableTaskManager,
            DisableRegistryTools = DisableRegistryTools,
            CommandPromptLock = SelectedCommandPromptLock,
            HideRunDialog = HideRunDialog,
            ExemptShellAndAdminTokens = exempt
        };
        return SendMutationAsync(IpcCommandType.SetOsTamperLocks, opts, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyAppLockerOptionsAsync(CancellationToken cancellationToken)
    {
        var denyPaths = AppLockerCustomDenyPathsInput
            .Split([',', ';', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var allowPaths = AppLockerCustomAllowPathsInput
            .Split([',', ';', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var opts = new AppLockerOptions
        {
            Mode = SelectedAppLockerMode,
            BlockUnmanagedBrowsers = AppLockerBlockUnmanagedBrowsers,
            BlockAlwaysBlockedApps = AppLockerBlockAlwaysBlockedApps,
            BlockShellsAndAdminTools = AppLockerBlockShells,
            CustomDenyPaths = denyPaths,
            CustomAllowPaths = allowPaths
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
            new ProtectFolderDto(FolderPathInput, System.IO.Path.GetFileName(FolderPathInput.TrimEnd('\\')) ?? "Protected Folder", FolderProtectionMode.StrictImmutableVault),
            cancellationToken);

    [RelayCommand]
    private Task SetEmergencyPasscodeAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(
            IpcCommandType.SetPasscode,
            new SetPasscodeDto(NewPasscodeInput, string.IsNullOrWhiteSpace(OverridePasscodeInput) ? null : OverridePasscodeInput),
            cancellationToken);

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

    private async Task SendMutationAsync<T>(IpcCommandType command, T payload, CancellationToken cancellationToken)
    {
        try
        {
            var resp = await _ipcClient.SendAsync(
                new IpcRequest(Guid.NewGuid(), command, JsonSerializer.Serialize(payload, PolicyEngineJson.Options)),
                cancellationToken);
            ActionFeedbackMessage = resp.Message ?? (resp.Ok ? "Applied." : "Failed.");
            await RefreshStatusAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            ActionFeedbackMessage = $"IPC error: {ex.Message}";
        }
    }

    private void ApplyPolicySnapshot(PolicyEngine snapshot)
    {
        _localPolicy = snapshot;
        StandardDelayMinutes = snapshot.Cooldown.StandardDelay.TotalMinutes;
        CriticalDelayHours = snapshot.Cooldown.CriticalMinimumDelay.TotalHours;
        PermitDirectTightening = snapshot.Cooldown.PermitDirectTightening;
        DemoteAdminWhileLocked = snapshot.Configuration.Shields.DemoteAdminWhileLocked;

        var osLocks = snapshot.Configuration.Shields.OsTamperLocks;
        DisableTaskManager = osLocks.DisableTaskManager;
        DisableRegistryTools = osLocks.DisableRegistryTools;
        SelectedCommandPromptLock = osLocks.CommandPromptLock;
        HideRunDialog = osLocks.HideRunDialog;
        ExemptShellTokensInput = string.Join(", ", osLocks.ExemptShellAndAdminTokens);

        var appLocker = snapshot.Configuration.Shields.AppLocker;
        SelectedAppLockerMode = appLocker.Mode;
        AppLockerBlockUnmanagedBrowsers = appLocker.BlockUnmanagedBrowsers;
        AppLockerBlockAlwaysBlockedApps = appLocker.BlockAlwaysBlockedApps;
        AppLockerBlockShells = appLocker.BlockShellsAndAdminTools;
        AppLockerCustomDenyPathsInput = string.Join(", ", appLocker.CustomDenyPaths);
        AppLockerCustomAllowPathsInput = string.Join(", ", appLocker.CustomAllowPaths);

        DnsEnforcementEnabled = snapshot.Configuration.Dns.Enabled;
        SelectedFirewallMode = snapshot.Configuration.Dns.FirewallMode;
        DisableSmhnr = snapshot.Configuration.Dns.DisableSmartMultiHomedNameResolution;
        CaptivePortalBypassAllowed = snapshot.Configuration.Dns.CaptivePortalBypassAllowed;

        DisableIncognito = snapshot.Configuration.BrowserHardening.DisableIncognito;
        BlockInternalEscapeRoutes = snapshot.Configuration.BrowserHardening.BlockInternalBrowserEscapeRoutes;
        BlockUnmanagedBrowsers = snapshot.Configuration.BrowserHardening.BlockUnmanagedBrowsers;
        TextOnlyNoImagesMode = snapshot.Configuration.BrowserHardening.TextOnlyNoImagesMode;
        SelectedYouTubeMode = snapshot.Configuration.BrowserHardening.YouTubeMode;
        SelectedNewAppGuard = snapshot.Configuration.AppBlocker.NewAppGuard;
        DailyAllowanceBudgetMinutes = snapshot.Configuration.AppBlocker.DailyAllowance.DailyBudgetMinutes;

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
