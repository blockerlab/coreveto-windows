using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CoreGuard.App.Services;
using CoreGuard.Core;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Core.Security;

namespace CoreGuard.App.ViewModels;

public sealed partial class CategoryPackItem : ObservableObject
{
    public BlocklistCategoryPack Pack { get; }
    public string DisplayName => Pack.ToString();

    [ObservableProperty]
    private bool _isEnabled;

    public CategoryPackItem(BlocklistCategoryPack pack, bool isEnabled = false)
    {
        Pack = pack;
        _isEnabled = isEnabled;
    }
}

public sealed partial class MixedServiceItem : ObservableObject
{
    public MixedService Service { get; }
    public string DisplayName => Service.ToString();
    public IReadOnlyList<MixedServiceScope> Scopes { get; } = Enum.GetValues<MixedServiceScope>();

    [ObservableProperty]
    private MixedServiceScope _scope;

    public MixedServiceItem(MixedService service, MixedServiceScope scope = MixedServiceScope.Off)
    {
        Service = service;
        _scope = scope;
    }
}

public sealed partial class MainViewModel : ObservableObject
{
    private readonly NamedPipeIpcClient _ipcClient = new();
    private readonly SemaphoreSlim _ipcGate = new(1, 1);
    private CancellationTokenSource? _feedbackCts;
    private PolicyEngine _localPolicy = new();

    public Func<string, string, bool>? ConfirmAction { get; set; }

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
    // AllowlistOnly is hidden until AllowedDomains editing is exposed in the UI to prevent accidental self-lockout.
    public IReadOnlyList<FirewallMode> FirewallModes { get; } = Enum.GetValues<FirewallMode>()
        .Where(m => m != FirewallMode.AllowlistOnly)
        .ToArray();
    public IReadOnlyList<YouTubeRestrictionMode> YouTubeModes { get; } = Enum.GetValues<YouTubeRestrictionMode>();
    public IReadOnlyList<NewAppGuardMode> NewAppGuardModes { get; } = Enum.GetValues<NewAppGuardMode>();
    public IReadOnlyList<CommandPromptLockMode> CommandPromptLockModes { get; } = Enum.GetValues<CommandPromptLockMode>();
    public IReadOnlyList<AppLockerEnforcementMode> AppLockerModes { get; } = Enum.GetValues<AppLockerEnforcementMode>();
    public IReadOnlyList<FolderProtectionMode> FolderProtectionModes { get; } = Enum.GetValues<FolderProtectionMode>();
    public IReadOnlyList<SearchEngineEnforcementMode> SearchEngineModes { get; } = Enum.GetValues<SearchEngineEnforcementMode>();
    public IReadOnlyList<KeywordBlockingScope> KeywordScopes { get; } = Enum.GetValues<KeywordBlockingScope>();
    public IReadOnlyList<SettingsControlLockMode> ControlLockModes { get; } = Enum.GetValues<SettingsControlLockMode>();
    public IReadOnlyList<RemoteBlocklistFeed> RemoteFeeds => RemoteBlocklistCatalog.AllFeeds;

    public ObservableCollection<CategoryPackItem> CategoryPackItems { get; } =
        new(Enum.GetValues<BlocklistCategoryPack>().Select(p => new CategoryPackItem(p)));

    public ObservableCollection<MixedServiceItem> MixedServiceItems { get; } =
        new(Enum.GetValues<MixedService>().Select(s => new MixedServiceItem(s)));

    public ObservableCollection<PendingChange> PendingChanges { get; } = [];
    public ObservableCollection<AuditEntry> AuditEntries { get; } = [];
    public ObservableCollection<BlockedEventRecord> RecentBlockedEvents { get; } = [];
    public ObservableCollection<ProtectedFolderEntry> ProtectedFolders { get; } = [];

    [ObservableProperty]
    private int _selectedTabIndex;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSubmitActions))]
    private bool _isBusy;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSubmitActions))]
    private bool _isServiceConnected;

    public bool CanSubmitActions => IsServiceConnected && !IsBusy;

    [ObservableProperty]
    private bool _isFeedbackVisible = true;

    [ObservableProperty]
    private string _serviceStatusBadge = "Connecting to service...";

    [ObservableProperty]
    private string _serviceStatusSummary =
        $"IPC Target: \\\\.\\pipe\\{CoreGuardConstants.IpcPipeName} | Shared Blocklists: {CoreGuardConstants.DefaultRemoteListsBaseUrl}";

    [ObservableProperty]
    private string _wfpStatusText = "Inactive";

    [ObservableProperty]
    private string _dnsStatusText = "Off";

    [ObservableProperty]
    private string _agentStatusText = "Idle";

    [ObservableProperty]
    private string _remoteListsStatusText = "Disabled (0 domains)";

    [ObservableProperty]
    private string _commitmentLockStatusText = "Unlocked";

    [ObservableProperty]
    private int _totalProcessBlocks;

    [ObservableProperty]
    private int _totalKeywordBlocks;

    [ObservableProperty]
    private int _totalTamperBlocks;

    [ObservableProperty]
    private string _actionFeedbackMessage = "Ready. Connect or modify any policy below.";

    // "Info", "Success", "Warning", "Error"
    [ObservableProperty]
    private string _feedbackTone = "Info";

    // Cooldown & Anti-Tampering (Tab 1)
    [ObservableProperty]
    private string _standardDelayMinutesText = "15";

    [ObservableProperty]
    private string _criticalDelayHoursText = "4";

    [ObservableProperty]
    private bool _permitDirectTightening = true;

    [ObservableProperty]
    private bool _demoteAdminWhileLocked;

    [ObservableProperty]
    private string _tempAdminStatusText = string.Empty;

    [ObservableProperty]
    private bool _hasEmergencyPasscode;

    [ObservableProperty]
    private string _passcodeStatusText = "No emergency passcode configured yet";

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
    private string _customBlockedProcessTokensInput = string.Empty;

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
    [NotifyCanExecuteChangedFor(nameof(ConfirmSelectedPendingCommand))]
    private PendingChange? _selectedPendingChange;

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

    // Element Picker / Settings Control Rule Builder (Tab 3)
    [ObservableProperty]
    private string _pickerTargetNameInput = "Set time automatically";

    [ObservableProperty]
    private SettingsControlLockMode _selectedControlLockMode = SettingsControlLockMode.LockOn;

    [ObservableProperty]
    private string _pickerLockValueInput = string.Empty;

    // DNS & Firewall (Tab 4)
    [ObservableProperty]
    private DnsProvider _selectedDnsProvider = DnsProvider.CleanBrowsingFamily;

    [ObservableProperty]
    private bool _useCustomDohProvider;

    [ObservableProperty]
    private string _customDohNameInput = "My Custom DoH";

    [ObservableProperty]
    private string _customDohUrlInput = "https://dns.example.com/dns-query";

    [ObservableProperty]
    private string _customDohIpsInput = "1.1.1.3, 1.0.0.3";

    [ObservableProperty]
    private string _dnsProbeResultText = "Click 'Test Selected DNS Provider' to verify ISP reachability before locking DNS.";

    [ObservableProperty]
    private FirewallMode _selectedFirewallMode = FirewallMode.Standard;

    [ObservableProperty]
    private bool _dnsEnforcementEnabled;

    [ObservableProperty]
    private bool _autoBindInterfaceDns = true;

    [ObservableProperty]
    private bool _enforceSafeSearchAtDns = true;

    [ObservableProperty]
    private bool _blockQuicAndDohBypassIps;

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
    private string _urlTestResultSummary = "Click 'Test URL' to evaluate against your active CoreGuard policy.";

    [ObservableProperty]
    private string _blockedDomainsInput = string.Empty;

    [ObservableProperty]
    private string _allowedWebPatternsInput = string.Empty;

    [ObservableProperty]
    private string _blockedKeywordsInput = string.Empty;

    [ObservableProperty]
    private string _ignoredKeywordsInput = string.Empty;

    [ObservableProperty]
    private bool _safeSearchEnforced;

    [ObservableProperty]
    private bool _hostsProtectionEnabled;

    [ObservableProperty]
    private SearchEngineEnforcementMode _selectedSearchEngineMode = SearchEngineEnforcementMode.Unrestricted;

    [ObservableProperty]
    private KeywordBlockingScope _selectedKeywordScope = KeywordBlockingScope.BrowsersAndApps;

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
    private bool _blockInstallerDownloads;

    [ObservableProperty]
    private bool _lockSafeSearchUrlParameters;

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
    private string _customFocusLockMinutesText = "120";

    [ObservableProperty]
    private bool _scheduleEnabled;

    [ObservableProperty]
    private string _scheduleStartHourText = "22";

    [ObservableProperty]
    private string _scheduleStartMinuteText = "0";

    [ObservableProperty]
    private string _scheduleEndHourText = "7";

    [ObservableProperty]
    private string _scheduleEndMinuteText = "0";

    [ObservableProperty]
    private bool _scheduleInternetBlackout = true;

    [ObservableProperty]
    private bool _scheduleFocusAppsAndWeb = true;

    [ObservableProperty]
    private bool _dailyAllowanceEnabled;

    [ObservableProperty]
    private string _dailyAllowanceBudgetMinutesText = "15";

    [ObservableProperty]
    private string _dailyAllowanceEligibleAppsInput = string.Empty;

    [ObservableProperty]
    private string _dailyAllowanceStatusText = "Daily Allowance is inactive.";

    // Folder Protector (Tab 9)
    [ObservableProperty]
    private string _folderPathInput = @"C:\Users\Public\ProtectedVault";

    [ObservableProperty]
    private FolderProtectionMode _selectedFolderProtectionMode = FolderProtectionMode.StrictImmutableVault;

    [ObservableProperty]
    private string _folderValidationMessage = "Valid protectable path (safe for NTFS protection).";

    [ObservableProperty]
    private ProtectedFolderEntry? _selectedProtectedFolder;

    // Recovery & Backups (Tab 10)
    [ObservableProperty]
    private string _backupPreviewJson = string.Empty;

    [ObservableProperty]
    private string _recoveryCardPayloadText = string.Empty;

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
        await _ipcGate.WaitAsync(cancellationToken);
        try
        {
            await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
        }
        finally
        {
            _ipcGate.Release();
        }
    }

    public async Task AutoRefreshStatusAsync(CancellationToken cancellationToken)
    {
        if (!await _ipcGate.WaitAsync(0, cancellationToken))
        {
            return;
        }

        try
        {
            await RefreshInternalAsync(isAutoRefresh: true, cancellationToken);
        }
        finally
        {
            _ipcGate.Release();
        }
    }

    private async Task RefreshInternalAsync(bool isAutoRefresh, CancellationToken cancellationToken)
    {
        try
        {
            var status = await _ipcClient.GetStatusAsync(cancellationToken);
            if (status is null)
            {
                MarkOffline("CoreGuard.Service returned an empty status payload.");
                return;
            }

            IsServiceConnected = status.ServiceHealthy;
            ServiceStatusBadge = status.ServiceHealthy ? $"Connected (v{status.Version})" : "Degraded";
            WfpStatusText = status.WfpActive ? "Active (IPv4 + IPv6)" : "Inactive";

            if (status.LocalDnsActive)
            {
                var health = status.DnsUpstreamHealthy
                    ? (status.LastDnsLatencyMs > 0 ? $" • {status.LastDnsLatencyMs} ms" : " • Healthy")
                    : " • Upstream Unreachable";
                DnsStatusText = $"Listening (127.0.0.1 / ::1){health}";
            }
            else
            {
                DnsStatusText = "Off";
            }

            AgentStatusText = status.AgentConnected ? "Connected (Session 1+)" : "Idle";
            RemoteListsStatusText = status.LastRemoteSyncUtc is { } synced
                ? $"{status.RemoteDomainCount:N0} domains • Synced {synced.ToLocalTime():t}"
                : (status.RemoteDomainCount > 0 ? $"{status.RemoteDomainCount:N0} cached domains" : "Not synced yet");

            CommitmentLockStatusText = status.LockedUntil is { } until && until > DateTimeOffset.UtcNow
                ? $"Locked until {until.ToLocalTime():g} ({FormatRemaining(until - DateTimeOffset.UtcNow)})"
                : "Unlocked";

            ServiceStatusSummary =
                $"CoreGuard v{status.Version} | DNS: {DnsStatusText} | WFP: {WfpStatusText} | Pending: {status.PendingChangeCount}";

            var snapshot = await _ipcClient.GetPolicySnapshotAsync(cancellationToken);
            if (snapshot is not null)
            {
                ApplyPolicySnapshot(snapshot, overwriteUserEdits: !isAutoRefresh);
            }
        }
        catch (Exception ex)
        {
            MarkOffline($"CoreGuard.Service unreachable ({ex.Message}).");
        }
    }

    private void MarkOffline(string summary)
    {
        IsServiceConnected = false;
        ServiceStatusBadge = "Service Offline";
        ServiceStatusSummary = summary;
        WfpStatusText = "Unknown (Offline)";
        DnsStatusText = "Unknown (Offline)";
        AgentStatusText = "Unknown (Offline)";
        CommitmentLockStatusText = "Service Offline";
    }

    private static string FormatRemaining(TimeSpan ts)
    {
        if (ts.TotalHours >= 1)
            return $"{(int)ts.TotalHours}h {ts.Minutes}m left";
        return $"{Math.Max(1, (int)Math.Ceiling(ts.TotalMinutes))}m left";
    }

    private DnsProvider ResolveEffectiveDnsProvider()
    {
        if (!UseCustomDohProvider)
        {
            return SelectedDnsProvider;
        }

        var ips = SplitTokens(CustomDohIpsInput).ToArray();
        return DnsProvider.Custom(CustomDohNameInput, CustomDohUrlInput, ips);
    }

    [RelayCommand]
    private async Task TestDnsProviderAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        try
        {
            var provider = ResolveEffectiveDnsProvider();
            if (!provider.TryValidate(out var err))
            {
                DnsProbeResultText = err ?? "Invalid DNS provider configuration.";
                SetFeedback(DnsProbeResultText, "Error");
                return;
            }

            DnsProbeResultText = $"Testing {provider.DisplayName} over direct-IP DoH...";
            var resp = await SendSingleAsync(IpcCommandType.TestDnsProvider, provider, cancellationToken);
            DnsProbeResultText = resp.Message ?? (resp.Ok ? "Reachable." : "Unreachable.");
            SetFeedback(DnsProbeResultText, resp.Ok ? "Success" : "Warning");
        }
        catch (Exception ex)
        {
            DnsProbeResultText = $"Probe failed: {ex.Message}";
            SetFeedback(DnsProbeResultText, "Error");
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private async Task ForceSyncRemoteListsAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        try
        {
            SetFeedback("Syncing 14 CoreDPC feeds + HaGeZi DoH IPs...", "Info");
            var resp = await SendSingleAsync(IpcCommandType.ForceSyncRemoteLists, true, cancellationToken);
            SetFeedback(resp.Message ?? (resp.Ok ? "Synced." : "Sync failed."), resp.Ok ? "Success" : "Error");
            if (resp.Ok)
            {
                await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
            }
        }
        catch (Exception ex)
        {
            SetFeedback($"Sync error: {ex.Message}", "Error");
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private void TestUrl()
    {
        // Evaluate strictly against the user's ACTUAL configured policy (no hardcoded overrides!).
        var result = RuleEvaluator.EvaluateUrl(UrlTestInput, _localPolicy.Configuration, DateTimeOffset.Now);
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
            SetFeedback("Could not parse extension URL/ID. Try a Chrome/Edge/Firefox store link or preset name.", "Warning");
            return;
        }

        var current = SplitTokens(ForcedExtensionsInput);
        current.Add(parsed.NormalizedRule);
        ForcedExtensionsInput = string.Join(", ", current.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        ExtensionRuleInput = string.Empty;
        SetFeedback($"Added '{parsed.NormalizedRule}' to Forced Extensions (click Apply Browser Hardening to save).", "Info");
    }

    [RelayCommand]
    private async Task AddEncodedSettingsRuleAsync(CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(PickerTargetNameInput))
        {
            SetFeedback("Enter a Windows Settings page or control label first.", "Warning");
            return;
        }

        var encoded = SettingsGuardRules.EncodeRule(
            SelectedControlLockMode,
            PickerTargetNameInput.Trim(),
            SelectedControlLockMode == SettingsControlLockMode.LockValue ? PickerLockValueInput.Trim() : null);

        var items = SplitTokens(BlockedSettingsItemsInput);
        items.Add(encoded);
        BlockedSettingsItemsInput = string.Join(", ", items.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        ProtectSensitiveSettingsPanesWhenLocked = true;
        await ApplyShieldsCoreAsync(cancellationToken);
    }

    [RelayCommand]
    private void GenerateBackupPreview()
    {
        var backup = _localPolicy.ExportBackup(DateTimeOffset.UtcNow);
        BackupPreviewJson = PolicyEngineJson.SerializeBackup(backup);
        SetFeedback("Generated secret-free JSON backup preview (passcodes & lockbox excluded).", "Success");
    }

    [RelayCommand]
    private async Task ImportBackupJsonAsync(CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(BackupPreviewJson))
        {
            SetFeedback("Paste a CoreGuard JSON backup payload before importing.", "Warning");
            return;
        }

        try
        {
            var payload = PolicyEngineJson.DeserializeBackup(BackupPreviewJson);
            await SendMutationAsync(IpcCommandType.ImportBackup, payload, cancellationToken);
        }
        catch (Exception ex)
        {
            SetFeedback($"Invalid backup JSON: {ex.Message}", "Error");
        }
    }

    public void GenerateEncryptedRecoveryCard(string passphrase)
    {
        if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length < 6)
        {
            SetFeedback("Enter a recovery passphrase of at least 6 characters.", "Warning");
            return;
        }

        try
        {
            var recoveryCode = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12));
            var payload = new ProfileRecoveryCardPayload(
                CreatedAt: DateTimeOffset.UtcNow,
                DnsRemovalPasscode: null,
                BrowserRemovalPasscode: null,
                EmergencyAdminRecoveryCode: recoveryCode);
            var envelope = ProfileRecoveryCardCrypto.Encrypt(payload, passphrase);
            RecoveryCardPayloadText = JsonSerializer.Serialize(envelope, PolicyEngineJson.Options);
            SetFeedback("Generated AES-256-GCM encrypted Profile Recovery Card (compatible with CoreGuard macOS).", "Success");
        }
        catch (Exception ex)
        {
            SetFeedback($"Failed to encrypt recovery card: {ex.Message}", "Error");
        }
    }

    public Task ImportEncryptedRecoveryCardAsync(string passphrase, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(RecoveryCardPayloadText) || string.IsNullOrWhiteSpace(passphrase))
        {
            SetFeedback("Provide both the encrypted Recovery Card JSON and its passphrase.", "Warning");
            return Task.CompletedTask;
        }

        try
        {
            var envelope = JsonSerializer.Deserialize<EncryptedProfileRecoveryCard>(RecoveryCardPayloadText, PolicyEngineJson.Options)
                ?? throw new System.IO.InvalidDataException("Invalid encrypted recovery card JSON.");
            var decrypted = ProfileRecoveryCardCrypto.Decrypt(envelope, passphrase);
            RecoveryCardPayloadText = JsonSerializer.Serialize(decrypted, PolicyEngineJson.Options);
            SetFeedback($"Decrypted Recovery Card created {decrypted.CreatedAt.ToLocalTime():g}.", "Success");
        }
        catch (Exception ex)
        {
            SetFeedback($"Recovery card decryption failed: {ex.Message}", "Error");
        }

        return Task.CompletedTask;
    }

    [RelayCommand]
    private async Task ApplyCooldownSettingsAsync(CancellationToken cancellationToken)
    {
        if (!double.TryParse(StandardDelayMinutesText, NumberStyles.Float, CultureInfo.InvariantCulture, out var stdMins) ||
            stdMins is < 1 or > 2880 ||
            !double.TryParse(CriticalDelayHoursText, NumberStyles.Float, CultureInfo.InvariantCulture, out var critHours) ||
            critHours is < 1 or > 48)
        {
            SetFeedback("Enter Standard Delay between 1 and 2880 minutes and Critical Floor between 1 and 48 hours.", "Warning");
            return;
        }

        var settings = new CooldownSettings
        {
            StandardDelay = TimeSpan.FromMinutes(stdMins),
            CriticalMinimumDelay = TimeSpan.FromHours(critHours),
            PermitDirectTightening = PermitDirectTightening
        };
        await SendMutationAsync(IpcCommandType.SetCooldownSettings, settings, cancellationToken);
    }

    private bool CanConfirmSelectedPending() =>
        SelectedPendingChange is { } pending && pending.ReadyAt <= DateTimeOffset.UtcNow;

    [RelayCommand(CanExecute = nameof(CanConfirmSelectedPending))]
    private async Task ConfirmSelectedPendingAsync(CancellationToken cancellationToken)
    {
        if (SelectedPendingChange is null)
        {
            SetFeedback("Select a pending change to confirm.", "Warning");
            return;
        }

        await SendMutationAsync(IpcCommandType.ConfirmPendingChange, SelectedPendingChange.Id, cancellationToken);
    }

    [RelayCommand]
    private async Task CancelSelectedPendingAsync(CancellationToken cancellationToken)
    {
        if (SelectedPendingChange is null)
        {
            SetFeedback("Select a pending change to cancel.", "Warning");
            return;
        }

        await SendMutationAsync(IpcCommandType.CancelPendingChange, SelectedPendingChange.Id, cancellationToken);
    }

    [RelayCommand]
    private async Task ApplyDnsAndFirewallAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        if (SelectedFirewallMode == FirewallMode.InternetBlackout &&
            _localPolicy.Configuration.Dns.FirewallMode != FirewallMode.InternetBlackout &&
            !Confirm("Confirm Internet Blackout", "Internet Blackout blocks ALL outbound non-LAN internet traffic at kernel WFP level (preserving LAN/SSH only). Reverting requires Critical cooldown. Continue?"))
        {
            return;
        }

        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        var messages = new List<string>();
        var anyQueued = false;
        try
        {
            var provider = ResolveEffectiveDnsProvider();
            if (!provider.TryValidate(out var err))
            {
                SetFeedback(err ?? "Invalid DNS provider.", "Error");
                return;
            }

            // Order matters: set provider BEFORE enabling DNS so initial provider choice applies immediately without cooldown!
            var providerResp = await SendSingleAsync(IpcCommandType.SetDnsProvider, provider, cancellationToken);
            if (!providerResp.Ok)
            {
                SetFeedback(providerResp.Message ?? "Failed to update DNS provider.", "Error");
                return;
            }
            if (!string.IsNullOrWhiteSpace(providerResp.Message))
            {
                messages.Add(providerResp.Message);
                if (providerResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase)) anyQueued = true;
            }

            var optionsDto = new DnsOptionsDto(
                DisableSmartMultiHomedNameResolution: DisableSmhnr,
                CaptivePortalBypassAllowed: CaptivePortalBypassAllowed,
                AutoBindInterfaceDns: AutoBindInterfaceDns,
                EnforceSafeSearchAtDns: EnforceSafeSearchAtDns,
                RemoteListsEnabled: RemoteListsEnabled,
                BlockQuicAndDohBypassIps: BlockQuicAndDohBypassIps);
            var optResp = await SendSingleAsync(IpcCommandType.SetDnsOptions, optionsDto, cancellationToken);
            if (!optResp.Ok)
            {
                SetFeedback(optResp.Message ?? "Failed to update DNS options.", "Error");
                return;
            }
            if (!string.IsNullOrWhiteSpace(optResp.Message))
            {
                messages.Add(optResp.Message);
                if (optResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase)) anyQueued = true;
            }

            var enableResp = await SendSingleAsync(IpcCommandType.SetDnsEnabled, DnsEnforcementEnabled, cancellationToken);
            if (!enableResp.Ok)
            {
                SetFeedback(enableResp.Message ?? "Failed to toggle DNS enforcement.", "Error");
                return;
            }
            if (!string.IsNullOrWhiteSpace(enableResp.Message))
            {
                messages.Add(enableResp.Message);
                if (enableResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase)) anyQueued = true;
            }

            var fwResp = await SendSingleAsync(IpcCommandType.SetFirewallMode, SelectedFirewallMode, cancellationToken);
            if (!fwResp.Ok)
            {
                SetFeedback(fwResp.Message ?? "Failed to update WFP firewall mode.", "Error");
                return;
            }
            if (!string.IsNullOrWhiteSpace(fwResp.Message))
            {
                messages.Add(fwResp.Message);
                if (fwResp.Message.Contains("queued", StringComparison.OrdinalIgnoreCase)) anyQueued = true;
            }

            SetFeedback(string.Join(" | ", messages.Distinct()), anyQueued ? "Warning" : "Success");
            await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
        }
        catch (Exception ex)
        {
            SetFeedback($"IPC error: {ex.Message}", "Error");
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    [RelayCommand]
    private Task ApplyWebFilterAsync(CancellationToken cancellationToken)
    {
        var enabledPacks = CategoryPackItems
            .Where(i => i.IsEnabled)
            .Select(i => i.Pack)
            .ToHashSet();

        var mixedBlocks = MixedServiceItems
            .Where(i => i.Scope != MixedServiceScope.Off)
            .Select(i => new MixedServiceBlock(i.Service, i.Scope))
            .ToList();

        var next = _localPolicy.Configuration.WebFilter with
        {
            BlockedDomains = SplitTokens(BlockedDomainsInput),
            AllowedWebPatterns = SplitTokens(AllowedWebPatternsInput),
            BlockedKeywords = SplitTokens(BlockedKeywordsInput),
            IgnoredKeywords = SplitTokens(IgnoredKeywordsInput),
            SafeSearchEnforced = SafeSearchEnforced,
            HostsProtectionEnabled = HostsProtectionEnabled,
            EnabledCategoryPacks = enabledPacks,
            MixedServiceBlocks = mixedBlocks,
            SearchEngineMode = SelectedSearchEngineMode,
            KeywordScope = SelectedKeywordScope
        };
        return SendMutationAsync(IpcCommandType.SetWebFilter, next, cancellationToken);
    }

    [RelayCommand]
    private Task ApplyBrowserHardeningAsync(CancellationToken cancellationToken)
    {
        var forced = SplitTokens(ForcedExtensionsInput);
        var next = _localPolicy.Configuration.BrowserHardening with
        {
            ManagedBrowsersEnabled = ManagedBrowsersEnabled,
            DisableIncognito = DisableIncognito,
            DisableHistoryDeletion = DisableHistoryDeletion,
            DisableGuestAndProfileCreation = DisableGuestAndProfileCreation,
            DisableDeveloperTools = DisableDeveloperTools,
            BlockInternalBrowserEscapeRoutes = BlockInternalEscapeRoutes,
            BlockUnmanagedBrowsers = BlockUnmanagedBrowsers,
            TextOnlyNoImagesMode = TextOnlyNoImagesMode,
            ForceBrowserDoH = ForceBrowserDoH,
            BlockInstallerDownloads = BlockInstallerDownloads,
            LockSafeSearchUrlParameters = LockSafeSearchUrlParameters,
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
    private async Task ApplyShieldsCoreAsync(CancellationToken cancellationToken)
    {
        if (ServiceDaclHardeningEnabled &&
            !_localPolicy.Configuration.Shields.ServiceDaclHardeningEnabled &&
            !Confirm("Confirm Service DACL Hardening", "Enabling Service DACL Hardening prevents administrators from stopping CoreGuardService or altering its Services/SafeBoot registry keys until disabled via cooldown. Continue?"))
        {
            return;
        }

        var dto = new ShieldsCoreUpdateDto(
            ServiceDaclHardeningEnabled: ServiceDaclHardeningEnabled,
            SafeModeRegistrationEnabled: SafeModeRegistrationEnabled,
            SystemTimeAndAuthProtectionEnabled: SystemTimeAndAuthProtectionEnabled,
            BlockShellsAndAdminToolsWhenLocked: BlockShellsAndAdminToolsWhenLocked,
            LockEnforcementFilesImmutable: LockEnforcementFilesImmutable,
            BlockVpnAndProxyAppsWhenLocked: BlockVpnAndProxyAppsWhenLocked,
            ProtectSensitiveSettingsPanesWhenLocked: ProtectSensitiveSettingsPanesWhenLocked,
            BlockedSettingsItems: [.. SplitTokens(BlockedSettingsItemsInput)]);
        await SendMutationAsync(IpcCommandType.SetShieldsCore, dto, cancellationToken);
    }

    [RelayCommand]
    private async Task ApplyDailyScheduleAsync(CancellationToken cancellationToken)
    {
        if (!int.TryParse(ScheduleStartHourText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var sh) || sh is < 0 or > 23 ||
            !int.TryParse(ScheduleStartMinuteText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var sm) || sm is < 0 or > 59 ||
            !int.TryParse(ScheduleEndHourText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var eh) || eh is < 0 or > 23 ||
            !int.TryParse(ScheduleEndMinuteText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var em) || em is < 0 or > 59)
        {
            SetFeedback("Enter valid schedule hours (0-23) and minutes (0-59).", "Warning");
            return;
        }

        var currentSched = _localPolicy.Configuration.AppBlocker.DailySchedule;
        if (ScheduleEnabled &&
            ScheduleInternetBlackout &&
            !(currentSched.Enabled && currentSched.EnforcesInternetBlackout) &&
            !Confirm("Confirm Scheduled Internet Blackout", "During the configured Daily Schedule window, ALL outbound non-LAN internet traffic will be blocked at WFP level (preserving LAN/SSH only). Continue?"))
        {
            return;
        }

        var next = _localPolicy.Configuration.AppBlocker.DailySchedule with
        {
            Enabled = ScheduleEnabled,
            StartHour = sh,
            StartMinute = sm,
            EndHour = eh,
            EndMinute = em,
            EnforcesInternetBlackout = ScheduleInternetBlackout,
            EnforcesFocusAppsAndWeb = ScheduleFocusAppsAndWeb
        };
        await SendMutationAsync(IpcCommandType.SetDailySchedule, next, cancellationToken);
    }

    [RelayCommand]
    private async Task ApplyDailyAllowanceAsync(CancellationToken cancellationToken)
    {
        if (!int.TryParse(DailyAllowanceBudgetMinutesText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var budget) ||
            budget is < 1 or > 240)
        {
            SetFeedback("Enter a valid Daily Allowance budget (1-240 minutes).", "Warning");
            return;
        }

        var cfg = _localPolicy.Configuration.AppBlocker.DailyAllowance with
        {
            Enabled = DailyAllowanceEnabled,
            DailyBudgetMinutes = budget,
            EligibleAppIdentifiers = SplitTokens(DailyAllowanceEligibleAppsInput)
        };
        await SendMutationAsync(IpcCommandType.SetDailyAllowance, cfg, cancellationToken);
    }

    [RelayCommand]
    private Task StartAllowanceBreakTenMinAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.StartAllowanceBreak, 10, cancellationToken);

    [RelayCommand]
    private Task EndAllowanceBreakEarlyAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.EndAllowanceBreakEarly, true, cancellationToken);

    [RelayCommand]
    private async Task LockFocusOneHourAsync(CancellationToken cancellationToken)
    {
        if (!Confirm("Confirm Commitment Lock", "Lock Focus Session for 1 hour? All pending cooldown changes will extend until the lock expires and cannot be cancelled early."))
        {
            return;
        }

        await SendMutationAsync(IpcCommandType.LockFocusSession, DateTimeOffset.UtcNow.AddHours(1), cancellationToken);
    }

    [RelayCommand]
    private async Task LockFocusFourHoursAsync(CancellationToken cancellationToken)
    {
        if (!Confirm("Confirm Commitment Lock", "Lock Focus Session for 4 hours? All pending cooldown changes will extend until the lock expires and cannot be cancelled early."))
        {
            return;
        }

        await SendMutationAsync(IpcCommandType.LockFocusSession, DateTimeOffset.UtcNow.AddHours(4), cancellationToken);
    }

    [RelayCommand]
    private async Task LockFocusCustomAsync(CancellationToken cancellationToken)
    {
        if (!int.TryParse(CustomFocusLockMinutesText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var mins) ||
            mins is < 5 or > 43_200)
        {
            SetFeedback("Enter a custom focus lock duration between 5 and 43200 minutes (30 days).", "Warning");
            return;
        }

        if (!Confirm("Confirm Commitment Lock", $"Lock Focus Session for {mins} minutes ({FormatRemaining(TimeSpan.FromMinutes(mins))})? This cannot be cancelled early."))
        {
            return;
        }

        await SendMutationAsync(IpcCommandType.LockFocusSession, DateTimeOffset.UtcNow.AddMinutes(mins), cancellationToken);
    }

    [RelayCommand]
    private async Task ApplyAdminDemotionAsync(CancellationToken cancellationToken)
    {
        if (DemoteAdminWhileLocked &&
            !_localPolicy.Configuration.Shields.DemoteAdminWhileLocked &&
            !Confirm("Confirm Admin Demotion", "Enabling Standard-User Demotion removes your user account from BUILTIN\\Administrators while locked. Restoring admin requires a cooldown or emergency passcode. Continue?"))
        {
            return;
        }

        await SendMutationAsync(IpcCommandType.SetDemoteAdminWhileLocked, DemoteAdminWhileLocked, cancellationToken);
    }

    [RelayCommand]
    private async Task ApplyOsTamperLocksAsync(CancellationToken cancellationToken)
    {
        var cur = _localPolicy.Configuration.Shields.OsTamperLocks;
        var enablingLock =
            (DisableTaskManager && !cur.DisableTaskManager) ||
            (DisableRegistryTools && !cur.DisableRegistryTools) ||
            (HideRunDialog && !cur.HideRunDialog) ||
            (DisableControlPanelAndSettings && !cur.DisableControlPanelAndSettings) ||
            (SelectedCommandPromptLock != CommandPromptLockMode.Off && cur.CommandPromptLock == CommandPromptLockMode.Off);

        if (enablingLock &&
            !Confirm("Confirm OS Tamper Locks", "Enabling Windows OS Tamper Locks disables Task Manager, Registry Editor, Win+R, Control Panel/Settings, or CMD across HKLM and all user hives. Reverting requires Critical cooldown. Continue?"))
        {
            return;
        }

        var opts = new OsTamperLockOptions
        {
            DisableTaskManager = DisableTaskManager,
            DisableRegistryTools = DisableRegistryTools,
            CommandPromptLock = SelectedCommandPromptLock,
            HideRunDialog = HideRunDialog,
            DisableControlPanelAndSettings = DisableControlPanelAndSettings,
            ExemptShellAndAdminTokens = SplitTokens(ExemptShellTokensInput),
            CustomBlockedProcessTokens = SplitTokens(CustomBlockedProcessTokensInput)
        };
        await SendMutationAsync(IpcCommandType.SetOsTamperLocks, opts, cancellationToken);
    }

    [RelayCommand]
    private async Task ApplyAppLockerOptionsAsync(CancellationToken cancellationToken)
    {
        if (SelectedAppLockerMode == AppLockerEnforcementMode.Enforce &&
            _localPolicy.Configuration.Shields.AppLocker.Mode != AppLockerEnforcementMode.Enforce &&
            !Confirm("Confirm AppLocker Enforce Mode", "Switching AppLocker to Enforce mode blocks non-exempt executables at kernel launch (Pro/Enterprise/Education). Reverting requires cooldown. Continue?"))
        {
            return;
        }

        var opts = new AppLockerOptions
        {
            Mode = SelectedAppLockerMode,
            BlockUnmanagedBrowsers = AppLockerBlockUnmanagedBrowsers,
            BlockAlwaysBlockedApps = AppLockerBlockAlwaysBlockedApps,
            BlockShellsAndAdminTools = AppLockerBlockShells,
            CustomDenyPaths = SplitTokens(AppLockerCustomDenyPathsInput),
            CustomAllowPaths = SplitTokens(AppLockerCustomAllowPathsInput)
        };
        await SendMutationAsync(IpcCommandType.SetAppLockerOptions, opts, cancellationToken);
    }

    [RelayCommand]
    private Task RequestTemporaryAdminWindowAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.RequestTemporaryAdminWindow, 15, cancellationToken);

    [RelayCommand]
    private async Task RequestUninstallAsync(CancellationToken cancellationToken)
    {
        if (!Confirm("Confirm Uninstall Request", "Request uninstall authorization? Under active protections this queues at Critical cooldown (or can be overridden with your emergency passcode) so service cleanup can proceed once confirmed."))
        {
            return;
        }

        await SendMutationAsync(IpcCommandType.RequestUninstall, true, cancellationToken);
    }

    [RelayCommand]
    private async Task ProtectFolderAsync(CancellationToken cancellationToken)
    {
        if (!ResourceProtectionPolicy.IsSafeProtectableFolderPath(FolderPathInput))
        {
            SetFeedback("Cannot protect Windows system roots, bare drives, or bare user profile directories.", "Warning");
            return;
        }

        var rawName = System.IO.Path.GetFileName(FolderPathInput.TrimEnd('\\', '/', ' '));
        var displayName = string.IsNullOrWhiteSpace(rawName) ? "Protected Folder" : rawName;
        await SendMutationAsync(
            IpcCommandType.ProtectFolder,
            new ProtectFolderDto(FolderPathInput.Trim(), displayName, SelectedFolderProtectionMode),
            cancellationToken);
    }

    [RelayCommand]
    private async Task UnprotectSelectedFolderAsync(CancellationToken cancellationToken)
    {
        if (SelectedProtectedFolder is null)
        {
            SetFeedback("Select a protected folder in the list first.", "Warning");
            return;
        }

        await SendMutationAsync(IpcCommandType.UnprotectFolder, SelectedProtectedFolder.Path, cancellationToken);
    }

    public async Task<bool> SetEmergencyPasscodeAsync(string newPasscode, string? currentPasscode, CancellationToken cancellationToken)
    {
        var trimmedNew = (newPasscode ?? string.Empty).Trim();
        if (trimmedNew.Length < 4)
        {
            SetFeedback("Enter a new emergency passcode of at least 4 characters.", "Warning");
            return false;
        }

        var trimmedCurrent = string.IsNullOrWhiteSpace(currentPasscode) ? null : currentPasscode.Trim();
        return await SendMutationAsync(
            IpcCommandType.SetPasscode,
            new SetPasscodeDto(trimmedNew, trimmedCurrent),
            cancellationToken);
    }

    public Task<bool> ClearEmergencyPasscodeAsync(string? currentPasscode, CancellationToken cancellationToken) =>
        SendMutationAsync(
            IpcCommandType.ClearPasscode,
            string.IsNullOrWhiteSpace(currentPasscode) ? null : currentPasscode.Trim(),
            cancellationToken);

    public async Task<bool> OverrideSelectedPendingAsync(string passcode, CancellationToken cancellationToken)
    {
        if (SelectedPendingChange is null)
        {
            SetFeedback("Select a pending change to override.", "Warning");
            return false;
        }

        if (string.IsNullOrWhiteSpace(passcode))
        {
            SetFeedback("Enter your emergency passcode to override.", "Warning");
            return false;
        }

        return await SendMutationAsync(
            IpcCommandType.OverridePendingChange,
            new OverridePendingChangeDto(SelectedPendingChange.Id, passcode.Trim()),
            cancellationToken);
    }

    [RelayCommand]
    private void DismissFeedback()
    {
        _feedbackCts?.Cancel();
        IsFeedbackVisible = false;
    }

    public void ReportUiError(Exception ex) => SetFeedback($"UI error: {ex.Message}", "Error");

    private bool Confirm(string title, string message) =>
        ConfirmAction?.Invoke(title, message) ?? true;

    private void SetFeedback(string message, string tone)
    {
        _feedbackCts?.Cancel();
        _feedbackCts?.Dispose();
        _feedbackCts = null;

        ActionFeedbackMessage = message;
        FeedbackTone = tone;
        IsFeedbackVisible = true;

        if (tone is "Success" or "Info")
        {
            var cts = new CancellationTokenSource();
            _feedbackCts = cts;
            _ = AutoDismissFeedbackAsync(cts);
        }
    }

    private async Task AutoDismissFeedbackAsync(CancellationTokenSource cts)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(8), cts.Token);
            if (!cts.IsCancellationRequested)
            {
                IsFeedbackVisible = false;
            }
        }
        catch (OperationCanceledException)
        {
            // Superseded by newer feedback or manual dismiss.
        }
    }

    private Task<IpcResponse> SendSingleAsync<T>(IpcCommandType command, T payload, CancellationToken cancellationToken) =>
        _ipcClient.SendAsync(
            new IpcRequest(Guid.NewGuid(), command, JsonSerializer.Serialize(payload, PolicyEngineJson.Options)),
            cancellationToken);

    private async Task<bool> SendMutationAsync<T>(IpcCommandType command, T payload, CancellationToken cancellationToken)
    {
        if (IsBusy) return false;
        await _ipcGate.WaitAsync(cancellationToken);
        IsBusy = true;
        try
        {
            var resp = await SendSingleAsync(command, payload, cancellationToken);
            var msg = resp.Message ?? (resp.Ok ? "Applied." : "Failed.");
            var tone = !resp.Ok
                ? "Error"
                : msg.Contains("queued", StringComparison.OrdinalIgnoreCase) || msg.Contains("cooldown", StringComparison.OrdinalIgnoreCase)
                    ? "Warning"
                    : "Success";
            SetFeedback(msg, tone);
            if (resp.Ok)
            {
                await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
            }

            return resp.Ok;
        }
        catch (Exception ex)
        {
            SetFeedback($"IPC error: {ex.Message}", "Error");
            return false;
        }
        finally
        {
            IsBusy = false;
            _ipcGate.Release();
        }
    }

    private static HashSet<string> SplitTokens(string raw) =>
        raw.Split([',', ';', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

    private void ApplyPolicySnapshot(PolicyEngine snapshot, bool overwriteUserEdits)
    {
        _localPolicy = snapshot;

        HasEmergencyPasscode = snapshot.PasscodeDigest is not null;
        PasscodeStatusText = HasEmergencyPasscode
            ? "Emergency passcode configured (5-attempt lockout protection active)"
            : "No emergency passcode configured yet";

        var shields = snapshot.Configuration.Shields;
        TempAdminStatusText = shields.TemporaryAdminWindowUntil is { } adminUntil && adminUntil > DateTimeOffset.UtcNow
            ? $"Temporary Admin Window active ({FormatRemaining(adminUntil - DateTimeOffset.UtcNow)})"
            : string.Empty;

        var ab = snapshot.Configuration.AppBlocker;
        var remainingBudgetSecs = Math.Max(0, ab.DailyAllowance.DailyBudgetMinutes * 60 - ab.ActiveAllowanceLease.SecondsUsedToday);
        DailyAllowanceStatusText = !ab.DailyAllowance.Enabled
            ? "Daily Allowance is disabled."
            : ab.ActiveAllowanceLease.IsActive(DateTimeOffset.UtcNow)
                ? $"Allowance Break ACTIVE ({FormatRemaining(ab.ActiveAllowanceLease.ActiveUntil!.Value - DateTimeOffset.UtcNow)})"
                : $"Budget remaining today: {remainingBudgetSecs / 60}m {remainingBudgetSecs % 60}s of {ab.DailyAllowance.DailyBudgetMinutes}m";

        TotalProcessBlocks = snapshot.Stats.TotalProcessBlocks;
        TotalKeywordBlocks = snapshot.Stats.TotalKeywordBlocks;
        TotalTamperBlocks = snapshot.Stats.TotalTamperBlocks;

        // Always update live read-only collections without UI flicker (preserving selection by Id/Path when possible).
        var selectedPendingId = SelectedPendingChange?.Id;
        SyncCollection(PendingChanges, snapshot.PendingChanges, p => p.Id);
        if (selectedPendingId is { } pid)
        {
            SelectedPendingChange = PendingChanges.FirstOrDefault(p => p.Id == pid);
        }

        var selectedFolderPath = SelectedProtectedFolder?.Path;
        SyncCollection(ProtectedFolders, snapshot.Configuration.ResourceProtection.ProtectedFolders, f => f.Path, StringComparer.OrdinalIgnoreCase);
        if (selectedFolderPath is not null)
        {
            SelectedProtectedFolder = ProtectedFolders.FirstOrDefault(f =>
                string.Equals(f.Path, selectedFolderPath, StringComparison.OrdinalIgnoreCase));
        }

        SyncCollection(AuditEntries, snapshot.AuditLog.AsEnumerable().Reverse().ToList(), e => e.Id);
        SyncCollection(RecentBlockedEvents, snapshot.Stats.RecentBlockedEvents.AsEnumerable().Reverse().ToList(), e => e.Id);
        ConfirmSelectedPendingCommand.NotifyCanExecuteChanged();

        // During background 5s auto-refresh, don't clobber unsaved form inputs the user is actively typing!
        if (!overwriteUserEdits)
        {
            return;
        }

        StandardDelayMinutesText = ((int)Math.Round(snapshot.Cooldown.StandardDelay.TotalMinutes)).ToString(CultureInfo.InvariantCulture);
        CriticalDelayHoursText = snapshot.Cooldown.CriticalMinimumDelay.TotalHours.ToString("0.#", CultureInfo.InvariantCulture);
        PermitDirectTightening = snapshot.Cooldown.PermitDirectTightening;

        DemoteAdminWhileLocked = shields.DemoteAdminWhileLocked;
        ServiceDaclHardeningEnabled = shields.ServiceDaclHardeningEnabled;
        SafeModeRegistrationEnabled = shields.SafeModeRegistrationEnabled;
        SystemTimeAndAuthProtectionEnabled = shields.SystemTimeAndAuthProtectionEnabled;
        BlockShellsAndAdminToolsWhenLocked = shields.BlockShellsAndAdminToolsWhenLocked;
        LockEnforcementFilesImmutable = shields.LockEnforcementFilesImmutable;
        BlockVpnAndProxyAppsWhenLocked = shields.BlockVpnAndProxyAppsWhenLocked;
        ProtectSensitiveSettingsPanesWhenLocked = shields.ProtectSensitiveSettingsPanesWhenLocked;
        BlockedSettingsItemsInput = string.Join(", ", shields.BlockedSettingsItems.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));

        var osLocks = shields.OsTamperLocks;
        DisableTaskManager = osLocks.DisableTaskManager;
        DisableRegistryTools = osLocks.DisableRegistryTools;
        SelectedCommandPromptLock = osLocks.CommandPromptLock;
        HideRunDialog = osLocks.HideRunDialog;
        DisableControlPanelAndSettings = osLocks.DisableControlPanelAndSettings;
        ExemptShellTokensInput = string.Join(", ", osLocks.ExemptShellAndAdminTokens);
        CustomBlockedProcessTokensInput = string.Join(", ", osLocks.CustomBlockedProcessTokens);

        var appLocker = shields.AppLocker;
        SelectedAppLockerMode = appLocker.Mode;
        AppLockerBlockUnmanagedBrowsers = appLocker.BlockUnmanagedBrowsers;
        AppLockerBlockAlwaysBlockedApps = appLocker.BlockAlwaysBlockedApps;
        AppLockerBlockShells = appLocker.BlockShellsAndAdminTools;
        AppLockerCustomDenyPathsInput = string.Join(", ", appLocker.CustomDenyPaths);
        AppLockerCustomAllowPathsInput = string.Join(", ", appLocker.CustomAllowPaths);

        var dns = snapshot.Configuration.Dns;
        DnsEnforcementEnabled = dns.Enabled;
        if (dns.Provider.Kind == DnsProviderKind.CustomDoH)
        {
            UseCustomDohProvider = true;
            CustomDohNameInput = dns.Provider.DisplayName;
            CustomDohUrlInput = dns.Provider.ServerUrl;
            CustomDohIpsInput = string.Join(", ", dns.Provider.ServerAddresses);
        }
        else
        {
            UseCustomDohProvider = false;
            SelectedDnsProvider = DnsPresets.FirstOrDefault(p => p.Kind == dns.Provider.Kind) ?? DnsProvider.CleanBrowsingFamily;
        }
        SelectedFirewallMode = dns.FirewallMode;
        AutoBindInterfaceDns = dns.AutoBindInterfaceDns;
        EnforceSafeSearchAtDns = dns.EnforceSafeSearchAtDns;
        BlockQuicAndDohBypassIps = dns.BlockQuicAndDohBypassIps;
        DisableSmhnr = dns.DisableSmartMultiHomedNameResolution;
        CaptivePortalBypassAllowed = dns.CaptivePortalBypassAllowed;
        RemoteListsEnabled = snapshot.Configuration.RemoteLists.Enabled;

        var wf = snapshot.Configuration.WebFilter;
        BlockedDomainsInput = string.Join(", ", wf.BlockedDomains.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        AllowedWebPatternsInput = string.Join(", ", wf.AllowedWebPatterns.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        BlockedKeywordsInput = string.Join(", ", wf.BlockedKeywords.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        IgnoredKeywordsInput = string.Join(", ", wf.IgnoredKeywords.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        SafeSearchEnforced = wf.SafeSearchEnforced;
        HostsProtectionEnabled = wf.HostsProtectionEnabled;
        SelectedSearchEngineMode = wf.SearchEngineMode;
        SelectedKeywordScope = wf.KeywordScope;

        foreach (var item in CategoryPackItems)
        {
            item.IsEnabled = wf.EnabledCategoryPacks.Contains(item.Pack);
        }

        var mixedLookup = wf.MixedServiceBlocks.ToDictionary(m => m.Service, m => m.Scope);
        foreach (var item in MixedServiceItems)
        {
            item.Scope = mixedLookup.TryGetValue(item.Service, out var sc) ? sc : MixedServiceScope.Off;
        }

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
        BlockInstallerDownloads = bh.BlockInstallerDownloads;
        LockSafeSearchUrlParameters = bh.LockSafeSearchUrlParameters;
        SelectedYouTubeMode = bh.YouTubeMode;
        ForcedExtensionsInput = string.Join(", ", bh.ForcedExtensions.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));

        SelectedNewAppGuard = ab.NewAppGuard;
        FocusModeEnabled = ab.FocusModeEnabled;
        AlwaysBlockedAppsInput = string.Join(", ", ab.AlwaysBlockedAppIdentifiers.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        FocusBlockedAppsInput = string.Join(", ", ab.BlockedAppIdentifiers.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        ApprovedAppsInput = string.Join(", ", ab.ApprovedAppIdentifiers.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));

        ScheduleEnabled = ab.DailySchedule.Enabled;
        ScheduleStartHourText = ab.DailySchedule.StartHour.ToString();
        ScheduleStartMinuteText = ab.DailySchedule.StartMinute.ToString();
        ScheduleEndHourText = ab.DailySchedule.EndHour.ToString();
        ScheduleEndMinuteText = ab.DailySchedule.EndMinute.ToString();
        ScheduleInternetBlackout = ab.DailySchedule.EnforcesInternetBlackout;
        ScheduleFocusAppsAndWeb = ab.DailySchedule.EnforcesFocusAppsAndWeb;

        DailyAllowanceEnabled = ab.DailyAllowance.Enabled;
        DailyAllowanceBudgetMinutesText = ab.DailyAllowance.DailyBudgetMinutes.ToString(CultureInfo.InvariantCulture);
        DailyAllowanceEligibleAppsInput = string.Join(", ", ab.DailyAllowance.EligibleAppIdentifiers.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
    }

    private static void SyncCollection<T, TKey>(
        ObservableCollection<T> target,
        IList<T> source,
        Func<T, TKey> keySelector,
        IEqualityComparer<TKey>? comparer = null) where TKey : notnull
    {
        comparer ??= EqualityComparer<TKey>.Default;
        if (target.Count == source.Count)
        {
            var sameKeys = true;
            for (var i = 0; i < target.Count; i++)
            {
                if (!comparer.Equals(keySelector(target[i]), keySelector(source[i])))
                {
                    sameKeys = false;
                    break;
                }
            }

            if (sameKeys)
            {
                for (var i = 0; i < target.Count; i++)
                {
                    if (!EqualityComparer<T>.Default.Equals(target[i], source[i]))
                    {
                        target[i] = source[i];
                    }
                }

                return;
            }
        }

        target.Clear();
        foreach (var item in source)
        {
            target.Add(item);
        }
    }
}
