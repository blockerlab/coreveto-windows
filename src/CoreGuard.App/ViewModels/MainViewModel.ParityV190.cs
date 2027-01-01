using System.Collections.ObjectModel;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;

namespace CoreGuard.App.ViewModels;

public sealed partial class DistractionPresetItem(DistractionRemovalPreset preset) : ObservableObject
{
    public DistractionRemovalPreset Preset { get; } = preset;
    public string DisplayName => Preset.DisplayName();
    public string Summary => Preset.Summary();

    [ObservableProperty]
    private bool _isEnabled;
}

public sealed record BlockSetDisplayItem(
    IndependentBlockSet BlockSet,
    string DisplayName,
    string ScopeSummary,
    string BudgetSummary,
    string StatusText,
    bool IsCurrentlyEnforcing);

public sealed record HabitHeatmapCellView(
    int Weekday,
    int Hour,
    int EpisodeCount,
    string Tooltip,
    double Intensity);

public sealed record HabitTriggerView(
    string DisplayTarget,
    string CategoryLabel,
    int EpisodeCount,
    int RawEventCount);

public sealed partial class MainViewModel
{
    private readonly HashSet<string> _seenExtensionTamperIds = new(StringComparer.OrdinalIgnoreCase);
    private bool _distractionPresetHandlersWired;

    private void EnsureDistractionPresetHandlersWired()
    {
        if (_distractionPresetHandlersWired)
        {
            return;
        }

        _distractionPresetHandlersWired = true;
        foreach (var item in DistractionPresetItems)
        {
            item.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(DistractionPresetItem.IsEnabled) && !_isHydratingSnapshot)
                {
                    MarkDirtySection("BrowserHardening");
                }
            };
        }
    }

    // --- NET-03: Community DNS Lists ---
    [ObservableProperty] private bool _syncHageziMultiPro;
    [ObservableProperty] private bool _syncHageziGambling;
    [ObservableProperty] private bool _syncHageziThreatIntel;
    [ObservableProperty] private bool _syncOisdBig;

    // --- UX-08 / EXT-01: Distraction Presets & Companion Media Rules ---
    public ObservableCollection<DistractionPresetItem> DistractionPresetItems { get; } =
        new(DistractionRemovalPresetExtensions.All.Select(p => new DistractionPresetItem(p)));

    public ObservableCollection<BrowserMediaRule> BrowserMediaRules { get; } = [];
    public IReadOnlyList<BrowserBlockPageStyle> BlockPageStyleOptions { get; } =
        [BrowserBlockPageStyle.Standard, BrowserBlockPageStyle.Simple, BrowserBlockPageStyle.Blank];

    [ObservableProperty] private BrowserBlockPageStyle _selectedBlockPageStyle = BrowserBlockPageStyle.Standard;
    [ObservableProperty] private string _newMediaRuleHostInput = string.Empty;
    [ObservableProperty] private BrowserMediaRuleAction _newMediaRuleAction = BrowserMediaRuleAction.BlockMedia;
    [ObservableProperty] private string _newMediaRuleSelectorsInput = string.Empty;
    public IReadOnlyList<BrowserMediaRuleAction> MediaRuleActionOptions { get; } =
    [
        BrowserMediaRuleAction.BlockMedia,
        BrowserMediaRuleAction.BlockImagesOnly,
        BrowserMediaRuleAction.BlockVideoAndAudio,
        BrowserMediaRuleAction.AllowMedia,
        BrowserMediaRuleAction.BlotSelectors
    ];

    // --- SEC-14: Extension Tamper Watchdog Alerts ---
    public ObservableCollection<BrowserExtensionTamperAlert> ActiveExtensionTamperAlerts { get; } = [];
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NeedsAttentionCount), nameof(HasNeedsAttention))]
    private bool _hasExtensionTamperAlerts;
    [ObservableProperty] private string _extensionTamperSummaryText = string.Empty;

    // --- UX-06: Independent Block Sets & Rolling Budgets ---
    public ObservableCollection<BlockSetDisplayItem> IndependentBlockSetItems { get; } = [];
    [ObservableProperty] private string _newBlockSetNameInput = string.Empty;
    [ObservableProperty] private string _newBlockSetDomainsInput = string.Empty;
    [ObservableProperty] private string _newBlockSetAppsInput = string.Empty;
    [ObservableProperty] private BlockSetBudgetKind _newBlockSetBudgetKind = BlockSetBudgetKind.Rolling;
    [ObservableProperty] private string _newBlockSetAllowedMinutesText = "10";
    [ObservableProperty] private string _newBlockSetWindowMinutesText = "60";
    [ObservableProperty] private DelayTier _newBlockSetCooldownTier = DelayTier.Standard;
    public IReadOnlyList<BlockSetBudgetKind> BlockSetBudgetKindOptions { get; } =
        [BlockSetBudgetKind.AlwaysBlock, BlockSetBudgetKind.Daily, BlockSetBudgetKind.Rolling];
    public IReadOnlyList<DelayTier> BlockSetCooldownTierOptions { get; } =
        [DelayTier.Standard, DelayTier.Critical];

    // --- UX-07: Frozen Screen Lock ---
    [ObservableProperty] private bool _scheduleScreenLock;
    [ObservableProperty] private bool _isFrozenScreenActive;
    [ObservableProperty] private string _frozenScreenStatusText = "Inactive";
    [ObservableProperty] private string _customFrozenMinutesText = "60";
    [ObservableProperty] private string _frozenUnlockPasscodeInput = string.Empty;

    // --- UX-05: Local-First Habit Insights ---
    [ObservableProperty] private bool _showHabitInsightsTab;
    public bool ShowAuditEventsTab => !ShowHabitInsightsTab;
    [ObservableProperty] private bool _hideRawTargetsInInsights;
    [ObservableProperty] private int _habitTotalEpisodes;
    [ObservableProperty] private int _habitCooldownSaves;
    [ObservableProperty] private string _habitPeakWindowText = "No clear peak window yet";
    public ObservableCollection<HabitHeatmapCellView> HabitHeatmapCells { get; } = [];
    public ObservableCollection<HabitTriggerView> HabitTopTriggers { get; } = [];
    public ObservableCollection<HabitCoachingSuggestion> HabitCoachingSuggestions { get; } = [];

    partial void OnHideRawTargetsInInsightsChanged(bool value) => RefreshHabitInsights();

    partial void OnShowHabitInsightsTabChanged(bool value)
    {
        OnPropertyChanged(nameof(ShowAuditEventsTab));
        if (value)
        {
            RefreshHabitInsights();
        }
    }

    private void ApplyParityStatusSnapshot(ServiceStatusSnapshot status)
    {
        var alerts = (status.ActiveExtensionTamperAlerts ?? []).ToList();
        SyncCollection(ActiveExtensionTamperAlerts, alerts, a => a.Id, StringComparer.OrdinalIgnoreCase);
        HasExtensionTamperAlerts = ActiveExtensionTamperAlerts.Count > 0;
        ExtensionTamperSummaryText = HasExtensionTamperAlerts
            ? string.Join(" | ", ActiveExtensionTamperAlerts.Select(a => $"{a.BrowserDisplayName} ({a.ProfileName}): {a.ExtensionDisplayName}"))
            : string.Empty;

        foreach (var alert in alerts)
        {
            if (_seenExtensionTamperIds.Add(alert.Id))
            {
                NewBlockedEventToast?.Invoke(
                    new BlockedEventRecord(
                        Guid.NewGuid(),
                        alert.DetectedAtUtc,
                        BlockedEventKind.TamperAttempt,
                        alert.BrowserDisplayName,
                        alert.Detail),
                    _localPolicy.Configuration.BlockNotificationMode);
            }
        }

        if (alerts.Count == 0 && _seenExtensionTamperIds.Count > 0)
        {
            _seenExtensionTamperIds.Clear();
        }

        var frozen = status.FrozenScreen;
        IsFrozenScreenActive = frozen?.IsActive == true;
        if (frozen?.IsActive == true)
        {
            FrozenScreenStatusText = frozen.LockedUntilUtc is { } until
                ? $"{frozen.ReasonText ?? "Frozen Screen Active"} until {until.ToLocalTime():t}"
                : (frozen.ReasonText ?? "Frozen Screen Active");
        }
        else if (frozen?.BootGraceRemainingSeconds is { } grace && grace > 0)
        {
            FrozenScreenStatusText = $"Boot grace active ({Math.Ceiling(grace):F0}s remaining)";
        }
        else
        {
            FrozenScreenStatusText = "Inactive";
        }

        RebuildIndependentBlockSetItems(status.BlockSetStatuses ?? []);
    }

    private void HydrateParitySections(PolicyEngine snapshot, bool overwriteUserEdits)
    {
        EnsureDistractionPresetHandlersWired();
        if (overwriteUserEdits)
        {
            bool ShouldHydrateParity(string section) =>
                !_preserveUnsavedOtherSections || !_dirtySections.Contains(section);

            if (ShouldHydrateParity("CommunityDns"))
            {
                var rl = snapshot.Configuration.RemoteLists;
                SyncHageziMultiPro = rl.SyncHageziMultiPro;
                SyncHageziGambling = rl.SyncHageziGambling;
                SyncHageziThreatIntel = rl.SyncHageziThreatIntel;
                SyncOisdBig = rl.SyncOisdBig;
            }

            if (ShouldHydrateParity("BrowserHardening"))
            {
                var bh = snapshot.Configuration.BrowserHardening;
                foreach (var item in DistractionPresetItems)
                {
                    item.IsEnabled = bh.DistractionRemovalPresets.Contains(item.Preset);
                }

                SelectedBlockPageStyle = bh.BlockPageStyle;
                CompanionExtensionIdInput = bh.CompanionExtensionId ?? string.Empty;
                SyncCollection(BrowserMediaRules, bh.MediaRules, r => r.Id);
            }
        }

        if (ShowHabitInsightsTab)
        {
            RefreshHabitInsights();
        }
    }

    private void RebuildIndependentBlockSetItems(IReadOnlyList<BlockSetRuntimeStatus> statuses)
    {
        var statusById = statuses.ToDictionary(s => s.BlockSetId);
        var items = new List<BlockSetDisplayItem>();
        foreach (var bs in _localPolicy.Configuration.AppBlocker.IndependentBlockSets)
        {
            statusById.TryGetValue(bs.Id, out var st);
            var scopeParts = new List<string>();
            if (bs.BlockedDomains.Count > 0) scopeParts.Add($"{bs.BlockedDomains.Count} domain(s)");
            if (bs.BlockedApps.Count > 0) scopeParts.Add($"{bs.BlockedApps.Count} app(s)");
            var scopeSummary = scopeParts.Count > 0 ? string.Join(", ", scopeParts) : "Empty";

            string statusText;
            if (!bs.Enabled)
            {
                statusText = "Disabled";
            }
            else if (st is null)
            {
                statusText = "Ready";
            }
            else if (st.IsCurrentlyEnforcing)
            {
                statusText = st.NextAllowanceAvailableInSeconds is { } retry && retry > 0
                    ? $"Blocking (next allowance in {Math.Ceiling(retry / 60.0):F0}m)"
                    : "Blocking now";
            }
            else if (st.BudgetSeconds is { } bSec)
            {
                var usedMin = Math.Round(st.UsedSecondsInWindow / 60.0, 1);
                var budgetMin = Math.Round(bSec / 60.0, 0);
                statusText = $"{usedMin:0.#}m / {budgetMin:0}m used";
            }
            else
            {
                statusText = st.IsScheduleActive ? "Active" : "Outside schedule";
            }

            items.Add(new BlockSetDisplayItem(
                bs,
                bs.Name,
                scopeSummary,
                bs.Budget.DisplaySummary(),
                statusText,
                st?.IsCurrentlyEnforcing == true));
        }

        IndependentBlockSetItems.Clear();
        foreach (var item in items)
        {
            IndependentBlockSetItems.Add(item);
        }
    }

    [RelayCommand]
    private Task SaveCommunityDnsFeedsAsync(CancellationToken cancellationToken) =>
        SaveCommunityDnsFeedsCoreAsync(cancellationToken);

    private Task<bool> SaveCommunityDnsFeedsCoreAsync(CancellationToken cancellationToken)
    {
        var dto = new SetRemoteCommunityFeedsDto(
            SyncHageziMultiPro,
            SyncHageziGambling,
            SyncHageziThreatIntel,
            SyncOisdBig);
        return SendMutationAsync(IpcCommandType.SetRemoteCommunityFeeds, dto, cancellationToken);
    }

    [RelayCommand]
    private void AddBrowserMediaRule()
    {
        var host = string.IsNullOrWhiteSpace(NewMediaRuleHostInput) ? "*" : NewMediaRuleHostInput.Trim();
        var selectors = NewMediaRuleSelectorsInput
            .Split([',', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        var rule = new BrowserMediaRule
        {
            HostPattern = host,
            Action = NewMediaRuleAction,
            CssSelectors = selectors
        }.Normalized();
        BrowserMediaRules.Add(rule);
        MarkDirtySection("BrowserHardening");
        NewMediaRuleHostInput = string.Empty;
        NewMediaRuleSelectorsInput = string.Empty;
    }

    [RelayCommand]
    private void RemoveBrowserMediaRule(BrowserMediaRule? rule)
    {
        if (rule is not null)
        {
            BrowserMediaRules.Remove(rule);
            MarkDirtySection("BrowserHardening");
        }
    }

    [RelayCommand]
    private Task AddIndependentBlockSetAsync(CancellationToken cancellationToken)
    {
        var name = string.IsNullOrWhiteSpace(NewBlockSetNameInput) ? "Focus Set" : NewBlockSetNameInput.Trim();
        var domains = SplitRulesSmart(NewBlockSetDomainsInput);
        var apps = SplitRulesSmart(NewBlockSetAppsInput);
        BlockSetBudget budget;
        if (NewBlockSetBudgetKind == BlockSetBudgetKind.Daily)
        {
            if (!int.TryParse(NewBlockSetAllowedMinutesText, out var allowedDaily) || allowedDaily is < 1 or > 240)
            {
                ActionFeedbackMessage = "Enter a valid daily budget between 1 and 240 minutes.";
                return Task.CompletedTask;
            }

            budget = BlockSetBudget.Daily(allowedDaily);
        }
        else if (NewBlockSetBudgetKind == BlockSetBudgetKind.Rolling)
        {
            if (!int.TryParse(NewBlockSetAllowedMinutesText, out var allowedRoll) ||
                !int.TryParse(NewBlockSetWindowMinutesText, out var windowRoll) ||
                windowRoll is < 2 or > 1440 ||
                allowedRoll < 1 ||
                allowedRoll >= windowRoll)
            {
                ActionFeedbackMessage = "For Rolling budgets, enter Window (2–1440m) and Allowed (1 to Window-1 min).";
                return Task.CompletedTask;
            }

            budget = BlockSetBudget.Rolling(allowedRoll, windowRoll);
        }
        else
        {
            budget = BlockSetBudget.AlwaysBlock();
        }
        var bs = new IndependentBlockSet
        {
            Name = name,
            Enabled = true,
            BlockedDomains = domains,
            BlockedApps = apps,
            Budget = budget,
            CooldownTier = NewBlockSetCooldownTier
        }.Normalized();

        NewBlockSetNameInput = string.Empty;
        NewBlockSetDomainsInput = string.Empty;
        NewBlockSetAppsInput = string.Empty;
        return SendMutationAsync(IpcCommandType.UpsertIndependentBlockSet, new UpsertIndependentBlockSetDto(bs), cancellationToken);
    }

    [RelayCommand]
    private Task RemoveIndependentBlockSetAsync(BlockSetDisplayItem? item, CancellationToken cancellationToken)
    {
        if (item is null)
        {
            return Task.CompletedTask;
        }

        return SendMutationAsync(
            IpcCommandType.RemoveIndependentBlockSet,
            new RemoveIndependentBlockSetDto(item.BlockSet.Id),
            cancellationToken);
    }

    [RelayCommand]
    private Task LockFrozenScreen30mAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.LockFrozenScreen, new LockFrozenScreenDto(DateTimeOffset.UtcNow.AddMinutes(30)), cancellationToken);

    [RelayCommand]
    private Task LockFrozenScreen1hAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.LockFrozenScreen, new LockFrozenScreenDto(DateTimeOffset.UtcNow.AddHours(1)), cancellationToken);

    [RelayCommand]
    private Task LockFrozenScreen2hAsync(CancellationToken cancellationToken) =>
        SendMutationAsync(IpcCommandType.LockFrozenScreen, new LockFrozenScreenDto(DateTimeOffset.UtcNow.AddHours(2)), cancellationToken);

    [RelayCommand]
    private Task LockFrozenScreenCustomAsync(CancellationToken cancellationToken)
    {
        if (!int.TryParse(CustomFrozenMinutesText, out var mins) || mins <= 0)
        {
            ActionFeedbackMessage = "Enter a valid number of minutes (1–1440).";
            return Task.CompletedTask;
        }

        var clamped = Math.Clamp(mins, 1, 1440);
        return SendMutationAsync(IpcCommandType.LockFrozenScreen, new LockFrozenScreenDto(DateTimeOffset.UtcNow.AddMinutes(clamped)), cancellationToken);
    }

    [RelayCommand]
    private async Task UnlockFrozenScreenAsync(CancellationToken cancellationToken)
    {
        await UnlockFrozenScreenWithPasscodeAsync(FrozenUnlockPasscodeInput, cancellationToken);
    }

    public async Task<bool> UnlockFrozenScreenWithPasscodeAsync(string passcode, CancellationToken cancellationToken = default)
    {
        var resp = await _ipcClient.UnlockFrozenScreenAsync(passcode, cancellationToken);
        ActionFeedbackMessage = resp.Message ?? (resp.Ok ? "Frozen Screen unlocked." : "Unlock failed.");
        if (resp.Ok)
        {
            FrozenUnlockPasscodeInput = string.Empty;
        }

        await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
        return resp.Ok;
    }

    [RelayCommand]
    private void ShowAuditEventsView() => ShowHabitInsightsTab = false;

    [RelayCommand]
    private void ShowHabitInsightsView() => ShowHabitInsightsTab = true;

    public void RefreshHabitInsights()
    {
        var report = HabitInsightsEngine.Analyze(
            _localPolicy.Stats.RecentBlockedEvents,
            _localPolicy.AuditLog,
            _localPolicy.Configuration);

        HabitTotalEpisodes = report.TotalEpisodes;
        HabitCooldownSaves = report.CooldownSavesCount;
        if (report.PeakWindow is { } pw)
        {
            var pct = (int)Math.Round(pw.Share * 100);
            HabitPeakWindowText = $"{pw.StartHour:00}:00–{pw.EndHour:00}:00 ({pct}% of episodes)";
        }
        else
        {
            HabitPeakWindowText = "No clear peak window yet";
        }

        var maxCount = Math.Max(1, report.HeatmapCells.Max(c => c.EpisodeCount));
        string[] dayNames = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        HabitHeatmapCells.Clear();
        foreach (var cell in report.HeatmapCells)
        {
            var intensity = cell.EpisodeCount == 0 ? 0.08 : 0.25 + (0.75 * cell.EpisodeCount / maxCount);
            var dayLabel = cell.Weekday is >= 1 and <= 7 ? dayNames[cell.Weekday - 1] : "?";
            HabitHeatmapCells.Add(new HabitHeatmapCellView(
                cell.Weekday,
                cell.Hour,
                cell.EpisodeCount,
                $"{dayLabel} {cell.Hour:00}:00 — {cell.EpisodeCount} episode(s)",
                intensity));
        }

        HabitTopTriggers.Clear();
        foreach (var tr in report.TopTriggers)
        {
            HabitTopTriggers.Add(new HabitTriggerView(
                HideRawTargetsInInsights ? tr.CategoryLabel : tr.Target,
                tr.CategoryLabel,
                tr.EpisodeCount,
                tr.RawEventCount));
        }

        HabitCoachingSuggestions.Clear();
        foreach (var sg in report.CoachingSuggestions)
        {
            HabitCoachingSuggestions.Add(sg);
        }
    }

    [RelayCommand]
    private async Task ApplyHabitCoachingAsync(HabitCoachingSuggestion? suggestion, CancellationToken cancellationToken)
    {
        if (suggestion is null)
        {
            return;
        }

        switch (suggestion.ActionKind)
        {
            case HabitCoachingActionKind.ScheduleBedtimeOrPeakLock:
            {
                var cur = _localPolicy.Configuration.AppBlocker.DailySchedule;
                var next = cur with
                {
                    Enabled = true,
                    StartHour = suggestion.SuggestedStartHour,
                    StartMinute = suggestion.SuggestedStartMinute,
                    EndHour = suggestion.SuggestedEndHour,
                    EndMinute = suggestion.SuggestedEndMinute,
                    ActiveWeekdays = [1, 2, 3, 4, 5, 6, 7],
                    EnforcesFocusAppsAndWeb = true
                };
                await SendMutationAsync(IpcCommandType.SetDailySchedule, next, cancellationToken);
                break;
            }
            case HabitCoachingActionKind.RaiseTamperProtectionStrict:
            {
                var sh = _localPolicy.Configuration.Shields;
                await SendMutationAsync(
                    IpcCommandType.SetShieldsCore,
                    sh with
                    {
                        ServiceDaclHardeningEnabled = true,
                        SafeModeRegistrationEnabled = true,
                        SystemTimeAndAuthProtectionEnabled = true,
                        LockEnforcementFilesImmutable = true,
                        ProtectSensitiveSettingsPanesWhenLocked = true,
                        CliSelfProtectionLevel = CliSelfProtectionLevel.Strict,
                        BlockShellsAndAdminToolsWhenLocked = true
                    },
                    cancellationToken);
                break;
            }
            case HabitCoachingActionKind.AddAlwaysBlockedApp when !string.IsNullOrWhiteSpace(suggestion.SuggestedAppIdentifier):
            {
                var curAb = _localPolicy.Configuration.AppBlocker;
                var always = new HashSet<string>(curAb.AlwaysBlockedAppIdentifiers, StringComparer.OrdinalIgnoreCase)
                {
                    suggestion.SuggestedAppIdentifier!
                };
                var dto = new AppBlockerUpdateDto(
                    curAb.NewAppGuard,
                    [.. always],
                    [.. curAb.BlockedAppIdentifiers],
                    [.. curAb.ApprovedAppIdentifiers],
                    curAb.FocusModeEnabled,
                    curAb.BlockUnsignedOrTamperedApps,
                    curAb.EffectiveUnsignedGuardMode,
                    curAb.UnsignedScope,
                    curAb.EffectiveNewAppGuardEnforcementMode,
                    curAb.LearningWindowPreset);
                await SendMutationAsync(IpcCommandType.SetAppBlocker, dto, cancellationToken);
                break;
            }
        }
    }

    public async Task ApplyStarterProfilePresetAsync(StarterProfilePreset preset, CancellationToken cancellationToken)
    {
        var json = StarterProfileCatalog.ExportJson(preset, DateTimeOffset.UtcNow);
        var resp = await _ipcClient.SendAsync(new IpcRequest(Guid.NewGuid(), IpcCommandType.ImportBackup, json), cancellationToken);
        ActionFeedbackMessage = resp.Message ?? (resp.Ok ? $"Applied '{StarterProfileCatalog.DisplayName(preset)}' profile." : "Could not apply starter profile.");
        await RefreshInternalAsync(isAutoRefresh: false, cancellationToken);
    }

    public StarterProfileDiffPreview PreviewStarterProfile(StarterProfilePreset preset) =>
        StarterProfileCatalog.PreviewDiff(preset, _localPolicy.Configuration, _localPolicy.Cooldown);

    public string ExportStarterProfileJson(StarterProfilePreset preset) =>
        StarterProfileCatalog.ExportJson(preset, DateTimeOffset.UtcNow);
}
