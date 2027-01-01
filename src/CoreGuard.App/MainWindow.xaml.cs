using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using CoreGuard.App.Services;
using CoreGuard.App.ViewModels;
using CoreGuard.Core.Models;
using Drawing = System.Drawing;
using Forms = System.Windows.Forms;

namespace CoreGuard.App;

public partial class MainWindow : Window
{
    private const int DwmwaUseImmersiveDarkModeBefore20H1 = 19;
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaCaptionColor = 35;
    private const int DwmwaTextColor = 36;

    // COLORREF uses 0x00BBGGRR byte order: #161A23 -> 0x00231A16, #F3F5F9 -> 0x00F9F5F3.
    private const uint DarkCaptionColorRef = 0x00231A16;
    private const uint LightCaptionTextRef = 0x00F9F5F3;

    private readonly MainViewModel _viewModel;
    private readonly DispatcherTimer _autoRefreshTimer;
    private readonly DispatcherTimer _countdownTimer;
    private readonly DispatcherTimer _pickerTimer;
    private readonly ScreenElementPickerService _screenPicker = new();
    private PickerHighlightWindow? _highlightOverlay;
    private BlockToastWindow? _blockToast;
    private KeywordWarningHudWindow? _keywordHud;
    private TrayFlyoutWindow? _trayFlyout;
    private Forms.NotifyIcon? _trayIcon;
    private Drawing.Icon? _trayCustomIcon;
    private Forms.ContextMenuStrip? _trayMenu;
    private Forms.ToolStripMenuItem? _trayStatusMenuItem;
    private Forms.ToolStripMenuItem? _trayInstallWindowMenuItem;
    private System.Windows.Controls.Primitives.Popup? _infoPopup;
    private bool _allowExit;
    private bool _isAutoRefreshing;
    private int _hiddenRefreshTicks;

    public MainWindow()
    {
        InitializeComponent();
        FitWithinWorkArea();

        _viewModel = new MainViewModel
        {
            ConfirmAction = (title, message) =>
                System.Windows.MessageBox.Show(this, message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes,
            CopyTextToClipboardRequested = text =>
                Dispatcher.Invoke(() => System.Windows.Clipboard.SetText(text)),
            RequestUnlockPauseConfirmationAsync = (summary, seconds, note) =>
                Dispatcher.InvokeAsync(() =>
                {
                    RestoreFromTray();
                    var dlg = new UnlockPauseDialog(summary, seconds, note) { Owner = this };
                    var ok = dlg.ShowDialog() == true;
                    return (ok, ok ? dlg.OptionalReflectionNote : (string?)null);
                }).Task
        };
        DataContext = _viewModel;
        _viewModel.NewBlockedEventToast += OnNewBlockedEventToast;
        _viewModel.TraySummaryUpdated += OnTraySummaryUpdated;
        _viewModel.TrayTransitionAlertRaised += OnTrayTransitionAlertRaised;
        _viewModel.PropertyChanged += OnViewModelPropertyChanged;

        _autoRefreshTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(5)
        };
        _autoRefreshTimer.Tick += OnAutoRefreshTick;

        _countdownTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(1)
        };
        _countdownTimer.Tick += OnCountdownTick;

        _pickerTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(100)
        };
        _pickerTimer.Tick += OnPickerTimerTick;

        InitializeTrayIcon();
        PreviewKeyDown += OnMainWindowPreviewKeyDown;
        Loaded += OnLoaded;
        Closing += OnWindowClosing;
        Closed += OnWindowClosed;
        Application.Current.SessionEnding += OnSessionEnding;
    }

    private void OnMainWindowPreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (System.Windows.Input.Keyboard.Modifiers == System.Windows.Input.ModifierKeys.Control &&
            (e.Key == System.Windows.Input.Key.K || e.Key == System.Windows.Input.Key.F))
        {
            SettingsSearchBox.Focus();
            SettingsSearchBox.SelectAll();
            e.Handled = true;
        }
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        ApplyDarkCaption(this);
    }

    private void FitWithinWorkArea()
    {
        var work = SystemParameters.WorkArea;
        if (work.Width <= 0 || work.Height <= 0)
        {
            return;
        }

        MinWidth = Math.Min(MinWidth, work.Width);
        MinHeight = Math.Min(MinHeight, work.Height);

        Width = Math.Max(MinWidth, Math.Min(980, work.Width - 24));
        Height = Math.Max(MinHeight, Math.Min(680, work.Height - 24));
        if (Width > work.Width) Width = work.Width;
        if (Height > work.Height) Height = work.Height;

        Left = Math.Max(work.Left, work.Left + (work.Width - Width) / 2.0);
        Top = Math.Max(work.Top, work.Top + (work.Height - Height) / 2.0);
    }

    public static void ApplyDarkCaption(Window window)
    {
        try
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            if (hwnd == nint.Zero)
            {
                return;
            }

            int useDark = 1;
            if (DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref useDark, sizeof(int)) != 0)
            {
                // Fallback for Windows 10 1809–1909 (builds 17763–18363).
                _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkModeBefore20H1, ref useDark, sizeof(int));
            }

            uint captionColor = DarkCaptionColorRef;
            _ = DwmSetWindowAttribute(hwnd, DwmwaCaptionColor, ref captionColor, sizeof(uint));

            uint textColor = LightCaptionTextRef;
            _ = DwmSetWindowAttribute(hwnd, DwmwaTextColor, ref textColor, sizeof(uint));
        }
        catch
        {
            // Older Windows 10 builds without DWMWA_CAPTION_COLOR ignore silently.
        }
    }

    private void InitializeTrayIcon()
    {
        try
        {
            var res = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/CoreGuard.ico"));
            if (res?.Stream is not null)
            {
                using var stream = res.Stream;
                _trayCustomIcon = new Drawing.Icon(stream);
            }

            _trayMenu = new Forms.ContextMenuStrip();
            _trayStatusMenuItem = new Forms.ToolStripMenuItem("CoreVeto: Connecting...") { Enabled = false };
            _trayMenu.Items.Add(_trayStatusMenuItem);
            _trayMenu.Items.Add(new Forms.ToolStripSeparator());
            _trayMenu.Items.Add("Open CoreVeto", null, (_, _) => _ = Dispatcher.InvokeAsync(RestoreFromTray));
            _trayInstallWindowMenuItem = new Forms.ToolStripMenuItem("Open 15m Install New App Window", null, (_, _) => _ = Dispatcher.InvokeAsync(async () =>
            {
                try
                {
                    if (_viewModel.IsInstallWindowActive)
                    {
                        await _viewModel.EndInstallWindowEarlyCommand.ExecuteAsync(null);
                    }
                    else
                    {
                        await _viewModel.RequestInstallWindowMinutesAsync(15);
                    }
                }
                catch (Exception ex)
                {
                    _viewModel.ReportUiError(ex);
                }
            }));
            _trayMenu.Items.Add(_trayInstallWindowMenuItem);
            _trayMenu.Items.Add("Sync Blocklists Now", null, (_, _) => _ = Dispatcher.InvokeAsync(async () =>
            {
                try
                {
                    await _viewModel.ForceSyncRemoteListsCommand.ExecuteAsync(null);
                }
                catch (Exception ex)
                {
                    _viewModel.ReportUiError(ex);
                }
            }));
            _trayMenu.Items.Add("Refresh Status", null, (_, _) => _ = Dispatcher.InvokeAsync(async () =>
            {
                try
                {
                    await _viewModel.RefreshStatusCommand.ExecuteAsync(null);
                }
                catch (Exception ex)
                {
                    _viewModel.ReportUiError(ex);
                }
            }));
            _trayMenu.Items.Add(new Forms.ToolStripSeparator());
            _trayMenu.Items.Add("Exit UI (Service Keeps Running)", null, (_, _) => _ = Dispatcher.InvokeAsync(() =>
            {
                _allowExit = true;
                Close();
            }));

            _trayIcon = new Forms.NotifyIcon
            {
                Text = "CoreVeto for Windows",
                Icon = _trayCustomIcon ?? Drawing.SystemIcons.Shield,
                ContextMenuStrip = _trayMenu,
                Visible = true
            };
            _trayIcon.MouseClick += OnTrayMouseClick;
            _trayIcon.DoubleClick += OnTrayDoubleClick;
        }
        catch
        {
            // Tray unavailable in headless session.
        }
    }

    private TrayFlyoutWindow EnsureTrayFlyout()
    {
        return _trayFlyout ??= new TrayFlyoutWindow
        {
            OpenDashboardRequested = RestoreFromTray,
            OpenAppsTabRequested = () =>
            {
                RestoreFromTray();
                _viewModel.OpenAppInboxCommand.Execute(null);
            },
            OpenPendingTabRequested = () =>
            {
                RestoreFromTray();
                _viewModel.SelectedTabIndex = 7;
            },
            RefreshRequested = () => _ = _viewModel.RefreshStatusCommand.ExecuteAsync(null),
            EnableFocusModeRequested = () => _ = _viewModel.EnableFocusModeNowAsync(),
            StartInstallWindowRequested = () => _ = _viewModel.RequestInstallWindowMinutesAsync(15),
            EndInstallWindowRequested = () => _ = _viewModel.EndInstallWindowEarlyCommand.ExecuteAsync(null),
            ConfirmPendingChangeRequested = id => _ = _viewModel.ConfirmPendingChangeByIdAsync(id),
            CheckUpdatesRequested = () => _ = _viewModel.CheckForUpdatesCommand.ExecuteAsync(null),
            HideMainWindowRequested = Hide
        };
    }

    private void OnTrayMouseClick(object? sender, Forms.MouseEventArgs e)
    {
        if (e.Button == Forms.MouseButtons.Left)
        {
            _ = Dispatcher.InvokeAsync(() => EnsureTrayFlyout().ToggleAtBottomRight(_viewModel.CurrentTraySummary));
        }
    }

    private void OnTraySummaryUpdated(TrayFlyoutSummary summary)
    {
        Dispatcher.BeginInvoke(() =>
        {
            if (_trayIcon is not null)
            {
                _trayIcon.Text = summary.TooltipText;
            }

            if (_trayStatusMenuItem is not null)
            {
                _trayStatusMenuItem.Text = $"{summary.Headline} · DNS {summary.ActiveDnsText}";
            }

            if (_trayInstallWindowMenuItem is not null)
            {
                _trayInstallWindowMenuItem.Enabled = summary.IsServiceConnected && (summary.IsInstallWindowActive || summary.CanStartInstallWindow);
                _trayInstallWindowMenuItem.Text = summary.IsInstallWindowActive
                    ? "End Install Window Early"
                    : "Open 15m Install New App Window";
            }

            if (_trayFlyout is { IsVisible: true })
            {
                _trayFlyout.UpdateSummary(summary);
            }
        });
    }

    private void OnTrayTransitionAlertRaised(TrayTransitionAlert alert)
    {
        Dispatcher.BeginInvoke(() =>
        {
            if (_trayIcon is null)
            {
                return;
            }

            var tipIcon = alert.Severity switch
            {
                TrayStatusSeverity.Critical => Forms.ToolTipIcon.Error,
                TrayStatusSeverity.Warning => Forms.ToolTipIcon.Warning,
                _ => Forms.ToolTipIcon.Info
            };
            _trayIcon.ShowBalloonTip(4500, alert.Title, alert.Message, tipIcon);
        });
    }

    private void OnTrayDoubleClick(object? sender, EventArgs e) =>
        _ = Dispatcher.InvokeAsync(RestoreFromTray);

    public void RestoreFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (!_allowExit && _trayIcon is not null)
        {
            if (_viewModel.HasUnsavedChanges)
            {
                var choice = System.Windows.MessageBox.Show(
                    this,
                    $"{_viewModel.UnsavedChangesBannerText}\n\nHide CoreVeto to the system tray anyway (keeping unsaved edits), or stay to Save & Apply?",
                    "CoreVeto — Unsaved Changes",
                    System.Windows.MessageBoxButton.YesNo,
                    System.Windows.MessageBoxImage.Warning);
                if (choice != System.Windows.MessageBoxResult.Yes)
                {
                    e.Cancel = true;
                    return;
                }
            }

            NewPasscodeBox.Password = string.Empty;
            OverridePasscodeBox.Password = string.Empty;
            RecoveryPassphraseBox.Password = string.Empty;
            CloudBackupPassphraseBox.Password = string.Empty;
            _viewModel.RecoveryCardPayloadText = string.Empty;
            if (_infoPopup is not null)
            {
                _infoPopup.IsOpen = false;
            }
            if (_viewModel.IsElementPickerActive)
            {
                StopElementPicker("Screen picker stopped.");
            }
            e.Cancel = true;
            Hide();
        }
    }

    private void OnSessionEnding(object? sender, SessionEndingCancelEventArgs e)
    {
        _allowExit = true;
        DisposeTrayResources();
    }

    private void OnWindowClosed(object? sender, EventArgs e)
    {
        Application.Current.SessionEnding -= OnSessionEnding;
        _viewModel.NewBlockedEventToast -= OnNewBlockedEventToast;
        _viewModel.TraySummaryUpdated -= OnTraySummaryUpdated;
        _viewModel.TrayTransitionAlertRaised -= OnTrayTransitionAlertRaised;
        if (_infoPopup is not null)
        {
            _infoPopup.IsOpen = false;
        }
        _blockToast?.Close();
        _blockToast = null;
        _keywordHud?.Close();
        _keywordHud = null;
        _trayFlyout?.Close();
        _trayFlyout = null;
        _highlightOverlay?.Close();
        _highlightOverlay = null;
        _autoRefreshTimer.Stop();
        _autoRefreshTimer.Tick -= OnAutoRefreshTick;
        _countdownTimer.Stop();
        _countdownTimer.Tick -= OnCountdownTick;
        _pickerTimer.Stop();
        _pickerTimer.Tick -= OnPickerTimerTick;
        DisposeTrayResources();
    }

    private void DisposeTrayResources()
    {
        if (_trayIcon is not null)
        {
            _trayIcon.MouseClick -= OnTrayMouseClick;
            _trayIcon.DoubleClick -= OnTrayDoubleClick;
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _trayIcon = null;
        }

        _trayMenu?.Dispose();
        _trayMenu = null;
        _trayStatusMenuItem = null;
        _trayInstallWindowMenuItem = null;
        _trayCustomIcon?.Dispose();
        _trayCustomIcon = null;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        Loaded -= OnLoaded;
        try
        {
            await _viewModel.RefreshStatusCommand.ExecuteAsync(null);
            if (_viewModel.RunningApps.Count == 0)
            {
                _ = _viewModel.RefreshRunningAppsCommand.ExecuteAsync(null);
            }

            _autoRefreshTimer.Start();
            _countdownTimer.Start();
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnAutoRefreshTick(object? sender, EventArgs e)
    {
        if (_isAutoRefreshing || _viewModel.IsBusy)
        {
            return;
        }

        // Keep lightweight background polling alive at ~15s when hidden to tray so BlockToastWindow alerts still fire.
        if (!IsVisible || WindowState == WindowState.Minimized)
        {
            if (_blockToast is null && _viewModel.SelectedBlockNotificationMode == BlockNotificationMode.Off)
            {
                return;
            }

            if ((++_hiddenRefreshTicks % 3) != 0)
            {
                return;
            }
        }
        else
        {
            _hiddenRefreshTicks = 0;
        }

        _isAutoRefreshing = true;
        try
        {
            await _viewModel.AutoRefreshStatusAsync(CancellationToken.None);
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
        finally
        {
            _isAutoRefreshing = false;
            UpdateAutoRefreshInterval();
        }
    }

    private void OnViewModelPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.IsUpdateBusy))
        {
            Dispatcher.BeginInvoke(UpdateAutoRefreshInterval);
        }
    }

    private void UpdateAutoRefreshInterval()
    {
        var desired = _viewModel.IsUpdateBusy
            ? TimeSpan.FromMilliseconds(750)
            : TimeSpan.FromSeconds(5);
        if (_autoRefreshTimer.Interval != desired)
        {
            _autoRefreshTimer.Interval = desired;
        }
    }

    private void OnCountdownTick(object? sender, EventArgs e)
    {
        if (!IsVisible || WindowState == WindowState.Minimized)
        {
            return;
        }

        if (_viewModel.PendingChanges.Count == 0 &&
            _viewModel.PendingNewAppApprovals.Count == 0 &&
            _viewModel.BlockedAndQuarantinedApps.Count == 0)
        {
            return;
        }

        _viewModel.TickPendingCountdowns();
    }

    private async void OnSetPasscodeClick(object sender, RoutedEventArgs e)
    {
        if (!_viewModel.CanSubmitActions)
        {
            return;
        }

        try
        {
            var newPass = NewPasscodeBox.Password;
            var currentPass = OverridePasscodeBox.Password;
            var ok = await _viewModel.SetEmergencyPasscodeAsync(newPass, currentPass, CancellationToken.None);
            if (ok)
            {
                NewPasscodeBox.Password = string.Empty;
                OverridePasscodeBox.Password = string.Empty;
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnClearPasscodeClick(object sender, RoutedEventArgs e)
    {
        if (!_viewModel.CanSubmitActions)
        {
            return;
        }

        try
        {
            var currentPass = OverridePasscodeBox.Password;
            var ok = await _viewModel.ClearEmergencyPasscodeAsync(currentPass, CancellationToken.None);
            if (ok)
            {
                OverridePasscodeBox.Password = string.Empty;
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnOverridePendingClick(object sender, RoutedEventArgs e)
    {
        if (!_viewModel.CanSubmitActions)
        {
            return;
        }

        try
        {
            var pass = OverridePasscodeBox.Password;
            if (await _viewModel.OverrideSelectedPendingAsync(pass, CancellationToken.None))
            {
                OverridePasscodeBox.Password = string.Empty;
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private void OnGoToCooldownTabClick(object sender, RoutedEventArgs e)
    {
        _viewModel.SelectedTabIndex = 7;
    }

    private async void OnGenerateCustodianHtmlClick(object sender, RoutedEventArgs e)
    {
        if (!_viewModel.CanSubmitActions) return;
        try
        {
            var dialog = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Save Offline Custodian Signer HTML",
                FileName = "CoreVeto-Custodian.html",
                Filter = "HTML Files (*.html)|*.html"
            };
            if (dialog.ShowDialog(this) != true) return;

            var (pubB64, jwkJson, fp) = CoreGuard.Core.Security.CustodianCrypto.GenerateKeyPair();
            var label = string.IsNullOrWhiteSpace(_viewModel.CustodianLabelInput) ? "Trusted Custodian" : _viewModel.CustodianLabelInput.Trim();
            var html = CoreGuard.Core.Security.CustodianCrypto.GenerateOfflineCustodianHtml(jwkJson, label, fp);
            await System.IO.File.WriteAllTextAsync(dialog.FileName, html, System.Text.Encoding.UTF8);
            await _viewModel.EnrollGeneratedCustodianAsync(pubB64, label, CancellationToken.None);
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private void OnCopyCustodianChallengeClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var challenge = _viewModel.BuildChallengeForSelectedPending();
            if (string.IsNullOrEmpty(challenge))
            {
                _viewModel.ReportUiError(new InvalidOperationException("Select a pending change with an enrolled Custodian key first."));
                return;
            }
            Clipboard.SetText(challenge);
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private void OnPendingChangesSelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (sender is System.Windows.Controls.ListBox listBox)
        {
            _viewModel.UpdateSelectedPendingChanges(listBox.SelectedItems.OfType<PendingChangeDisplayItem>());
        }
    }

    private void OnSelectAllCooldownPendingClick(object sender, RoutedEventArgs e)
    {
        CooldownPendingListBox.SelectAll();
        _viewModel.UpdateSelectedPendingChanges(CooldownPendingListBox.SelectedItems.OfType<PendingChangeDisplayItem>());
    }

    private async void OnUnlockFrozenScreenClick(object sender, RoutedEventArgs e)
    {
        if (!_viewModel.CanSubmitActions)
        {
            return;
        }

        try
        {
            var ok = await _viewModel.UnlockFrozenScreenWithPasscodeAsync(FrozenUnlockPasscodeBox.Password, CancellationToken.None);
            if (ok)
            {
                FrozenUnlockPasscodeBox.Password = string.Empty;
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnOpenStarterSetupWizardClick(object sender, RoutedEventArgs e)
    {
        if (!_viewModel.CanSubmitActions)
        {
            return;
        }

        try
        {
            var dlg = new StarterSetupDialog(
                _viewModel.PreviewStarterProfile,
                _viewModel.ExportStarterProfileJson) { Owner = this };
            if (dlg.ShowDialog() == true)
            {
                if (dlg.SelectedProfilePreset is { } preset)
                {
                    await _viewModel.ApplyStarterProfilePresetAsync(preset, CancellationToken.None);
                }
                else
                {
                    await _viewModel.ApplyStarterSetupSelectionAsync(dlg.Selection, CancellationToken.None);
                }
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private string? ShowAppPickerDialog(
        bool includeDeveloperTools,
        AppPickerInitialTab initialTab,
        string title)
    {
        var dialog = new AppPickerDialog(includeDeveloperTools, initialTab, title)
        {
            Owner = this
        };
        return dialog.ShowDialog() == true ? dialog.SelectedExecutablePath : null;
    }

    private void OnOpenAppPickerAllowedDevToolClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var path = ShowAppPickerDialog(
                includeDeveloperTools: true,
                AppPickerInitialTab.RunningProcesses,
                "Choose Allowed Developer Tool or Terminal");
            if (!string.IsNullOrWhiteSpace(path))
            {
                _viewModel.AddAllowedDevToolFromExe(path);
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnPickWindowAllowedDevToolClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var exePath = await TryPickWindowExecutableAsync("Allowed Developer Tools");
            if (!string.IsNullOrWhiteSpace(exePath))
            {
                _viewModel.AddAllowedDevToolFromExe(exePath);
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private void OnBrowseAllowedDevToolExeClick(object sender, RoutedEventArgs e)
    {
        try
        {
            using var dlg = new Forms.OpenFileDialog
            {
                Title = "Select Developer Terminal or Tool Executable (.exe)",
                Filter = "Executables (*.exe)|*.exe|All Files (*.*)|*.*"
            };
            if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.FileName))
            {
                _viewModel.AddAllowedDevToolFromExe(dlg.FileName);
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private void OnInfoButtonClick(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement anchor)
        {
            return;
        }

        var message = anchor.Tag?.ToString();
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        if (_infoPopup is not null)
        {
            _infoPopup.IsOpen = false;
        }

        var textBlock = new System.Windows.Controls.TextBlock
        {
            Text = message,
            TextWrapping = TextWrapping.Wrap,
            Foreground = new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(0xF3, 0xF5, 0xF9)),
            FontSize = 12.5,
            LineHeight = 18
        };

        var border = new System.Windows.Controls.Border
        {
            Background = new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(0x16, 0x1A, 0x23)),
            BorderBrush = new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(0x4F, 0x8F, 0xF7)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(12, 10, 12, 10),
            MaxWidth = 360,
            Child = textBlock
        };

        _infoPopup = new System.Windows.Controls.Primitives.Popup
        {
            Child = border,
            PlacementTarget = anchor,
            Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom,
            StaysOpen = false,
            AllowsTransparency = true,
            PopupAnimation = System.Windows.Controls.Primitives.PopupAnimation.Fade,
            IsOpen = true
        };
    }

    private void OnBrowseFolderClick(object sender, RoutedEventArgs e)
    {
        using var dlg = new Forms.FolderBrowserDialog
        {
            Description = "Select a non-system folder to protect with CoreVeto NTFS ACLs",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = true
        };

        if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
        {
            _viewModel.FolderPathInput = dlg.SelectedPath;
        }
    }

    private void OnBrowseDeveloperWorkspaceClick(object sender, RoutedEventArgs e)
    {
        using var dlg = new Forms.FolderBrowserDialog
        {
            Description = "Select a dedicated local code project folder for a Developer Workspace",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = true
        };

        if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
        {
            _viewModel.NewDeveloperWorkspacePath = dlg.SelectedPath;
        }
    }

    private void OnOpenInstallNewAppMenuClick(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement anchor) return;

        var menu = new System.Windows.Controls.ContextMenu();

        void AddDurationItem(string header, int minutes)
        {
            var mi = new System.Windows.Controls.MenuItem { Header = header };
            mi.Click += async (_, _) =>
            {
                try
                {
                    await _viewModel.RequestInstallWindowMinutesAsync(minutes);
                }
                catch (Exception ex)
                {
                    _viewModel.ReportUiError(ex);
                }
            };
            menu.Items.Add(mi);
        }

        AddDurationItem("15 Minutes — Quick App Install", 15);
        AddDurationItem("30 Minutes — Standard Suite Install", 30);
        AddDurationItem("60 Minutes — Large Game or IDE Install", 60);

        menu.PlacementTarget = anchor;
        menu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
        menu.IsOpen = true;
    }

    private void OnOpenInboxOverflowMenuClick(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement anchor || anchor.DataContext is not InboxAppDisplayItem item)
        {
            return;
        }

        var menu = new System.Windows.Controls.ContextMenu();

        var exactItem = new System.Windows.Controls.MenuItem
        {
            Header = "Allow Exact File Only (SHA-256)",
            IsEnabled = item.IsReadyToAllow && item.CanAllowExactBinary
        };
        exactItem.Click += async (_, _) =>
        {
            try
            {
                await _viewModel.AllowInboxExactBinaryCommand.ExecuteAsync(item);
            }
            catch (Exception ex)
            {
                _viewModel.ReportUiError(ex);
            }
        };
        menu.Items.Add(exactItem);

        if (item.CanTrustInstallFolder)
        {
            var folderItem = new System.Windows.Controls.MenuItem
            {
                Header = "Allow Dedicated Install Folder",
                IsEnabled = item.IsReadyToAllow
            };
            folderItem.Click += async (_, _) =>
            {
                try
                {
                    await _viewModel.TrustInboxInstallFolderCommand.ExecuteAsync(item);
                }
                catch (Exception ex)
                {
                    _viewModel.ReportUiError(ex);
                }
            };
            menu.Items.Add(folderItem);
        }

        if (item.CanTrustPublisher)
        {
            var pubItem = new System.Windows.Controls.MenuItem
            {
                Header = $"Trust Publisher Globally ({item.Entry.SignerCn})...",
                IsEnabled = item.IsReadyToAllow
            };
            pubItem.Click += async (_, _) =>
            {
                try
                {
                    await _viewModel.TrustInboxPublisherCommand.ExecuteAsync(item);
                }
                catch (Exception ex)
                {
                    _viewModel.ReportUiError(ex);
                }
            };
            menu.Items.Add(pubItem);
        }

        menu.PlacementTarget = anchor;
        menu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
        menu.IsOpen = true;
    }

    private async void OnBrowseNetworkBlockedAppClick(object sender, RoutedEventArgs e)
    {
        try
        {
            using var dlg = new Forms.OpenFileDialog
            {
                Title = "Select Executable to Block Outbound Network Access (WFP)",
                Filter = "Executables (*.exe)|*.exe|All Files (*.*)|*.*"
            };
            if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.FileName))
            {
                _viewModel.NetworkBlockedAppPathInput = dlg.FileName;
                if (_viewModel.ConfirmNetworkBlockForPath(dlg.FileName))
                {
                    await _viewModel.AddNetworkBlockedAppCommand.ExecuteAsync(null);
                }
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnOpenAppPickerNetworkBlockClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var exePath = ShowAppPickerDialog(
                includeDeveloperTools: false,
                AppPickerInitialTab.ActiveWindows,
                "Select App to Block from Internet");
            if (string.IsNullOrWhiteSpace(exePath))
            {
                return;
            }

            _viewModel.NetworkBlockedAppPathInput = exePath;
            if (_viewModel.ConfirmNetworkBlockForPath(exePath))
            {
                await _viewModel.AddNetworkBlockedAppCommand.ExecuteAsync(null);
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnOpenAppPickerPickedAppClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var exePath = ShowAppPickerDialog(
                includeDeveloperTools: false,
                AppPickerInitialTab.ActiveWindows,
                "Select App to Inspect for App Blocker Rule");
            if (!string.IsNullOrWhiteSpace(exePath))
            {
                await _viewModel.InspectAppExecutableAsync(exePath);
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnOpenAppPickerFocusBlockedClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var exePath = ShowAppPickerDialog(
                includeDeveloperTools: false,
                AppPickerInitialTab.ActiveWindows,
                "Select App to Add to Focus Blocklist");
            if (!string.IsNullOrWhiteSpace(exePath))
            {
                await _viewModel.AddFocusBlockedFromPathAsync(exePath);
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private void OnOpenAppPickerProtectedAppClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var exePath = ShowAppPickerDialog(
                includeDeveloperTools: true,
                AppPickerInitialTab.RunningProcesses,
                "Select Executable to Lock & Pin");
            if (!string.IsNullOrWhiteSpace(exePath))
            {
                _viewModel.ProtectedAppPathInput = exePath;
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnPickWindowNetworkBlockedAppClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var exePath = await TryPickWindowExecutableAsync("network blocklist");
            if (string.IsNullOrWhiteSpace(exePath))
            {
                return;
            }

            _viewModel.NetworkBlockedAppPathInput = exePath;
            if (_viewModel.ConfirmNetworkBlockForPath(exePath))
            {
                await _viewModel.AddNetworkBlockedAppCommand.ExecuteAsync(null);
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnPickWindowPickedAppExeClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var exePath = await TryPickWindowExecutableAsync("App Blocker rule");
            if (!string.IsNullOrWhiteSpace(exePath))
            {
                await _viewModel.InspectAppExecutableAsync(exePath);
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnPickWindowFocusBlockedAppClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var exePath = await TryPickWindowExecutableAsync("Focus-Session blocklist");
            if (!string.IsNullOrWhiteSpace(exePath))
            {
                await _viewModel.AddFocusBlockedFromPathAsync(exePath);
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnAddSelectedNetworkAppClick(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_viewModel.SelectedRunningApp is null)
            {
                _viewModel.SetPickerStatusMessage("Select an installed or running app from the dropdown first.", "Warning");
                return;
            }

            var path = _viewModel.SelectedRunningApp.ExecutablePath;
            _viewModel.NetworkBlockedAppPathInput = path;
            if (_viewModel.ConfirmNetworkBlockForPath(path))
            {
                await _viewModel.AddNetworkBlockedAppCommand.ExecuteAsync(null);
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async Task<string?> TryPickWindowExecutableAsync(string targetPurpose)
    {
        var previousState = WindowState;
        _viewModel.SetPickerStatusMessage($"Click any open app window within 8 seconds to capture its .exe for {targetPurpose} (press Esc to cancel)...", "Info");
        WindowState = WindowState.Minimized;
        try
        {
            // Wait until initial click releases.
            var releaseDeadline = Environment.TickCount64 + 1000;
            while ((GetAsyncKeyState(0x01) & 0x8000) != 0 && Environment.TickCount64 < releaseDeadline)
            {
                await Task.Delay(30);
            }

            var deadline = Environment.TickCount64 + 8000;
            while (Environment.TickCount64 < deadline)
            {
                if ((GetAsyncKeyState(0x1B) & 0x8000) != 0) // VK_ESCAPE
                {
                    _viewModel.SetPickerStatusMessage("Window selection cancelled.", "Info");
                    return null;
                }

                if ((GetAsyncKeyState(0x01) & 0x8000) != 0) // VK_LBUTTON
                {
                    if (GetCursorPos(out var pt))
                    {
                        var hwnd = WindowFromPoint(pt);
                        var root = hwnd != 0 ? GetAncestor(hwnd, 2) : 0;
                        var target = root != 0 ? root : hwnd;
                        if (target != 0 &&
                            GetWindowThreadProcessId(target, out var pid) != 0 &&
                            pid > 4 &&
                            pid != Environment.ProcessId)
                        {
                            try
                            {
                                using var proc = System.Diagnostics.Process.GetProcessById((int)pid);
                                var path = proc.MainModule?.FileName;
                                if (!string.IsNullOrWhiteSpace(path))
                                {
                                    return path;
                                }
                            }
                            catch
                            {
                                // Access denied or exited.
                            }
                        }
                    }
                }

                await Task.Delay(45);
            }

            _viewModel.SetPickerStatusMessage("Timed out waiting for window click.", "Warning");
            return null;
        }
        finally
        {
            WindowState = previousState == WindowState.Minimized ? WindowState.Normal : previousState;
            Activate();
        }
    }

    private void OnBrowseProtectedAppClick(object sender, RoutedEventArgs e)
    {
        try
        {
            using var dlg = new Forms.OpenFileDialog
            {
                Title = "Select Executable to Lock with Immutable NTFS ACL & Pin Signature",
                Filter = "Executables (*.exe)|*.exe|All Files (*.*)|*.*"
            };
            if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.FileName))
            {
                _viewModel.ProtectedAppPathInput = dlg.FileName;
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnBrowsePickedAppExeClick(object sender, RoutedEventArgs e)
    {
        try
        {
            using var dlg = new Forms.OpenFileDialog
            {
                Title = "Select Executable to Inspect for Tamper-Proof App Blocker Rule",
                Filter = "Executables (*.exe)|*.exe|All Files (*.*)|*.*"
            };
            if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.FileName))
            {
                await _viewModel.InspectAppExecutableAsync(dlg.FileName);
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private void OnExportAuditJsonClick(object sender, RoutedEventArgs e)
    {
        try
        {
            using var dlg = new Forms.SaveFileDialog
            {
                Title = "Export CoreVeto Audit Log as JSON",
                Filter = "JSON Files (*.json)|*.json",
                FileName = $"coreguard-audit-{DateTime.Now:yyyyMMdd-HHmm}.json"
            };
            if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.FileName))
            {
                System.IO.File.WriteAllText(dlg.FileName, _viewModel.BuildAuditExportJson());
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private void OnExportAuditCsvClick(object sender, RoutedEventArgs e)
    {
        try
        {
            using var dlg = new Forms.SaveFileDialog
            {
                Title = "Export CoreVeto Audit Log as CSV",
                Filter = "CSV Files (*.csv)|*.csv",
                FileName = $"coreguard-audit-{DateTime.Now:yyyyMMdd-HHmm}.csv"
            };
            if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.FileName))
            {
                System.IO.File.WriteAllText(dlg.FileName, _viewModel.BuildAuditExportCsv());
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private void OnBrowseReleasePackageClick(object sender, RoutedEventArgs e)
    {
        try
        {
            using var dlg = new Forms.OpenFileDialog
            {
                Title = "Select Release Binary or Zip Archive",
                Filter = "Packages (*.zip;*.exe;*.msi)|*.zip;*.exe;*.msi|All Files (*.*)|*.*"
            };
            if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.FileName))
            {
                _viewModel.ReleasePackagePathInput = dlg.FileName;
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private void OnBrowseReleaseEnvelopeClick(object sender, RoutedEventArgs e)
    {
        try
        {
            using var dlg = new Forms.OpenFileDialog
            {
                Title = "Select ReleaseSignature.json Envelope",
                Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*"
            };
            if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.FileName))
            {
                _viewModel.ReleaseEnvelopePathInput = dlg.FileName;
            }
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnGenerateRecoveryCardClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var pass = RecoveryPassphraseBox.Password;
            RecoveryPassphraseBox.Password = string.Empty;
            await _viewModel.GenerateEncryptedRecoveryCardAsync(pass);
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnImportRecoveryCardClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var pass = RecoveryPassphraseBox.Password;
            await _viewModel.ImportEncryptedRecoveryCardAsync(pass, CancellationToken.None);
            RecoveryPassphraseBox.Password = string.Empty;
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
    }

    private async void OnSaveCloudBackupClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var pass = CloudBackupPassphraseBox.Password;
            CloudBackupPassphraseBox.Password = string.Empty;
            await _viewModel.SaveCloudBackupAsync(pass);
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
        finally
        {
            CloudBackupPassphraseBox.Password = string.Empty;
        }
    }

    private async void OnRestoreCloudBackupClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var pass = CloudBackupPassphraseBox.Password;
            await _viewModel.RestoreCloudBackupAsync(pass, CancellationToken.None);
        }
        catch (Exception ex)
        {
            _viewModel.ReportUiError(ex);
        }
        finally
        {
            CloudBackupPassphraseBox.Password = string.Empty;
        }
    }

    private void OnNewBlockedEventToast(BlockedEventRecord ev, BlockNotificationMode mode)
    {
        Dispatcher.BeginInvoke(() =>
        {
            if (ev.Kind == BlockedEventKind.KeywordMatch)
            {
                if (mode != BlockNotificationMode.Off)
                {
                    _keywordHud ??= new KeywordWarningHudWindow();
                    _keywordHud.ShowHud(KeywordHudFormatter.Format(ev));
                }
                return;
            }

            _blockToast ??= new BlockToastWindow
            {
                OpenAuditLogRequested = () =>
                {
                    RestoreFromTray();
                    SelectAuditLogTab();
                },
                InspectInInboxRequested = (groupKey, target) =>
                {
                    RestoreFromTray();
                    _viewModel.SelectInboxAppByTarget(target, groupKey);
                },
                KeepOfflineRequested = (groupKey, target) =>
                {
                    _ = _viewModel.KeepOfflineInboxAppByTargetAsync(target, groupKey);
                }
            };

            _blockToast.ShowToast(ev, mode);
        });
    }

    private void SelectAuditLogTab()
    {
        if (MainTabControl is not null)
        {
            for (var i = 0; i < MainTabControl.Items.Count; i++)
            {
                if (MainTabControl.Items[i] is System.Windows.Controls.TabItem tab &&
                    (string.Equals(tab.Header?.ToString(), "Activity Log", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(tab.Header?.ToString(), "Audit Log", StringComparison.OrdinalIgnoreCase)))
                {
                    _viewModel.SelectedTabIndex = i;
                    return;
                }
            }
        }

        _viewModel.SelectedTabIndex = 8;
    }

    private void OnToggleElementPickerClick(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsElementPickerActive)
        {
            StopElementPicker("Screen picker stopped.");
            return;
        }

        _viewModel.IsElementPickerActive = true;
        _viewModel.PickerLivePreviewText =
            "Screen picker ACTIVE — hover over any Settings toggle or desktop app button and press F8 or Ctrl+Shift+Click to capture (Esc to cancel).";
        _viewModel.SetPickerStatusMessage(
            "Screen picker started. Hover over the target button or toggle in any app and press F8 or Ctrl+Shift+Click.",
            "Info");
        _highlightOverlay ??= new PickerHighlightWindow();
        _pickerTimer.Start();
    }

    private async void OnPickerTimerTick(object? sender, EventArgs e)
    {
        if (!_viewModel.IsElementPickerActive)
        {
            _pickerTimer.Stop();
            HideHighlightOverlay();
            return;
        }

        try
        {
            if (_screenPicker.IsCancelHotkeyPressed())
            {
                StopElementPicker("Screen picker cancelled (Esc).");
                RestoreFromTray();
                return;
            }

            var hovered = _screenPicker.TryInspectCursorElement();
            if (hovered is not null)
            {
                _viewModel.UpdatePickerHoverPreview(hovered);
                if (!hovered.BoundingRectangle.IsEmpty)
                {
                    _highlightOverlay ??= new PickerHighlightWindow();
                    var label = string.IsNullOrWhiteSpace(hovered.ElementName) ? hovered.ControlType : hovered.ElementName;
                    _highlightOverlay.UpdateTarget(hovered.BoundingRectangle, $"{hovered.ProcessName}: {label}", this);
                }
                else
                {
                    HideHighlightOverlay();
                }
            }
            else
            {
                HideHighlightOverlay();
            }

            if (_screenPicker.IsCaptureHotkeyPressed())
            {
                _pickerTimer.Stop();
                _viewModel.IsElementPickerActive = false;
                HideHighlightOverlay();
                if (hovered is not null)
                {
                    _viewModel.ApplyPickedElement(hovered);
                }
                else
                {
                    _viewModel.SetPickerStatusMessage(
                        "No UI control found under cursor. Move cursor onto the target window control and press F8 or Ctrl+Shift+Click.",
                        "Warning");
                }

                RestoreFromTray();
                if (hovered is not null)
                {
                    var dlg = new ElementPickerRuleDialog(_viewModel) { Owner = this };
                    if (dlg.ShowDialog() == true)
                    {
                        await _viewModel.AddEncodedSettingsRuleCommand.ExecuteAsync(null);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            StopElementPicker($"Screen picker error: {ex.Message}", isError: true);
        }
    }

    private void StopElementPicker(string statusMessage, bool isError = false)
    {
        _pickerTimer.Stop();
        _viewModel.IsElementPickerActive = false;
        HideHighlightOverlay();
        _viewModel.SetPickerStatusMessage(statusMessage, isError ? "Error" : "Info");
    }

    private void HideHighlightOverlay()
    {
        if (_highlightOverlay is not null && _highlightOverlay.IsVisible)
        {
            _highlightOverlay.Hide();
        }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attr, ref uint attrValue, int attrSize);

    [DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int vKey);

    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out WinPoint lpPoint);

    [DllImport("user32.dll")]
    private static extern nint WindowFromPoint(WinPoint point);

    [DllImport("user32.dll")]
    private static extern nint GetAncestor(nint hwnd, uint gaFlags);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    [StructLayout(LayoutKind.Sequential)]
    private struct WinPoint
    {
        public int X;
        public int Y;
    }
}
