using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using CoreGuard.App.ViewModels;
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
    private Forms.NotifyIcon? _trayIcon;
    private bool _allowExit;
    private bool _isAutoRefreshing;

    public MainWindow()
    {
        InitializeComponent();
        FitWithinWorkArea();

        _viewModel = new MainViewModel();
        DataContext = _viewModel;

        _autoRefreshTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(5)
        };
        _autoRefreshTimer.Tick += OnAutoRefreshTick;

        InitializeTrayIcon();
        Loaded += OnLoaded;
        Closing += OnWindowClosing;
        Closed += OnWindowClosed;
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        ApplyNativeDarkTitleBar();
    }

    private void FitWithinWorkArea()
    {
        var work = SystemParameters.WorkArea;
        if (work.Width <= 0 || work.Height <= 0)
        {
            return;
        }

        Width = Math.Max(MinWidth, Math.Min(980, work.Width - 24));
        Height = Math.Max(MinHeight, Math.Min(680, work.Height - 24));
        if (Width > work.Width) Width = work.Width;
        if (Height > work.Height) Height = work.Height;

        Left = Math.Max(work.Left, work.Left + (work.Width - Width) / 2.0);
        Top = Math.Max(work.Top, work.Top + (work.Height - Height) / 2.0);
    }

    private void ApplyNativeDarkTitleBar()
    {
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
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
            Drawing.Icon? icon = null;
            var res = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/CoreGuard.ico"));
            if (res?.Stream is not null)
            {
                using var stream = res.Stream;
                icon = new Drawing.Icon(stream);
            }

            var menu = new Forms.ContextMenuStrip();
            menu.Items.Add("Open CoreGuard", null, (_, _) => Dispatcher.Invoke(RestoreFromTray));
            menu.Items.Add("Refresh Status", null, (_, _) => Dispatcher.Invoke(() => _ = _viewModel.RefreshStatusCommand.ExecuteAsync(null)));
            menu.Items.Add(new Forms.ToolStripSeparator());
            menu.Items.Add("Exit UI (Service Keeps Running)", null, (_, _) => Dispatcher.Invoke(() =>
            {
                _allowExit = true;
                Close();
            }));

            _trayIcon = new Forms.NotifyIcon
            {
                Text = "CoreGuard for Windows",
                Icon = icon ?? Drawing.SystemIcons.Shield,
                ContextMenuStrip = menu,
                Visible = true
            };
            _trayIcon.DoubleClick += (_, _) => Dispatcher.Invoke(RestoreFromTray);
        }
        catch
        {
            // Tray unavailable in headless session.
        }
    }

    private void RestoreFromTray()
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
            e.Cancel = true;
            Hide();
        }
    }

    private void OnWindowClosed(object? sender, EventArgs e)
    {
        _autoRefreshTimer.Stop();
        if (_trayIcon is not null)
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _trayIcon = null;
        }
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        Loaded -= OnLoaded;
        await _viewModel.RefreshStatusCommand.ExecuteAsync(null);
        _autoRefreshTimer.Start();
    }

    private async void OnAutoRefreshTick(object? sender, EventArgs e)
    {
        if (_isAutoRefreshing || _viewModel.IsBusy || !IsVisible)
        {
            return;
        }

        _isAutoRefreshing = true;
        try
        {
            await _viewModel.AutoRefreshStatusAsync(CancellationToken.None);
        }
        finally
        {
            _isAutoRefreshing = false;
        }
    }

    private async void OnSetPasscodeClick(object sender, RoutedEventArgs e)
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

    private async void OnClearPasscodeClick(object sender, RoutedEventArgs e)
    {
        var currentPass = OverridePasscodeBox.Password;
        var ok = await _viewModel.ClearEmergencyPasscodeAsync(currentPass, CancellationToken.None);
        if (ok)
        {
            OverridePasscodeBox.Password = string.Empty;
        }
    }

    private async void OnOverridePendingClick(object sender, RoutedEventArgs e)
    {
        var pass = OverridePasscodeBox.Password;
        await _viewModel.OverrideSelectedPendingAsync(pass, CancellationToken.None);
        OverridePasscodeBox.Password = string.Empty;
    }

    private void OnBrowseFolderClick(object sender, RoutedEventArgs e)
    {
        using var dlg = new Forms.FolderBrowserDialog
        {
            Description = "Select a non-system folder to protect with CoreGuard NTFS ACLs",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = true
        };

        if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
        {
            _viewModel.FolderPathInput = dlg.SelectedPath;
        }
    }

    private void OnGenerateRecoveryCardClick(object sender, RoutedEventArgs e)
    {
        var pass = RecoveryPassphraseBox.Password;
        _viewModel.GenerateEncryptedRecoveryCard(pass);
        RecoveryPassphraseBox.Password = string.Empty;
    }

    private async void OnImportRecoveryCardClick(object sender, RoutedEventArgs e)
    {
        var pass = RecoveryPassphraseBox.Password;
        await _viewModel.ImportEncryptedRecoveryCardAsync(pass, CancellationToken.None);
        RecoveryPassphraseBox.Password = string.Empty;
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attr, ref uint attrValue, int attrSize);
}
