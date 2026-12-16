using System;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using CoreGuard.Core.Models;

namespace CoreGuard.App;

public partial class KeywordWarningHudWindow : Window
{
    private const int GwlExStyle = -20;
    private const int WsExTransparent = 0x00000020;
    private const int WsExToolWindow = 0x00000080;
    private const int WsExNoActivate = 0x08000000;
    private const double ProgressBarMaxWidth = 396.0;

    private readonly DispatcherTimer _tickTimer;
    private DateTimeOffset _startedUtc;
    private double _dwellSeconds = KeywordHudFormatter.DefaultDwellSeconds;

    [DllImport("user32.dll", EntryPoint = "GetWindowLong")]
    private static extern int GetWindowLong(IntPtr hwnd, int nIndex);

    [DllImport("user32.dll", EntryPoint = "SetWindowLong")]
    private static extern int SetWindowLong(IntPtr hwnd, int nIndex, int dwNewLong);

    public KeywordWarningHudWindow()
    {
        InitializeComponent();
        _tickTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(50)
        };
        _tickTimer.Tick += OnProgressTick;
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd != IntPtr.Zero)
        {
            var exStyle = GetWindowLong(hwnd, GwlExStyle);
            _ = SetWindowLong(hwnd, GwlExStyle, exStyle | WsExTransparent | WsExToolWindow | WsExNoActivate);
        }
    }

    public void ShowHud(KeywordHudNotification hud)
    {
        TitleText.Text = hud.Title;
        SubtitleText.Text = hud.Subtitle;
        _dwellSeconds = Math.Max(1.5, hud.DwellSeconds);
        _startedUtc = DateTimeOffset.UtcNow;
        ProgressFill.Width = ProgressBarMaxWidth;

        if (!IsVisible)
        {
            Show();
        }

        UpdateLayout();
        PositionTopCenter();
        _tickTimer.Stop();
        _tickTimer.Start();
    }

    private void OnProgressTick(object? sender, EventArgs e)
    {
        var elapsed = (DateTimeOffset.UtcNow - _startedUtc).TotalSeconds;
        var fraction = Math.Clamp(1.0 - (elapsed / _dwellSeconds), 0.0, 1.0);
        ProgressFill.Width = ProgressBarMaxWidth * fraction;
        if (fraction <= 0.0)
        {
            _tickTimer.Stop();
            Hide();
        }
    }

    private void PositionTopCenter()
    {
        var workArea = SystemParameters.WorkArea;
        Left = workArea.Left + (workArea.Width - Width) / 2.0;
        Top = workArea.Top + 18;
    }
}
