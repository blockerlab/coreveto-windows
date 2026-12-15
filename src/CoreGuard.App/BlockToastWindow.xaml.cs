using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using CoreGuard.Core.Models;

namespace CoreGuard.App;

public partial class BlockToastWindow : Window
{
    private static readonly TimeSpan DefaultDwellDuration = TimeSpan.FromSeconds(3.8);
    private static readonly TimeSpan OfflineSandboxDwellDuration = TimeSpan.FromSeconds(9.0);
    private static readonly TimeSpan HoverResumeMinGrace = TimeSpan.FromSeconds(2.5);

    private static readonly SolidColorBrush BlockAccentBrush = new(Color.FromRgb(0xEF, 0x44, 0x44));
    private static readonly SolidColorBrush OfflineAccentBrush = new(Color.FromRgb(0xF5, 0x9E, 0x0B));

    private readonly DispatcherTimer _dismissTimer;
    private BlockedEventRecord? _lastEvent;
    private TimeSpan _remainingDwell = DefaultDwellDuration;
    private long _dwellStartedTickMs;
    private bool _isPointerHovered;

    static BlockToastWindow()
    {
        BlockAccentBrush.Freeze();
        OfflineAccentBrush.Freeze();
    }

    public BlockToastWindow()
    {
        InitializeComponent();
        _dismissTimer = new DispatcherTimer
        {
            Interval = DefaultDwellDuration
        };
        _dismissTimer.Tick += (_, _) =>
        {
            _dismissTimer.Stop();
            _isPointerHovered = false;
            Hide();
        };
    }

    public Action? OpenAuditLogRequested { get; set; }
    public Action<string?, string?>? InspectInInboxRequested { get; set; }
    public Action<string?, string?>? KeepOfflineRequested { get; set; }

    public void ShowToast(BlockedEventRecord ev, BlockNotificationMode mode)
    {
        if (mode == BlockNotificationMode.Off)
        {
            _dismissTimer.Stop();
            _isPointerHovered = false;
            Hide();
            return;
        }

        _lastEvent = ev;
        var isOfflineBlock = ev.Kind == BlockedEventKind.AppNetworkBlocked;

        AccentBar.Background = isOfflineBlock ? OfflineAccentBrush : BlockAccentBrush;
        HeaderTitleText.Text = isOfflineBlock ? "Kept Offline by CoreGuard" : "CoreGuard Blocked";

        if (isOfflineBlock)
        {
            var appTarget = string.IsNullOrWhiteSpace(ev.Target) ? "This app" : ev.Target.Trim();
            PrimaryText.Text = $"{appTarget} was kept offline by CoreGuard";

            var detail = string.IsNullOrWhiteSpace(ev.Reason)
                ? "Blocked external network connection — app is still running locally."
                : ev.Reason.Trim();
            SecondaryText.Text = mode == BlockNotificationMode.Detailed
                ? $"{detail} ({ev.Timestamp.ToLocalTime():HH:mm:ss})"
                : detail;
            SecondaryText.Visibility = Visibility.Visible;

            InspectAllowButton.Content = "Allow Internet Access";
            InspectAllowButton.Visibility = Visibility.Visible;
            KeepOfflineButton.Visibility = Visibility.Visible;
            AuditLogButton.Visibility = Visibility.Collapsed;
        }
        else
        {
            var kindLabel = ev.Kind switch
            {
                BlockedEventKind.ProcessTerminated => "App blocked",
                BlockedEventKind.KeywordMatch => "Content blocked",
                BlockedEventKind.TamperAttempt => "Tamper blocked",
                BlockedEventKind.DnsBlocked => "DNS blocked",
                _ => "Blocked"
            };

            var showInspectAllow = ev.Kind is BlockedEventKind.ProcessTerminated or BlockedEventKind.TamperAttempt;
            InspectAllowButton.Content = "Inspect / Allow";
            InspectAllowButton.Visibility = showInspectAllow ? Visibility.Visible : Visibility.Collapsed;
            KeepOfflineButton.Visibility = Visibility.Collapsed;
            AuditLogButton.Visibility = Visibility.Visible;

            var target = string.IsNullOrWhiteSpace(ev.Target) ? kindLabel : ev.Target.Trim();
            PrimaryText.Text = $"{kindLabel}: {target}";

            if (mode == BlockNotificationMode.Detailed)
            {
                var reason = string.IsNullOrWhiteSpace(ev.Reason) ? "Matched active CoreGuard policy." : ev.Reason.Trim();
                SecondaryText.Text = $"{reason} ({ev.Timestamp.ToLocalTime():HH:mm:ss})";
                SecondaryText.Visibility = Visibility.Visible;
            }
            else
            {
                SecondaryText.Text = string.Empty;
                SecondaryText.Visibility = Visibility.Collapsed;
            }
        }

        Opacity = 0;
        if (!IsVisible)
        {
            Show();
        }

        UpdateLayout();
        var workArea = SystemParameters.WorkArea;
        Left = workArea.Right - ActualWidth - 16;
        Top = workArea.Bottom - ActualHeight - 16;
        Opacity = 1;

        var dwell = isOfflineBlock ? OfflineSandboxDwellDuration : DefaultDwellDuration;
        _remainingDwell = dwell;
        _isPointerHovered = IsMouseOver;
        _dismissTimer.Stop();
        _dismissTimer.Interval = dwell;
        _dwellStartedTickMs = Environment.TickCount64;
        if (!_isPointerHovered)
        {
            _dismissTimer.Start();
        }
    }

    private void OnToastMouseEnter(object sender, MouseEventArgs e)
    {
        _isPointerHovered = true;
        if (_dismissTimer.IsEnabled)
        {
            var elapsedMs = Math.Max(0L, Environment.TickCount64 - _dwellStartedTickMs);
            var remaining = _remainingDwell - TimeSpan.FromMilliseconds(elapsedMs);
            _remainingDwell = remaining < HoverResumeMinGrace ? HoverResumeMinGrace : remaining;
            _dismissTimer.Stop();
        }
    }

    private void OnToastMouseLeave(object sender, MouseEventArgs e)
    {
        _isPointerHovered = false;
        if (!IsVisible)
        {
            return;
        }

        var nextInterval = _remainingDwell < HoverResumeMinGrace ? HoverResumeMinGrace : _remainingDwell;
        _dismissTimer.Stop();
        _dismissTimer.Interval = nextInterval;
        _dwellStartedTickMs = Environment.TickCount64;
        _dismissTimer.Start();
    }

    private void OnInspectAllowClick(object sender, RoutedEventArgs e)
    {
        _dismissTimer.Stop();
        _isPointerHovered = false;
        Hide();
        InspectInInboxRequested?.Invoke(_lastEvent?.GroupKey, _lastEvent?.Target);
    }

    private void OnKeepOfflineClick(object sender, RoutedEventArgs e)
    {
        _dismissTimer.Stop();
        _isPointerHovered = false;
        Hide();
        KeepOfflineRequested?.Invoke(_lastEvent?.GroupKey, _lastEvent?.Target);
    }

    private void OnOpenAuditLogClick(object sender, RoutedEventArgs e)
    {
        _dismissTimer.Stop();
        _isPointerHovered = false;
        Hide();
        OpenAuditLogRequested?.Invoke();
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        _dismissTimer.Stop();
        _isPointerHovered = false;
        Hide();
    }
}
