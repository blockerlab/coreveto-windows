using System.Windows;
using System.Windows.Threading;
using CoreGuard.Core.Models;

namespace CoreGuard.App;

public partial class BlockToastWindow : Window
{
    private readonly DispatcherTimer _dismissTimer;

    public BlockToastWindow()
    {
        InitializeComponent();
        _dismissTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(3.8)
        };
        _dismissTimer.Tick += (_, _) =>
        {
            _dismissTimer.Stop();
            Hide();
        };
    }

    private BlockedEventRecord? _lastEvent;

    public Action? OpenAuditLogRequested { get; set; }
    public Action<string?>? InspectInInboxRequested { get; set; }

    public void ShowToast(BlockedEventRecord ev, BlockNotificationMode mode)
    {
        if (mode == BlockNotificationMode.Off)
        {
            Hide();
            return;
        }

        _lastEvent = ev;
        var kindLabel = ev.Kind switch
        {
            BlockedEventKind.ProcessTerminated => "App blocked",
            BlockedEventKind.KeywordMatch => "Content blocked",
            BlockedEventKind.TamperAttempt => "Tamper blocked",
            BlockedEventKind.DnsBlocked => "DNS blocked",
            _ => "Blocked"
        };

        var showInspectAllow = ev.Kind is BlockedEventKind.ProcessTerminated or BlockedEventKind.TamperAttempt;
        InspectAllowButton.Visibility = showInspectAllow ? Visibility.Visible : Visibility.Collapsed;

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

        _dismissTimer.Stop();
        _dismissTimer.Start();
    }

    private void OnInspectAllowClick(object sender, RoutedEventArgs e)
    {
        _dismissTimer.Stop();
        Hide();
        InspectInInboxRequested?.Invoke(_lastEvent?.Target);
    }

    private void OnOpenAuditLogClick(object sender, RoutedEventArgs e)
    {
        _dismissTimer.Stop();
        Hide();
        OpenAuditLogRequested?.Invoke();
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        _dismissTimer.Stop();
        Hide();
    }
}
