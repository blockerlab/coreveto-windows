using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using CoreGuard.Core.Models;

namespace CoreGuard.App;

public partial class TrayFlyoutWindow : Window
{
    private static readonly SolidColorBrush HealthyBrush = new(Color.FromRgb(0x22, 0xC5, 0x5E));
    private static readonly SolidColorBrush InfoBrush = new(Color.FromRgb(0x3B, 0x82, 0xF6));
    private static readonly SolidColorBrush WarningBrush = new(Color.FromRgb(0xF5, 0x9E, 0x0B));
    private static readonly SolidColorBrush CriticalBrush = new(Color.FromRgb(0xEF, 0x44, 0x44));
    private static readonly SolidColorBrush ConfirmGreenBrush = new(Color.FromRgb(0x16, 0xA3, 0x4A));
    private static readonly SolidColorBrush RowBgBrush = new(Color.FromRgb(0x1B, 0x21, 0x30));
    private static readonly SolidColorBrush RowBorderBrush = new(Color.FromRgb(0x2A, 0x33, 0x46));
    private static readonly SolidColorBrush TextPrimaryBrush = new(Color.FromRgb(0xF8, 0xFA, 0xFC));
    private static readonly SolidColorBrush TextMutedBrush = new(Color.FromRgb(0x94, 0xA3, 0xB8));

    static TrayFlyoutWindow()
    {
        HealthyBrush.Freeze();
        InfoBrush.Freeze();
        WarningBrush.Freeze();
        CriticalBrush.Freeze();
        ConfirmGreenBrush.Freeze();
        RowBgBrush.Freeze();
        RowBorderBrush.Freeze();
        TextPrimaryBrush.Freeze();
        TextMutedBrush.Freeze();
    }

    private TrayFlyoutSummary? _currentSummary;
    private long _lastDeactivatedTickMs;

    public TrayFlyoutWindow()
    {
        InitializeComponent();
    }

    public Action? OpenDashboardRequested { get; set; }
    public Action? OpenAppsTabRequested { get; set; }
    public Action? OpenPendingTabRequested { get; set; }
    public Action? RefreshRequested { get; set; }
    public Action? EnableFocusModeRequested { get; set; }
    public Action? StartInstallWindowRequested { get; set; }
    public Action? EndInstallWindowRequested { get; set; }
    public Action<Guid>? ConfirmPendingChangeRequested { get; set; }
    public Action? CheckUpdatesRequested { get; set; }
    public Action? HideMainWindowRequested { get; set; }

    public void ToggleAtBottomRight(TrayFlyoutSummary summary)
    {
        if (IsVisible)
        {
            Hide();
            return;
        }

        // Guard against immediate re-open when clicking the tray icon itself caused Deactivated.
        if (Environment.TickCount64 - _lastDeactivatedTickMs < 220)
        {
            return;
        }

        UpdateSummary(summary);
        Show();
        UpdateLayout();
        PositionBottomRight();
        Activate();
    }

    public void UpdateSummary(TrayFlyoutSummary summary)
    {
        _currentSummary = summary;
        StatusDot.Fill = summary.Severity switch
        {
            TrayStatusSeverity.Healthy => HealthyBrush,
            TrayStatusSeverity.Info => InfoBrush,
            TrayStatusSeverity.Warning => WarningBrush,
            TrayStatusSeverity.Critical => CriticalBrush,
            _ => WarningBrush
        };

        HeadlineText.Text = summary.Headline;
        SubheadlineText.Text = summary.Subheadline;
        ProtectionModeValue.Text = summary.ProtectionModeText;
        ActiveDnsValue.Text = summary.ActiveDnsText;
        FocusLockValue.Text = summary.FocusOrLockText;
        InstallWindowValue.Text = summary.InstallWindowText;

        if (!string.IsNullOrWhiteSpace(summary.AlertTitle))
        {
            AlertBanner.Visibility = Visibility.Visible;
            AlertTitleText.Text = summary.AlertTitle;
            AlertDetailText.Text = summary.AlertDetail ?? string.Empty;
        }
        else
        {
            AlertBanner.Visibility = Visibility.Collapsed;
        }

        if (summary.InboxAppCount > 0)
        {
            InboxBanner.Visibility = Visibility.Visible;
            InboxBannerText.Text = $"{summary.InboxAppCount} app(s) waiting in App Inbox";
        }
        else
        {
            InboxBanner.Visibility = Visibility.Collapsed;
        }

        PendingItemsPanel.Children.Clear();
        if (summary.PendingCount > 0 && summary.TopPendingItems.Count > 0)
        {
            PendingSection.Visibility = Visibility.Visible;
            PendingHeaderText.Text = summary.ReadyToConfirmCount > 0
                ? $"Pending Changes ({summary.ReadyToConfirmCount} ready)"
                : $"Pending Changes ({summary.PendingCount})";

            foreach (var item in summary.TopPendingItems)
            {
                PendingItemsPanel.Children.Add(BuildPendingRow(item));
            }
        }
        else
        {
            PendingSection.Visibility = Visibility.Collapsed;
        }

        FocusQuickButton.Visibility = summary.IsServiceConnected && !summary.FocusModeEnabled
            ? Visibility.Visible
            : Visibility.Collapsed;

        if (!summary.IsServiceConnected)
        {
            InstallWindowButton.Visibility = Visibility.Collapsed;
        }
        else if (summary.IsInstallWindowActive)
        {
            InstallWindowButton.Visibility = Visibility.Visible;
            InstallWindowButton.Content = "End Install Window Early";
            InstallWindowButton.IsEnabled = true;
        }
        else if (summary.CanStartInstallWindow)
        {
            InstallWindowButton.Visibility = Visibility.Visible;
            InstallWindowButton.Content = "Open 15m Install New App Window";
            InstallWindowButton.IsEnabled = true;
        }
        else
        {
            InstallWindowButton.Visibility = Visibility.Collapsed;
        }

        UpdateButton.Content = summary.HasUpdateAvailable
            ? $"Update Available (v{summary.AvailableUpdateVersion})"
            : "Check for Updates";
        UpdateButton.IsEnabled = summary.IsServiceConnected;

        if (IsVisible)
        {
            UpdateLayout();
            PositionBottomRight();
        }
    }

    private UIElement BuildPendingRow(TrayPendingItemSummary item)
    {
        var border = new Border
        {
            Margin = new Thickness(0, 0, 0, 4),
            Padding = new Thickness(8, 6, 8, 6),
            CornerRadius = new CornerRadius(6),
            Background = RowBgBrush,
            BorderBrush = RowBorderBrush,
            BorderThickness = new Thickness(1)
        };

        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var stack = new StackPanel();
        stack.Children.Add(new TextBlock
        {
            Text = item.Summary,
            FontSize = 11,
            Foreground = TextPrimaryBrush,
            TextTrimming = TextTrimming.CharacterEllipsis
        });
        stack.Children.Add(new TextBlock
        {
            Text = item.CountdownText,
            FontSize = 10.5,
            Foreground = item.IsExpired ? CriticalBrush : (item.CanConfirmNow ? HealthyBrush : TextMutedBrush)
        });
        Grid.SetColumn(stack, 0);
        grid.Children.Add(stack);

        if (item.CanConfirmNow && !item.IsExpired)
        {
            var changeId = item.Id;
            var confirmBtn = new Button
            {
                Content = "Confirm",
                Margin = new Thickness(8, 0, 0, 0),
                Padding = new Thickness(8, 3, 8, 3),
                FontSize = 10.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = Brushes.White,
                Background = ConfirmGreenBrush,
                BorderThickness = new Thickness(0),
                VerticalAlignment = VerticalAlignment.Center,
                Cursor = Cursors.Hand
            };
            confirmBtn.Click += (_, _) => ConfirmPendingChangeRequested?.Invoke(changeId);
            Grid.SetColumn(confirmBtn, 1);
            grid.Children.Add(confirmBtn);
        }

        border.Child = grid;
        return border;
    }

    private void PositionBottomRight()
    {
        var workArea = SystemParameters.WorkArea;
        Left = workArea.Right - ActualWidth - 12;
        Top = workArea.Bottom - ActualHeight - 12;
    }

    private void OnDeactivated(object? sender, EventArgs e)
    {
        _lastDeactivatedTickMs = Environment.TickCount64;
        if (IsVisible)
        {
            Hide();
        }
    }

    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            Hide();
            e.Handled = true;
        }
    }

    private void OnRefreshClick(object sender, RoutedEventArgs e) => RefreshRequested?.Invoke();

    private void OnReviewInboxClick(object sender, RoutedEventArgs e)
    {
        Hide();
        OpenAppsTabRequested?.Invoke();
    }

    private void OnViewAllPendingClick(object sender, RoutedEventArgs e)
    {
        Hide();
        OpenPendingTabRequested?.Invoke();
    }

    private void OnEnableFocusClick(object sender, RoutedEventArgs e) => EnableFocusModeRequested?.Invoke();

    private void OnInstallWindowClick(object sender, RoutedEventArgs e)
    {
        if (_currentSummary?.IsInstallWindowActive == true)
        {
            EndInstallWindowRequested?.Invoke();
        }
        else
        {
            StartInstallWindowRequested?.Invoke();
        }
    }

    private void OnOpenDashboardClick(object sender, RoutedEventArgs e)
    {
        Hide();
        OpenDashboardRequested?.Invoke();
    }

    private void OnUpdateClick(object sender, RoutedEventArgs e)
    {
        if (_currentSummary?.HasUpdateAvailable == true)
        {
            Hide();
            OpenDashboardRequested?.Invoke();
        }
        else
        {
            CheckUpdatesRequested?.Invoke();
        }
    }

    private void OnHideWindowClick(object sender, RoutedEventArgs e)
    {
        Hide();
        HideMainWindowRequested?.Invoke();
    }
}
