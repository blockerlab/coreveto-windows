using System;
using System.Windows;
using System.Windows.Controls;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.App.ViewModels;

namespace CoreGuard.App;

public partial class StarterSetupDialog : Window
{
    public StarterSetupDialog()
    {
        InitializeComponent();
        MaxHeight = Math.Max(360, SystemParameters.WorkArea.Height - 32);
        SourceInitialized += (_, _) => MainWindow.ApplyDarkCaption(this);
    }

    public StarterSetupSelection Selection { get; private set; } = new();

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void OnApplyClick(object sender, RoutedEventArgs e)
    {
        var delayPreset = (DelayPresetComboBox.SelectedItem as ComboBoxItem)?.Tag?.ToString() switch
        {
            "TestingZeroDelay" => QuickSetupDelayPreset.TestingZeroDelay,
            "StrictLockdown" => QuickSetupDelayPreset.StrictLockdown,
            _ => QuickSetupDelayPreset.BalancedRecommended
        };

        var protectionMode = (ProtectionModeComboBox.SelectedItem as ComboBoxItem)?.Tag?.ToString() switch
        {
            "Off" => AppProtectionMode.Off,
            "StrictLockdown" => AppProtectionMode.StrictLockdown,
            _ => AppProtectionMode.SmartProtection
        };

        var youtubeMode = (YouTubeModeComboBox.SelectedItem as ComboBoxItem)?.Tag?.ToString() switch
        {
            "Unrestricted" => YouTubeRestrictionMode.Unrestricted,
            "Strict" => YouTubeRestrictionMode.Strict,
            _ => YouTubeRestrictionMode.Moderate
        };

        Selection = new StarterSetupSelection(
            EnableDns: DnsCheckBox.IsChecked == true,
            EnableRemoteLists: RemoteListsCheckBox.IsChecked == true,
            EnableBrowserHardening: BrowserCheckBox.IsChecked == true,
            EnableHostsAndImmutability: HostsImmutableCheckBox.IsChecked == true,
            EnableSafeModeAndTimeSync: SafeModeClockCheckBox.IsChecked == true,
            EnableServicePermissionsLock: ServiceLockCheckBox.IsChecked == true,
            DelayPreset: delayPreset,
            ProtectionMode: protectionMode,
            YouTubeMode: youtubeMode,
            EnableOsTamperLocks: OsTamperLocksCheckBox.IsChecked == true);
        DialogResult = true;
        Close();
    }
}
