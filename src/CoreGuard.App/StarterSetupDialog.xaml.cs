using System;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.App.ViewModels;

namespace CoreGuard.App;

public partial class StarterSetupDialog : Window
{
    private readonly Func<StarterProfilePreset, StarterProfileDiffPreview>? _previewProvider;
    private readonly Func<StarterProfilePreset, string>? _exportJsonProvider;

    public StarterSetupDialog() : this(null, null)
    {
    }

    public StarterSetupDialog(
        Func<StarterProfilePreset, StarterProfileDiffPreview>? previewProvider,
        Func<StarterProfilePreset, string>? exportJsonProvider)
    {
        _previewProvider = previewProvider;
        _exportJsonProvider = exportJsonProvider;
        InitializeComponent();
        MaxHeight = Math.Max(360, SystemParameters.WorkArea.Height - 32);
        SourceInitialized += (_, _) => MainWindow.ApplyDarkCaption(this);
        UpdateStarterProfilePreview();
    }

    public StarterSetupSelection Selection { get; private set; } = new();
    public StarterProfilePreset? SelectedProfilePreset { get; private set; }

    private StarterProfilePreset CurrentProfilePreset =>
        (StarterProfileComboBox.SelectedItem as ComboBoxItem)?.Tag?.ToString() switch
        {
            "DigitalMinimalist" => StarterProfilePreset.DigitalMinimalist,
            "FamilyCleanDevice" => StarterProfilePreset.FamilyCleanDevice,
            "StrictUnbypassable" => StarterProfilePreset.StrictUnbypassable,
            _ => StarterProfilePreset.FocusAndStudy
        };

    private void OnStarterProfileSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (StarterProfilePreviewText is not null)
        {
            UpdateStarterProfilePreview();
        }
    }

    private void UpdateStarterProfilePreview()
    {
        var preset = CurrentProfilePreset;
        var preview = _previewProvider?.Invoke(preset)
            ?? StarterProfileCatalog.PreviewDiff(preset, new PolicyConfiguration(), new CooldownSettings());
        StarterProfilePreviewText.Text = $"{preview.CooldownSummary}\n• " + string.Join("\n• ", preview.Highlights);
        if (!string.IsNullOrWhiteSpace(preview.WarningMessage))
        {
            StarterProfileWarningText.Text = preview.WarningMessage;
            StarterProfileWarningText.Visibility = Visibility.Visible;
        }
        else
        {
            StarterProfileWarningText.Visibility = Visibility.Collapsed;
        }
    }

    private void OnApplyProfilePresetClick(object sender, RoutedEventArgs e)
    {
        SelectedProfilePreset = CurrentProfilePreset;
        DialogResult = true;
        Close();
    }

    private void OnExportProfileJsonClick(object sender, RoutedEventArgs e)
    {
        var preset = CurrentProfilePreset;
        var json = _exportJsonProvider?.Invoke(preset) ?? StarterProfileCatalog.ExportJson(preset, DateTimeOffset.UtcNow);
        var save = new SaveFileDialog
        {
            FileName = $"coreveto-{preset.ToString().ToLowerInvariant()}.json",
            Filter = "JSON files (*.json)|*.json|All files (*.*)|*.*"
        };
        if (save.ShowDialog(this) == true)
        {
            File.WriteAllText(save.FileName, json);
        }
    }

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
