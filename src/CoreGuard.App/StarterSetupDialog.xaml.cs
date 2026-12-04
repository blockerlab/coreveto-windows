using System.Windows;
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
        Selection = new StarterSetupSelection(
            EnableDns: DnsCheckBox.IsChecked == true,
            EnableRemoteLists: RemoteListsCheckBox.IsChecked == true,
            EnableBrowserHardening: BrowserCheckBox.IsChecked == true,
            EnableHostsAndImmutability: HostsImmutableCheckBox.IsChecked == true,
            EnableSafeModeAndTimeSync: SafeModeClockCheckBox.IsChecked == true,
            EnableServicePermissionsLock: ServiceLockCheckBox.IsChecked == true);
        DialogResult = true;
        Close();
    }
}
