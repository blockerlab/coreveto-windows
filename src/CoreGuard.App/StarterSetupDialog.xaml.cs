using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using CoreGuard.App.ViewModels;

namespace CoreGuard.App;

public partial class StarterSetupDialog : Window
{
    public StarterSetupDialog()
    {
        InitializeComponent();
        SourceInitialized += (_, _) => ApplyDarkCaption();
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

    private void ApplyDarkCaption()
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd == nint.Zero)
        {
            return;
        }

        var dark = 1;
        _ = DwmSetWindowAttribute(hwnd, 20, ref dark, sizeof(int));
        uint caption = 0x00231A16;
        uint text = 0x00F9F5F3;
        _ = DwmSetWindowAttribute(hwnd, 35, ref caption, sizeof(uint));
        _ = DwmSetWindowAttribute(hwnd, 36, ref text, sizeof(uint));
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attr, ref uint attrValue, int attrSize);
}
