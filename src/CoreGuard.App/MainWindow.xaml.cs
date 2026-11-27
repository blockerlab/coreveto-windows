using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using CoreGuard.App.ViewModels;

namespace CoreGuard.App;

public partial class MainWindow : Window
{
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaCaptionColor = 35;
    private const int DwmwaTextColor = 36;

    // COLORREF uses 0x00BBGGRR byte order: #161A23 -> 0x00231A16, #F3F5F9 -> 0x00F9F5F3.
    private const uint DarkCaptionColorRef = 0x00231A16;
    private const uint LightCaptionTextRef = 0x00F9F5F3;

    private readonly MainViewModel _viewModel;

    public MainWindow()
    {
        InitializeComponent();
        FitWithinWorkArea();

        _viewModel = new MainViewModel();
        DataContext = _viewModel;
        Loaded += OnLoaded;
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

        Width = Math.Max(MinWidth, Math.Min(960, work.Width - 24));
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
            _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref useDark, sizeof(int));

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

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        Loaded -= OnLoaded;
        await _viewModel.RefreshStatusCommand.ExecuteAsync(null);
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attr, ref uint attrValue, int attrSize);
}
