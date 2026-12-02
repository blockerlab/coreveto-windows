using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;

namespace CoreGuard.App;

public partial class PickerHighlightWindow : Window
{
    private const int GwlExStyle = -20;
    private const int WsExTransparent = 0x00000020;
    private const int WsExToolWindow = 0x00000080;
    private const int WsExNoActivate = 0x08000000;
    private const double CaptionBandHeight = 24;

    public PickerHighlightWindow()
    {
        InitializeComponent();
        SourceInitialized += OnSourceInitialized;
    }

    private void OnSourceInitialized(object? sender, EventArgs e)
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd == nint.Zero)
        {
            return;
        }

        var exStyle = nint.Size == 4
            ? GetWindowLong32(hwnd, GwlExStyle)
            : GetWindowLongPtr64(hwnd, GwlExStyle).ToInt64();
        exStyle |= WsExTransparent | WsExToolWindow | WsExNoActivate;
        if (nint.Size == 4)
        {
            SetWindowLong32(hwnd, GwlExStyle, (int)exStyle);
        }
        else
        {
            SetWindowLongPtr64(hwnd, GwlExStyle, new nint(exStyle));
        }
    }

    public void UpdateTarget(Rect screenPixelsRect, string caption, Visual dpiReference)
    {
        if (screenPixelsRect.IsEmpty ||
            !double.IsFinite(screenPixelsRect.Left) ||
            !double.IsFinite(screenPixelsRect.Top) ||
            !double.IsFinite(screenPixelsRect.Width) ||
            !double.IsFinite(screenPixelsRect.Height) ||
            screenPixelsRect.Width <= 1 ||
            screenPixelsRect.Height <= 1)
        {
            if (IsVisible)
            {
                Hide();
            }

            return;
        }

        var source = PresentationSource.FromVisual(dpiReference);
        var scaleX = source?.CompositionTarget?.TransformFromDevice.M11 ?? 1.0;
        var scaleY = source?.CompositionTarget?.TransformFromDevice.M22 ?? 1.0;

        var leftDip = screenPixelsRect.Left * scaleX;
        var topDip = screenPixelsRect.Top * scaleY;
        var widthDip = Math.Max(20, screenPixelsRect.Width * scaleX);
        var heightDip = Math.Max(20, screenPixelsRect.Height * scaleY);

        Left = leftDip;
        Top = Math.Max(0, topDip - CaptionBandHeight);
        Width = widthDip;
        Height = heightDip + CaptionBandHeight;
        CaptionTextBlock.Text = caption;

        if (!IsVisible)
        {
            Show();
        }
    }

    [DllImport("user32.dll", EntryPoint = "GetWindowLongW", SetLastError = true)]
    private static extern int GetWindowLong32(nint hWnd, int nIndex);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongW", SetLastError = true)]
    private static extern int SetWindowLong32(nint hWnd, int nIndex, int dwNewLong);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW", SetLastError = true)]
    private static extern nint GetWindowLongPtr64(nint hWnd, int nIndex);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW", SetLastError = true)]
    private static extern nint SetWindowLongPtr64(nint hWnd, int nIndex, nint dwNewLong);
}
