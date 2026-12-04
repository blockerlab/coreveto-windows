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

    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoZOrder = 0x0004;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpFrameChanged = 0x0020;
    private const uint MonitorDefaultToNearest = 0x00000002;
    private const int MdtEffectiveDpi = 0;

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

        _ = SetWindowPos(hwnd, nint.Zero, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoZOrder | SwpNoActivate | SwpFrameChanged);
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

        var (scaleX, scaleY) = ResolveMonitorDpiScale(screenPixelsRect, dpiReference);

        var leftDip = screenPixelsRect.Left * scaleX;
        var topDip = screenPixelsRect.Top * scaleY;
        var widthDip = Math.Max(20, screenPixelsRect.Width * scaleX);
        var heightDip = Math.Max(20, screenPixelsRect.Height * scaleY);

        HighlightBorder.Width = widthDip;
        HighlightBorder.Height = heightDip;

        Left = leftDip;
        Top = topDip - CaptionBandHeight;
        Width = Math.Max(widthDip, 460);
        Height = heightDip + CaptionBandHeight;
        CaptionTextBlock.Text = caption;

        if (!IsVisible)
        {
            Show();
        }
    }

    private static (double ScaleX, double ScaleY) ResolveMonitorDpiScale(Rect screenPixelsRect, Visual dpiReference)
    {
        try
        {
            var pt = new POINT
            {
                X = (int)Math.Round(screenPixelsRect.Left + screenPixelsRect.Width / 2.0),
                Y = (int)Math.Round(screenPixelsRect.Top + screenPixelsRect.Height / 2.0)
            };
            var hMon = MonitorFromPoint(pt, MonitorDefaultToNearest);
            if (hMon != nint.Zero && GetDpiForMonitor(hMon, MdtEffectiveDpi, out var dpiX, out var dpiY) == 0 && dpiX > 0 && dpiY > 0)
            {
                return (96.0 / dpiX, 96.0 / dpiY);
            }
        }
        catch
        {
            // Older OS or unavailable shcore.dll: fall back to visual PresentationSource.
        }

        var source = PresentationSource.FromVisual(dpiReference);
        return (
            source?.CompositionTarget?.TransformFromDevice.M11 ?? 1.0,
            source?.CompositionTarget?.TransformFromDevice.M22 ?? 1.0);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern nint MonitorFromPoint(POINT pt, uint dwFlags);

    [DllImport("shcore.dll", ExactSpelling = true)]
    private static extern int GetDpiForMonitor(nint hmonitor, int dpiType, out uint dpiX, out uint dpiY);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowPos(nint hWnd, nint hWndInsertAfter, int x, int y, int cx, int cy, uint uFlags);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongW", SetLastError = true)]
    private static extern int GetWindowLong32(nint hWnd, int nIndex);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongW", SetLastError = true)]
    private static extern int SetWindowLong32(nint hWnd, int nIndex, int dwNewLong);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW", SetLastError = true)]
    private static extern nint GetWindowLongPtr64(nint hWnd, int nIndex);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW", SetLastError = true)]
    private static extern nint SetWindowLongPtr64(nint hWnd, int nIndex, nint dwNewLong);
}
