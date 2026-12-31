using System.Diagnostics;
using System.Runtime.InteropServices;
using CoreGuard.Core.Ipc;

namespace CoreGuard.Agent;

/// <summary>
/// Multi-monitor Win32 topmost dark overlay for Frozen Screen Lock (Bedtime / Deep Work).
/// Runs strictly on the Agent STA message-pump thread:
/// - Marshals async unlock results back to the STA thread via WM_UNLOCK_RESULT
/// - Intercepts WM_CLOSE / SC_CLOSE while active so the overlay cannot be dismissed
/// - Scales layout and Segoe UI fonts by GetDpiForWindow for sharp HiDPI rendering
/// - Supports Enter-to-unlock and Tab dialog navigation
/// </summary>
public sealed class FrozenScreenOverlayController : IDisposable
{
    private const string WindowClassName = "CoreVetoFrozenOverlay";
    private const int WsPopup = unchecked((int)0x80000000);
    private const int WsVisible = 0x10000000;
    private const int WsChild = 0x40000000;
    private const int WsBorder = 0x00800000;
    private const int WsTabStop = 0x00010000;
    private const int WsExTopMost = 0x00000008;
    private const int WsExToolWindow = 0x00000080;
    private const int EsPassword = 0x0020;
    private const int EsAutoHScroll = 0x0080;
    private const int BsPushButton = 0x00000000;
    private const int BsDefPushButton = 0x00000001;
    private const int SsCenter = 0x00000001;

    private const uint WmDestroy = 0x0002;
    private const uint WmClose = 0x0010;
    private const uint WmSetFont = 0x0030;
    private const uint WmCommand = 0x0111;
    private const uint WmSysCommand = 0x0112;
    private const uint WmTimer = 0x0113;
    private const uint WmDisplayChange = 0x007E;
    private const uint WmCtlColorStatic = 0x0138;
    private const uint WmSetText = 0x000C;
    private const uint WmGetText = 0x000D;
    private const uint WmGetTextLength = 0x000E;
    private const uint WmUnlockResult = 0x8000 + 10;
    private const int ScClose = 0xF060;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoActivate = 0x0010;
    private const uint MonitorInfoFPrimary = 0x00000001;
    private static readonly nint HwndTopMost = new(-1);

    private const int IdUnlockButton = 1001;
    private const int IdSleepButton = 1002;
    private const int IdRestartButton = 1003;
    private const int IdPasscodeEdit = 1004;
    private const nuint CountdownTimerId = 42;

    private delegate nint WndProcDelegate(nint hWnd, uint msg, nint wParam, nint lParam);
    private delegate bool MonitorEnumProc(nint hMonitor, nint hdcMonitor, ref RECT lprcMonitor, nint dwData);

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left, Top, Right, Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MONITORINFO
    {
        public uint cbSize;
        public RECT rcMonitor;
        public RECT rcWork;
        public uint dwFlags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WNDCLASSW
    {
        public uint style;
        public nint lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public nint hInstance;
        public nint hIcon;
        public nint hCursor;
        public nint hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern nint GetModuleHandleW(string? lpModuleName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ushort RegisterClassW(ref WNDCLASSW lpWndClass);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint CreateWindowExW(
        int dwExStyle, string lpClassName, string lpWindowName, int dwStyle,
        int x, int y, int nWidth, int nHeight,
        nint hWndParent, nint hMenu, nint hInstance, nint lpParam);

    [DllImport("user32.dll")]
    private static extern bool DestroyWindow(nint hWnd);

    [DllImport("user32.dll")]
    private static extern nint DefWindowProcW(nint hWnd, uint msg, nint wParam, nint lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumDisplayMonitors(nint hdc, nint lprcClip, MonitorEnumProc lpfnEnum, nint dwData);

    [DllImport("user32.dll")]
    private static extern bool GetMonitorInfoW(nint hMonitor, ref MONITORINFO lpmi);

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(nint hWnd, nint hWndInsertAfter, int x, int y, int cx, int cy, uint uFlags);

    [DllImport("user32.dll")]
    private static extern nuint SetTimer(nint hWnd, nuint nIDEvent, uint uElapse, nint lpTimerFunc);

    [DllImport("user32.dll")]
    private static extern bool KillTimer(nint hWnd, nuint uIDEvent);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint SendMessageW(nint hWnd, uint msg, nint wParam, string lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint SendMessageW(nint hWnd, uint msg, nint wParam, char[] lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int SendMessageW(nint hWnd, uint msg, nint wParam, nint lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool PostMessageW(nint hWnd, uint msg, nint wParam, nint lParam);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(nint hWnd);

    [DllImport("user32.dll")]
    private static extern nint SetFocus(nint hWnd);

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(nint hWnd);

    [DllImport("gdi32.dll")]
    private static extern nint CreateSolidBrush(uint color);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteObject(nint hObject);

    [DllImport("gdi32.dll")]
    private static extern uint SetTextColor(nint hdc, uint color);

    [DllImport("gdi32.dll")]
    private static extern uint SetBkColor(nint hdc, uint color);

    [DllImport("gdi32.dll", CharSet = CharSet.Unicode)]
    private static extern nint CreateFontW(
        int cHeight, int cWidth, int cEscapement, int cOrientation, int cWeight,
        uint bItalic, uint bUnderline, uint bStrikeOut, uint iCharSet,
        uint iOutPrecision, uint iClipPrecision, uint iQuality, uint iPitchAndFamily, string pszFaceName);

    [DllImport("powrprof.dll", SetLastError = true)]
    private static extern bool SetSuspendState(bool hibernate, bool forceCritical, bool disableWakeEvent);

    private readonly Func<string, Task<(bool Ok, string? Message)>> _onUnlockPasscode;
    private readonly Action? _onUnlockedOnSta;
    private readonly WndProcDelegate _wndProc;
    private readonly List<nint> _windows = [];
    private readonly List<nint> _fonts = [];
    private readonly List<(nint CountdownLabel, nint StatusLabel)> _labels = [];
    private readonly object _unlockSync = new();
    private nint _hBrushBg;
    private nint _passcodeEdit;
    private nint _primaryWindow;
    private bool _classRegistered;
    private bool _unlockInFlight;
    private string? _pendingUnlockMessage;
    private FrozenScreenSnapshot _currentSnapshot = FrozenScreenSnapshot.Inactive;
    private string? _lastUnlockError;

    public FrozenScreenOverlayController(
        Func<string, Task<(bool Ok, string? Message)>> onUnlockPasscode,
        Action? onUnlockedOnSta = null)
    {
        _onUnlockPasscode = onUnlockPasscode;
        _onUnlockedOnSta = onUnlockedOnSta;
        _wndProc = WindowProc;
    }

    public bool IsActive => _windows.Count > 0;
    public nint PrimaryWindow => _primaryWindow;

    public void TriggerUnlockFromEnterKey()
    {
        if (_currentSnapshot.IsActive && _currentSnapshot.CanEmergencyUnlockWithPasscode && _passcodeEdit != nint.Zero)
        {
            SubmitPasscodeUnlock();
        }
    }

    public void UpdateSnapshot(FrozenScreenSnapshot? snapshot)
    {
        var next = snapshot ?? FrozenScreenSnapshot.Inactive;
        var wasActive = _currentSnapshot.IsActive;
        var layoutChanged = wasActive != next.IsActive ||
                            _currentSnapshot.CanEmergencyUnlockWithPasscode != next.CanEmergencyUnlockWithPasscode;
        _currentSnapshot = next;

        if (!next.IsActive)
        {
            _lastUnlockError = null;
            _unlockInFlight = false;
            HideAll();
            return;
        }

        if (layoutChanged || _windows.Count == 0)
        {
            RebuildWindows();
        }
        else
        {
            RefreshLabels();
            AssertTopMost();
        }
    }

    public void HideAll()
    {
        foreach (var hwnd in _windows)
        {
            try
            {
                KillTimer(hwnd, CountdownTimerId);
                DestroyWindow(hwnd);
            }
            catch
            {
                // Best-effort window teardown.
            }
        }

        foreach (var font in _fonts)
        {
            try
            {
                DeleteObject(font);
            }
            catch
            {
                // Best-effort GDI font cleanup.
            }
        }

        _windows.Clear();
        _fonts.Clear();
        _labels.Clear();
        _passcodeEdit = nint.Zero;
        _primaryWindow = nint.Zero;
    }

    private void EnsureWindowClass()
    {
        if (_classRegistered)
        {
            return;
        }

        _hBrushBg = CreateSolidBrush(0x00161412); // calm dark slate BGR
        var hInst = GetModuleHandleW(null);
        var wc = new WNDCLASSW
        {
            lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_wndProc),
            hInstance = hInst,
            hbrBackground = _hBrushBg,
            lpszClassName = WindowClassName
        };
        RegisterClassW(ref wc);
        _classRegistered = true;
    }

    private static int Scale(int px96, uint dpi) =>
        (int)Math.Round(px96 * (Math.Max(96u, dpi) / 96.0));

    private nint CreateScaledFont(int pointSize, int weight, uint dpi)
    {
        var height = -Scale((int)Math.Round(pointSize * 96.0 / 72.0), dpi);
        var hFont = CreateFontW(height, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI");
        if (hFont != nint.Zero)
        {
            _fonts.Add(hFont);
        }

        return hFont;
    }

    private static void ApplyFont(nint hwnd, nint hFont)
    {
        if (hwnd != nint.Zero && hFont != nint.Zero)
        {
            SendMessageW(hwnd, WmSetFont, hFont, new nint(1));
        }
    }

    private void RebuildWindows()
    {
        HideAll();
        try
        {
            EnsureWindowClass();
            var hInst = GetModuleHandleW(null);
            var monitors = new List<(RECT Bounds, bool IsPrimary)>();
            EnumDisplayMonitors(nint.Zero, nint.Zero, (nint hMon, nint _, ref RECT _, nint _) =>
            {
                var info = new MONITORINFO { cbSize = (uint)Marshal.SizeOf<MONITORINFO>() };
                if (GetMonitorInfoW(hMon, ref info))
                {
                    monitors.Add((info.rcMonitor, (info.dwFlags & MonitorInfoFPrimary) != 0));
                }

                return true;
            }, nint.Zero);

            if (monitors.Count == 0)
            {
                return;
            }

            if (!monitors.Any(m => m.IsPrimary))
            {
                monitors[0] = (monitors[0].Bounds, true);
            }

            foreach (var mon in monitors)
            {
                var w = Math.Max(320, mon.Bounds.Right - mon.Bounds.Left);
                var h = Math.Max(240, mon.Bounds.Bottom - mon.Bounds.Top);
                var hwnd = CreateWindowExW(
                    WsExTopMost | WsExToolWindow,
                    WindowClassName,
                    "CoreVeto Frozen Screen",
                    WsPopup | WsVisible,
                    mon.Bounds.Left,
                    mon.Bounds.Top,
                    w,
                    h,
                    nint.Zero,
                    nint.Zero,
                    hInst,
                    nint.Zero);
                if (hwnd == nint.Zero)
                {
                    continue;
                }

                uint dpi = 96;
                try { dpi = Math.Max(96u, GetDpiForWindow(hwnd)); } catch { dpi = 96; }

                var titleFont = CreateScaledFont(22, 600, dpi);
                var bodyFont = CreateScaledFont(12, 400, dpi);
                var uiFont = CreateScaledFont(10, 400, dpi);

                _windows.Add(hwnd);
                var cx = w / 2;
                var cy = h / 2;

                var titleCtrl = CreateWindowExW(0, "STATIC", "Frozen Screen Active", WsChild | WsVisible | SsCenter, cx - Scale(280, dpi), cy - Scale(125, dpi), Scale(560, dpi), Scale(42, dpi), hwnd, nint.Zero, hInst, nint.Zero);
                ApplyFont(titleCtrl, titleFont);

                var reasonText = _currentSnapshot.ReasonText ?? "Scheduled Focus Lock";
                var reasonCtrl = CreateWindowExW(0, "STATIC", reasonText, WsChild | WsVisible | SsCenter, cx - Scale(280, dpi), cy - Scale(74, dpi), Scale(560, dpi), Scale(28, dpi), hwnd, nint.Zero, hInst, nint.Zero);
                ApplyFont(reasonCtrl, bodyFont);

                var countdownLbl = CreateWindowExW(0, "STATIC", FormatRemaining(), WsChild | WsVisible | SsCenter, cx - Scale(260, dpi), cy - Scale(38, dpi), Scale(520, dpi), Scale(28, dpi), hwnd, nint.Zero, hInst, nint.Zero);
                ApplyFont(countdownLbl, bodyFont);
                var statusLbl = nint.Zero;

                if (mon.IsPrimary)
                {
                    _primaryWindow = hwnd;
                    SetTimer(hwnd, CountdownTimerId, 1000, nint.Zero);

                    var btnY = cy + Scale(76, dpi);
                    if (_currentSnapshot.CanEmergencyUnlockWithPasscode)
                    {
                        _passcodeEdit = CreateWindowExW(0, "EDIT", string.Empty, WsChild | WsVisible | WsBorder | WsTabStop | EsPassword | EsAutoHScroll, cx - Scale(150, dpi), cy + Scale(12, dpi), Scale(195, dpi), Scale(32, dpi), hwnd, new nint(IdPasscodeEdit), hInst, nint.Zero);
                        ApplyFont(_passcodeEdit, uiFont);

                        var unlockBtn = CreateWindowExW(0, "BUTTON", "Unlock", WsChild | WsVisible | WsTabStop | BsDefPushButton, cx + Scale(55, dpi), cy + Scale(12, dpi), Scale(95, dpi), Scale(32, dpi), hwnd, new nint(IdUnlockButton), hInst, nint.Zero);
                        ApplyFont(unlockBtn, uiFont);

                        statusLbl = CreateWindowExW(0, "STATIC", _lastUnlockError ?? string.Empty, WsChild | WsVisible | SsCenter, cx - Scale(260, dpi), cy + Scale(48, dpi), Scale(520, dpi), Scale(24, dpi), hwnd, nint.Zero, hInst, nint.Zero);
                        ApplyFont(statusLbl, uiFont);
                    }

                    var sleepBtn = CreateWindowExW(0, "BUTTON", "Sleep PC", WsChild | WsVisible | WsTabStop | BsPushButton, cx - Scale(112, dpi), btnY, Scale(102, dpi), Scale(32, dpi), hwnd, new nint(IdSleepButton), hInst, nint.Zero);
                    ApplyFont(sleepBtn, uiFont);

                    var restartBtn = CreateWindowExW(0, "BUTTON", "Restart PC", WsChild | WsVisible | WsTabStop | BsPushButton, cx + Scale(10, dpi), btnY, Scale(102, dpi), Scale(32, dpi), hwnd, new nint(IdRestartButton), hInst, nint.Zero);
                    ApplyFont(restartBtn, uiFont);

                    SetForegroundWindow(hwnd);
                    if (_passcodeEdit != nint.Zero)
                    {
                        SetFocus(_passcodeEdit);
                    }
                }

                _labels.Add((countdownLbl, statusLbl));
            }
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[CoreGuard.Agent] FrozenScreen overlay error: {ex.Message}");
        }
    }

    private void RefreshLabels()
    {
        var remainingText = FormatRemaining();
        foreach (var (countdownLbl, statusLbl) in _labels)
        {
            if (countdownLbl != nint.Zero)
            {
                SendMessageW(countdownLbl, WmSetText, nint.Zero, remainingText);
            }

            if (statusLbl != nint.Zero)
            {
                SendMessageW(statusLbl, WmSetText, nint.Zero, _lastUnlockError ?? string.Empty);
            }
        }
    }

    private void AssertTopMost()
    {
        foreach (var hwnd in _windows)
        {
            SetWindowPos(hwnd, HwndTopMost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate);
        }
    }

    private string FormatRemaining()
    {
        if (_currentSnapshot.LockedUntilUtc is not { } until)
        {
            return "Active";
        }

        var rem = until - DateTimeOffset.UtcNow;
        if (rem <= TimeSpan.Zero)
        {
            return "Ending shortly...";
        }

        return rem.TotalHours >= 1
            ? $"Remaining: {(int)rem.TotalHours}h {rem.Minutes:D2}m {rem.Seconds:D2}s"
            : $"Remaining: {rem.Minutes:D2}m {rem.Seconds:D2}s";
    }

    private string ReadPasscodeText()
    {
        if (_passcodeEdit == nint.Zero)
        {
            return string.Empty;
        }

        var len = SendMessageW(_passcodeEdit, WmGetTextLength, nint.Zero, nint.Zero);
        if (len <= 0)
        {
            return string.Empty;
        }

        var buffer = new char[len + 1];
        SendMessageW(_passcodeEdit, WmGetText, buffer.Length, buffer);
        return new string(buffer, 0, len);
    }

    private void SubmitPasscodeUnlock()
    {
        if (_unlockInFlight || _primaryWindow == nint.Zero)
        {
            return;
        }

        var targetHwnd = _primaryWindow;
        var code = ReadPasscodeText();
        _unlockInFlight = true;
        _lastUnlockError = "Checking passcode...";
        RefreshLabels();

        _ = Task.Run(async () =>
        {
            bool ok;
            string? message;
            try
            {
                (ok, message) = await _onUnlockPasscode(code);
            }
            catch (Exception ex)
            {
                ok = false;
                message = ex.Message;
            }

            lock (_unlockSync)
            {
                _pendingUnlockMessage = message;
            }

            PostMessageW(targetHwnd, WmUnlockResult, ok ? new nint(1) : nint.Zero, nint.Zero);
        });
    }

    private nint WindowProc(nint hWnd, uint msg, nint wParam, nint lParam)
    {
        switch (msg)
        {
            case WmClose:
                if (_currentSnapshot.IsActive)
                {
                    return nint.Zero;
                }
                break;

            case WmSysCommand:
                if (_currentSnapshot.IsActive && ((int)wParam.ToInt64() & 0xFFF0) == ScClose)
                {
                    return nint.Zero;
                }
                break;

            case WmCtlColorStatic:
                SetTextColor(wParam, 0x00F2F0EC); // calm off-white BGR
                SetBkColor(wParam, 0x00161412);
                return _hBrushBg;

            case WmTimer:
                if ((nuint)wParam == CountdownTimerId)
                {
                    RefreshLabels();
                    AssertTopMost();
                }
                return nint.Zero;

            case WmDisplayChange:
                if (_currentSnapshot.IsActive && hWnd == _primaryWindow)
                {
                    RebuildWindows();
                }
                return nint.Zero;

            case WmUnlockResult:
            {
                _unlockInFlight = false;
                var ok = wParam != nint.Zero;
                string? unlockMsg;
                lock (_unlockSync)
                {
                    unlockMsg = _pendingUnlockMessage;
                    _pendingUnlockMessage = null;
                }

                if (ok)
                {
                    _lastUnlockError = null;
                    _currentSnapshot = FrozenScreenSnapshot.Inactive;
                    HideAll();
                    _onUnlockedOnSta?.Invoke();
                }
                else
                {
                    _lastUnlockError = unlockMsg ?? "Invalid emergency passcode.";
                    RefreshLabels();
                    if (_passcodeEdit != nint.Zero)
                    {
                        SendMessageW(_passcodeEdit, WmSetText, nint.Zero, string.Empty);
                        SetFocus(_passcodeEdit);
                    }
                }

                return nint.Zero;
            }

            case WmCommand:
                var id = (int)(wParam.ToInt64() & 0xFFFF);
                if (id == IdUnlockButton)
                {
                    SubmitPasscodeUnlock();
                    return nint.Zero;
                }

                if (id == IdSleepButton)
                {
                    try { SetSuspendState(hibernate: false, forceCritical: false, disableWakeEvent: false); } catch { /* ignore */ }
                    return nint.Zero;
                }

                if (id == IdRestartButton)
                {
                    try
                    {
                        Process.Start(new ProcessStartInfo
                        {
                            FileName = Path.Combine(Environment.SystemDirectory, "shutdown.exe"),
                            Arguments = "/r /t 0",
                            CreateNoWindow = true,
                            UseShellExecute = false
                        });
                    }
                    catch { /* ignore */ }
                    return nint.Zero;
                }
                break;

            case WmDestroy:
                return nint.Zero;
        }

        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }

    public void Dispose()
    {
        HideAll();
        if (_hBrushBg != nint.Zero)
        {
            DeleteObject(_hBrushBg);
            _hBrushBg = nint.Zero;
        }
    }
}
