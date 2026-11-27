using System.Collections.Concurrent;
using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using CoreGuard.Core.Security;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.UI.Accessibility;
using Windows.Win32.UI.WindowsAndMessaging;

namespace CoreGuard.Agent;

public sealed record ForegroundWindowSnapshot(
    nint WindowHandle,
    int ProcessId,
    string ProcessName,
    string WindowTitle,
    string? FocusedElementText);

/// <summary>
/// High-speed native COM UI Automation (IUIAutomation via CsWin32) scanner for Session 1+.
/// Uses per-thread [ThreadStatic] COM RCWs so STA hook threads and MTA background threads never
/// cross COM apartment boundaries, and pre-filters by target process via Win32 before any COM call.
/// </summary>
public sealed class ComUiAutomationScanner
{
    [ThreadStatic]
    private static IUIAutomation? t_automation;

    private readonly ConcurrentDictionary<int, (string Name, long TickMs)> _processNameCache = new();

    private static IUIAutomation? GetThreadAutomation()
    {
        if (t_automation is not null)
        {
            return t_automation;
        }

        try
        {
            t_automation = (IUIAutomation)new CUIAutomation();
            return t_automation;
        }
        catch (Exception)
        {
            return null;
        }
    }

    public static bool IsSettingsHostProcess(string processName) =>
        string.Equals(processName, "SystemSettings", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(processName, "ApplicationFrameHost", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(processName, "mmc", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(processName, "control", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(processName, "rundll32", StringComparison.OrdinalIgnoreCase);

    public unsafe ForegroundWindowSnapshot? CaptureForegroundWindow()
    {
        var hwnd = PInvoke.GetForegroundWindow();
        if (hwnd.IsNull)
        {
            return null;
        }

        uint pid = 0;
        PInvoke.GetWindowThreadProcessId(hwnd, &pid);
        if (pid == 0)
        {
            return null;
        }

        var title = ReadWindowTitle(hwnd);
        var processName = ResolveProcessName((int)pid);
        string? focusedText = null;

        try
        {
            var uia = GetThreadAutomation();
            var focused = uia?.GetFocusedElement();
            if (focused is not null)
            {
                var name = SafeBstr(focused.CurrentName);
                var value = TryReadValuePattern(focused);
                focusedText = string.IsNullOrWhiteSpace(value) ? name : $"{name} {value}".Trim();
            }
        }
        catch (Exception)
        {
            // Transient UIA cross-process COM error.
        }

        return new ForegroundWindowSnapshot((nint)hwnd.Value, (int)pid, processName, title, focusedText);
    }

    /// <summary>
    /// Fast, zero-COM check of the window located at (x, y) (or foreground window when useForeground is true).
    /// Returns false immediately for everyday non-Settings apps so WH_MOUSE_LL / WH_KEYBOARD_LL never risk hook timeout.
    /// </summary>
    public unsafe bool TryResolveSettingsWindow(int x, int y, bool useForeground, out nint targetHwnd, out string processName, out string windowTitle)
    {
        targetHwnd = 0;
        processName = string.Empty;
        windowTitle = string.Empty;

        var hwnd = useForeground ? PInvoke.GetForegroundWindow() : PInvoke.WindowFromPoint(new Point(x, y));
        if (hwnd.IsNull)
        {
            return false;
        }

        var root = PInvoke.GetAncestor(hwnd, GET_ANCESTOR_FLAGS.GA_ROOT);
        if (!root.IsNull)
        {
            hwnd = root;
        }

        uint pid = 0;
        PInvoke.GetWindowThreadProcessId(hwnd, &pid);
        if (pid == 0)
        {
            return false;
        }

        processName = ResolveProcessName((int)pid);
        if (!IsSettingsHostProcess(processName))
        {
            return false;
        }

        windowTitle = ReadWindowTitle(hwnd);
        targetHwnd = (nint)hwnd.Value;
        return true;
    }

    public unsafe SettingsUiElementInfo? InspectFocusedSettingsElement(string processName, string windowTitle)
    {
        var uia = GetThreadAutomation();
        if (uia is null)
        {
            return null;
        }

        try
        {
            var element = uia.GetFocusedElement();
            if (element is null)
            {
                return null;
            }

            var elementName = SafeBstr(element.CurrentName);
            var automationId = SafeBstr(element.CurrentAutomationId);
            var toggleState = TryReadTogglePattern(element);
            var currentValue = TryReadValuePattern(element);

            return new SettingsUiElementInfo(
                ProcessName: processName,
                WindowTitle: windowTitle,
                ElementName: elementName,
                AutomationId: automationId,
                ControlType: null,
                ToggleIsOn: toggleState,
                CurrentValue: currentValue);
        }
        catch (Exception)
        {
            return null;
        }
    }

    public unsafe SettingsUiElementInfo? InspectSettingsPoint(int x, int y, string processName, string windowTitle)
    {
        var uia = GetThreadAutomation();
        if (uia is null)
        {
            return null;
        }

        try
        {
            var element = uia.ElementFromPoint(new Point(x, y));
            if (element is null)
            {
                return null;
            }

            var elementName = SafeBstr(element.CurrentName);
            var automationId = SafeBstr(element.CurrentAutomationId);
            var toggleState = TryReadTogglePattern(element);
            var currentValue = TryReadValuePattern(element);

            return new SettingsUiElementInfo(
                ProcessName: processName,
                WindowTitle: windowTitle,
                ElementName: elementName,
                AutomationId: automationId,
                ControlType: null,
                ToggleIsOn: toggleState,
                CurrentValue: currentValue);
        }
        catch (Exception)
        {
            return null;
        }
    }

    public void CloseWindow(nint hwndValue)
    {
        if (hwndValue == 0)
        {
            return;
        }

        PInvoke.PostMessage(new HWND(hwndValue), PInvoke.WM_CLOSE, default, default);
    }

    private static string ReadWindowTitle(HWND hwnd)
    {
        Span<char> buf = stackalloc char[512];
        var len = PInvoke.GetWindowText(hwnd, buf);
        return len > 0 ? new string(buf[..len]) : string.Empty;
    }

    private string ResolveProcessName(int pid)
    {
        var now = Environment.TickCount64;
        if (_processNameCache.TryGetValue(pid, out var cached) && now - cached.TickMs < 5_000)
        {
            return cached.Name;
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            var name = proc.ProcessName;
            if (_processNameCache.Count > 256)
            {
                _processNameCache.Clear();
            }
            _processNameCache[pid] = (name, now);
            return name;
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }

    private static bool? TryReadTogglePattern(IUIAutomationElement element)
    {
        try
        {
            var obj = element.GetCurrentPattern(UIA_PATTERN_ID.UIA_TogglePatternId);
            if (obj is IUIAutomationTogglePattern toggle)
            {
                return toggle.CurrentToggleState == ToggleState.ToggleState_On;
            }
        }
        catch (Exception)
        {
            // Element does not support TogglePattern.
        }

        return null;
    }

    private static string? TryReadValuePattern(IUIAutomationElement element)
    {
        try
        {
            var obj = element.GetCurrentPattern(UIA_PATTERN_ID.UIA_ValuePatternId);
            if (obj is IUIAutomationValuePattern val)
            {
                return SafeBstr(val.CurrentValue);
            }
        }
        catch (Exception)
        {
            // Element does not support ValuePattern.
        }

        return null;
    }

    private static unsafe string? SafeBstr(BSTR bstr)
    {
        if (bstr.Value is null)
        {
            return null;
        }

        var ptr = (nint)bstr.Value;
        var s = Marshal.PtrToStringBSTR(ptr);
        Marshal.FreeBSTR(ptr);
        return s;
    }
}
