using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using CoreGuard.Core.Security;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.UI.Accessibility;

namespace CoreGuard.Agent;

public sealed record ForegroundWindowSnapshot(
    nint WindowHandle,
    int ProcessId,
    string ProcessName,
    string WindowTitle,
    string? FocusedElementText);

/// <summary>
/// High-speed native COM UI Automation (IUIAutomation via CsWin32) scanner for Session 1+.
/// Inspects foreground window titles, focused control/URL text, and screen coordinates
/// for both the 0ms Settings Guard and the interactive Element Picker.
/// </summary>
public sealed class ComUiAutomationScanner
{
    private IUIAutomation? _automation;

    private IUIAutomation? GetAutomation()
    {
        if (_automation is not null)
        {
            return _automation;
        }

        try
        {
            _automation = (IUIAutomation)new CUIAutomation();
            return _automation;
        }
        catch (Exception)
        {
            return null;
        }
    }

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
            var uia = GetAutomation();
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

    public unsafe SettingsUiElementInfo? InspectScreenPoint(int x, int y)
    {
        var uia = GetAutomation();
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

            var hwnd = PInvoke.GetForegroundWindow();
            uint pid = 0;
            if (!hwnd.IsNull)
            {
                PInvoke.GetWindowThreadProcessId(hwnd, &pid);
            }

            var processName = pid > 0 ? ResolveProcessName((int)pid) : string.Empty;
            var windowTitle = !hwnd.IsNull ? ReadWindowTitle(hwnd) : string.Empty;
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

    private static string ResolveProcessName(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return proc.ProcessName;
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
