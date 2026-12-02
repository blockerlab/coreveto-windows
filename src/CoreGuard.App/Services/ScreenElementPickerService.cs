using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation;

namespace CoreGuard.App.Services;

public sealed record PickedUiElement(
    string ProcessName,
    string WindowTitle,
    string ElementName,
    string AutomationId,
    string ControlType,
    bool? ToggleIsOn,
    string? CurrentValue,
    Rect BoundingRectangle = default);

/// <summary>
/// Live screen UI Automation element inspector for Tab 3 (Element Picker).
/// Tracks the mouse cursor across Windows Settings / Control Panel / MMC and any desktop app,
/// walking enclosing UIA ancestors so inner WinUI 3 labels resolve to their interactive control.
/// </summary>
public sealed class ScreenElementPickerService
{
    private const uint GaRoot = 2;
    private const int VkEscape = 0x1B;
    private const int VkF8 = 0x77;
    private const int VkControl = 0x11;
    private const int VkShift = 0x10;
    private const int VkLButton = 0x01;

    private static readonly int SelfPid = Environment.ProcessId;

    public bool IsCaptureHotkeyPressed() =>
        (GetAsyncKeyState(VkF8) & 0x8000) != 0 ||
        ((GetAsyncKeyState(VkControl) & 0x8000) != 0 &&
         (GetAsyncKeyState(VkShift) & 0x8000) != 0 &&
         (GetAsyncKeyState(VkLButton) & 0x8000) != 0);

    public bool IsCancelHotkeyPressed() => (GetAsyncKeyState(VkEscape) & 0x8000) != 0;

    public PickedUiElement? TryInspectCursorElement()
    {
        if (!GetCursorPos(out var pt))
        {
            return null;
        }

        var hwnd = WindowFromPoint(pt);
        if (hwnd == nint.Zero)
        {
            return null;
        }

        var root = GetAncestor(hwnd, GaRoot);
        if (root != nint.Zero)
        {
            hwnd = root;
        }

        _ = GetWindowThreadProcessId(hwnd, out var pid);
        if (pid == 0 || pid == SelfPid)
        {
            return null;
        }

        var processName = TryGetProcessName((int)pid);
        if (string.Equals(processName, "ApplicationFrameHost", StringComparison.OrdinalIgnoreCase))
        {
            var realPid = ResolveUwpChildProcessId(hwnd, pid);
            if (realPid > 0 && realPid != SelfPid)
            {
                var uwpName = TryGetProcessName((int)realPid);
                if (!string.IsNullOrWhiteSpace(uwpName))
                {
                    processName = uwpName;
                }
            }
        }
        var windowTitle = ReadWindowTitle(hwnd);

        try
        {
            var leaf = AutomationElement.FromPoint(new Point(pt.X, pt.Y));
            if (leaf is null)
            {
                return null;
            }

            string? bestName = null;
            string? bestAutoId = null;
            string? bestControlType = null;
            bool? bestToggle = null;
            string? bestValue = null;
            var bestRect = leaf.Current.BoundingRectangle;

            var walker = TreeWalker.ControlViewWalker;
            var current = leaf;
            for (var depth = 0; depth < 12 && current is not null; depth++)
            {
                var cName = current.Current.Name;
                var cAutoId = current.Current.AutomationId;
                var cType = current.Current.ControlType?.ProgrammaticName?.Replace("ControlType.", string.Empty, StringComparison.Ordinal);
                var cRect = current.Current.BoundingRectangle;

                bool? cToggle = null;
                if (current.TryGetCurrentPattern(TogglePattern.Pattern, out var tObj) && tObj is TogglePattern tp)
                {
                    cToggle = tp.Current.ToggleState == ToggleState.On;
                }

                string? cVal = null;
                bool hasInteractivePattern = cToggle is not null;
                if (current.TryGetCurrentPattern(ValuePattern.Pattern, out var vObj) && vObj is ValuePattern vp)
                {
                    cVal = vp.Current.Value;
                    hasInteractivePattern = true;
                }
                else if (current.TryGetCurrentPattern(SelectionPattern.Pattern, out var sObj) && sObj is SelectionPattern sp)
                {
                    var sel = sp.Current.GetSelection();
                    if (sel.Length > 0)
                    {
                        cVal = sel[0].Current.Name;
                    }
                    hasInteractivePattern = true;
                }
                else if (current.TryGetCurrentPattern(RangeValuePattern.Pattern, out var rvObj) && rvObj is RangeValuePattern rvp)
                {
                    cVal = rvp.Current.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    hasInteractivePattern = true;
                }
                else if (current.TryGetCurrentPattern(SelectionItemPattern.Pattern, out var siObj) && siObj is SelectionItemPattern sip)
                {
                    if (sip.Current.IsSelected && !string.IsNullOrWhiteSpace(cName))
                    {
                        cVal = cName;
                    }
                    hasInteractivePattern = true;
                }
                else if (current.TryGetCurrentPattern(InvokePattern.Pattern, out _))
                {
                    hasInteractivePattern = true;
                }

                if (string.IsNullOrWhiteSpace(bestName) && !string.IsNullOrWhiteSpace(cName))
                {
                    bestName = cName.Trim();
                }

                if (string.IsNullOrWhiteSpace(bestAutoId) && !string.IsNullOrWhiteSpace(cAutoId))
                {
                    bestAutoId = cAutoId.Trim();
                }

                if (string.IsNullOrWhiteSpace(bestControlType) && !string.IsNullOrWhiteSpace(cType))
                {
                    bestControlType = cType;
                }

                bestToggle ??= cToggle;
                if (string.IsNullOrWhiteSpace(bestValue) && !string.IsNullOrWhiteSpace(cVal))
                {
                    bestValue = cVal.Trim();
                }

                if (hasInteractivePattern && (!string.IsNullOrWhiteSpace(cName) || !string.IsNullOrWhiteSpace(cAutoId)))
                {
                    // Prefer the interactive parent control's type & name if present.
                    if (!string.IsNullOrWhiteSpace(cName)) bestName = cName.Trim();
                    if (!string.IsNullOrWhiteSpace(cAutoId)) bestAutoId = cAutoId.Trim();
                    if (!string.IsNullOrWhiteSpace(cType)) bestControlType = cType;
                    if (!cRect.IsEmpty && cRect.Width > 1 && cRect.Height > 1) bestRect = cRect;
                    break;
                }

                current = walker.GetParent(current);
            }

            if (string.IsNullOrWhiteSpace(bestName) && string.IsNullOrWhiteSpace(bestAutoId))
            {
                return null;
            }

            return new PickedUiElement(
                ProcessName: processName,
                WindowTitle: windowTitle,
                ElementName: bestName ?? string.Empty,
                AutomationId: bestAutoId ?? string.Empty,
                ControlType: bestControlType ?? "Control",
                ToggleIsOn: bestToggle,
                CurrentValue: bestValue,
                BoundingRectangle: bestRect);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static string TryGetProcessName(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return proc.ProcessName;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static uint ResolveUwpChildProcessId(nint frameHwnd, uint hostPid)
    {
        uint resolved = 0;
        _ = EnumChildWindows(frameHwnd, (childHwnd, lParam) =>
        {
            _ = GetWindowThreadProcessId(childHwnd, out var childPid);
            if (childPid != 0 && childPid != hostPid)
            {
                resolved = childPid;
                return false;
            }
            return true;
        }, nint.Zero);
        return resolved;
    }

    private delegate bool EnumWindowsProc(nint hWnd, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumChildWindows(nint hwndParent, EnumWindowsProc lpEnumFunc, nint lParam);

    private static string ReadWindowTitle(nint hwnd)
    {
        var buf = new char[512];
        var len = GetWindowTextW(hwnd, buf, buf.Length);
        return len > 0 ? new string(buf, 0, len) : string.Empty;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern nint WindowFromPoint(POINT point);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern nint GetAncestor(nint hwnd, uint gaFlags);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern uint GetWindowThreadProcessId(nint hwnd, out uint lpdwProcessId);

    [DllImport("user32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextW(nint hwnd, [Out] char[] lpString, int nMaxCount);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern short GetAsyncKeyState(int vKey);
}
