using System.Collections.Concurrent;
using System.Drawing;
using System.Runtime.InteropServices;
using CoreGuard.Core.Security;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Threading;
using Windows.Win32.UI.Accessibility;
using Windows.Win32.UI.Input.KeyboardAndMouse;
using Windows.Win32.UI.WindowsAndMessaging;

namespace CoreGuard.Agent;

public sealed record ForegroundWindowSnapshot(
    nint WindowHandle,
    int ProcessId,
    string ProcessName,
    string WindowTitle,
    string? FocusedElementText,
    string? ExecutablePath = null,
    string? BrowserAddressBarUrl = null);

/// <summary>
/// High-speed native COM UI Automation (IUIAutomation via CsWin32) scanner for Session 1+.
/// Uses per-thread [ThreadStatic] COM RCWs so STA hook threads and MTA background threads never
/// cross COM apartment boundaries, and pre-filters by target process via Win32 before any COM call.
/// </summary>
public sealed class ComUiAutomationScanner
{
    [ThreadStatic]
    private static IUIAutomation? t_automation;

    private readonly ConcurrentDictionary<int, (string Name, string? FullPath, long TickMs)> _processNameCache = new();
    private readonly ConcurrentDictionary<nint, (bool IsSettings, long TickMs)> _appFrameCache = new();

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

    public unsafe ForegroundWindowSnapshot? CaptureForegroundWindow(
        bool includeFocusedText = true,
        Func<string, string?, bool>? shouldSkipUia = null,
        bool scanBrowserAddressBar = false,
        bool includeFocusedTextForBrowsers = true)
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
        var (processName, exePath) = ResolveProcessIdentity((int)pid);
        string? focusedText = null;
        string? addressBarUrl = null;
        var shouldReadFocused = includeFocusedText || (includeFocusedTextForBrowsers && scanBrowserAddressBar);

        if ((shouldReadFocused || scanBrowserAddressBar) && shouldSkipUia?.Invoke(processName, exePath) != true)
        {
            IUIAutomationElement? focused = null;
            try
            {
                var uia = GetThreadAutomation();
                if (shouldReadFocused && uia is not null)
                {
                    focused = uia.GetFocusedElement();
                    if (focused is not null)
                    {
                        var name = SafeBstr(focused.CurrentName);
                        var value = TryReadValuePattern(focused);
                        focusedText = string.IsNullOrWhiteSpace(value) ? name : $"{name} {value}".Trim();
                    }
                }

                if (scanBrowserAddressBar && uia is not null)
                {
                    addressBarUrl = TryReadBrowserAddressBar(uia, hwnd);
                }
            }
            catch (Exception)
            {
                // Transient UIA cross-process COM error.
            }
            finally
            {
                ReleaseCom(focused);
            }
        }

        return new ForegroundWindowSnapshot((nint)hwnd.Value, (int)pid, processName, title, focusedText, exePath, addressBarUrl);
    }

    private static string? TryReadBrowserAddressBar(IUIAutomation uia, HWND hwnd)
    {
        IUIAutomationElement? root = null;
        IUIAutomationTreeWalker? walker = null;
        var queue = new Queue<IUIAutomationElement>();
        try
        {
            root = uia.ElementFromHandle(hwnd);
            walker = uia.ControlViewWalker;
            if (root is null || walker is null)
            {
                return null;
            }

            queue.Enqueue(root);
            root = null; // Ownership transferred to queue.
            var visited = 0;

            while (queue.Count > 0 && visited < 320)
            {
                var current = queue.Dequeue();
                visited++;
                try
                {
                    var ctrlType = current.CurrentControlType;
                    if (ctrlType == UIA_CONTROLTYPE_ID.UIA_DocumentControlTypeId)
                    {
                        // Never traverse webpage DOM nodes.
                        continue;
                    }

                    if (ctrlType == UIA_CONTROLTYPE_ID.UIA_EditControlTypeId)
                    {
                        var name = SafeBstr(current.CurrentName) ?? string.Empty;
                        var autoId = SafeBstr(current.CurrentAutomationId) ?? string.Empty;
                        var looksLikeAddressBar =
                            name.Contains("address", StringComparison.OrdinalIgnoreCase) ||
                            name.Contains("search with", StringComparison.OrdinalIgnoreCase) ||
                            name.Contains("search or enter", StringComparison.OrdinalIgnoreCase) ||
                            autoId.Equals("urlbar-input", StringComparison.OrdinalIgnoreCase) ||
                            autoId.Equals("addressEditBox", StringComparison.OrdinalIgnoreCase) ||
                            autoId.Equals("view_1022", StringComparison.OrdinalIgnoreCase) ||
                            autoId.Equals("OmniboxViewViews", StringComparison.OrdinalIgnoreCase);

                        if (looksLikeAddressBar)
                        {
                            var val = TryReadValuePattern(current);
                            if (!string.IsNullOrWhiteSpace(val))
                            {
                                return val;
                            }
                        }
                    }

                    var child = walker.GetFirstChildElement(current);
                    while (child is not null)
                    {
                        var next = walker.GetNextSiblingElement(child);
                        if (queue.Count < 512)
                        {
                            queue.Enqueue(child);
                        }
                        else
                        {
                            ReleaseCom(child);
                        }

                        child = next;
                    }
                }
                finally
                {
                    ReleaseCom(current);
                }
            }
        }
        catch (Exception)
        {
            // Transient UIA cross-process error.
        }
        finally
        {
            while (queue.Count > 0)
            {
                ReleaseCom(queue.Dequeue());
            }

            ReleaseCom(root);
            ReleaseCom(walker);
        }

        return null;
    }

    /// <summary>
    /// Fast, zero-COM check of the window located at (x, y) (or foreground window when useForeground is true).
    /// Returns false immediately for everyday unmonitored apps so WH_MOUSE_LL / WH_KEYBOARD_LL never risk hook timeout.
    /// </summary>
    public unsafe bool TryResolveSettingsWindow(
        int x,
        int y,
        bool useForeground,
        out nint targetHwnd,
        out string processName,
        out string windowTitle,
        IReadOnlySet<string>? customMonitoredProcesses = null)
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
        var isSettingsHost = IsSettingsHostProcess(processName);
        var isCustomMonitored = customMonitoredProcesses is not null && customMonitoredProcesses.Contains(processName);
        if (!isSettingsHost && !isCustomMonitored)
        {
            return false;
        }

        windowTitle = ReadWindowTitle(hwnd);
        if (isSettingsHost &&
            !isCustomMonitored &&
            string.Equals(processName, "ApplicationFrameHost", StringComparison.OrdinalIgnoreCase) &&
            !IsApplicationFrameSettingsWindow(hwnd, windowTitle))
        {
            return false;
        }

        targetHwnd = (nint)hwnd.Value;
        return true;
    }

    private unsafe bool IsApplicationFrameSettingsWindow(HWND frameHwnd, string windowTitle)
    {
        if (string.Equals(windowTitle, "Settings", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var now = Environment.TickCount64;
        if (_appFrameCache.TryGetValue((nint)frameHwnd.Value, out var cached) && now - cached.TickMs < 5_000)
        {
            return cached.IsSettings;
        }

        var isSettings = false;
        var visited = 0;
        PInvoke.EnumChildWindows(frameHwnd, (child, _) =>
        {
            if (++visited > 64)
            {
                return false;
            }

            uint childPid = 0;
            PInvoke.GetWindowThreadProcessId(child, &childPid);
            if (childPid != 0 &&
                string.Equals(ResolveProcessName((int)childPid), "SystemSettings", StringComparison.OrdinalIgnoreCase))
            {
                isSettings = true;
                return false;
            }

            return true;
        }, default);

        if (_appFrameCache.Count >= 128)
        {
            _appFrameCache.Clear();
        }

        _appFrameCache[(nint)frameHwnd.Value] = (isSettings, now);
        return isSettings;
    }

    public unsafe SettingsUiElementInfo? InspectFocusedSettingsElement(string processName, string windowTitle)
    {
        var uia = GetThreadAutomation();
        if (uia is null)
        {
            return null;
        }

        IUIAutomationElement? element = null;
        try
        {
            element = uia.GetFocusedElement();
            return InspectElementWithAncestorWalk(uia, element, processName, windowTitle);
        }
        catch (Exception)
        {
            return null;
        }
        finally
        {
            ReleaseCom(element);
        }
    }

    public unsafe SettingsUiElementInfo? InspectSettingsPoint(int x, int y, string processName, string windowTitle)
    {
        var uia = GetThreadAutomation();
        if (uia is null)
        {
            return null;
        }

        IUIAutomationElement? element = null;
        try
        {
            element = uia.ElementFromPoint(new Point(x, y));
            return InspectElementWithAncestorWalk(uia, element, processName, windowTitle);
        }
        catch (Exception)
        {
            return null;
        }
        finally
        {
            ReleaseCom(element);
        }
    }

    private static SettingsUiElementInfo? InspectElementWithAncestorWalk(
        IUIAutomation uia,
        IUIAutomationElement? leaf,
        string processName,
        string windowTitle)
    {
        if (leaf is null)
        {
            return null;
        }

        string? bestName = null;
        string? bestAutoId = null;
        bool? bestToggle = null;
        string? bestValue = null;

        IUIAutomationTreeWalker? walker = null;
        IUIAutomationElement? current = leaf;
        var ownsCurrent = false;

        try
        {
            walker = uia.ControlViewWalker;
            for (var depth = 0; depth < 5 && current is not null; depth++)
            {
                var name = SafeBstr(current.CurrentName);
                var autoId = SafeBstr(current.CurrentAutomationId);
                var toggle = TryReadTogglePattern(current);
                var val = TryReadValuePattern(current);

                if (string.IsNullOrWhiteSpace(bestName) && !string.IsNullOrWhiteSpace(name))
                {
                    bestName = name;
                }

                if (string.IsNullOrWhiteSpace(bestAutoId) && !string.IsNullOrWhiteSpace(autoId))
                {
                    bestAutoId = autoId;
                }

                bestToggle ??= toggle;

                if (string.IsNullOrWhiteSpace(bestValue) && !string.IsNullOrWhiteSpace(val))
                {
                    bestValue = val;
                }

                if ((!string.IsNullOrWhiteSpace(bestName) || !string.IsNullOrWhiteSpace(bestAutoId)) &&
                    (bestToggle is not null || !string.IsNullOrWhiteSpace(bestValue)))
                {
                    break;
                }

                if (walker is null)
                {
                    break;
                }

                var parent = walker.GetParentElement(current);
                if (ownsCurrent)
                {
                    ReleaseCom(current);
                }

                current = parent;
                ownsCurrent = true;
            }

            return new SettingsUiElementInfo(
                ProcessName: processName,
                WindowTitle: windowTitle,
                ElementName: bestName,
                AutomationId: bestAutoId,
                ControlType: null,
                ToggleIsOn: bestToggle,
                CurrentValue: bestValue);
        }
        catch (Exception)
        {
            return bestName is not null || bestAutoId is not null || bestToggle is not null || bestValue is not null
                ? new SettingsUiElementInfo(processName, windowTitle, bestName, bestAutoId, null, bestToggle, bestValue)
                : null;
        }
        finally
        {
            if (ownsCurrent)
            {
                ReleaseCom(current);
            }

            ReleaseCom(walker);
        }
    }

    public bool CloseBrowserTab(nint hwndValue)
    {
        if (hwndValue == 0 || PInvoke.GetForegroundWindow() != new HWND(hwndValue))
        {
            return false;
        }

        Span<INPUT> inputs =
        [
            CreateKeyInput(VIRTUAL_KEY.VK_CONTROL, keyUp: false),
            CreateKeyInput(VIRTUAL_KEY.VK_W, keyUp: false),
            CreateKeyInput(VIRTUAL_KEY.VK_W, keyUp: true),
            CreateKeyInput(VIRTUAL_KEY.VK_CONTROL, keyUp: true)
        ];

        return PInvoke.SendInput(inputs, Marshal.SizeOf<INPUT>()) == (uint)inputs.Length;
    }

    public void CloseWindow(nint hwndValue)
    {
        if (hwndValue == 0)
        {
            return;
        }

        PInvoke.PostMessage(new HWND(hwndValue), PInvoke.WM_CLOSE, default, default);
    }

    private static INPUT CreateKeyInput(VIRTUAL_KEY key, bool keyUp)
    {
        var input = new INPUT
        {
            type = INPUT_TYPE.INPUT_KEYBOARD
        };
        input.Anonymous.ki = new KEYBDINPUT
        {
            wVk = key,
            dwFlags = keyUp ? KEYBD_EVENT_FLAGS.KEYEVENTF_KEYUP : 0
        };
        return input;
    }

    private static string ReadWindowTitle(HWND hwnd)
    {
        Span<char> buf = stackalloc char[512];
        var len = PInvoke.GetWindowText(hwnd, buf);
        return len > 0 ? new string(buf[..len]) : string.Empty;
    }

    private string ResolveProcessName(int pid) => ResolveProcessIdentity(pid).Name;

    private (string Name, string? FullPath) ResolveProcessIdentity(int pid)
    {
        var now = Environment.TickCount64;
        if (_processNameCache.TryGetValue(pid, out var cached) && now - cached.TickMs < 30_000)
        {
            return (cached.Name, cached.FullPath);
        }

        try
        {
            using var handle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                (uint)pid);
            if (handle.IsInvalid)
            {
                return (string.Empty, null);
            }

            Span<char> buffer = stackalloc char[1024];
            uint length = (uint)buffer.Length;
            if (!PInvoke.QueryFullProcessImageName(handle, 0, buffer, ref length) || length == 0)
            {
                return (string.Empty, null);
            }

            var fullPath = new string(buffer[..(int)length]);
            var name = Path.GetFileNameWithoutExtension(fullPath);
            if (_processNameCache.Count >= 256)
            {
                _processNameCache.Clear();
            }

            _processNameCache[pid] = (name, fullPath, now);
            return (name, fullPath);
        }
        catch (Exception)
        {
            return (string.Empty, null);
        }
    }

    private static bool? TryReadTogglePattern(IUIAutomationElement element)
    {
        object? obj = null;
        try
        {
            obj = element.GetCurrentPattern(UIA_PATTERN_ID.UIA_TogglePatternId);
            if (obj is IUIAutomationTogglePattern toggle)
            {
                return toggle.CurrentToggleState == ToggleState.ToggleState_On;
            }
        }
        catch (Exception)
        {
            // Element does not support TogglePattern.
        }
        finally
        {
            ReleaseCom(obj);
        }

        return null;
    }

    private static string? TryReadValuePattern(IUIAutomationElement element)
    {
        object? obj = null;
        try
        {
            obj = element.GetCurrentPattern(UIA_PATTERN_ID.UIA_ValuePatternId);
            if (obj is IUIAutomationValuePattern val)
            {
                return SafeBstr(val.CurrentValue);
            }
        }
        catch (Exception)
        {
            // Element does not support ValuePattern.
        }
        finally
        {
            ReleaseCom(obj);
        }

        return null;
    }

    private static void ReleaseCom(object? obj)
    {
        if (obj is not null && Marshal.IsComObject(obj))
        {
            Marshal.ReleaseComObject(obj);
        }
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
