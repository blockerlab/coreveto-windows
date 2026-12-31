using System.Collections.Concurrent;
using System.Drawing;
using System.Runtime.InteropServices;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Threading;
using Windows.Win32.System.Variant;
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
    string? BrowserAddressBarUrl = null,
    string? VisiblePageText = null);

public sealed record LockedControlHitBox(
    int Left,
    int Top,
    int Right,
    int Bottom,
    string Label,
    string Reason,
    bool CloseWindow)
{
    public bool Contains(int x, int y) => x >= Left - 2 && x <= Right + 2 && y >= Top - 2 && y <= Bottom + 2;
}

public sealed record CachedLockedWindowSnapshot(
    nint WindowHandle,
    string ProcessName,
    string WindowTitle,
    bool CloseEntireWindow,
    string? WindowCloseReason,
    bool FocusedControlIsLocked,
    string? FocusedLockReason,
    IReadOnlyList<LockedControlHitBox> HitBoxes,
    long UpdatedTickMs);

/// <summary>
/// High-speed native COM UI Automation (IUIAutomation via CsWin32) scanner for Session 1+.
/// Uses per-thread [ThreadStatic] CUIAutomation8 (250ms/500ms COM timeouts) + pre-populated
/// lock-free hit-rect snapshots so WH_MOUSE_LL / WH_KEYBOARD_LL hooks execute in O(1) memory lookups.
/// </summary>
public sealed class ComUiAutomationScanner
{
    internal static readonly HashSet<string> BrowserProcessNames = new(
        ["chrome", "msedge", "brave", "firefox", "opera", "vivaldi", "arc", "zen", "waterfox", "librewolf", "copilot", "copilotapp"],
        StringComparer.OrdinalIgnoreCase);

    private readonly AgentProcessTrustVerifier _trustVerifier = new();
    internal AgentProcessTrustVerifier TrustVerifier => _trustVerifier;

    [ThreadStatic]
    private static IUIAutomation? t_automation;

    private readonly ConcurrentDictionary<int, (string Name, string? FullPath, long TickMs)> _processNameCache = new();
    private readonly ConcurrentDictionary<nint, (int ChildPid, string Name, string? FullPath, long TickMs)> _appFrameCache = new();
    private readonly ConcurrentDictionary<nint, CachedLockedWindowSnapshot> _lockedWindowCache = new();
    private readonly ConcurrentDictionary<nint, (IReadOnlyList<LockedControlHitBox> Boxes, long UpdatedTickMs)> _hoverHitCache = new();

    [DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int vKey);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetWindowRect(nint hWnd, out NativeRect lpRect);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ShowWindow(nint hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(nint hWnd);

    private const int SwMinimize = 6;

    private static double GetWindowDpiScale(nint hwnd)
    {
        if (hwnd == 0)
        {
            return 1.0;
        }

        try
        {
            var dpi = GetDpiForWindow(hwnd);
            return dpi >= 96 ? dpi / 96.0 : 1.0;
        }
        catch
        {
            return 1.0;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    private static bool IsNonControlContainerType(UIA_CONTROLTYPE_ID ctrlType) =>
        ctrlType is UIA_CONTROLTYPE_ID.UIA_WindowControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_DocumentControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_PaneControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_TitleBarControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_ScrollBarControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_StatusBarControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_ToolBarControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_MenuBarControlTypeId;

    private static bool IsReasonableControlRect(int left, int top, int right, int bottom, NativeRect winRect, double dpiScale = 1.0)
    {
        var w = right - left;
        var h = bottom - top;
        if (w <= 0 || h <= 0)
        {
            return false;
        }

        var maxW = (int)Math.Round(700 * dpiScale);
        var maxH = (int)Math.Round(220 * dpiScale);
        if (w > maxW && h > maxH)
        {
            return false;
        }

        var winW = winRect.Right - winRect.Left;
        var winH = winRect.Bottom - winRect.Top;
        if (winW > 0 && winH > 0)
        {
            if ((long)w * h > (long)winW * winH * 35 / 100)
            {
                return false;
            }
        }

        return true;
    }

    private static IUIAutomation? GetThreadAutomation()
    {
        if (t_automation is not null)
        {
            return t_automation;
        }

        try
        {
            var auto = (IUIAutomation)new CUIAutomation8();
            if (OperatingSystem.IsWindowsVersionAtLeast(8) && auto is IUIAutomation2 uia2)
            {
                uia2.ConnectionTimeout = 250;
                uia2.TransactionTimeout = 500;
            }

            t_automation = auto;
            return t_automation;
        }
        catch (Exception)
        {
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
    }

    public CachedLockedWindowSnapshot? GetCachedLockedWindow(nint hwnd)
    {
        if (hwnd != 0 &&
            _lockedWindowCache.TryGetValue(hwnd, out var snap) &&
            Environment.TickCount64 - snap.UpdatedTickMs <= 2_500)
        {
            return snap;
        }

        return null;
    }

    public IReadOnlyList<LockedControlHitBox>? GetCachedHoverHitBoxes(nint hwnd)
    {
        if (hwnd != 0 &&
            _hoverHitCache.TryGetValue(hwnd, out var entry) &&
            Environment.TickCount64 - entry.UpdatedTickMs <= 2_500)
        {
            return entry.Boxes;
        }

        return null;
    }

    private bool IsElementGuardExempt(int pid, string? processName, string? executablePath = null)
    {
        if (string.IsNullOrWhiteSpace(processName) || IsSettingsHostProcess(processName))
        {
            return false;
        }

        return _trustVerifier.IsAuthenticElementGuardExempt(pid, processName, executablePath);
    }

    private static bool IsCustomMonitoredOrPairedWebView(string processName, IReadOnlySet<string>? customMonitoredProcesses)
    {
        if (customMonitoredProcesses is null || customMonitoredProcesses.Count == 0)
        {
            return false;
        }

        if (customMonitoredProcesses.Contains(processName))
        {
            return true;
        }

        var isCopilot = string.Equals(processName, "Copilot", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(processName, "CopilotApp", StringComparison.OrdinalIgnoreCase);
        if (isCopilot)
        {
            return customMonitoredProcesses.Contains("msedgewebview2") ||
                   customMonitoredProcesses.Contains("copilot") ||
                   customMonitoredProcesses.Contains("copilotapp");
        }

        if (string.Equals(processName, "msedgewebview2", StringComparison.OrdinalIgnoreCase))
        {
            return customMonitoredProcesses.Contains("copilot") ||
                   customMonitoredProcesses.Contains("copilotapp");
        }

        return false;
    }

    public static bool IsSettingsHostProcess(string processName) =>
        string.Equals(processName, "SystemSettings", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(processName, "ApplicationFrameHost", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(processName, "mmc", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(processName, "control", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(processName, "rundll32", StringComparison.OrdinalIgnoreCase);

    public unsafe ForegroundWindowSnapshot? CaptureForegroundWindow(
        bool includeFocusedText = true,
        Func<int, string, string?, bool>? shouldSkipUia = null,
        bool scanBrowserAddressBar = false,
        bool includeFocusedTextForBrowsers = true,
        bool scanBrowserWebContent = false,
        bool scanNonBrowserWindowContent = false)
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
        var effectivePid = (int)pid;
        var (processName, exePath) = ResolveProcessIdentity(effectivePid);
        if (string.Equals(processName, "ApplicationFrameHost", StringComparison.OrdinalIgnoreCase) &&
            ResolveHostedUwpChildProcess(hwnd) is { } hosted)
        {
            effectivePid = hosted.ChildPid;
            processName = hosted.Name;
            exePath = hosted.FullPath;
        }

        var isBrowser = BrowserProcessNames.Contains(processName);
        string? focusedText = null;
        string? addressBarUrl = null;
        string? visiblePageText = null;
        var shouldReadFocused = includeFocusedText || (includeFocusedTextForBrowsers && isBrowser);
        var needFocusedElement = shouldReadFocused || (scanBrowserWebContent && isBrowser) || (scanNonBrowserWindowContent && !isBrowser);
        var needUia = needFocusedElement || (scanBrowserAddressBar && isBrowser) || (scanBrowserWebContent && isBrowser) || (scanNonBrowserWindowContent && !isBrowser);

        if (needUia && shouldSkipUia?.Invoke(effectivePid, processName, exePath) != true)
        {
            IUIAutomationElement? focused = null;
            try
            {
                var uia = GetThreadAutomation();
                if (needFocusedElement && uia is not null)
                {
                    focused = uia.GetFocusedElement();
                    if (shouldReadFocused && focused is not null && focused.CurrentIsPassword == 0)
                    {
                        var ctrlType = (int)focused.CurrentControlType;
                        // Allow Edit (50004), ComboBox (50003), and Document (50030) for WinUI RichEditBox & Electron contenteditable inputs.
                        if (ctrlType is 50004 or 50003 or 50030)
                        {
                            var value = TryReadValuePattern(focused)?.Trim();
                            if (string.IsNullOrEmpty(value))
                            {
                                value = TryReadFocusedTextPattern(focused, 512)?.Trim();
                            }

                            if (!string.IsNullOrEmpty(value))
                            {
                                focusedText = value.Length > 512 ? value[..512] : value;
                            }
                        }
                    }
                }

                if (scanBrowserAddressBar && isBrowser && uia is not null)
                {
                    addressBarUrl = TryReadBrowserAddressBar(uia, hwnd);
                }

                if (scanBrowserWebContent && isBrowser && uia is not null)
                {
                    visiblePageText = TryReadBrowserVisiblePageText(
                        uia,
                        hwnd,
                        focused,
                        131_072);
                }
                else if (scanNonBrowserWindowContent && !isBrowser && uia is not null)
                {
                    visiblePageText = TryReadNativeWindowVisibleText(
                        uia,
                        hwnd,
                        focused,
                        BrowserWebContentSampler.DefaultMaxChars,
                        includeFocusedText);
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

        return new ForegroundWindowSnapshot(
            (nint)hwnd.Value,
            effectivePid,
            processName,
            title,
            focusedText,
            exePath,
            addressBarUrl,
            visiblePageText);
    }

    private static string? TryReadBrowserVisiblePageText(
        IUIAutomation uia,
        HWND hwnd,
        IUIAutomationElement? focused,
        int maxTotalChars)
    {
        if (maxTotalChars <= 0)
        {
            return null;
        }

        var candidates = new List<(IUIAutomationElement Element, long Area, RECT Bounds)>(4);
        IUIAutomationTreeWalker? walker = null;
        IUIAutomationElement? root = null;
        var bfsQueue = new Queue<IUIAutomationElement>();

        try
        {
            walker = uia.ControlViewWalker;
            if (walker is null)
            {
                return null;
            }

            IUIAutomationElement? focusedDoc = null;
            var hasSubstantialFocusedDoc = false;
            if (focused is not null)
            {
                IUIAutomationElement? cur = focused;
                var curOwnedByUs = false;
                try
                {
                    for (var hop = 0; hop < 48 && cur is not null; hop++)
                    {
                        if (cur.CurrentControlType == UIA_CONTROLTYPE_ID.UIA_DocumentControlTypeId &&
                            cur.CurrentIsOffscreen == 0)
                        {
                            var rect = cur.CurrentBoundingRectangle;
                            var w = Math.Max(0, rect.right - rect.left);
                            var h = Math.Max(0, rect.bottom - rect.top);
                            if (curOwnedByUs)
                            {
                                focusedDoc = cur;
                                curOwnedByUs = false;
                            }
                            else
                            {
                                // focused itself is the Document; let caller retain ownership by referencing it without transferring
                                focusedDoc = cur;
                            }
                            if (w >= 300 && h >= 200)
                            {
                                hasSubstantialFocusedDoc = true;
                            }
                            candidates.Add((focusedDoc, (long)w * h, rect));
                            break;
                        }

                        var parent = walker.GetParentElement(cur);
                        if (curOwnedByUs)
                        {
                            ReleaseCom(cur);
                        }
                        cur = parent;
                        curOwnedByUs = cur is not null;
                    }
                }
                finally
                {
                    if (curOwnedByUs && !ReferenceEquals(cur, focusedDoc))
                    {
                        ReleaseCom(cur);
                    }
                }
            }

            var secondaryDocs = new List<(IUIAutomationElement Element, bool IsOnScreen, long Area, RECT Bounds)>(6);

            // Fast native path: IUIAutomation.FindAll(TreeScope_Descendants, ControlType=Document)
            // directly finds Chromium/Edge/Firefox Document elements even beneath Tab/Sidebar chrome.
            IUIAutomationElement? findRoot = null;
            IUIAutomationCondition? docCondition = null;
            IUIAutomationElementArray? foundDocs = null;
            try
            {
                findRoot = hasSubstantialFocusedDoc ? null : uia.ElementFromHandle(hwnd);
                if (findRoot is not null)
                {
                    var variant = new VARIANT
                    {
                        Anonymous =
                        {
                            vt = VARENUM.VT_I4,
                            lVal = (int)UIA_CONTROLTYPE_ID.UIA_DocumentControlTypeId
                        }
                    };
                    docCondition = uia.CreatePropertyCondition(UIA_PROPERTY_ID.UIA_ControlTypePropertyId, variant);
                    if (docCondition is not null)
                    {
                        foundDocs = findRoot.FindAll(TreeScope.TreeScope_Descendants, docCondition);
                        if (foundDocs is not null)
                        {
                            var count = Math.Min(16, foundDocs.Length);
                            for (var i = 0; i < count; i++)
                            {
                                IUIAutomationElement? el = null;
                                var kept = false;
                                try
                                {
                                    el = foundDocs.GetElement(i);
                                    if (el is null)
                                    {
                                        continue;
                                    }

                                    var r = el.CurrentBoundingRectangle;
                                    var rw = Math.Max(0, r.right - r.left);
                                    var rh = Math.Max(0, r.bottom - r.top);
                                    if (rw >= 150 && rh >= 100 && !HasMatchingBounds(candidates, secondaryDocs, r))
                                    {
                                        secondaryDocs.Add((el, el.CurrentIsOffscreen == 0, (long)rw * rh, r));
                                        kept = true;
                                    }
                                }
                                catch
                                {
                                }
                                finally
                                {
                                    if (!kept)
                                    {
                                        ReleaseCom(el);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch
            {
                // Fall back to direct render-host / BFS discovery below.
            }
            finally
            {
                ReleaseCom(foundDocs);
                ReleaseCom(docCondition);
                ReleaseCom(findRoot);
            }

            // Fallback 1: directly target Chromium/Edge visible Chrome_RenderWidgetHostHWND child windows
            // to wake Blink's UIA tree immediately without getting stuck behind Edge's Fluent chrome/sidebar.
            if (candidates.Count + secondaryDocs.Count == 0)
            {
                var renderHosts = FindChromiumRenderHostWindows(hwnd);
                foreach (var renderHwnd in renderHosts)
            {
                if (candidates.Count + secondaryDocs.Count >= 6)
                {
                    break;
                }

                IUIAutomationElement? renderEl = null;
                try
                {
                    renderEl = uia.ElementFromHandle(renderHwnd);
                    if (renderEl is null)
                    {
                        continue;
                    }

                    if (renderEl.CurrentControlType == UIA_CONTROLTYPE_ID.UIA_DocumentControlTypeId)
                    {
                        var r = renderEl.CurrentBoundingRectangle;
                        var rw = Math.Max(0, r.right - r.left);
                        var rh = Math.Max(0, r.bottom - r.top);
                        if (rw >= 150 && rh >= 100 && !HasMatchingBounds(candidates, secondaryDocs, r))
                        {
                            secondaryDocs.Add((renderEl, renderEl.CurrentIsOffscreen == 0, (long)rw * rh, r));
                            renderEl = null;
                        }
                        continue;
                    }

                    var innerQueue = new Queue<(IUIAutomationElement El, bool Owned)>();
                    innerQueue.Enqueue((renderEl, false));
                    var innerVisited = 0;
                    try
                    {
                        while (innerQueue.Count > 0 && innerVisited < 40)
                        {
                            var (curEl, ownedEl) = innerQueue.Dequeue();
                            innerVisited++;
                            var kept = false;
                            try
                            {
                                if (curEl.CurrentControlType == UIA_CONTROLTYPE_ID.UIA_DocumentControlTypeId)
                                {
                                    var r = curEl.CurrentBoundingRectangle;
                                    var rw = Math.Max(0, r.right - r.left);
                                    var rh = Math.Max(0, r.bottom - r.top);
                                    if (rw >= 150 && rh >= 100 && !HasMatchingBounds(candidates, secondaryDocs, r))
                                    {
                                        secondaryDocs.Add((curEl, curEl.CurrentIsOffscreen == 0, (long)rw * rh, r));
                                        kept = true;
                                        break;
                                    }
                                    continue;
                                }

                                var c = walker.GetFirstChildElement(curEl);
                                while (c is not null)
                                {
                                    var n = walker.GetNextSiblingElement(c);
                                    if (innerQueue.Count < 80)
                                    {
                                        innerQueue.Enqueue((c, true));
                                    }
                                    else
                                    {
                                        ReleaseCom(c);
                                        ReleaseCom(n);
                                        break;
                                    }
                                    c = n;
                                }
                            }
                            finally
                            {
                                if (ownedEl && !kept)
                                {
                                    ReleaseCom(curEl);
                                }
                            }
                        }
                    }
                    finally
                    {
                        while (innerQueue.Count > 0)
                        {
                            var (remEl, remOwned) = innerQueue.Dequeue();
                            if (remOwned)
                            {
                                ReleaseCom(remEl);
                            }
                        }
                    }
                }
                catch
                {
                }
                finally
                {
                    ReleaseCom(renderEl);
                }
            }
            }

            if (candidates.Count + secondaryDocs.Count == 0)
            {
                root = uia.ElementFromHandle(hwnd);
                if (root is not null)
                {
                    bfsQueue.Enqueue(root);
                    root = null;
                    var visited = 0;
                    while (bfsQueue.Count > 0 && visited < 900)
                    {
                        var current = bfsQueue.Dequeue();
                        visited++;
                        var keepCurrent = false;
                        try
                        {
                            var ctrlType = current.CurrentControlType;
                            var ctrlTypeId = (int)ctrlType;
                            if (ctrlType == UIA_CONTROLTYPE_ID.UIA_DocumentControlTypeId)
                            {
                                var rect = current.CurrentBoundingRectangle;
                                var w = Math.Max(0, rect.right - rect.left);
                                var h = Math.Max(0, rect.bottom - rect.top);
                                if (w >= 150 && h >= 100 && !HasMatchingBounds(candidates, secondaryDocs, rect))
                                {
                                    secondaryDocs.Add((current, current.CurrentIsOffscreen == 0, (long)w * h, rect));
                                    keepCurrent = true;
                                }
                                continue;
                            }

                            if (ctrlType == UIA_CONTROLTYPE_ID.UIA_TabControlTypeId ||
                                ctrlType == UIA_CONTROLTYPE_ID.UIA_MenuBarControlTypeId ||
                                ctrlType == UIA_CONTROLTYPE_ID.UIA_MenuControlTypeId ||
                                ctrlType == UIA_CONTROLTYPE_ID.UIA_ListControlTypeId ||
                                ctrlType == UIA_CONTROLTYPE_ID.UIA_TreeControlTypeId ||
                                ctrlTypeId is 50019 or 50014 or 50022)
                            {
                                continue;
                            }

                            var child = walker.GetFirstChildElement(current);
                            while (child is not null)
                            {
                                var next = walker.GetNextSiblingElement(child);
                                try
                                {
                                    if (bfsQueue.Count < 1024)
                                    {
                                        bfsQueue.Enqueue(child);
                                    }
                                    else
                                    {
                                        ReleaseCom(child);
                                        ReleaseCom(next);
                                        break;
                                    }
                                }
                                catch
                                {
                                    ReleaseCom(child);
                                }

                                child = next;
                            }
                        }
                        finally
                        {
                            if (!keepCurrent)
                            {
                                ReleaseCom(current);
                            }
                        }
                    }
                }
            }

            if (secondaryDocs.Count > 1)
            {
                secondaryDocs.Sort((a, b) =>
                {
                    var onScreenCmp = b.IsOnScreen.CompareTo(a.IsOnScreen);
                    return onScreenCmp != 0 ? onScreenCmp : b.Area.CompareTo(a.Area);
                });
            }

            for (var i = 0; i < secondaryDocs.Count; i++)
            {
                if (candidates.Count < 4)
                {
                    candidates.Add((secondaryDocs[i].Element, secondaryDocs[i].Area, secondaryDocs[i].Bounds));
                }
                else
                {
                    ReleaseCom(secondaryDocs[i].Element);
                }
            }

            if (candidates.Count == 0)
            {
                return null;
            }

            var perDocBudget = candidates.Count == 1 ? maxTotalChars : Math.Max(16_384, maxTotalChars / Math.Min(2, candidates.Count));
            var combined = new List<string>(candidates.Count + 1);
            var focusedChunk = TryReadFocusedBrowserContainerText(focused, walker, Math.Min(8_192, maxTotalChars / 2));
            if (!string.IsNullOrWhiteSpace(focusedChunk))
            {
                combined.Add(focusedChunk);
            }

            foreach (var docEntry in candidates)
            {
                var docText = TryExtractDocumentVisibleText(docEntry.Element, walker, perDocBudget);
                if (!string.IsNullOrWhiteSpace(docText) &&
                    (focusedChunk is null || !string.Equals(docText, focusedChunk, StringComparison.Ordinal)))
                {
                    combined.Add(docText);
                }
            }

            if (combined.Count == 0)
            {
                return null;
            }

            var sampled = BrowserWebContentSampler.SampleVisibleText(string.Join('\n', combined), maxTotalChars);
            return string.IsNullOrEmpty(sampled) ? null : sampled;
        }
        catch (Exception)
        {
            return null;
        }
        finally
        {
            while (bfsQueue.Count > 0)
            {
                ReleaseCom(bfsQueue.Dequeue());
            }

            foreach (var entry in candidates)
            {
                if (!ReferenceEquals(entry.Element, focused))
                {
                    ReleaseCom(entry.Element);
                }
            }

            ReleaseCom(root);
            ReleaseCom(walker);
        }
    }

    private static bool HasMatchingBounds(
        List<(IUIAutomationElement Element, long Area, RECT Bounds)> primary,
        List<(IUIAutomationElement Element, bool IsOnScreen, long Area, RECT Bounds)> secondary,
        RECT rect)
    {
        static bool Near(RECT a, RECT b) =>
            Math.Abs(a.left - b.left) <= 4 &&
            Math.Abs(a.top - b.top) <= 4 &&
            Math.Abs(a.right - b.right) <= 4 &&
            Math.Abs(a.bottom - b.bottom) <= 4;

        for (var i = 0; i < primary.Count; i++)
        {
            if (Near(primary[i].Bounds, rect)) return true;
        }
        for (var i = 0; i < secondary.Count; i++)
        {
            if (Near(secondary[i].Bounds, rect)) return true;
        }
        return false;
    }

    private static unsafe List<HWND> FindChromiumRenderHostWindows(HWND parentHwnd)
    {
        var hosts = new List<HWND>(4);
        var visited = 0;
        PInvoke.EnumChildWindows(parentHwnd, (child, _) =>
        {
            if (++visited > 128 || hosts.Count >= 6)
            {
                return false;
            }

            if (!PInvoke.IsWindowVisible(child))
            {
                return true;
            }

            var buf = stackalloc char[64];
            var len = PInvoke.GetClassName(child, buf, 64);
            if (len > 0)
            {
                var cls = new string(buf, 0, len);
                if (string.Equals(cls, "Chrome_RenderWidgetHostHWND", StringComparison.OrdinalIgnoreCase))
                {
                    hosts.Add(child);
                }
            }

            return true;
        }, default);
        return hosts;
    }

    private static string? TryExtractVisibleRangesText(IUIAutomationTextPattern textPattern, int maxChars)
    {
        IUIAutomationTextRangeArray? visibleRanges = null;
        try
        {
            visibleRanges = textPattern.GetVisibleRanges();
            if (visibleRanges is null)
            {
                return null;
            }

            var totalRanges = visibleRanges.Length;
            var indices = BrowserWebContentSampler.SelectViewportRangeIndices(totalRanges, maxRanges: 512);
            var deadlineTick = Environment.TickCount64 + 120;
            var builder = new System.Text.StringBuilder(Math.Min(maxChars, 8_192));
            for (var k = 0; k < indices.Count && builder.Length < maxChars; k++)
            {
                if (k > 0 && (k & 15) == 0 && Environment.TickCount64 >= deadlineTick)
                {
                    break;
                }

                IUIAutomationTextRange? range = null;
                try
                {
                    range = visibleRanges.GetElement(indices[k]);
                    var remaining = maxChars - builder.Length;
                    var perRangeLimit = totalRanges <= 8 ? remaining : Math.Min(remaining, 4_096);
                    var rawChunk = range is not null ? SafeBstr(range.GetText(perRangeLimit)) : null;
                    var chunk = BrowserWebContentSampler.SanitizeExtractedText(rawChunk);
                    if (chunk.Length > 0)
                    {
                        if (builder.Length > 0)
                        {
                            builder.Append('\n');
                        }
                        builder.Append(chunk);
                    }
                }
                finally
                {
                    ReleaseCom(range);
                }
            }

            var text = builder.ToString();
            return BrowserWebContentSampler.CountAlphaNumericChars(text) >= 32
                ? BrowserWebContentSampler.SampleVisibleText(text, maxChars)
                : null;
        }
        catch
        {
            return null;
        }
        finally
        {
            ReleaseCom(visibleRanges);
        }
    }

    private static string? TryExtractDocumentVisibleText(
        IUIAutomationElement doc,
        IUIAutomationTreeWalker walker,
        int maxChars)
    {
        object? patternObj = null;
        IUIAutomationTextRange? docRange = null;
        IUIAutomationTextRange? tailRange = null;
        try
        {
            patternObj = doc.GetCurrentPattern(UIA_PATTERN_ID.UIA_TextPatternId);
            if (patternObj is IUIAutomationTextPattern textPattern)
            {
                // Pass 1: Single-call DocumentRange.GetText(maxChars) captures the entire Telegram Web DOM
                // (typically 15-80 KB) in one fast COM call without losing the middle chat pane.
                try
                {
                    docRange = textPattern.DocumentRange;
                    if (docRange is not null)
                    {
                        var rawHead = SafeBstr(docRange.GetText(maxChars));
                        var head = BrowserWebContentSampler.SanitizeExtractedText(rawHead);
                        var isTruncated = rawHead is not null && rawHead.Length >= maxChars - 64;

                        if (!isTruncated && BrowserWebContentSampler.CountAlphaNumericChars(head) >= 32)
                        {
                            return head;
                        }

                        if (isTruncated)
                        {
                            var parts = new List<string>(3);
                            var used = 0;

                            var viewport = TryExtractVisibleRangesText(textPattern, Math.Min(32_768, maxChars));
                            if (!string.IsNullOrEmpty(viewport))
                            {
                                parts.Add(viewport);
                                used += viewport.Length + 1;
                            }

                            try
                            {
                                var tailLen = Math.Min(32_768, Math.Max(0, maxChars - used));
                                if (tailLen >= 256)
                                {
                                    tailRange = docRange.Clone();
                                    if (tailRange is not null)
                                    {
                                        tailRange.MoveEndpointByRange(
                                            TextPatternRangeEndpoint.TextPatternRangeEndpoint_Start,
                                            docRange,
                                            TextPatternRangeEndpoint.TextPatternRangeEndpoint_End);
                                        _ = tailRange.MoveEndpointByUnit(
                                            TextPatternRangeEndpoint.TextPatternRangeEndpoint_Start,
                                            TextUnit.TextUnit_Character,
                                            -tailLen);
                                        var tail = BrowserWebContentSampler.SanitizeExtractedText(SafeBstr(tailRange.GetText(tailLen)));
                                        if (!string.IsNullOrEmpty(tail))
                                        {
                                            parts.Add(tail);
                                            used += tail.Length + 1;
                                        }
                                    }
                                }
                            }
                            catch
                            {
                            }

                            var remainingForHead = maxChars - used;
                            if (remainingForHead > 0 && !string.IsNullOrEmpty(head))
                            {
                                parts.Add(head.Length > remainingForHead ? head[..remainingForHead] : head);
                            }

                            var merged = string.Join('\n', parts);
                            if (BrowserWebContentSampler.CountAlphaNumericChars(merged) >= 32)
                            {
                                return merged.Length > maxChars ? merged[..maxChars] : merged;
                            }
                        }
                    }
                }
                catch
                {
                    // Fall through to GetVisibleRanges() standalone fallback.
                }

                // Pass 2: GetVisibleRanges() standalone fallback (sanitized against \uFFFC noise).
                var visibleOnly = TryExtractVisibleRangesText(textPattern, maxChars);
                if (!string.IsNullOrEmpty(visibleOnly))
                {
                    return visibleOnly;
                }
            }
        }
        catch
        {
            // Document does not expose TextPattern; use bounded walk below.
        }
        finally
        {
            ReleaseCom(tailRange);
            ReleaseCom(docRange);
            ReleaseCom(patternObj);
        }

        // Pass 3: Bounded visible-descendant walk prioritizing tail children (newest chat messages).
        var queue = new Queue<(IUIAutomationElement Element, int Depth, bool Owned)>();
        var result = new System.Text.StringBuilder();
        try
        {
            queue.Enqueue((doc, 0, false));
            var visited = 0;
            var deadlineMs = Environment.TickCount64 + 90;

            while (queue.Count > 0 && visited < 600 && result.Length < maxChars)
            {
                if ((visited & 15) == 0 && Environment.TickCount64 >= deadlineMs)
                {
                    break;
                }

                var (current, depth, owned) = queue.Dequeue();
                visited++;
                try
                {
                    if (depth > 0 && current.CurrentIsOffscreen != 0)
                    {
                        continue;
                    }

                    if (current.CurrentIsPassword != 0)
                    {
                        continue;
                    }

                    var ctrlType = (int)current.CurrentControlType;
                    if (ctrlType is 50020 or 50005 or 50007 or 50000 or 50026 or 50025 or 50004)
                    {
                        var text = BrowserWebContentSampler.SanitizeExtractedText(SafeBstr(current.CurrentName));
                        if (!string.IsNullOrEmpty(text))
                        {
                            if (result.Length > 0)
                            {
                                result.Append('\n');
                            }
                            result.Append(text.Length > 1_024 ? text[..1_024] : text);
                        }
                    }

                    if (depth >= 28)
                    {
                        continue;
                    }

                    var directChildren = new List<IUIAutomationElement>(32);
                    var child = walker.GetFirstChildElement(current);
                    while (child is not null)
                    {
                        var next = walker.GetNextSiblingElement(child);
                        if (directChildren.Count < 256)
                        {
                            directChildren.Add(child);
                        }
                        else
                        {
                            ReleaseCom(child);
                        }
                        child = next;
                    }

                    if (directChildren.Count > 0)
                    {
                        var indices = BrowserWebContentSampler.SelectBalancedChildIndices(directChildren.Count, maxTotal: 80, tailBias: 50);
                        var kept = new bool[directChildren.Count];
                        foreach (var idx in indices)
                        {
                            if (queue.Count < 768)
                            {
                                kept[idx] = true;
                                queue.Enqueue((directChildren[idx], depth + 1, true));
                            }
                        }

                        for (var i = 0; i < directChildren.Count; i++)
                        {
                            if (!kept[i])
                            {
                                ReleaseCom(directChildren[i]);
                            }
                        }
                    }
                }
                catch
                {
                    // Skip inaccessible element.
                }
                finally
                {
                    if (owned)
                    {
                        ReleaseCom(current);
                    }
                }
            }

            return result.Length > 0
                ? BrowserWebContentSampler.SampleVisibleText(result.ToString(), maxChars)
                : null;
        }
        finally
        {
            while (queue.Count > 0)
            {
                var (elem, _, owned) = queue.Dequeue();
                if (owned)
                {
                    ReleaseCom(elem);
                }
            }
        }
    }

    private static string? TryReadFocusedBrowserContainerText(
        IUIAutomationElement? focused,
        IUIAutomationTreeWalker walker,
        int maxChars)
    {
        if (focused is null || maxChars <= 0)
        {
            return null;
        }

        IUIAutomationElement? container = null;
        IUIAutomationElement? cursor = focused;
        var ownedCursor = false;
        try
        {
            // Walk up inside the active Document (up to 10 hops) to locate a substantial chat pane/list container
            // (height >= 200px so we don't stop on Telegram Web's 1-line compose toolbar).
            for (var hop = 0; hop < 10 && cursor is not null; hop++)
            {
                var ctrlType = cursor.CurrentControlType;
                if (ctrlType == UIA_CONTROLTYPE_ID.UIA_DocumentControlTypeId ||
                    ctrlType == UIA_CONTROLTYPE_ID.UIA_WindowControlTypeId)
                {
                    break;
                }

                if (hop > 0 && ctrlType is
                    UIA_CONTROLTYPE_ID.UIA_ListControlTypeId or
                    UIA_CONTROLTYPE_ID.UIA_GroupControlTypeId or
                    UIA_CONTROLTYPE_ID.UIA_PaneControlTypeId or
                    UIA_CONTROLTYPE_ID.UIA_DataGridControlTypeId or
                    UIA_CONTROLTYPE_ID.UIA_CustomControlTypeId)
                {
                    IUIAutomationElement? firstChild = null;
                    IUIAutomationElement? secondChild = null;
                    try
                    {
                        firstChild = walker.GetFirstChildElement(cursor);
                        if (firstChild is not null)
                        {
                            secondChild = walker.GetNextSiblingElement(firstChild);
                        }
                        if (secondChild is not null)
                        {
                            var b = cursor.CurrentBoundingRectangle;
                            var h = Math.Max(0, b.bottom - b.top);
                            if (container is not null && !ReferenceEquals(container, cursor))
                            {
                                ReleaseCom(container);
                            }
                            container = cursor;
                            ownedCursor = false;
                            if (h >= 200)
                            {
                                break;
                            }
                        }
                    }
                    finally
                    {
                        ReleaseCom(secondChild);
                        ReleaseCom(firstChild);
                    }
                }

                var parent = walker.GetParentElement(cursor);
                if (ownedCursor && !ReferenceEquals(cursor, container))
                {
                    ReleaseCom(cursor);
                }
                cursor = parent;
                ownedCursor = parent is not null;
            }

            if (container is null)
            {
                return null;
            }

            var queue = new Queue<(IUIAutomationElement Element, int Depth, bool Owned)>();
            queue.Enqueue((container, 0, false));
            var sb = new System.Text.StringBuilder(Math.Min(maxChars, 2_048));
            var deadlineTick = Environment.TickCount64 + 15;
            var visited = 0;

            try
            {
                while (visited < 120 && queue.Count > 0 && sb.Length < maxChars)
                {
                    if (visited > 0 && (visited & 15) == 0 && Environment.TickCount64 >= deadlineTick)
                    {
                        break;
                    }

                    var (current, depth, owned) = queue.Dequeue();
                    visited++;
                    try
                    {
                        if (depth > 0 && current.CurrentIsOffscreen != 0)
                        {
                            continue;
                        }

                        if (current.CurrentIsPassword != 0)
                        {
                            continue;
                        }

                        var ctrlType = (int)current.CurrentControlType;
                        if (BrowserWebContentSampler.IsSkippableNativeChromeControlType(ctrlType))
                        {
                            continue;
                        }

                        var name = SafeBstr(current.CurrentName)?.Trim();
                        if (!string.IsNullOrEmpty(name))
                        {
                            if (sb.Length > 0) sb.Append('\n');
                            sb.Append(name.Length > 1_024 ? name[..1_024] : name);
                        }

                        if (ctrlType is 50020 or 50007 or 50005) // Text, ListItem, Hyperlink
                        {
                            var val = TryReadValuePattern(current)?.Trim();
                            if (string.IsNullOrEmpty(val))
                            {
                                val = TryReadFocusedTextPattern(current, 1_024)?.Trim();
                            }

                            if (!string.IsNullOrEmpty(val) && !string.Equals(val, name, StringComparison.Ordinal))
                            {
                                if (sb.Length > 0) sb.Append('\n');
                                sb.Append(val.Length > 1_024 ? val[..1_024] : val);
                            }
                        }

                        if (depth >= 14 || sb.Length >= maxChars)
                        {
                            continue;
                        }

                        var children = new List<IUIAutomationElement>(32);
                        var child = walker.GetFirstChildElement(current);
                        while (child is not null)
                        {
                            var next = walker.GetNextSiblingElement(child);
                            if (children.Count < 160)
                            {
                                children.Add(child);
                            }
                            else
                            {
                                ReleaseCom(child);
                            }
                            child = next;
                        }

                        var indices = BrowserWebContentSampler.SelectBalancedChildIndices(children.Count, maxTotal: 60, tailBias: 42);
                        var keepSet = new HashSet<int>(indices);
                        for (var i = 0; i < children.Count; i++)
                        {
                            if (!keepSet.Contains(i))
                            {
                                ReleaseCom(children[i]);
                            }
                        }

                        foreach (var idx in indices)
                        {
                            if (queue.Count < 320)
                            {
                                queue.Enqueue((children[idx], depth + 1, true));
                            }
                            else
                            {
                                ReleaseCom(children[idx]);
                            }
                        }
                    }
                    catch
                    {
                    }
                    finally
                    {
                        if (owned)
                        {
                            ReleaseCom(current);
                        }
                    }
                }
            }
            finally
            {
                while (queue.Count > 0)
                {
                    var (el, _, owned) = queue.Dequeue();
                    if (owned)
                    {
                        ReleaseCom(el);
                    }
                }
            }

            if (sb.Length == 0)
            {
                return null;
            }

            var sampled = BrowserWebContentSampler.SampleVisibleText(sb.ToString(), maxChars);
            return string.IsNullOrEmpty(sampled) ? null : sampled;
        }
        catch
        {
            return null;
        }
        finally
        {
            ReleaseCom(container);
            if (ownedCursor && !ReferenceEquals(cursor, container))
            {
                ReleaseCom(cursor);
            }
        }
    }

    private static string? TryReadFocusedTextPattern(IUIAutomationElement element, int maxChars)
    {
        if (maxChars <= 0)
        {
            return null;
        }

        IUIAutomationTextPattern? textPattern = null;
        IUIAutomationTextRange? range = null;
        try
        {
            textPattern = element.GetCurrentPattern(UIA_PATTERN_ID.UIA_TextPatternId) as IUIAutomationTextPattern;
            if (textPattern is null)
            {
                return null;
            }

            range = textPattern.DocumentRange;
            if (range is null)
            {
                return null;
            }

            var text = SafeBstr(range.GetText(maxChars));
            return string.IsNullOrWhiteSpace(text) ? null : text;
        }
        catch
        {
            return null;
        }
        finally
        {
            ReleaseCom(range);
            ReleaseCom(textPattern);
        }
    }

    private static string? TryReadNativeWindowVisibleText(
        IUIAutomation uia,
        HWND hwnd,
        IUIAutomationElement? focused,
        int maxTotalChars,
        bool includeTextInputValues)
    {
        if (maxTotalChars <= 0)
        {
            return null;
        }

        // 1. Fast path for Electron / WebView2 / PWA chat apps (Discord, Slack, WebView2 WhatsApp, etc.).
        var docText = TryReadBrowserVisiblePageText(uia, hwnd, focused, maxTotalChars);
        if (!string.IsNullOrWhiteSpace(docText) && docText.Length >= 32)
        {
            return docText;
        }

        // 2. Tail-biased bounded walk for native WinUI / UWP / Qt / Win32 chat apps (Unigram, native WhatsApp, etc.).
        IUIAutomationTreeWalker? walker = null;
        IUIAutomationElement? root = null;
        var priorityQueue = new Queue<(IUIAutomationElement Element, int Depth, bool Owned)>();
        var regularQueue = new Queue<(IUIAutomationElement Element, int Depth, bool Owned)>();

        try
        {
            walker = uia.ControlViewWalker;
            if (walker is null)
            {
                return docText;
            }

            if (focused is not null)
            {
                IUIAutomationElement? cur = focused;
                var curOwned = false;
                try
                {
                    for (var hop = 0; hop < 16 && cur is not null; hop++)
                    {
                        var ctrlType = (int)cur.CurrentControlType;
                        if (ctrlType is 50008 or 50028 or 50023 or 50033) // List, DataGrid, Tree, Pane
                        {
                            if (curOwned)
                            {
                                priorityQueue.Enqueue((cur, 1, true));
                                curOwned = false;
                            }
                            else
                            {
                                priorityQueue.Enqueue((cur, 1, false));
                            }
                            break;
                        }

                        var parent = walker.GetParentElement(cur);
                        if (curOwned)
                        {
                            ReleaseCom(cur);
                        }
                        cur = parent;
                        curOwned = cur is not null;
                    }
                }
                catch
                {
                    // Ignore transient focused-ancestor walk failures.
                }
                finally
                {
                    if (curOwned)
                    {
                        ReleaseCom(cur);
                    }
                }
            }

            root = uia.ElementFromHandle(hwnd);
            if (root is not null)
            {
                regularQueue.Enqueue((root, 0, true));
                root = null;
            }

            var result = new System.Text.StringBuilder(Math.Min(maxTotalChars, 4_096));
            var deadlineTick = Environment.TickCount64 + 35;
            var visited = 0;

            while (visited < 320 && (priorityQueue.Count > 0 || regularQueue.Count > 0))
            {
                if (visited > 0 && (visited & 15) == 0 && Environment.TickCount64 >= deadlineTick)
                {
                    break;
                }

                var fromPriority = priorityQueue.Count > 0;
                var (current, depth, owned) = fromPriority ? priorityQueue.Dequeue() : regularQueue.Dequeue();
                visited++;
                try
                {
                    if (depth > 0 && current.CurrentIsOffscreen != 0)
                    {
                        continue;
                    }

                    if (current.CurrentIsPassword != 0)
                    {
                        continue;
                    }

                    var ctrlType = (int)current.CurrentControlType;
                    if (BrowserWebContentSampler.IsSkippableNativeChromeControlType(ctrlType))
                    {
                        continue;
                    }

                    var name = SafeBstr(current.CurrentName)?.Trim();
                    if (!string.IsNullOrEmpty(name))
                    {
                        if (result.Length > 0) result.Append('\n');
                        result.Append(name.Length > 1_024 ? name[..1_024] : name);
                    }

                    if (BrowserWebContentSampler.ShouldCollectNodeValueForControlType(ctrlType, includeTextInputValues) &&
                        ctrlType is 50020 or 50004 or 50007 or 50030) // Text, Edit, ListItem, Document
                    {
                        var val = TryReadValuePattern(current)?.Trim();
                        if (string.IsNullOrEmpty(val) && ctrlType is 50004 or 50030)
                        {
                            val = TryReadFocusedTextPattern(current, 1_024)?.Trim();
                        }

                        if (!string.IsNullOrEmpty(val) &&
                            !string.Equals(val, name, StringComparison.Ordinal))
                        {
                            if (result.Length > 0) result.Append('\n');
                            result.Append(val.Length > 1_024 ? val[..1_024] : val);
                        }
                    }

                    if (depth >= 22 || result.Length >= maxTotalChars * 2)
                    {
                        continue;
                    }

                    var directChildren = new List<IUIAutomationElement>(32);
                    var child = walker.GetFirstChildElement(current);
                    while (child is not null)
                    {
                        var next = walker.GetNextSiblingElement(child);
                        if (directChildren.Count < 256)
                        {
                            directChildren.Add(child);
                        }
                        else
                        {
                            ReleaseCom(child);
                        }
                        child = next;
                    }

                    if (directChildren.Count > 0)
                    {
                        var targetQueue = (fromPriority || ctrlType is 50008 or 50028 or 50023)
                            ? priorityQueue
                            : regularQueue;
                        var indices = BrowserWebContentSampler.SelectBalancedChildIndices(directChildren.Count, maxTotal: 80, tailBias: 55);
                        var kept = new bool[directChildren.Count];
                        foreach (var idx in indices)
                        {
                            if (priorityQueue.Count + regularQueue.Count < 768)
                            {
                                kept[idx] = true;
                                targetQueue.Enqueue((directChildren[idx], depth + 1, true));
                            }
                        }

                        for (var i = 0; i < directChildren.Count; i++)
                        {
                            if (!kept[i])
                            {
                                ReleaseCom(directChildren[i]);
                            }
                        }
                    }
                }
                catch
                {
                    // Skip inaccessible element.
                }
                finally
                {
                    if (owned)
                    {
                        ReleaseCom(current);
                    }
                }
            }

            return result.Length > 0
                ? BrowserWebContentSampler.SampleVisibleText(result.ToString(), maxTotalChars)
                : docText;
        }
        finally
        {
            ReleaseCom(root);
            while (priorityQueue.Count > 0)
            {
                var (elem, _, owned) = priorityQueue.Dequeue();
                if (owned) ReleaseCom(elem);
            }
            while (regularQueue.Count > 0)
            {
                var (elem, _, owned) = regularQueue.Dequeue();
                if (owned) ReleaseCom(elem);
            }
        }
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

            while (queue.Count > 0 && visited < 750)
            {
                var current = queue.Dequeue();
                visited++;
                try
                {
                    var ctrlType = current.CurrentControlType;
                    var ctrlTypeId = (int)ctrlType;
                    if (ctrlType == UIA_CONTROLTYPE_ID.UIA_DocumentControlTypeId ||
                        ctrlType == UIA_CONTROLTYPE_ID.UIA_TabControlTypeId ||
                        ctrlType == UIA_CONTROLTYPE_ID.UIA_MenuBarControlTypeId ||
                        ctrlType == UIA_CONTROLTYPE_ID.UIA_MenuControlTypeId ||
                        ctrlType == UIA_CONTROLTYPE_ID.UIA_ListControlTypeId ||
                        ctrlType == UIA_CONTROLTYPE_ID.UIA_TreeControlTypeId ||
                        ctrlTypeId is 50019 or 50014 or 50022)
                    {
                        // Prune webpage DOM, tab strips, menus, lists, status bars, scrollbars, and tooltips.
                        continue;
                    }

                    if (ctrlType == UIA_CONTROLTYPE_ID.UIA_EditControlTypeId)
                    {
                        var name = SafeBstr(current.CurrentName) ?? string.Empty;
                        var autoId = SafeBstr(current.CurrentAutomationId) ?? string.Empty;
                        var className = SafeBstr(current.CurrentClassName) ?? string.Empty;
                        var looksLikeAddressBar =
                            name.Contains("address", StringComparison.OrdinalIgnoreCase) ||
                            name.Contains("search with", StringComparison.OrdinalIgnoreCase) ||
                            name.Contains("search or enter", StringComparison.OrdinalIgnoreCase) ||
                            autoId.Equals("urlbar-input", StringComparison.OrdinalIgnoreCase) ||
                            autoId.Equals("addressEditBox", StringComparison.OrdinalIgnoreCase) ||
                            autoId.Equals("view_1022", StringComparison.OrdinalIgnoreCase) ||
                            autoId.Equals("OmniboxViewViews", StringComparison.OrdinalIgnoreCase) ||
                            className.Equals("OmniboxViewViews", StringComparison.OrdinalIgnoreCase);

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
                        try
                        {
                            if (queue.Count < 1024)
                            {
                                queue.Enqueue(child);
                            }
                            else
                            {
                                ReleaseCom(child);
                                ReleaseCom(next);
                                break;
                            }
                        }
                        catch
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

        var effectivePid = (int)pid;
        var (resolvedProcName, resolvedExePath) = ResolveProcessIdentity(effectivePid);
        processName = resolvedProcName;
        windowTitle = ReadWindowTitle(hwnd);

        if (string.Equals(processName, "ApplicationFrameHost", StringComparison.OrdinalIgnoreCase) &&
            ResolveHostedUwpChildProcess(hwnd) is { } hosted &&
            !string.IsNullOrEmpty(hosted.Name))
        {
            effectivePid = hosted.ChildPid;
            processName = hosted.Name;
            resolvedExePath = hosted.FullPath;
        }

        if (IsElementGuardExempt(effectivePid, processName, resolvedExePath))
        {
            return false;
        }

        var isSettingsHost = IsSettingsHostProcess(processName);
        var isCustomMonitored = IsCustomMonitoredOrPairedWebView(processName, customMonitoredProcesses);
        if (!isSettingsHost && !isCustomMonitored)
        {
            return false;
        }

        targetHwnd = (nint)hwnd.Value;
        return true;
    }

    private unsafe (int ChildPid, string Name, string? FullPath)? ResolveHostedUwpChildProcess(HWND frameHwnd)
    {
        var now = Environment.TickCount64;
        if (_appFrameCache.TryGetValue((nint)frameHwnd.Value, out var cached) && now - cached.TickMs < 5_000)
        {
            return string.IsNullOrEmpty(cached.Name) ? null : (cached.ChildPid, cached.Name, cached.FullPath);
        }

        int resolvedChildPid = 0;
        string resolvedName = string.Empty;
        string? resolvedPath = null;
        var visited = 0;
        PInvoke.EnumChildWindows(frameHwnd, (child, _) =>
        {
            if (++visited > 64)
            {
                return false;
            }

            uint childPid = 0;
            PInvoke.GetWindowThreadProcessId(child, &childPid);
            if (childPid != 0)
            {
                var (name, fullPath) = ResolveProcessIdentity((int)childPid);
                if (!string.IsNullOrEmpty(name) &&
                    !string.Equals(name, "ApplicationFrameHost", StringComparison.OrdinalIgnoreCase))
                {
                    resolvedChildPid = (int)childPid;
                    resolvedName = name;
                    resolvedPath = fullPath;
                    return false;
                }
            }

            return true;
        }, default);

        if (_appFrameCache.Count >= 128)
        {
            _appFrameCache.Clear();
        }

        _appFrameCache[(nint)frameHwnd.Value] = (resolvedChildPid, resolvedName, resolvedPath, now);
        return string.IsNullOrEmpty(resolvedName) ? null : (resolvedChildPid, resolvedName, resolvedPath);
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
            for (var depth = 0; depth < 12 && current is not null; depth++)
            {
                var ctrlType = current.CurrentControlType;
                if (ctrlType == UIA_CONTROLTYPE_ID.UIA_WindowControlTypeId)
                {
                    break;
                }

                if (IsNonControlContainerType(ctrlType))
                {
                    if (walker is null)
                    {
                        break;
                    }

                    var skipParent = walker.GetParentElement(current);
                    if (ownsCurrent)
                    {
                        ReleaseCom(current);
                    }

                    current = skipParent;
                    ownsCurrent = true;
                    continue;
                }

                var name = SafeBstr(current.CurrentName);
                var autoId = SafeBstr(current.CurrentAutomationId);
                var toggle = TryReadTogglePattern(current);
                var val = TryReadValuePattern(current) ?? TryReadSelectionPattern(current);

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

                if (depth == 0 && ctrlType == UIA_CONTROLTYPE_ID.UIA_EditControlTypeId)
                {
                    break;
                }

                if (toggle is not null || !string.IsNullOrWhiteSpace(val))
                {
                    // Prefer the interactive parent control (ToggleSwitch/ComboBox/Slider) over generic
                    // child leaf labels like "On"/"Off" text blocks in WinUI 3 Settings.
                    if (!string.IsNullOrWhiteSpace(name) && !IsGenericToggleText(name))
                    {
                        bestName = name.Trim();
                    }
                    else if (walker is not null)
                    {
                        var siblingLabel = FindSiblingDescriptiveLabel(walker, current);
                        if (!string.IsNullOrWhiteSpace(siblingLabel))
                        {
                            bestName = siblingLabel;
                        }
                    }

                    if (!string.IsNullOrWhiteSpace(autoId)) bestAutoId = autoId.Trim();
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

        // Release held modifier keys (Alt/Shift/Win) so Ctrl+W cleanly closes a tab instead of triggering Alt+Ctrl+W.
        var inputs = new List<INPUT>(8);
        foreach (var extraMod in new[] { VIRTUAL_KEY.VK_SHIFT, VIRTUAL_KEY.VK_MENU, VIRTUAL_KEY.VK_LWIN, VIRTUAL_KEY.VK_RWIN })
        {
            if ((GetAsyncKeyState((int)extraMod) & 0x8000) != 0)
            {
                inputs.Add(CreateKeyInput(extraMod, keyUp: true));
            }
        }

        inputs.Add(CreateKeyInput(VIRTUAL_KEY.VK_CONTROL, keyUp: false));
        inputs.Add(CreateKeyInput(VIRTUAL_KEY.VK_W, keyUp: false));
        inputs.Add(CreateKeyInput(VIRTUAL_KEY.VK_W, keyUp: true));
        inputs.Add(CreateKeyInput(VIRTUAL_KEY.VK_CONTROL, keyUp: true));

        var arr = inputs.ToArray();
        return PInvoke.SendInput(arr, Marshal.SizeOf<INPUT>()) == (uint)arr.Length;
    }

    private unsafe bool IsProtectedWindowOwner(nint hwndValue)
    {
        if (hwndValue == 0)
        {
            return true;
        }

        uint pid = 0;
        PInvoke.GetWindowThreadProcessId(new HWND(hwndValue), &pid);
        if (pid != 0)
        {
            return _trustVerifier.IsAuthenticProtectedWindowOwner((int)pid);
        }

        return false;
    }

    public bool CloseWindow(nint hwndValue) =>
        !IsProtectedWindowOwner(hwndValue) &&
        PInvoke.PostMessage(new HWND(hwndValue), PInvoke.WM_CLOSE, default, default);

    public bool MinimizeWindow(nint hwndValue) =>
        !IsProtectedWindowOwner(hwndValue) &&
        ShowWindow(hwndValue, SwMinimize);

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

    private long _lastActiveEnforceTickMs;
    private nint _lastActiveEnforceHwnd;
    private string _lastActiveEnforceTitle = string.Empty;
    private int _lastCursorX = int.MinValue;
    private int _lastCursorY = int.MinValue;
    private nint _lastCursorHwnd;
    private long _lastCursorProbeTickMs;

    /// <summary>
    /// Actively closes opened TrapClose windows and restores drifted LockOn/LockOff/LockValue controls
    /// whenever a guarded Settings page or desktop app window is active.
    /// </summary>
    public (string Target, string Reason)? TryEnforceActiveWindowRules(PolicyConfiguration config)
    {
        if (!config.HasActiveRestrictions || !config.Shields.ProtectSensitiveSettingsPanesWhenLocked)
        {
            return null;
        }

        var customMonitored = SettingsGuardRules.GetMonitoredCustomProcesses(config.Shields);
        if (!TryResolveSettingsWindow(0, 0, useForeground: true, out var targetHwnd, out var procName, out var winTitle, customMonitored))
        {
            return null;
        }

        // TryResolveSettingsWindow already rejects cryptographically unverified ElementGuardExempt windows.

        // Immediate window-level TrapClose check (closes on open/focus, no click needed).
        var pageDecision = SettingsGuardRules.EvaluateUiInteraction(
            new SettingsUiElementInfo(procName, winTitle, null, null, null),
            config.Shields,
            isEnforcementActive: true);
        if (pageDecision.CloseWindow)
        {
            var closeReason = pageDecision.Reason ?? $"Closed restricted window '{winTitle}'.";
            _lockedWindowCache[targetHwnd] = new CachedLockedWindowSnapshot(
                targetHwnd, procName, winTitle, CloseEntireWindow: true, closeReason,
                FocusedControlIsLocked: false, null, [], Environment.TickCount64);
            if (CloseWindow(targetHwnd))
            {
                return (winTitle, closeReason);
            }

            return null;
        }

        var isCustomMonitored = IsCustomMonitoredOrPairedWebView(procName, customMonitored);
        var procToken = SettingsGuardRules.NormalizeProcessToken(procName);
        var hasRulesForProc = IsSettingsHostProcess(procName) || isCustomMonitored || config.Shields.BlockedSettingsItems
            .Select(SettingsGuardRules.ParseRule)
            .Any(r => r is not null &&
                      (string.IsNullOrWhiteSpace(r.ProcessName) ||
                       string.Equals(r.ProcessName, procToken, StringComparison.OrdinalIgnoreCase)));
        if (!hasRulesForProc)
        {
            _lockedWindowCache.TryRemove(targetHwnd, out _);
            return null;
        }

        var isBrowserTarget = BrowserProcessNames.Contains(procName);
        var nowMs = Environment.TickCount64;
        var windowChanged = targetHwnd != _lastActiveEnforceHwnd || !string.Equals(winTitle, _lastActiveEnforceTitle, StringComparison.Ordinal);
        var rescanIntervalMs = isBrowserTarget || isCustomMonitored ? 650 : 1200;
        if (!windowChanged && nowMs - _lastActiveEnforceTickMs < rescanIntervalMs)
        {
            return null;
        }

        _lastActiveEnforceHwnd = targetHwnd;
        _lastActiveEnforceTitle = winTitle;
        _lastActiveEnforceTickMs = nowMs;

        var uia = GetThreadAutomation();
        if (uia is null)
        {
            return null;
        }

        var hitBoxes = new List<LockedControlHitBox>();
        var focusedLocked = false;
        string? focusedReason = null;
        (string Target, string Reason)? pendingResult = null;
        NativeRect winRect = default;
        GetWindowRect(targetHwnd, out winRect);
        var dpiScale = GetWindowDpiScale(targetHwnd);
        var lockAndTrapRules = config.Shields.BlockedSettingsItems
            .Select(SettingsGuardRules.ParseRule)
            .Where(r => r is not null &&
                        r.Mode is SettingsControlLockMode.LockOn or SettingsControlLockMode.LockOff or SettingsControlLockMode.LockValue or SettingsControlLockMode.TrapClose)
            .Cast<ParsedSettingsRule>()
            .ToList();
        var maxVisited = isBrowserTarget || isCustomMonitored ? 6000 : 1000;
        var maxQueue = isBrowserTarget || isCustomMonitored ? 8192 : 1400;

        IUIAutomationElement? root = null;
        IUIAutomationElement? focusedEl = null;
        IUIAutomationTreeWalker? walker = null;
        var queue = new Queue<IUIAutomationElement>();
        try
        {
            focusedEl = uia.GetFocusedElement();
            if (focusedEl is not null)
            {
                var focusedInfo = InspectElementWithAncestorWalk(uia, focusedEl, procName, winTitle);
                if (focusedInfo is not null)
                {
                    var focusedDec = SettingsGuardRules.EvaluateUiInteraction(focusedInfo, config.Shields, isEnforcementActive: true);
                    if (focusedDec.BlockInput)
                    {
                        focusedLocked = true;
                        focusedReason = focusedDec.Reason;
                    }
                }
            }

            root = uia.ElementFromHandle(new HWND(targetHwnd));
            walker = uia.ControlViewWalker;
            if (root is null || walker is null)
            {
                return null;
            }

            queue.Enqueue(root);
            root = null;
            var visited = 0;

            while (queue.Count > 0 && visited < maxVisited)
            {
                var current = queue.Dequeue();
                visited++;
                try
                {
                    var ctrlType = current.CurrentControlType;
                    if (!isBrowserTarget && !isCustomMonitored && ctrlType == UIA_CONTROLTYPE_ID.UIA_DocumentControlTypeId)
                    {
                        continue;
                    }

                    if (!IsNonControlContainerType(ctrlType))
                    {
                        var elName = SafeBstr(current.CurrentName);
                        var elAutoId = SafeBstr(current.CurrentAutomationId);
                        var elControlType = ctrlType.ToString();
                        var toggleState = TryReadTogglePattern(current);
                        var elInfo = new SettingsUiElementInfo(procName, winTitle, elName, elAutoId, elControlType, ToggleIsOn: toggleState);
                        var elDecision = SettingsGuardRules.EvaluateUiInteraction(elInfo, config.Shields, isEnforcementActive: true);
                        string? matchedElemProc = null;
                        if (!elDecision.BlockInput)
                        {
                            try
                            {
                                var elPid = current.CurrentProcessId;
                                if (elPid > 4)
                                {
                                    var innerProc = ResolveProcessName(elPid);
                                    if (!string.IsNullOrWhiteSpace(innerProc) &&
                                        !string.Equals(innerProc, procName, StringComparison.OrdinalIgnoreCase))
                                    {
                                        matchedElemProc = innerProc;
                                        var innerInfo = new SettingsUiElementInfo(innerProc, winTitle, elName, elAutoId, elControlType, ToggleIsOn: toggleState);
                                        elDecision = SettingsGuardRules.EvaluateUiInteraction(innerInfo, config.Shields, isEnforcementActive: true);
                                    }
                                }
                            }
                            catch
                            {
                                // Ignore element PID lookup failure.
                            }
                        }

                        if (elDecision.BlockInput && hitBoxes.Count < 256)
                        {
                            AddInflatedHitBoxWithContainer(
                                walker,
                                current,
                                elName ?? elAutoId ?? winTitle,
                                elDecision.Reason ?? "Blocked restricted Settings interaction.",
                                elDecision.CloseWindow,
                                hitBoxes,
                                maxBoxes: 256,
                                winRect,
                                dpiScale);
                        }

                        if (elDecision.CloseWindow && pendingResult is null && CloseWindow(targetHwnd))
                        {
                            var label = !string.IsNullOrWhiteSpace(elName) ? elName : winTitle;
                            pendingResult = (label, elDecision.Reason ?? $"Auto-closed restricted view '{label}'.");
                        }

                        var activeProcToken = SettingsGuardRules.NormalizeProcessToken(matchedElemProc ?? procName);
                        foreach (var rule in lockAndTrapRules)
                        {
                            if (!string.IsNullOrWhiteSpace(rule.ProcessName) &&
                                !string.Equals(rule.ProcessName, procToken, StringComparison.OrdinalIgnoreCase) &&
                                !string.Equals(rule.ProcessName, activeProcToken, StringComparison.OrdinalIgnoreCase))
                            {
                                continue;
                            }
                            var compactTarget = SettingsGuardRules.NormalizeCompact(rule.TargetTerm);
                            var matchesName = !string.IsNullOrWhiteSpace(elName) &&
                                              (elName.Contains(rule.TargetTerm, StringComparison.OrdinalIgnoreCase) ||
                                               (!string.IsNullOrEmpty(compactTarget) &&
                                                SettingsGuardRules.NormalizeCompact(elName).Contains(compactTarget, StringComparison.Ordinal)));
                            var matchesAutoId = !string.IsNullOrWhiteSpace(elAutoId) &&
                                                (elAutoId.Contains(rule.TargetTerm, StringComparison.OrdinalIgnoreCase) ||
                                                 (!string.IsNullOrEmpty(compactTarget) &&
                                                  SettingsGuardRules.NormalizeCompact(elAutoId).Contains(compactTarget, StringComparison.Ordinal)));
                            if (!matchesName && !matchesAutoId)
                            {
                                continue;
                            }

                            var label = !string.IsNullOrWhiteSpace(elName) ? elName : rule.TargetTerm;
                            if (rule.Mode == SettingsControlLockMode.TrapClose)
                            {
                                if (pendingResult is null && CloseWindow(targetHwnd))
                                {
                                    pendingResult = (label, $"Auto-closed restricted view '{label}'.");
                                }
                                continue;
                            }

                            if (rule.Mode is SettingsControlLockMode.LockOn or SettingsControlLockMode.LockOff)
                            {
                                var desiredOn = rule.Mode == SettingsControlLockMode.LockOn;
                                var (toggleTarget, ownsTarget) = FindToggleElement(walker, current);
                                if (toggleTarget is not null)
                                {
                                    try
                                    {
                                        var state = TryReadTogglePattern(toggleTarget);
                                        if (state is { } isOn && isOn != desiredOn && TryInvokeToggle(toggleTarget))
                                        {
                                            var stateLabel = desiredOn ? "ON" : "OFF";
                                            pendingResult ??= (label, $"Reverted '{label}' back {stateLabel} ({rule.RawRule}).");
                                        }
                                    }
                                    finally
                                    {
                                        if (ownsTarget)
                                        {
                                            ReleaseCom(toggleTarget);
                                        }
                                    }
                                }
                            }
                            else if (rule.Mode == SettingsControlLockMode.LockValue && !string.IsNullOrEmpty(rule.LockedValue))
                            {
                                var currentVal = TryReadValuePattern(current);
                                if (currentVal is not null)
                                {
                                    if (!string.Equals(currentVal.Trim(), rule.LockedValue, StringComparison.OrdinalIgnoreCase) &&
                                        TrySetValue(current, rule.LockedValue))
                                    {
                                        pendingResult ??= (label, $"Restored '{label}' to locked value '{rule.LockedValue}'.");
                                    }
                                }
                                else if (double.TryParse(rule.LockedValue, System.Globalization.NumberStyles.Float,
                                             System.Globalization.CultureInfo.InvariantCulture, out var targetNum) &&
                                         TryReadRangeValuePattern(current) is { } curNum &&
                                         Math.Abs(curNum - targetNum) > 0.001 &&
                                         TrySetRangeValue(current, targetNum))
                                {
                                    pendingResult ??= (label, $"Restored '{label}' to locked value '{rule.LockedValue}'.");
                                }
                                else if (TryReadSelectionPattern(current) is { } curSel &&
                                         !string.Equals(curSel.Trim(), rule.LockedValue, StringComparison.OrdinalIgnoreCase) &&
                                         TrySelectChildItem(walker, current, rule.LockedValue))
                                {
                                    pendingResult ??= (label, $"Restored '{label}' selection to '{rule.LockedValue}'.");
                                }
                            }
                        }
                    }

                    var child = walker.GetFirstChildElement(current);
                    while (child is not null)
                    {
                        var next = walker.GetNextSiblingElement(child);
                        if (queue.Count < maxQueue)
                        {
                            queue.Enqueue(child);
                        }
                        else
                        {
                            ReleaseCom(child);
                            ReleaseCom(next);
                            break;
                        }

                        child = next;
                    }
                }
                catch
                {
                    // Element disappeared while scanning.
                }
                finally
                {
                    ReleaseCom(current);
                }
            }
        }
        catch
        {
            // Transient COM error.
        }
        finally
        {
            while (queue.Count > 0)
            {
                ReleaseCom(queue.Dequeue());
            }

            ReleaseCom(focusedEl);
            ReleaseCom(root);
            ReleaseCom(walker);
        }

        if (_lockedWindowCache.Count >= 64)
        {
            _lockedWindowCache.Clear();
        }

        _lockedWindowCache[targetHwnd] = new CachedLockedWindowSnapshot(
            targetHwnd, procName, winTitle, CloseEntireWindow: false, null,
            focusedLocked, focusedReason, hitBoxes, Environment.TickCount64);

        return pendingResult;
    }

    /// <summary>
    /// Fast 120ms cursor-hover UIA probe for monitored windows/browsers/WebView2 apps.
    /// Populates _hoverHitCache immediately on ElementFromPoint + ancestor walk so scrolling,
    /// modals, or deep DOM buttons are intercepted before WH_MOUSE_LL fires.
    /// </summary>
    public unsafe void ProbeCursorElement(PolicyConfiguration config)
    {
        if (!config.HasActiveRestrictions || !config.Shields.ProtectSensitiveSettingsPanesWhenLocked)
        {
            return;
        }

        if (!PInvoke.GetCursorPos(out var pt))
        {
            return;
        }

        var customMonitored = SettingsGuardRules.GetMonitoredCustomProcesses(config.Shields);
        if (!TryResolveSettingsWindow(pt.X, pt.Y, useForeground: false, out var targetHwnd, out var procName, out var winTitle, customMonitored) ||
            targetHwnd == 0)
        {
            return;
        }

        var nowMs = Environment.TickCount64;
        if (pt.X == _lastCursorX &&
            pt.Y == _lastCursorY &&
            targetHwnd == _lastCursorHwnd &&
            nowMs - _lastCursorProbeTickMs < 1_500)
        {
            return;
        }

        _lastCursorX = pt.X;
        _lastCursorY = pt.Y;
        _lastCursorHwnd = targetHwnd;
        _lastCursorProbeTickMs = nowMs;

        var uia = GetThreadAutomation();
        if (uia is null)
        {
            return;
        }

        IUIAutomationElement? current = null;
        IUIAutomationTreeWalker? walker = null;
        try
        {
            current = uia.ElementFromPoint(pt);
            walker = uia.ControlViewWalker;
            if (current is null || walker is null)
            {
                return;
            }

            NativeRect winRect = default;
            GetWindowRect(targetHwnd, out winRect);
            var dpiScale = GetWindowDpiScale(targetHwnd);

            var matchedBoxes = new List<LockedControlHitBox>(4);
            for (var depth = 0; depth < 12 && current is not null; depth++)
            {
                var ctrlType = current.CurrentControlType;
                if (ctrlType == UIA_CONTROLTYPE_ID.UIA_WindowControlTypeId)
                {
                    break;
                }

                if (IsNonControlContainerType(ctrlType))
                {
                    var skipParent = walker.GetParentElement(current);
                    ReleaseCom(current);
                    current = skipParent;
                    continue;
                }

                var elName = SafeBstr(current.CurrentName);
                var elAutoId = SafeBstr(current.CurrentAutomationId);
                if (string.IsNullOrWhiteSpace(elName) && IsInteractiveControlType(ctrlType))
                {
                    elName = CollectChildTextSummary(walker, current);
                }

                var toggleState = TryReadTogglePattern(current);
                var elControlType = ctrlType.ToString();
                var decision = SettingsGuardRules.EvaluateUiInteraction(
                    new SettingsUiElementInfo(procName, winTitle, elName, elAutoId, elControlType, ToggleIsOn: toggleState),
                    config.Shields,
                    isEnforcementActive: true);

                if (!decision.BlockInput)
                {
                    try
                    {
                        var elPid = current.CurrentProcessId;
                        if (elPid > 4)
                        {
                            var innerProc = ResolveProcessName(elPid);
                            if (!string.IsNullOrWhiteSpace(innerProc) &&
                                !string.Equals(innerProc, procName, StringComparison.OrdinalIgnoreCase))
                            {
                                decision = SettingsGuardRules.EvaluateUiInteraction(
                                    new SettingsUiElementInfo(innerProc, winTitle, elName, elAutoId, elControlType, ToggleIsOn: toggleState),
                                    config.Shields,
                                    isEnforcementActive: true);
                            }
                        }
                    }
                    catch
                    {
                        // Ignore PID lookup errors.
                    }
                }

                if (decision.BlockInput)
                {
                    AddInflatedHitBoxWithContainer(
                        walker,
                        current,
                        elName ?? elAutoId ?? winTitle,
                        decision.Reason ?? "Blocked restricted Settings interaction.",
                        decision.CloseWindow,
                        matchedBoxes,
                        maxBoxes: 8,
                        winRect,
                        dpiScale);
                    break;
                }

                var parent = walker.GetParentElement(current);
                ReleaseCom(current);
                current = parent;
            }

            if (matchedBoxes.Count > 0)
            {
                if (_hoverHitCache.Count >= 64)
                {
                    _hoverHitCache.Clear();
                }
                _hoverHitCache[targetHwnd] = (matchedBoxes, Environment.TickCount64);
            }
            else
            {
                _hoverHitCache.TryRemove(targetHwnd, out _);
            }
        }
        catch
        {
            // Transient UIA probe failure.
        }
        finally
        {
            ReleaseCom(current);
            ReleaseCom(walker);
        }
    }

    private static bool IsInteractiveControlType(UIA_CONTROLTYPE_ID ctrlType) =>
        ctrlType is UIA_CONTROLTYPE_ID.UIA_ButtonControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_HyperlinkControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_MenuItemControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_CheckBoxControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_ListItemControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_TabItemControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_ComboBoxControlTypeId
            or UIA_CONTROLTYPE_ID.UIA_SplitButtonControlTypeId;

    private static string? CollectChildTextSummary(IUIAutomationTreeWalker walker, IUIAutomationElement container)
    {
        var parts = new List<string>(3);
        IUIAutomationElement? child = null;
        try
        {
            child = walker.GetFirstChildElement(container);
            for (var i = 0; i < 6 && child is not null && parts.Count < 3; i++)
            {
                var name = SafeBstr(child.CurrentName);
                if (!string.IsNullOrWhiteSpace(name))
                {
                    parts.Add(name.Trim());
                }

                var next = walker.GetNextSiblingElement(child);
                ReleaseCom(child);
                child = next;
            }
        }
        catch
        {
            // Ignore child traversal issues.
        }
        finally
        {
            ReleaseCom(child);
        }

        return parts.Count > 0 ? string.Join(' ', parts) : null;
    }

    private static void AddInflatedHitBoxWithContainer(
        IUIAutomationTreeWalker walker,
        IUIAutomationElement element,
        string label,
        string reason,
        bool closeWindow,
        List<LockedControlHitBox> hitBoxes,
        int maxBoxes,
        NativeRect winRect,
        double dpiScale = 1.0)
    {
        try
        {
            var rect = element.CurrentBoundingRectangle;
            if ((closeWindow || IsReasonableControlRect(rect.left, rect.top, rect.right, rect.bottom, winRect, dpiScale)) &&
                rect.right > rect.left &&
                rect.bottom > rect.top &&
                hitBoxes.Count < maxBoxes)
            {
                hitBoxes.Add(new LockedControlHitBox(
                    rect.left - 4,
                    rect.top - 4,
                    rect.right + 4,
                    rect.bottom + 4,
                    label,
                    reason,
                    closeWindow));
            }
        }
        catch
        {
            // Ignore rect lookup failure.
        }

        IUIAutomationElement? ancestor = null;
        try
        {
            ancestor = walker.GetParentElement(element);
            for (var depth = 0; depth < 3 && ancestor is not null && hitBoxes.Count < maxBoxes; depth++)
            {
                if (IsInteractiveControlType(ancestor.CurrentControlType))
                {
                    var aRect = ancestor.CurrentBoundingRectangle;
                    if ((closeWindow || IsReasonableControlRect(aRect.left, aRect.top, aRect.right, aRect.bottom, winRect, dpiScale)) &&
                        aRect.right > aRect.left &&
                        aRect.bottom > aRect.top)
                    {
                        hitBoxes.Add(new LockedControlHitBox(
                            aRect.left - 4,
                            aRect.top - 4,
                            aRect.right + 4,
                            aRect.bottom + 4,
                            label,
                            reason,
                            closeWindow));
                    }
                    break;
                }

                var next = walker.GetParentElement(ancestor);
                ReleaseCom(ancestor);
                ancestor = next;
            }
        }
        catch
        {
            // Ignore ancestor lookup failure.
        }
        finally
        {
            ReleaseCom(ancestor);
        }
    }

    private static bool TryInvokeToggle(IUIAutomationElement element)
    {
        object? obj = null;
        try
        {
            obj = element.GetCurrentPattern(UIA_PATTERN_ID.UIA_TogglePatternId);
            if (obj is IUIAutomationTogglePattern toggle)
            {
                toggle.Toggle();
                return true;
            }
        }
        catch
        {
            // Ignore non-interactive toggle error.
        }
        finally
        {
            ReleaseCom(obj);
        }

        return false;
    }

    private static unsafe bool TrySetValue(IUIAutomationElement element, string value)
    {
        object? obj = null;
        var bstr = nint.Zero;
        try
        {
            obj = element.GetCurrentPattern(UIA_PATTERN_ID.UIA_ValuePatternId);
            if (obj is IUIAutomationValuePattern valPattern)
            {
                bstr = Marshal.StringToBSTR(value);
                valPattern.SetValue(new BSTR((char*)bstr));
                return true;
            }
        }
        catch
        {
            // ValuePattern read-only or unsupported.
        }
        finally
        {
            if (bstr != nint.Zero)
            {
                Marshal.FreeBSTR(bstr);
            }

            ReleaseCom(obj);
        }

        return false;
    }

    private static double? TryReadRangeValuePattern(IUIAutomationElement element)
    {
        object? obj = null;
        try
        {
            obj = element.GetCurrentPattern(UIA_PATTERN_ID.UIA_RangeValuePatternId);
            if (obj is IUIAutomationRangeValuePattern range)
            {
                return range.CurrentValue;
            }
        }
        catch
        {
            // RangeValuePattern unsupported.
        }
        finally
        {
            ReleaseCom(obj);
        }

        return null;
    }

    private static bool TrySetRangeValue(IUIAutomationElement element, double targetValue)
    {
        object? obj = null;
        try
        {
            obj = element.GetCurrentPattern(UIA_PATTERN_ID.UIA_RangeValuePatternId);
            if (obj is IUIAutomationRangeValuePattern range)
            {
                var clamped = Math.Clamp(targetValue, range.CurrentMinimum, range.CurrentMaximum);
                range.SetValue(clamped);
                return true;
            }
        }
        catch
        {
            // RangeValuePattern read-only or unsupported.
        }
        finally
        {
            ReleaseCom(obj);
        }

        return false;
    }

    private static bool TrySelectChildItem(IUIAutomationTreeWalker walker, IUIAutomationElement container, string targetName)
    {
        IUIAutomationElement? child = null;
        try
        {
            child = walker.GetFirstChildElement(container);
            var depth = 0;
            while (child is not null && depth < 64)
            {
                depth++;
                var name = SafeBstr(child.CurrentName);
                if (!string.IsNullOrWhiteSpace(name) &&
                    name.Trim().Equals(targetName.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    object? selObj = null;
                    try
                    {
                        selObj = child.GetCurrentPattern(UIA_PATTERN_ID.UIA_SelectionItemPatternId);
                        if (selObj is IUIAutomationSelectionItemPattern selItem)
                        {
                            selItem.Select();
                            return true;
                        }
                    }
                    finally
                    {
                        ReleaseCom(selObj);
                    }
                }

                var next = walker.GetNextSiblingElement(child);
                ReleaseCom(child);
                child = next;
            }
        }
        catch
        {
            // SelectionItemPattern error.
        }
        finally
        {
            ReleaseCom(child);
        }

        return false;
    }

    private static string? TryReadSelectionPattern(IUIAutomationElement element)
    {
        object? obj = null;
        IUIAutomationElementArray? sel = null;
        IUIAutomationElement? first = null;
        try
        {
            obj = element.GetCurrentPattern(UIA_PATTERN_ID.UIA_SelectionPatternId);
            if (obj is IUIAutomationSelectionPattern selPattern)
            {
                sel = selPattern.GetCurrentSelection();
                if (sel is not null && sel.Length > 0)
                {
                    first = sel.GetElement(0);
                    return first is not null ? SafeBstr(first.CurrentName) : null;
                }
            }
        }
        catch
        {
            // Element does not support SelectionPattern.
        }
        finally
        {
            ReleaseCom(first);
            ReleaseCom(sel);
            ReleaseCom(obj);
        }

        return null;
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

    private static bool IsGenericToggleText(string value)
    {
        var t = value.Trim();
        return t.Equals("On", StringComparison.OrdinalIgnoreCase) ||
               t.Equals("Off", StringComparison.OrdinalIgnoreCase) ||
               t.Equals("ToggleSwitch", StringComparison.OrdinalIgnoreCase);
    }

    private static string? FindSiblingDescriptiveLabel(IUIAutomationTreeWalker walker, IUIAutomationElement element)
    {
        IUIAutomationElement? parent = null;
        IUIAutomationElement? child = null;
        try
        {
            parent = walker.GetParentElement(element);
            if (parent is null)
            {
                return null;
            }

            child = walker.GetFirstChildElement(parent);
            var visited = 0;
            while (child is not null && visited < 12)
            {
                visited++;
                var name = SafeBstr(child.CurrentName);
                var next = walker.GetNextSiblingElement(child);
                ReleaseCom(child);
                child = next;

                if (!string.IsNullOrWhiteSpace(name) && !IsGenericToggleText(name))
                {
                    return name.Trim();
                }
            }
        }
        catch
        {
            // Ignore transient COM errors.
        }
        finally
        {
            ReleaseCom(child);
            ReleaseCom(parent);
        }

        return null;
    }

    private static (IUIAutomationElement? Element, bool OwnsElement) FindToggleElement(
        IUIAutomationTreeWalker walker,
        IUIAutomationElement matched)
    {
        if (TryReadTogglePattern(matched) is not null)
        {
            return (matched, false);
        }

        IUIAutomationElement? child = null;
        try
        {
            child = walker.GetFirstChildElement(matched);
            var depth = 0;
            while (child is not null && depth < 8)
            {
                depth++;
                if (TryReadTogglePattern(child) is not null)
                {
                    var found = child;
                    child = null;
                    return (found, true);
                }

                var next = walker.GetNextSiblingElement(child);
                ReleaseCom(child);
                child = next;
            }
        }
        catch
        {
            // Ignore transient UIA failures.
        }
        finally
        {
            ReleaseCom(child);
        }

        IUIAutomationElement? parent = null;
        IUIAutomationElement? sibling = null;
        try
        {
            parent = walker.GetParentElement(matched);
            if (parent is not null)
            {
                sibling = walker.GetFirstChildElement(parent);
                var depth = 0;
                while (sibling is not null && depth < 12)
                {
                    depth++;
                    if (TryReadTogglePattern(sibling) is not null)
                    {
                        var found = sibling;
                        sibling = null;
                        return (found, true);
                    }

                    var next = walker.GetNextSiblingElement(sibling);
                    ReleaseCom(sibling);
                    sibling = next;
                }
            }
        }
        catch
        {
            // Ignore transient UIA failures.
        }
        finally
        {
            ReleaseCom(sibling);
            ReleaseCom(parent);
        }

        return (null, false);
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
