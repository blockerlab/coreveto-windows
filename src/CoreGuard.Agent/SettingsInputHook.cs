using System.Diagnostics;
using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.UI.WindowsAndMessaging;

namespace CoreGuard.Agent;

/// <summary>
/// 0ms pre-click / pre-keystroke Settings Guard using Win32 WH_MOUSE_LL and WH_KEYBOARD_LL hooks
/// (Windows equivalent of CoreGuard macOS CGEventTap SettingsInputInterceptor.swift).
/// Pre-filters by Win32 window process before invoking COM UIA so everyday clicks add <0.05ms
/// and never risk Windows LowLevelHooksTimeout (~300ms) unhooking.
/// </summary>
public sealed class SettingsInputHook : IDisposable
{
    private const uint WmLButtonDown = 0x0201;
    private const uint WmLButtonUp = 0x0202;
    private const uint WmLButtonDblClk = 0x0203;
    private const uint WmRButtonDown = 0x0204;
    private const uint WmRButtonUp = 0x0205;
    private const uint WmMButtonDown = 0x0207;
    private const uint WmMouseWheel = 0x020A;
    private const uint WmXButtonDown = 0x020B;
    private const uint WmKeyDown = 0x0100;
    private const uint WmSysKeyDown = 0x0104;
    private const uint VkBack = 0x08;
    private const uint VkReturn = 0x0D;
    private const uint VkSpace = 0x20;
    private const uint VkLeft = 0x25;
    private const uint VkUp = 0x26;
    private const uint VkRight = 0x27;
    private const uint VkDown = 0x28;
    private const uint VkDelete = 0x2E;
    private const uint VkPacket = 0xE7;
    private const uint VkTab = 0x09;
    private const uint VkEscape = 0x1B;
    private const uint VkLWin = 0x5B;
    private const uint VkRWin = 0x5C;
    private const uint VkF4 = 0x73;
    private const uint VkControl = 0x11;
    private const uint LlkhfAltDown = 0x20;

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int vKey);

    public volatile bool IsFrozenScreenActive;

    private readonly ComUiAutomationScanner _scanner;
    private readonly Func<PolicyConfiguration?> _policyProvider;
    private readonly Action<BlockedEventRecord> _onTamperBlocked;

    // Keep hook delegates rooted as fields so GC never collects native callback thunks.
    private readonly HOOKPROC _mouseProc;
    private readonly HOOKPROC _keyboardProc;

    private HHOOK _mouseHook;
    private HHOOK _keyboardHook;
    private int _inHookCallback;
    private int _swallowNextLButtonUp;
    private int _swallowNextRButtonUp;

    public SettingsInputHook(
        ComUiAutomationScanner scanner,
        Func<PolicyConfiguration?> policyProvider,
        Action<BlockedEventRecord> onTamperBlocked)
    {
        _scanner = scanner;
        _policyProvider = policyProvider;
        _onTamperBlocked = onTamperBlocked;
        _mouseProc = OnMouseEvent;
        _keyboardProc = OnKeyboardEvent;
    }

    public bool IsInstalled => !_mouseHook.IsNull && !_keyboardHook.IsNull;

    public unsafe void Install()
    {
        var hMod = PInvoke.GetModuleHandle(default(PCWSTR));
        _mouseHook = PInvoke.SetWindowsHookEx(WINDOWS_HOOK_ID.WH_MOUSE_LL, _mouseProc, hMod, 0);
        _keyboardHook = PInvoke.SetWindowsHookEx(WINDOWS_HOOK_ID.WH_KEYBOARD_LL, _keyboardProc, hMod, 0);
        if (_mouseHook.IsNull || _keyboardHook.IsNull)
        {
            var msg = $"[CoreGuard.Agent] Hook installation incomplete (mouse={(nint)_mouseHook.Value}, keyboard={(nint)_keyboardHook.Value}).";
            Console.Error.WriteLine(msg);
            Debug.WriteLine(msg);
        }
    }

    public void EnsureInstalled()
    {
        if (IsInstalled || Volatile.Read(ref _inHookCallback) > 0)
        {
            return;
        }

        Dispose();
        Install();
    }

    public void SafeDispose()
    {
        if (Volatile.Read(ref _inHookCallback) > 0)
        {
            return;
        }

        Dispose();
    }

    public void Reinstall()
    {
        if (Volatile.Read(ref _inHookCallback) > 0)
        {
            return;
        }

        Dispose();
        Install();
    }

    private unsafe LRESULT OnMouseEvent(int code, WPARAM wParam, LPARAM lParam)
    {
        Interlocked.Increment(ref _inHookCallback);
        try
        {
            if (code >= 0)
            {
                if (wParam.Value == WmLButtonUp && Interlocked.Exchange(ref _swallowNextLButtonUp, 0) == 1)
                {
                    return new LRESULT(1);
                }

                if (wParam.Value == WmRButtonUp && Interlocked.Exchange(ref _swallowNextRButtonUp, 0) == 1)
                {
                    return new LRESULT(1);
                }

                if (wParam.Value == WmLButtonDown ||
                    wParam.Value == WmLButtonDblClk ||
                    wParam.Value == WmRButtonDown ||
                    wParam.Value == WmMButtonDown ||
                    wParam.Value == WmXButtonDown)
                {
                    var config = _policyProvider();
                    if (config is not null && config.Shields.ProtectSensitiveSettingsPanesWhenLocked)
                    {
                        var hookStruct = *(MSLLHOOKSTRUCT*)lParam.Value;
                        if (ShouldSwallowAtPoint(hookStruct.pt.X, hookStruct.pt.Y, useForegroundWindow: false, config))
                        {
                            if (wParam.Value == WmLButtonDown || wParam.Value == WmLButtonDblClk)
                            {
                                Interlocked.Exchange(ref _swallowNextLButtonUp, 1);
                            }
                            else if (wParam.Value == WmRButtonDown)
                            {
                                Interlocked.Exchange(ref _swallowNextRButtonUp, 1);
                            }

                            return new LRESULT(1);
                        }
                    }
                }
            }
        }
        catch
        {
            // Never throw across native WH_MOUSE_LL boundary (causes silent hook removal).
        }
        finally
        {
            Interlocked.Decrement(ref _inHookCallback);
        }

        return PInvoke.CallNextHookEx(_mouseHook, code, wParam, lParam);
    }

    private unsafe LRESULT OnKeyboardEvent(int code, WPARAM wParam, LPARAM lParam)
    {
        Interlocked.Increment(ref _inHookCallback);
        try
        {
            if (code >= 0 && (wParam.Value == WmKeyDown || wParam.Value == WmSysKeyDown))
            {
                var kbStruct = *(KBDLLHOOKSTRUCT*)lParam.Value;
                if (IsFrozenScreenActive)
                {
                    var altDown = ((uint)kbStruct.flags & LlkhfAltDown) != 0;
                    var ctrlDown = (GetAsyncKeyState((int)VkControl) & 0x8000) != 0;
                    var isSystemEscape =
                        kbStruct.vkCode is VkLWin or VkRWin ||
                        (altDown && kbStruct.vkCode is VkTab or VkF4 or VkEscape or VkSpace) ||
                        (ctrlDown && kbStruct.vkCode == VkEscape);
                    if (isSystemEscape)
                    {
                        return new LRESULT(1);
                    }
                }

                var isProtectedKey = kbStruct.vkCode is VkSpace or VkReturn or VkLeft or VkRight or VkUp or VkDown or VkBack or VkDelete or VkPacket ||
                                     (kbStruct.vkCode is >= 0x30 and <= 0x5A) ||
                                     (kbStruct.vkCode is >= 0x60 and <= 0x6F) ||
                                     (kbStruct.vkCode is >= 0xBA and <= 0xDF);
                if (isProtectedKey)
                {
                    var config = _policyProvider();
                    if (config is not null &&
                        config.Shields.ProtectSensitiveSettingsPanesWhenLocked &&
                        ShouldSwallowAtPoint(0, 0, useForegroundWindow: true, config))
                    {
                        return new LRESULT(1);
                    }
                }
            }
        }
        catch
        {
            // Never throw across native WH_KEYBOARD_LL boundary.
        }
        finally
        {
            Interlocked.Decrement(ref _inHookCallback);
        }

        return PInvoke.CallNextHookEx(_keyboardHook, code, wParam, lParam);
    }

    private bool ShouldSwallowAtPoint(int x, int y, bool useForegroundWindow, PolicyConfiguration config)
    {
        var customMonitored = SettingsGuardRules.GetMonitoredCustomProcesses(config.Shields);

        // Fast Win32 check first (~0.02ms, zero COM): skip all non-Settings / non-monitored apps immediately.
        if (!_scanner.TryResolveSettingsWindow(
            x,
            y,
            useForegroundWindow,
            out var targetHwnd,
            out var processName,
            out var windowTitle,
            customMonitored))
        {
            return false;
        }

        // O(1) lock-free check against the background MTA scanner's hit-rect cache (zero synchronous COM UIA in hooks!).
        var pageDecision = SettingsGuardRules.EvaluateUiInteraction(
            new SettingsUiElementInfo(processName, windowTitle, null, null, null),
            config.Shields,
            isEnforcementActive: config.HasActiveRestrictions);
        if (pageDecision.BlockInput)
        {
            if (pageDecision.CloseWindow && targetHwnd != 0)
            {
                _scanner.CloseWindow(targetHwnd);
            }

            _onTamperBlocked(new BlockedEventRecord(
                Guid.NewGuid(),
                DateTimeOffset.Now,
                BlockedEventKind.TamperAttempt,
                windowTitle,
                pageDecision.Reason ?? "Blocked restricted Settings window interaction."));
            return true;
        }

        if (!useForegroundWindow)
        {
            var hoverBoxes = _scanner.GetCachedHoverHitBoxes(targetHwnd);
            if (hoverBoxes is not null && TryMatchHitBoxes(hoverBoxes, x, y, targetHwnd))
            {
                return true;
            }
        }

        var cachedWindow = _scanner.GetCachedLockedWindow(targetHwnd);
        if (cachedWindow is null)
        {
            return false;
        }

        if (cachedWindow.CloseEntireWindow)
        {
            if (targetHwnd != 0)
            {
                _scanner.CloseWindow(targetHwnd);
            }

            _onTamperBlocked(new BlockedEventRecord(
                Guid.NewGuid(),
                DateTimeOffset.Now,
                BlockedEventKind.TamperAttempt,
                windowTitle,
                cachedWindow.WindowCloseReason ?? "Blocked restricted Settings window."));
            return true;
        }

        if (useForegroundWindow)
        {
            if (cachedWindow.FocusedControlIsLocked)
            {
                _onTamperBlocked(new BlockedEventRecord(
                    Guid.NewGuid(),
                    DateTimeOffset.Now,
                    BlockedEventKind.TamperAttempt,
                    windowTitle,
                    cachedWindow.FocusedLockReason ?? "Blocked restricted keyboard interaction."));
                return true;
            }

            return false;
        }

        return TryMatchHitBoxes(cachedWindow.HitBoxes, x, y, targetHwnd);
    }

    private bool TryMatchHitBoxes(IReadOnlyList<LockedControlHitBox> boxes, int x, int y, nint targetHwnd)
    {
        foreach (var hit in boxes)
        {
            if (hit.Contains(x, y))
            {
                if (hit.CloseWindow && targetHwnd != 0)
                {
                    _scanner.CloseWindow(targetHwnd);
                }

                _onTamperBlocked(new BlockedEventRecord(
                    Guid.NewGuid(),
                    DateTimeOffset.Now,
                    BlockedEventKind.TamperAttempt,
                    hit.Label,
                    hit.Reason));
                return true;
            }
        }

        return false;
    }

    public void Dispose()
    {
        if (!_mouseHook.IsNull)
        {
            PInvoke.UnhookWindowsHookEx(_mouseHook);
            _mouseHook = default;
        }

        if (!_keyboardHook.IsNull)
        {
            PInvoke.UnhookWindowsHookEx(_keyboardHook);
            _keyboardHook = default;
        }
    }
}
