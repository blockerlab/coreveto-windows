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
    private const uint WmLButtonDblClk = 0x0203;
    private const uint WmRButtonDown = 0x0204;
    private const uint WmMouseWheel = 0x020A;
    private const uint WmKeyDown = 0x0100;
    private const uint VkBack = 0x08;
    private const uint VkReturn = 0x0D;
    private const uint VkSpace = 0x20;
    private const uint VkLeft = 0x25;
    private const uint VkUp = 0x26;
    private const uint VkRight = 0x27;
    private const uint VkDown = 0x28;
    private const uint VkDelete = 0x2E;

    private readonly ComUiAutomationScanner _scanner;
    private readonly Func<PolicyConfiguration?> _policyProvider;
    private readonly Action<BlockedEventRecord> _onTamperBlocked;

    // Keep hook delegates rooted as fields so GC never collects native callback thunks.
    private readonly HOOKPROC _mouseProc;
    private readonly HOOKPROC _keyboardProc;

    private HHOOK _mouseHook;
    private HHOOK _keyboardHook;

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

    public void Reinstall()
    {
        Dispose();
        Install();
    }

    private unsafe LRESULT OnMouseEvent(int code, WPARAM wParam, LPARAM lParam)
    {
        if (code >= 0 && (wParam.Value == WmLButtonDown || wParam.Value == WmLButtonDblClk || wParam.Value == WmRButtonDown || wParam.Value == WmMouseWheel))
        {
            var config = _policyProvider();
            if (config is not null && config.Shields.ProtectSensitiveSettingsPanesWhenLocked)
            {
                var hookStruct = *(MSLLHOOKSTRUCT*)lParam.Value;
                if (ShouldSwallowAtPoint(hookStruct.pt.X, hookStruct.pt.Y, useForegroundWindow: false, config))
                {
                    return new LRESULT(1);
                }
            }
        }

        return PInvoke.CallNextHookEx(_mouseHook, code, wParam, lParam);
    }

    private unsafe LRESULT OnKeyboardEvent(int code, WPARAM wParam, LPARAM lParam)
    {
        if (code >= 0 && wParam.Value == WmKeyDown)
        {
            var kbStruct = *(KBDLLHOOKSTRUCT*)lParam.Value;
            var isProtectedKey = kbStruct.vkCode is VkSpace or VkReturn or VkLeft or VkRight or VkUp or VkDown or VkBack or VkDelete ||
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

        // For keyboard Space/Enter, inspect the focused UIA element (prevents Tab+Space bypass while mouse is elsewhere).
        var element = useForegroundWindow
            ? _scanner.InspectFocusedSettingsElement(processName, windowTitle)
            : _scanner.InspectSettingsPoint(x, y, processName, windowTitle);
        if (element is null)
        {
            return false;
        }

        var decision = SettingsGuardRules.EvaluateUiInteraction(
            element,
            config.Shields,
            isEnforcementActive: config.HasActiveRestrictions);

        if (!decision.BlockInput)
        {
            return false;
        }

        if (decision.CloseWindow && targetHwnd != 0)
        {
            _scanner.CloseWindow(targetHwnd);
        }

        _onTamperBlocked(new BlockedEventRecord(
            Guid.NewGuid(),
            DateTimeOffset.Now,
            BlockedEventKind.TamperAttempt,
            element.ElementName ?? element.WindowTitle,
            decision.Reason ?? "Blocked restricted Settings interaction."));

        return true;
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
