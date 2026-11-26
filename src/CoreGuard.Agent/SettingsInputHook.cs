using System.Runtime.InteropServices;
using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.UI.WindowsAndMessaging;

namespace CoreGuard.Agent;

/// <summary>
/// 0ms pre-click / pre-keystroke Settings Guard using Win32 WH_MOUSE_LL and WH_KEYBOARD_LL hooks
/// (Windows equivalent of CoreGuard macOS CGEventTap SettingsInputInterceptor.swift).
/// Must be installed and pumped on a Session 1+ STA thread.
/// </summary>
public sealed class SettingsInputHook : IDisposable
{
    private const uint WmLButtonDown = 0x0201;
    private const uint WmKeyDown = 0x0100;
    private const uint VkReturn = 0x0D;
    private const uint VkSpace = 0x20;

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
    }

    private unsafe LRESULT OnMouseEvent(int code, WPARAM wParam, LPARAM lParam)
    {
        if (code >= 0 && wParam.Value == WmLButtonDown)
        {
            var config = _policyProvider();
            if (config is not null && config.Shields.ProtectSensitiveSettingsPanesWhenLocked)
            {
                var hookStruct = *(MSLLHOOKSTRUCT*)lParam.Value;
                if (ShouldSwallowAtPoint(hookStruct.pt.X, hookStruct.pt.Y, config))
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
            if (kbStruct.vkCode is VkSpace or VkReturn)
            {
                var config = _policyProvider();
                if (config is not null &&
                    config.Shields.ProtectSensitiveSettingsPanesWhenLocked &&
                    PInvoke.GetCursorPos(out var pt) &&
                    ShouldSwallowAtPoint(pt.X, pt.Y, config))
                {
                    return new LRESULT(1);
                }
            }
        }

        return PInvoke.CallNextHookEx(_keyboardHook, code, wParam, lParam);
    }

    private unsafe bool ShouldSwallowAtPoint(int x, int y, PolicyConfiguration config)
    {
        var element = _scanner.InspectScreenPoint(x, y);
        if (element is null)
        {
            return false;
        }

        // Only inspect Windows Settings / Control Panel / MMC windows to keep everyday clicks 0-overhead.
        if (!string.Equals(element.ProcessName, "SystemSettings", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(element.ProcessName, "ApplicationFrameHost", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(element.ProcessName, "mmc", StringComparison.OrdinalIgnoreCase))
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

        if (decision.CloseWindow)
        {
            var hwnd = PInvoke.GetForegroundWindow();
            if (!hwnd.IsNull)
            {
                _scanner.CloseWindow((nint)hwnd.Value);
            }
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
