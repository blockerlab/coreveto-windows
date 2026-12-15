using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.RemoteDesktop;

namespace CoreGuard.Service.Security;

/// <summary>
/// Queries the active console session lock state via CsWin32 WTSQuerySessionInformationW(WTSSessionInfoEx)
/// from Session 0 (zero UI Automation / zero interactive desktop handles) so Win+L lockscreen time
/// does NOT count toward Strict Lockdown Auto-Learn's active desktop usage timer.
/// </summary>
public static class WindowsSessionLockInspector
{
    /// <summary>
    /// Returns true ONLY when the active console session is connected (WTSActive) and NOT locked (Win+L).
    /// </summary>
    public static unsafe bool IsActiveConsoleSessionUnlocked()
    {
        if (!OperatingSystem.IsWindows())
        {
            return true;
        }

        try
        {
            var sessionId = PInvoke.WTSGetActiveConsoleSessionId();
            if (sessionId == 0xFFFFFFFF || sessionId == 0)
            {
                return false;
            }

            if (!PInvoke.WTSQuerySessionInformation(
                    HANDLE.Null,
                    sessionId,
                    WTS_INFO_CLASS.WTSSessionInfoEx,
                    out var buffer,
                    out var bytesReturned) ||
                buffer.Value is null)
            {
                return false;
            }

            try
            {
                if (bytesReturned < (uint)sizeof(WTSINFOEXW))
                {
                    return false;
                }

                // Use the exact CsWin32-generated WTSINFOEXW ABI struct (8-byte aligned Data union on x86/x64/ARM64;
                // Level at offset 0, SessionId at offset 8, SessionState at offset 12, SessionFlags at offset 16).
                var info = (WTSINFOEXW*)buffer.Value;
                if (info->Level != 1)
                {
                    return false;
                }

                ref readonly var level1 = ref info->Data.WTSInfoExLevel1;
                if (level1.SessionState != WTS_CONNECTSTATE_CLASS.WTSActive)
                {
                    return false;
                }

                // Per MSDN WTSINFOEX_LEVEL1_W on Windows 8/10/11:
                // WTS_SESSIONSTATE_LOCK (0) = locked (Win+L), WTS_SESSIONSTATE_UNLOCK (1) = unlocked,
                // WTS_SESSIONSTATE_UNKNOWN (0xFFFFFFFF) = common immediately after logon before first Win+L.
                var sessionFlags = unchecked((uint)level1.SessionFlags);
                if (sessionFlags == PInvoke.WTS_SESSIONSTATE_LOCK)
                {
                    return false;
                }

                return sessionFlags == PInvoke.WTS_SESSIONSTATE_UNLOCK ||
                       sessionFlags == PInvoke.WTS_SESSIONSTATE_UNKNOWN;
            }
            finally
            {
                PInvoke.WTSFreeMemory(buffer.Value);
            }
        }
        catch
        {
            return false;
        }
    }
}
