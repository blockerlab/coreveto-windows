using System.Runtime.InteropServices;
using CoreGuard.Service.Storage;
using Microsoft.Extensions.Logging;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.System.Threading;

namespace CoreGuard.Service.Workers;

/// <summary>
/// Session 0 -> Session 1+ interactive agent watchdog.
/// Monitors CoreGuard.Agent's 30-second heartbeat and respawns CoreGuard.Agent.exe inside the active
/// interactive user desktop (winsta0\default) via WTSQueryUserToken + DuplicateTokenEx + CreateProcessAsUser.
/// </summary>
public sealed class SessionAgentWatchdog(
    StateStore stateStore,
    ILogger<SessionAgentWatchdog> logger)
{
    private const uint NoActiveSession = 0xFFFFFFFF;
    private static readonly TimeSpan RestartThrottle = TimeSpan.FromSeconds(30);
    private DateTimeOffset _lastLaunchAttemptUtc = DateTimeOffset.MinValue;

    public void EnsureAgentRunningIfNeeded(DateTimeOffset nowUtc, bool agentRequired)
    {
        if (!agentRequired || stateStore.IsAgentConnected(nowUtc))
        {
            return;
        }

        if (nowUtc - _lastLaunchAttemptUtc < RestartThrottle)
        {
            return;
        }

        _lastLaunchAttemptUtc = nowUtc;

        var agentExePath = ResolveAgentExecutablePath();
        if (agentExePath is null)
        {
            logger.LogDebug("CoreGuard.Agent.exe not found alongside CoreGuard.Service; skipping Session 1+ launch.");
            return;
        }

        try
        {
            LaunchAgentInActiveSession(agentExePath);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
        {
            logger.LogDebug(ex, "WTS session launch unavailable on non-Windows host.");
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to respawn CoreGuard.Agent in interactive user session.");
        }
    }

    private unsafe void LaunchAgentInActiveSession(string agentExePath)
    {
        var sessionId = PInvoke.WTSGetActiveConsoleSessionId();
        if (sessionId == NoActiveSession)
        {
            return;
        }

        HANDLE userToken = default;
        HANDLE primaryToken = default;
        void* envBlock = null;

        try
        {
            if (!PInvoke.WTSQueryUserToken(sessionId, &userToken))
            {
                logger.LogDebug("WTSQueryUserToken failed for session {SessionId} (Win32={Err}).",
                    sessionId, Marshal.GetLastWin32Error());
                return;
            }

            if (!PInvoke.DuplicateTokenEx(
                    userToken,
                    TOKEN_ACCESS_MASK.TOKEN_ALL_ACCESS,
                    null,
                    SECURITY_IMPERSONATION_LEVEL.SecurityIdentification,
                    TOKEN_TYPE.TokenPrimary,
                    &primaryToken))
            {
                logger.LogWarning("DuplicateTokenEx failed (Win32={Err}).", Marshal.GetLastWin32Error());
                return;
            }

            PInvoke.CreateEnvironmentBlock(&envBlock, primaryToken, false);

            var workingDir = Path.GetDirectoryName(agentExePath) ?? AppContext.BaseDirectory;
            fixed (char* pDesktop = @"winsta0\default")
            fixed (char* pApp = agentExePath)
            fixed (char* pWorkDir = workingDir)
            {
                var startup = new STARTUPINFOW
                {
                    cb = (uint)sizeof(STARTUPINFOW),
                    lpDesktop = new PWSTR(pDesktop)
                };

                PROCESS_INFORMATION procInfo = default;
                var flags = PROCESS_CREATION_FLAGS.CREATE_UNICODE_ENVIRONMENT |
                            PROCESS_CREATION_FLAGS.CREATE_NO_WINDOW;

                if (PInvoke.CreateProcessAsUser(
                        primaryToken,
                        new PCWSTR(pApp),
                        default(PWSTR),
                        null,
                        null,
                        false,
                        flags,
                        envBlock,
                        new PCWSTR(pWorkDir),
                        &startup,
                        &procInfo))
                {
                    PInvoke.CloseHandle(procInfo.hThread);
                    PInvoke.CloseHandle(procInfo.hProcess);
                    logger.LogInformation("Spawned CoreGuard.Agent (PID={Pid}) in interactive Session {SessionId}.",
                        procInfo.dwProcessId, sessionId);
                }
                else
                {
                    logger.LogWarning("CreateProcessAsUser failed (Win32={Err}).", Marshal.GetLastWin32Error());
                }
            }
        }
        finally
        {
            if (envBlock is not null)
            {
                PInvoke.DestroyEnvironmentBlock(envBlock);
            }

            if (!primaryToken.IsNull)
            {
                PInvoke.CloseHandle(primaryToken);
            }

            if (!userToken.IsNull)
            {
                PInvoke.CloseHandle(userToken);
            }
        }
    }

    private static string? ResolveAgentExecutablePath()
    {
        var baseDir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        var siblingDirect = Path.Combine(baseDir, "CoreGuard.Agent.exe");
        if (File.Exists(siblingDirect))
        {
            return siblingDirect;
        }

        var parent = Directory.GetParent(baseDir)?.FullName;
        if (!string.IsNullOrEmpty(parent))
        {
            var installSibling = Path.Combine(parent, "Agent", "CoreGuard.Agent.exe");
            if (File.Exists(installSibling))
            {
                return installSibling;
            }
        }

        return null;
    }
}
