using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using CoreGuard.Core.Processes;
using CoreGuard.Service.Security;
using CoreGuard.Service.Storage;
using Microsoft.Extensions.Logging;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.System.Threading;

namespace CoreGuard.Service.Workers;

/// <summary>
/// Session 0 -> Session 1+ interactive agent watchdog.
/// Enumerates all active interactive Windows sessions via WTSEnumerateSessionsW,
/// monitors each session's 30-second heartbeat, and respawns CoreGuard.Agent.exe inside any
/// active session desktop (winsta0\default) via WTSQueryUserToken + DuplicateTokenEx + CreateProcessAsUser.
/// </summary>
public sealed class SessionAgentWatchdog(
    StateStore stateStore,
    AuthenticodeVerifier authenticodeVerifier,
    ILogger<SessionAgentWatchdog> logger)
{
    private const uint NoActiveSession = 0xFFFFFFFF;
    private static readonly TimeSpan RestartThrottle = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan FrozenScreenCrashLoopWindow = TimeSpan.FromSeconds(120);
    private readonly ConcurrentDictionary<uint, DateTimeOffset> _lastLaunchAttemptBySession = new();
    private readonly List<DateTimeOffset> _recentFrozenScreenLaunchesUtc = [];
    private readonly object _launchGate = new();

    private enum WtsConnectStateClass
    {
        WTSActive = 0,
        WTSConnected = 1,
        WTSConnectQuery = 2,
        WTSShadow = 3,
        WTSDisconnected = 4,
        WTSIdle = 5,
        WTSListen = 6,
        WTSReset = 7,
        WTSDown = 8,
        WTSInit = 9
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WTS_SESSION_INFO
    {
        public uint SessionId;
        public nint pWinStationName;
        public WtsConnectStateClass State;
    }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSEnumerateSessionsW(
        nint hServer,
        uint reserved,
        uint version,
        out nint ppSessionInfo,
        out uint pCount);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(nint pMemory);

    public void EnsureAgentRunningIfNeeded(DateTimeOffset nowUtc, bool agentRequired)
    {
        if (!agentRequired)
        {
            return;
        }

        lock (_launchGate)
        {
            var agentExePath = ResolveAgentExecutablePath();
            if (agentExePath is null)
            {
                logger.LogDebug("CoreGuard.Agent.exe not found alongside CoreGuard.Service; skipping Session 1+ launch.");
                return;
            }

            if (!IsVerifiedAgentExecutable(agentExePath))
            {
                return;
            }

            try
            {
                var sessions = EnumerateActiveUserSessionIds();
                foreach (var sessionId in sessions)
                {
                    if (stateStore.IsAgentConnectedForSession(sessionId, nowUtc))
                    {
                        continue;
                    }

                    if (_lastLaunchAttemptBySession.TryGetValue(sessionId, out var lastAttempt) &&
                        nowUtc - lastAttempt < RestartThrottle)
                    {
                        continue;
                    }

                    if (stateStore.LastKnownFrozenScreenActive && !stateStore.FrozenScreenCrashLoopPausedForBoot)
                    {
                        _recentFrozenScreenLaunchesUtc.RemoveAll(t => nowUtc - t > FrozenScreenCrashLoopWindow);
                        _recentFrozenScreenLaunchesUtc.Add(nowUtc);
                        if (_recentFrozenScreenLaunchesUtc.Count >= 3)
                        {
                            stateStore.FrozenScreenCrashLoopPausedForBoot = true;
                            stateStore.LastKnownFrozenScreenActive = false;
                            logger.LogError("Frozen Screen paused for this boot after 3 agent restarts within 120 seconds.");
                            _ = stateStore.MutateAsync(engine =>
                            {
                                engine.AuditLog.Add(new CoreGuard.Core.Models.AuditEntry(
                                    Guid.NewGuid(),
                                    nowUtc,
                                    CoreGuard.Core.Models.AuditActionKind.TamperDefended,
                                    "Frozen Screen paused for this boot after repeated agent restarts."));
                                if (engine.AuditLog.Count > CoreGuard.Core.Engine.PolicyEngine.MaxAuditEntries)
                                {
                                    engine.AuditLog.RemoveRange(0, engine.AuditLog.Count - CoreGuard.Core.Engine.PolicyEngine.MaxAuditEntries);
                                }
                                return true;
                            }, CancellationToken.None);
                        }
                    }

                    _lastLaunchAttemptBySession[sessionId] = nowUtc;
                    LaunchAgentInSession(sessionId, agentExePath);
                }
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
    }

    private bool IsVerifiedAgentExecutable(string agentExePath)
    {
        try
        {
            StagedUpdateApplier.EnsureNoReparsePoint(agentExePath);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Refused launching CoreGuard.Agent from unsafe/reparse path '{Path}'.", agentExePath);
            return false;
        }

        var agentSig = authenticodeVerifier.VerifyFile(agentExePath);
        if (agentSig.Status == SignatureVerificationStatus.Tampered)
        {
            logger.LogWarning("Refused launching tampered CoreGuard.Agent at '{Path}'.", agentExePath);
            return false;
        }

        var servicePath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(servicePath) && File.Exists(servicePath))
        {
            var serviceSig = authenticodeVerifier.VerifyFile(servicePath);
            if (serviceSig.IsValidSignature)
            {
                if (!agentSig.IsValidSignature ||
                    !string.Equals(agentSig.ThumbprintSha1, serviceSig.ThumbprintSha1, StringComparison.OrdinalIgnoreCase))
                {
                    logger.LogWarning(
                        "Refused launching CoreGuard.Agent at '{Path}': signer thumbprint '{AgentThumb}' does not match CoreGuard.Service '{SvcThumb}'.",
                        agentExePath,
                        agentSig.ThumbprintSha1 ?? "<none>",
                        serviceSig.ThumbprintSha1 ?? "<none>");
                    return false;
                }
            }
        }

        return true;
    }

    private static List<uint> EnumerateActiveUserSessionIds()
    {
        var sessions = new List<uint>();
        if (WTSEnumerateSessionsW(nint.Zero, 0, 1, out var pInfo, out var count) && pInfo != nint.Zero)
        {
            try
            {
                var size = Marshal.SizeOf<WTS_SESSION_INFO>();
                for (var i = 0; i < count; i++)
                {
                    var info = Marshal.PtrToStructure<WTS_SESSION_INFO>(pInfo + (i * size));
                    if (info.SessionId > 0 && info.State == WtsConnectStateClass.WTSActive)
                    {
                        sessions.Add(info.SessionId);
                    }
                }
            }
            finally
            {
                WTSFreeMemory(pInfo);
            }
        }

        if (sessions.Count == 0)
        {
            var activeConsole = PInvoke.WTSGetActiveConsoleSessionId();
            if (activeConsole != NoActiveSession && activeConsole > 0)
            {
                sessions.Add(activeConsole);
            }
        }

        return sessions;
    }

    private unsafe void LaunchAgentInSession(uint sessionId, string agentExePath)
    {
        if (sessionId == NoActiveSession || sessionId == 0)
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
                    SECURITY_IMPERSONATION_LEVEL.SecurityImpersonation,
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
        var parent = Directory.GetParent(baseDir)?.FullName;
        if (!string.IsNullOrEmpty(parent))
        {
            var installSibling = Path.Combine(parent, "Agent", "CoreGuard.Agent.exe");
            if (File.Exists(installSibling))
            {
                return installSibling;
            }
        }

        var siblingDirect = Path.Combine(baseDir, "CoreGuard.Agent.exe");
        if (File.Exists(siblingDirect))
        {
            return siblingDirect;
        }

        return null;
    }
}
