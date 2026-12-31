using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using CoreGuard.Core;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Service.Network;
using CoreGuard.Service.Processes;
using CoreGuard.Service.Security;
using CoreGuard.Service.Storage;
using CoreGuard.Service.Workers;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.System.Threading;

namespace CoreGuard.Service.Ipc;

/// <summary>
/// Hardened Named Pipe IPC server (\\.\pipe\CoreGuard.IPC) secured with explicit PipeSecurity ACLs,
/// Win32 GetNamedPipeClientProcessId + QueryFullProcessImageName verification, role-based least privilege
/// (CoreGuard.Agent is restricted to read/heartbeat/report with PasscodeDigest redacted), and synchronous
/// clock-tamper defense before cooldown confirmations.
/// </summary>
public sealed class NamedPipeIpcServer(
    StateStore stateStore,
    TamperWatcherService tamperWatcher,
    ILocalDnsServer localDnsServer,
    DohBootstrapResolver dohBootstrapResolver,
    RemoteBlocklistSyncManager remoteSyncManager,
    AuthenticodeVerifier authenticodeVerifier,
    EtwProcessStartMonitor etwProcessMonitor,
    BootHealthCircuitBreaker bootCircuitBreaker,
    NtfsUsnOriginTracker usnOriginTracker,
    ScopedInstallerTracker scopedInstallerTracker,
    WfpOfflineSandboxManager wfpOfflineSandboxManager,
    PreEmptiveUsnSandboxWatcher preEmptiveUsnWatcher,
    WindowsProcessEnforcer processEnforcer,
    SystemMachineBaselineBuilder baselineBuilder,
    WindowsAppLockerManager appLockerManager,
    WindowsHostsFileManager hostsFileManager,
    HardwareSecurityAuditor hardwareSecurityAuditor,
    WindowsTimeSyncManager timeSyncManager,
    VerifiedUpdateManager verifiedUpdateManager,
    WitnessNotifier witnessNotifier,
    ILogger<NamedPipeIpcServer> logger)
{
    private enum ClientRole { App, Agent }

    private const int MaxServerInstances = 16;
    private const int MaxConcurrentConnectionsPerPid = 6;
    private const int MaxRemoteKeywordsFramePayloadBytes = 3_400_000;
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenQuery = 0x0008;
    private const int ErrorInsufficientBuffer = 122;
    private static readonly TimeSpan IdleReadTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan WriteTimeout = TimeSpan.FromSeconds(15);
    private static readonly string[] RejectedPathFragments = [@"\temp\", @"\downloads\", @"\appdata\local\temp\"];
    private readonly ConcurrentDictionary<uint, int> _activeConnectionsByPid = new();
    private int _firstInstanceCreated;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(
        nint hProcess,
        out long lpCreationTime,
        out long lpExitTime,
        out long lpKernelTime,
        out long lpUserTime);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(
        nint processHandle,
        uint desiredAccess,
        out SafeAccessTokenHandle tokenHandle);

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        logger.LogInformation("Starting hardened Named Pipe IPC server at \\\\.\\pipe\\{PipeName}.",
            CoreGuardConstants.IpcPipeName);

        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                var isFirst = Interlocked.CompareExchange(ref _firstInstanceCreated, 1, 0) == 0;
                pipe = CreateHardenedPipeStream(isFirst);
                await pipe.WaitForConnectionAsync(cancellationToken);

                var connectedPipe = pipe;
                pipe = null;
                _ = Task.Run(() => HandleClientAsync(connectedPipe, cancellationToken), cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                pipe?.Dispose();
                break;
            }
            catch (Exception ex)
            {
                pipe?.Dispose();
                logger.LogError(ex, "Named Pipe accept loop encountered an error; retrying in 500ms.");
                try
                {
                    await Task.Delay(500, cancellationToken);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
            }
        }
    }

    private static NamedPipeServerStream CreateHardenedPipeStream(bool isFirstInstance)
    {
        var pipeSecurity = new PipeSecurity();
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var authenticatedUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);

        pipeSecurity.AddAccessRule(new PipeAccessRule(
            systemSid,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        pipeSecurity.AddAccessRule(new PipeAccessRule(
            authenticatedUsersSid,
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));

        var options = PipeOptions.Asynchronous | (isFirstInstance ? PipeOptions.FirstPipeInstance : PipeOptions.None);
        return NamedPipeServerStreamAcl.Create(
            CoreGuardConstants.IpcPipeName,
            PipeDirection.InOut,
            MaxServerInstances,
            PipeTransmissionMode.Byte,
            options,
            inBufferSize: 64 * 1024,
            outBufferSize: 64 * 1024,
            pipeSecurity);
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        uint trackedPid = 0;
        var pidSlotAcquired = false;
        await using (pipe)
        {
            try
            {
                if (!TryAuthorizeClient(pipe, out var clientProcessId, out var clientSessionId, out var role, out var rejectReason))
                {
                    logger.LogWarning("Rejected unauthorized IPC connection (PID={Pid}): {Reason}", clientProcessId, rejectReason);
                    return;
                }

                if (!TryAcquirePidSlot(clientProcessId))
                {
                    logger.LogWarning("Rejected IPC connection (PID={Pid}): exceeded max concurrent connection cap ({Cap}).",
                        clientProcessId, MaxConcurrentConnectionsPerPid);
                    return;
                }

                trackedPid = clientProcessId;
                pidSlotAcquired = true;

                var frameReader = new IpcFrameReader(pipe);
                while (pipe.IsConnected && !cancellationToken.IsCancellationRequested)
                {
                    using var readCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    readCts.CancelAfter(IdleReadTimeout);
                    var request = await frameReader.ReadFrameAsync<IpcRequest>(readCts.Token);
                    if (request is null)
                    {
                        break;
                    }

                    var response = await DispatchAsync(request, role, clientSessionId, cancellationToken);

                    using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    writeCts.CancelAfter(WriteTimeout);
                    await IpcFraming.WriteFrameAsync(pipe, response, writeCts.Token);
                }
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or EndOfStreamException)
            {
                logger.LogDebug(ex, "IPC client disconnected (PID={Pid}).", trackedPid);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Unhandled error handling IPC request from PID={Pid}.", trackedPid);
            }
            finally
            {
                if (pidSlotAcquired)
                {
                    ReleasePidSlot(trackedPid);
                }
            }
        }
    }

    private bool TryAcquirePidSlot(uint pid)
    {
        while (true)
        {
            var current = _activeConnectionsByPid.GetOrAdd(pid, 0);
            if (current >= MaxConcurrentConnectionsPerPid)
            {
                return false;
            }

            if (current == 0)
            {
                if (_activeConnectionsByPid.TryUpdate(pid, 1, 0))
                {
                    return true;
                }
            }
            else if (_activeConnectionsByPid.TryUpdate(pid, current + 1, current))
            {
                return true;
            }
        }
    }

    private void ReleasePidSlot(uint pid)
    {
        while (_activeConnectionsByPid.TryGetValue(pid, out var current))
        {
            if (current <= 1)
            {
                if (_activeConnectionsByPid.TryRemove(new KeyValuePair<uint, int>(pid, current)))
                {
                    return;
                }
            }
            else if (_activeConnectionsByPid.TryUpdate(pid, current - 1, current))
            {
                return;
            }
        }
    }

    private bool TryAuthorizeClient(
        NamedPipeServerStream pipe,
        out uint clientPid,
        out uint clientSessionId,
        out ClientRole role,
        out string? rejectReason)
    {
        clientPid = 0;
        clientSessionId = 0;
        role = ClientRole.App;
        rejectReason = null;

        if (!PInvoke.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out clientPid) || clientPid == 0)
        {
            rejectReason = "GetNamedPipeClientProcessId failed.";
            return false;
        }

        try
        {
            using var procHandle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                clientPid);
            if (procHandle.IsInvalid)
            {
                rejectReason = "OpenProcess failed for client PID.";
                return false;
            }

            if (!GetProcessTimes(procHandle.DangerousGetHandle(), out _, out _, out _, out _))
            {
                rejectReason = "Client process handle validation failed.";
                return false;
            }

            if (!ProcessIdToSessionId(clientPid, out clientSessionId))
            {
                rejectReason = "ProcessIdToSessionId failed for client PID.";
                return false;
            }

            var exePath = TryQueryProcessImagePath(procHandle);
            if (string.IsNullOrWhiteSpace(exePath))
            {
                try
                {
                    using var proc = Process.GetProcessById((int)clientPid);
                    exePath = proc.MainModule?.FileName;
                }
                catch (Exception ex)
                {
                    rejectReason = $"Fallback MainModule inspection failed ({ex.GetType().Name}): {ex.Message}";
                    return false;
                }
            }

            if (string.IsNullOrWhiteSpace(exePath))
            {
                rejectReason = "Unable to resolve client executable path.";
                return false;
            }

            var lowerPath = exePath.ToLowerInvariant();
            if (RejectedPathFragments.Any(f => lowerPath.Contains(f, StringComparison.Ordinal)))
            {
                rejectReason = $"Client running from rejected transient location: {exePath}";
                return false;
            }

            var fileName = Path.GetFileName(exePath);
            if (string.Equals(fileName, "CoreGuard.App.exe", StringComparison.OrdinalIgnoreCase))
            {
                role = ClientRole.App;
            }
            else if (string.Equals(fileName, "CoreGuard.Agent.exe", StringComparison.OrdinalIgnoreCase))
            {
                role = ClientRole.Agent;
            }
            else
            {
                rejectReason = $"Unexpected client executable name: {fileName}";
                return false;
            }

            var baseDir = Path.GetFullPath(AppContext.BaseDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var installRoot = Directory.GetParent(baseDir)?.FullName;
            if (string.IsNullOrEmpty(installRoot))
            {
                rejectReason = "Unable to resolve CoreGuard install root.";
                return false;
            }

            var expectedExe = role == ClientRole.App
                ? Path.GetFullPath(Path.Combine(installRoot, "App", "CoreGuard.App.exe"))
                : Path.GetFullPath(Path.Combine(installRoot, "Agent", "CoreGuard.Agent.exe"));
            var normalizedExe = Path.GetFullPath(exePath);

            if (!string.Equals(normalizedExe, expectedExe, StringComparison.OrdinalIgnoreCase))
            {
                rejectReason = $"Client path mismatch (expected {expectedExe}, got {normalizedExe})";
                return false;
            }

            if (!OpenProcessToken(procHandle.DangerousGetHandle(), TokenQuery | TokenDuplicate, out var tokenHandle) || tokenHandle.IsInvalid)
            {
                rejectReason = $"Unable to inspect client process token (Win32={Marshal.GetLastWin32Error()}).";
                return false;
            }

            using (tokenHandle)
            using (var identity = new WindowsIdentity(tokenHandle.DangerousGetHandle()))
            {
                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                var isSystem = identity.User?.Equals(systemSid) == true;
                var isAdmin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                var installedInProgramFiles = IsInstalledUnderProgramFiles(normalizedExe);
                var isDemotedAdmin = stateStore.IsDemotedAdminUserSid(identity.User?.Value);

                if (role == ClientRole.App &&
                    !isSystem &&
                    !isAdmin &&
                    !(clientSessionId != 0 && (installedInProgramFiles || isDemotedAdmin)))
                {
                    rejectReason = $"Client token is not privileged or in an interactive Program Files session (Session={clientSessionId}).";
                    return false;
                }

                if (role == ClientRole.Agent && clientSessionId == 0 && !isSystem)
                {
                    rejectReason = "Agent client connected from Session 0 without LocalSystem identity.";
                    return false;
                }
            }

            var serviceExePath = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(serviceExePath))
            {
                var serviceAuth = authenticodeVerifier.VerifyFile(serviceExePath);
                if (serviceAuth.IsValidSignature)
                {
                    var clientAuth = authenticodeVerifier.VerifyFile(normalizedExe);
                    if (!clientAuth.IsValidSignature)
                    {
                        rejectReason = $"Signed service requires valid Authenticode signature on IPC client ({normalizedExe}).";
                        return false;
                    }

                    if (!string.IsNullOrWhiteSpace(serviceAuth.ThumbprintSha1) &&
                        !string.Equals(clientAuth.ThumbprintSha1, serviceAuth.ThumbprintSha1, StringComparison.OrdinalIgnoreCase))
                    {
                        rejectReason = $"IPC client signing certificate thumbprint mismatch on ({normalizedExe}).";
                        return false;
                    }
                }
            }

            return true;
        }
        catch (Exception ex)
        {
            rejectReason = $"Failed to inspect client process {clientPid} ({ex.GetType().Name}): {ex.Message}";
            return false;
        }
    }

    private static bool IsInstalledUnderProgramFiles(string normalizedPath)
    {
        var roots = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
        };

        foreach (var root in roots)
        {
            if (string.IsNullOrWhiteSpace(root))
            {
                continue;
            }

            var prefix = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            if (normalizedPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string? TryQueryProcessImagePath(SafeFileHandle handle)
    {
        var capacity = 1024;
        while (capacity <= 32768)
        {
            var rented = System.Buffers.ArrayPool<char>.Shared.Rent(capacity);
            try
            {
                uint size = (uint)rented.Length;
                if (PInvoke.QueryFullProcessImageName(handle, PROCESS_NAME_FORMAT.PROCESS_NAME_WIN32, rented, ref size) && size > 0)
                {
                    return new string(rented, 0, (int)size);
                }

                if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer)
                {
                    return null;
                }

                capacity *= 2;
            }
            finally
            {
                System.Buffers.ArrayPool<char>.Shared.Return(rented);
            }
        }

        return null;
    }

    private static bool IsAllowedForAgent(IpcCommandType command) => command is
        IpcCommandType.GetStatus or
        IpcCommandType.GetPolicySnapshot or
        IpcCommandType.GetRemoteKeywords or
        IpcCommandType.AgentHeartbeat or
        IpcCommandType.ReportBlockedEvent or
        IpcCommandType.ReportForegroundActivity or
        IpcCommandType.UnlockFrozenScreen;

    private void DefendClockBeforeAction(PolicyEngine engine, DateTimeOffset nowUtc)
    {
        try
        {
            var tick64 = checked((long)PInvoke.GetTickCount64());
            var eval = engine.DefendClockTamper(new SystemBootClockReading(stateStore.BootSessionId, tick64, nowUtc));
            if (eval.RequiresOnlineVerification)
            {
                stateStore.PendingOnlineClockVerification = true;
                tamperWatcher.RequestImmediateReconcile("ClockVerificationNeeded");
            }
        }
        catch
        {
            // Non-Windows host test environment.
        }
    }

    private async Task<IpcResponse> DispatchAsync(IpcRequest request, ClientRole role, uint clientSessionId, CancellationToken cancellationToken)
    {
        if (role == ClientRole.Agent && !IsAllowedForAgent(request.Command))
        {
            return new IpcResponse(request.RequestId, Ok: false, Message: $"Agent not authorized for command {request.Command}.");
        }

        var now = DateTimeOffset.UtcNow;
        try
        {
            switch (request.Command)
            {
                case IpcCommandType.GetStatus:
                {
                    var concreteDns = localDnsServer as LocalDnsServer;
                    var remoteSnap = remoteSyncManager.CurrentSnapshot;
                    var appLockerSupported = appLockerManager.IsEditionSupported();
                    var updateStatus = verifiedUpdateManager.CurrentStatus;
                    var graceRemaining = bootCircuitBreaker.GetBootGraceRemainingSeconds(now);
                    var status = await stateStore.ReadAsync(engine =>
                    {
                        var breakerTripped = engine.BootCircuitBreaker.IsTripped || bootCircuitBreaker.IsTripped;
                        FrozenScreenSnapshot frozenSnapshot;
                        if (breakerTripped || stateStore.FrozenScreenCrashLoopPausedForBoot)
                        {
                            frozenSnapshot = FrozenScreenSnapshot.Inactive;
                        }
                        else if (graceRemaining > 0)
                        {
                            frozenSnapshot = new FrozenScreenSnapshot(
                                IsActive: false,
                                BootGraceRemainingSeconds: graceRemaining);
                        }
                        else
                        {
                            var demand = engine.RawFrozenScreenDemand(DateTimeOffset.Now);
                            frozenSnapshot = new FrozenScreenSnapshot(
                                IsActive: demand.IsActive,
                                ReasonText: demand.Reason,
                                LockedUntilUtc: demand.LockedUntilUtc,
                                CanEmergencyUnlockWithPasscode: engine.PasscodeDigest is not null);
                        }

                        stateStore.LastKnownFrozenScreenActive = frozenSnapshot.IsActive;

                        return new ServiceStatusSnapshot(
                            Version: typeof(NamedPipeIpcServer).Assembly.GetName().Version?.ToString(3) ?? "0.1.0",
                            ServiceHealthy: true,
                            WfpActive: stateStore.WfpActive,
                            LocalDnsActive: stateStore.LocalDnsActive,
                            AgentConnected: stateStore.IsAgentConnected(now),
                            PendingChangeCount: engine.PendingChanges.Count,
                            LockedUntil: engine.Configuration.AppBlocker.LockedUntil,
                            TimestampUtc: now,
                            LastDnsLatencyMs: concreteDns?.LastUpstreamLatencyMs ?? 0,
                            DnsUpstreamHealthy: concreteDns?.IsUpstreamHealthy ?? true,
                            RemoteDomainCount: remoteSnap.RuleBundle.Domains.Count,
                            LastRemoteSyncUtc: remoteSnap.LastSyncedUtc,
                            EtwProcessMonitorActive: etwProcessMonitor.IsActive,
                            AppLockerSupported: appLockerSupported,
                            AppLockerActive: appLockerSupported && engine.Configuration.Shields.AppLocker.IsEnabled && appLockerManager.LastEnforceSucceeded,
                            HostsFileLockedImmutable: hostsFileManager.IsHostsLockedImmutable,
                            WindowsEdition: appLockerManager.EditionId,
                            CustomDnsOverrideCount: engine.Configuration.Dns.CustomOverrides.Count,
                            NetworkBlockedAppCount: engine.Configuration.Dns.NetworkBlockedAppPaths.Count,
                            RemoteKeywordCount: engine.Configuration.RemoteLists.Enabled ? remoteSnap.RuleBundle.Keywords.Count : 0,
                            UpdateAvailable: updateStatus.UpdateAvailable,
                            AvailableUpdateVersion: updateStatus.LatestVersion,
                            LastUpdateCheckUtc: updateStatus.LastCheckedUtc,
                            UpdateState: updateStatus.State,
                            UpdateStatusMessage: updateStatus.StatusMessage,
                            UpdateIsBusy: updateStatus.IsBusy,
                            UpdateProgressPercent: updateStatus.ProgressPercent,
                            UpdateDownloadedBytes: updateStatus.DownloadedBytes,
                            UpdateTotalBytes: updateStatus.TotalBytes,
                            RemoteKeywordsVersion: remoteSnap.KeywordsVersion,
                            BootCircuitBreakerTripped: breakerTripped,
                            BootCircuitBreakerReason: engine.BootCircuitBreaker.TripReason ?? bootCircuitBreaker.TripReason,
                            BootGraceWindowActive: graceRemaining > 0,
                            InboxAppCount: engine.Configuration.AppBlocker.BlockedAndQuarantinedApps.Count,
                            EffectiveAppProtectionMode: engine.Configuration.AppBlocker.EffectiveProtectionMode,
                            InstallWindowActiveUntilUtc: engine.Configuration.AppBlocker.ActiveInstallWindow.IsActive(now)
                                ? engine.Configuration.AppBlocker.ActiveInstallWindow.ActiveUntilUtc
                                : null,
                            StrictAutoLearnActive: engine.Configuration.AppBlocker.StrictAutoLearn.IsActive,
                            StrictAutoLearnPromoted: engine.Configuration.AppBlocker.StrictAutoLearn.IsPromotedToFullStrict,
                            StrictAutoLearnActiveSeconds: engine.Configuration.AppBlocker.StrictAutoLearn.ActiveInteractiveSeconds,
                            StrictAutoLearnStartedAtUtc: engine.Configuration.AppBlocker.StrictAutoLearn.StartedAtUtc,
                            ActiveScopedInstallerCount: scopedInstallerTracker.ActiveLeaseCount,
                            PreBaselineIndexedFileCount: usnOriginTracker.IndexedFileCount,
                            EffectiveUnknownSignedAppBehavior: engine.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior,
                            OfflineSandboxedAppCount: wfpOfflineSandboxManager.SandboxedAppCount,
                            WfpNetEventMonitorActive: wfpOfflineSandboxManager.IsNetEventMonitorActive,
                            PreEmptiveUsnWatcherActive: preEmptiveUsnWatcher.IsActive,
                            ActiveExtensionTamperAlerts: stateStore.ActiveExtensionTamperAlerts,
                            BlockSetStatuses: stateStore.BlockSetStatuses,
                            FrozenScreen: frozenSnapshot);
                    }, cancellationToken);

                    return new IpcResponse(
                        request.RequestId,
                        Ok: true,
                        PayloadJson: JsonSerializer.Serialize(status, PolicyEngineJson.Options));
                }

                case IpcCommandType.GetPolicySnapshot:
                {
                    var json = await stateStore.ReadAsync(engine =>
                    {
                        if (role == ClientRole.Agent)
                        {
                            // Redact PasscodeDigest for least-privilege Session 1+ Agent.
                            var copy = new PolicyEngine { Configuration = engine.Configuration, Cooldown = engine.Cooldown };
                            return PolicyEngineJson.SerializeState(copy);
                        }

                        var redactedDigest = engine.PasscodeDigest is null
                            ? null
                            : new PasscodeDigest("REDACTED", "REDACTED")
                            {
                                Version = engine.PasscodeDigest.Version,
                                Iterations = engine.PasscodeDigest.Iterations
                            };
                        var appCopy = new PolicyEngine
                        {
                            Configuration = engine.Configuration,
                            Cooldown = engine.Cooldown,
                            PasscodeDigest = redactedDigest,
                            PendingChanges = engine.PendingChanges,
                            UninstallAuthorizedAt = engine.UninstallAuthorizedAt,
                            DemotedAdminUserSids = engine.DemotedAdminUserSids,
                            ClockAnchor = engine.ClockAnchor,
                            Stats = engine.Stats,
                            AuditLog = engine.AuditLog,
                            FailedPasscodeAttempts = engine.FailedPasscodeAttempts,
                            PasscodeLockoutUntil = engine.PasscodeLockoutUntil,
                            BootCircuitBreaker = engine.BootCircuitBreaker
                        };
                        return PolicyEngineJson.SerializeState(appCopy);
                    }, cancellationToken);
                    return new IpcResponse(request.RequestId, Ok: true, PayloadJson: json);
                }

                case IpcCommandType.AgentHeartbeat:
                {
                    stateStore.RecordAgentHeartbeat(clientSessionId, now);
                    if (clientSessionId != 0)
                    {
                        bootCircuitBreaker.RecordInteractiveLogonObserved(now);
                    }
                    return new IpcResponse(request.RequestId, Ok: true, Message: "Heartbeat recorded.");
                }

                case IpcCommandType.GetRemoteKeywords:
                {
                    var remoteEnabled = await stateStore.ReadAsync(e => e.Configuration.RemoteLists.Enabled, cancellationToken);
                    var keywords = remoteEnabled
                        ? SerializeCappedKeywords(remoteSyncManager.CurrentSnapshot.RuleBundle.Keywords)
                        : [];
                    return new IpcResponse(
                        request.RequestId,
                        Ok: true,
                        PayloadJson: JsonSerializer.Serialize(keywords, PolicyEngineJson.Options));
                }

                case IpcCommandType.EvaluateUrlWithRemote:
                {
                    var url = DeserializePayload<string>(request.PayloadJson);
                    var eval = await stateStore.ReadAsync(
                        e => RuleEvaluator.EvaluateUrl(
                            url,
                            e.Configuration,
                            DateTimeOffset.Now,
                            remoteSyncManager.CurrentSnapshot.RuleBundle,
                            enforceActiveBrowserGuard: true),
                        cancellationToken);
                    return new IpcResponse(
                        request.RequestId,
                        Ok: true,
                        Message: eval.Summary,
                        PayloadJson: JsonSerializer.Serialize(eval, PolicyEngineJson.Options));
                }

                case IpcCommandType.GetHardwareSecurityAudit:
                {
                    var audit = hardwareSecurityAuditor.Inspect();
                    return new IpcResponse(
                        request.RequestId,
                        Ok: true,
                        Message: audit.Summary,
                        PayloadJson: JsonSerializer.Serialize(audit, PolicyEngineJson.Options));
                }

                case IpcCommandType.TestDnsProvider:
                {
                    var provider = DeserializePayload<DnsProvider>(request.PayloadJson);
                    if (!provider.TryValidate(out var validationError))
                    {
                        var rejectedDto = new DnsProviderProbeDto(provider.DisplayName, false, 0, validationError ?? "Invalid DNS provider.");
                        return new IpcResponse(
                            request.RequestId,
                            Ok: false,
                            Message: rejectedDto.Message,
                            PayloadJson: JsonSerializer.Serialize(rejectedDto, PolicyEngineJson.Options));
                    }

                    var probe = await dohBootstrapResolver.ProbeProviderAsync(provider, cancellationToken);
                    var dto = new DnsProviderProbeDto(probe.ProviderName, probe.Reachable, probe.LatencyMs, probe.Message);
                    return new IpcResponse(
                        request.RequestId,
                        Ok: probe.Reachable,
                        Message: probe.Message,
                        PayloadJson: JsonSerializer.Serialize(dto, PolicyEngineJson.Options));
                }

                case IpcCommandType.ForceSyncRemoteLists:
                {
                    var remotePolicy = await stateStore.ReadAsync(e => e.Configuration.RemoteLists, cancellationToken);
                    var effective = remotePolicy with { Enabled = true };
                    var snap = await remoteSyncManager.SyncIfDueAsync(effective, forceRefresh: true, cancellationToken);
                    tamperWatcher.RequestImmediateReconcile("IPC ForceSyncRemoteLists");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: snap.LastSyncedUtc is not null,
                        Message: snap.LastSyncedUtc is not null
                            ? $"Synced {snap.RuleBundle.Domains.Count:N0} domains & {snap.DohBypassIps.Count:N0} DoH bypass IPs."
                            : "Remote blocklist sync failed (check internet connectivity).");
                }

                case IpcCommandType.SubmitPolicyChange:
                {
                    var dto = DeserializePayload<SubmitGenericChangeDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        engine => engine.SubmitChange(
                            dto.DeduplicationKey, dto.Summary, dto.Direction, dto.Severity, dto.PayloadJson, now),
                        cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SubmitPolicyChange");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetCooldownSettings:
                {
                    var next = DeserializePayload<CooldownSettings>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        e => e.SetCooldownSettings(next.StandardDelay, next.CriticalMinimumDelay, next.PermitDirectTightening, now),
                        cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetCooldownSettings");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetUnifiedCooldownDelay:
                {
                    var dto = DeserializePayload<SetUnifiedCooldownDelayDto>(request.PayloadJson);
                    var delay = dto.DelaySeconds.HasValue
                        ? TimeSpan.FromSeconds(dto.DelaySeconds.Value)
                        : TimeSpan.FromMinutes(dto.DelayMinutes);
                    var res = await stateStore.MutateAsync(
                        e => e.SetUnifiedCooldownDelay(delay, now),
                        cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetUnifiedCooldownDelay");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetDnsProtectionBundle:
                {
                    var dto = DeserializePayload<SetDnsProtectionBundleDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        e => e.SetDnsProtectionBundle(dto.Enabled, now),
                        cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetDnsProtectionBundle");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetDnsEnabled:
                {
                    var enabled = DeserializePayload<bool>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetDnsEnabled(enabled, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetDnsEnabled");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetFirewallMode:
                {
                    var mode = DeserializePayload<FirewallMode>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetFirewallMode(mode, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetFirewallMode");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetDnsProvider:
                {
                    var provider = DeserializePayload<DnsProvider>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetDnsProvider(provider, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetDnsProvider");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetDnsOptions:
                {
                    var dto = DeserializePayload<DnsOptionsDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        e => e.SetDnsOptions(
                            dto.DisableSmartMultiHomedNameResolution,
                            dto.CaptivePortalBypassAllowed,
                            dto.AutoBindInterfaceDns,
                            dto.EnforceSafeSearchAtDns,
                            dto.RemoteListsEnabled,
                            now,
                            dto.BlockQuicAndDohBypassIps,
                            dto.BlockVpnTunnelPorts,
                            dto.AllowQuicCompatibilityOptOut),
                        cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetDnsOptions");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetBrowserHardening:
                {
                    var policy = DeserializePayload<BrowserHardeningPolicy>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetBrowserHardening(policy, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetBrowserHardening");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetWebFilter:
                {
                    var policy = DeserializePayload<WebFilterPolicy>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetWebFilter(policy, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetWebFilter");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetAppBlocker:
                {
                    var dto = DeserializePayload<AppBlockerUpdateDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetAppBlocker(dto, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetAppBlocker");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetDailySchedule:
                {
                    var sched = DeserializePayload<DailyScheduleWindow>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetDailySchedule(sched, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetDailySchedule");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetShieldsCore:
                {
                    var dto = DeserializePayload<ShieldsCoreUpdateDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetShieldsCore(dto, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetShieldsCore");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetDailyAllowance:
                {
                    var cfg = DeserializePayload<DailyAllowanceConfig>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetDailyAllowance(cfg, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetDailyAllowance");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.StartAllowanceBreak:
                {
                    var minutes = DeserializePayload<int>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.StartAllowanceBreak(minutes, DateTimeOffset.Now);
                    }, cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC StartAllowanceBreak");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.EndAllowanceBreakEarly:
                {
                    var ended = await stateStore.MutateAsync(e => e.EndAllowanceBreakEarly(DateTimeOffset.Now), cancellationToken);
                    if (ended) tamperWatcher.RequestImmediateReconcile("IPC EndAllowanceBreakEarly");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: ended,
                        Message: ended ? "Ended allowance break early." : "No active allowance break to end.");
                }

                case IpcCommandType.LockFocusSession:
                {
                    var until = DeserializePayload<DateTimeOffset>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.LockFocusSession(until, now), cancellationToken);
                    tamperWatcher.RequestImmediateReconcile("IPC LockFocusSession");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetPasscode:
                {
                    var dto = DeserializePayload<SetPasscodeDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.SetPasscode(dto.NewPasscode, dto.CurrentPasscode, now);
                    }, cancellationToken);
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.ClearPasscode:
                {
                    var currentPasscode = string.IsNullOrWhiteSpace(request.PayloadJson)
                        ? null
                        : JsonSerializer.Deserialize<string?>(request.PayloadJson, PolicyEngineJson.Options);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.ClearPasscode(currentPasscode, now);
                    }, cancellationToken);
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetDemoteAdminWhileLocked:
                {
                    var enabled = DeserializePayload<bool>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetDemoteAdminWhileLocked(enabled, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetDemoteAdminWhileLocked");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetOsTamperLocks:
                {
                    var opts = DeserializePayload<OsTamperLockOptions>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetOsTamperLocks(opts, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetOsTamperLocks");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetAppLockerOptions:
                {
                    var opts = DeserializePayload<AppLockerOptions>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetAppLockerOptions(opts, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetAppLockerOptions");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.ProtectFolder:
                {
                    var dto = DeserializePayload<ProtectFolderDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        e => e.ProtectFolder(dto.FolderPath, dto.DisplayName, dto.Mode, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC ProtectFolder");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.UnprotectFolder:
                {
                    var folderPath = DeserializePayload<string>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.UnprotectFolder(folderPath, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC UnprotectFolder");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.RequestUninstall:
                {
                    var res = await stateStore.MutateAsync(e => e.RequestUninstall(now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC RequestUninstall");
                    var acct = stateStore.CurrentSnapshot.Configuration.Accountability;
                    if (acct.HasWitnessWebhook && acct.WitnessNotifyOnUninstall)
                    {
                        _ = witnessNotifier.SendEventAsync(acct, "Uninstall Requested", res.AppliedImmediately ? "Uninstall authorized immediately." : "Uninstall cooldown started.", "high", CancellationToken.None);
                    }
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.ImportBackup:
                {
                    var backup = DeserializePayload<CoreGuardBackupPayload>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.ImportBackup(backup, now), cancellationToken);
                    if (res.AppliedCount > 0) tamperWatcher.RequestImmediateReconcile("IPC ImportBackup");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: true,
                        Message: $"Backup imported ({res.AppliedCount} tightened immediately, {res.QueuedCount} queued).",
                        PayloadJson: JsonSerializer.Serialize(res, PolicyEngineJson.Options));
                }

                case IpcCommandType.ConfirmPendingChange:
                {
                    if (stateStore.PendingOnlineClockVerification)
                    {
                        return new IpcResponse(
                            request.RequestId,
                            Ok: false,
                            Message: "System clock changed while offline; briefly connect to internet time (or use Emergency Passcode) before confirming.");
                    }

                    var changeId = DeserializePayload<Guid>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.ConfirmPendingChange(changeId, now);
                    }, cancellationToken);
                    if (res.Succeeded)
                    {
                        if (string.Equals(res.ConfirmedChange?.DeduplicationKey, "appBlocker.installWindow", StringComparison.Ordinal))
                        {
                            var startUsns = usnOriginTracker.CaptureCurrentVolumeUsnPositions();
                            if (startUsns.Count > 0)
                            {
                                await stateStore.MutateAsync(e =>
                                {
                                    e.StampInstallWindowStartUsns(startUsns);
                                    return true;
                                }, cancellationToken);
                            }
                        }
                        else if (string.Equals(res.ConfirmedChange?.DeduplicationKey, "appBlocker.protectionMode", StringComparison.Ordinal))
                        {
                            var watermarks = usnOriginTracker.EnsureInitialized(stateStore.CurrentSnapshot.Configuration.AppBlocker.VolumeWatermarks);
                            if (watermarks.Count > 0)
                            {
                                await stateStore.MutateAsync(e => e.RecordVolumeWatermarks(watermarks, now), changed => changed, cancellationToken);
                            }
                        }

                        tamperWatcher.RequestImmediateReconcile("IPC ConfirmPendingChange");
                    }
                    return new IpcResponse(
                        request.RequestId,
                        Ok: res.Succeeded,
                        Message: res.Message,
                        PayloadJson: JsonSerializer.Serialize(res, PolicyEngineJson.Options));
                }

                case IpcCommandType.SyncSystemClock:
                {
                    var outcome = await timeSyncManager.SyncNowAsync(cancellationToken);
                    if (outcome.ClockAdjusted || outcome.Succeeded)
                    {
                        var tickNow = checked((long)PInvoke.GetTickCount64());
                        await stateStore.MutateAsync(e =>
                        {
                            e.ReconcileAuthorizedClockSync(outcome.BeforeUtc, outcome.AfterUtc, tickNow, stateStore.BootSessionId);
                            return true;
                        }, cancellationToken);
                        stateStore.PendingOnlineClockVerification = false;
                        tamperWatcher.RequestImmediateReconcile("IPC SyncSystemClock");
                    }
                    return new IpcResponse(request.RequestId, Ok: outcome.Succeeded, Message: outcome.Message);
                }

                case IpcCommandType.SyncTimeZone:
                {
                    var outcome = await timeSyncManager.SyncTimeZoneNowAsync(cancellationToken);
                    TimeZoneInfo.ClearCachedData();
                    if (outcome.Succeeded)
                    {
                        tamperWatcher.RequestImmediateReconcile("IPC SyncTimeZone");
                    }
                    return new IpcResponse(request.RequestId, Ok: outcome.Succeeded, Message: outcome.Message);
                }

                case IpcCommandType.GrantFolderUpdateWindow:
                {
                    var dto = DeserializePayload<GrantFolderUpdateWindowDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.GrantFolderUpdateWindow(dto.Path, dto.DurationMinutes, now);
                    }, cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC GrantFolderUpdateWindow");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetBlockNotificationMode:
                {
                    var mode = DeserializePayload<BlockNotificationMode>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        e => e.SetBlockNotificationMode(mode, now),
                        cancellationToken);
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.CancelPendingChange:
                {
                    var changeId = DeserializePayload<Guid>(request.PayloadJson);
                    var cancelled = await stateStore.MutateAsync(e => e.CancelPendingChange(changeId, now), cancellationToken);
                    return new IpcResponse(
                        request.RequestId,
                        Ok: cancelled,
                        Message: cancelled ? "Pending change cancelled." : "Pending change not found.");
                }

                case IpcCommandType.OverridePendingChange:
                {
                    var dto = DeserializePayload<OverridePendingChangeDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.OverridePendingChangeWithPasscode(dto.ChangeId, dto.Passcode, now);
                    }, cancellationToken);
                    if (res.Succeeded)
                    {
                        tamperWatcher.RequestImmediateReconcile("IPC OverridePendingChange");
                        var acct = stateStore.CurrentSnapshot.Configuration.Accountability;
                        if (acct.HasWitnessWebhook && acct.WitnessNotifyOnOverride)
                        {
                            var summary = res.ConfirmedChange?.Summary ?? "Pending change overridden with emergency passcode.";
                            _ = witnessNotifier.SendEventAsync(acct, "Passcode Override Used", summary, "high", CancellationToken.None);
                        }
                    }
                    return new IpcResponse(
                        request.RequestId,
                        Ok: res.Succeeded,
                        Message: res.Message,
                        PayloadJson: JsonSerializer.Serialize(res, PolicyEngineJson.Options));
                }

                case IpcCommandType.SetAccountabilitySettings:
                {
                    var dto = DeserializePayload<SetAccountabilitySettingsDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetAccountabilitySettings(dto.Accountability, now), cancellationToken);
                    if (res.AppliedImmediately)
                    {
                        tamperWatcher.RequestImmediateReconcile("IPC SetAccountabilitySettings");
                    }
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.OverridePendingChangeWithCustodian:
                {
                    var dto = DeserializePayload<OverridePendingChangeWithCustodianDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.OverridePendingChangeWithCustodianToken(dto.ChangeId, dto.Token, now);
                    }, cancellationToken);
                    if (res.Succeeded)
                    {
                        tamperWatcher.RequestImmediateReconcile("IPC OverridePendingChangeWithCustodian");
                        var acct = stateStore.CurrentSnapshot.Configuration.Accountability;
                        if (acct.HasWitnessWebhook && acct.WitnessNotifyOnOverride)
                        {
                            var summary = res.ConfirmedChange?.Summary ?? "Pending change overridden with offline Custodian token.";
                            _ = witnessNotifier.SendEventAsync(acct, "Custodian Override Used", summary, "high", CancellationToken.None);
                        }
                    }
                    return new IpcResponse(
                        request.RequestId,
                        Ok: res.Succeeded,
                        Message: res.Message,
                        PayloadJson: JsonSerializer.Serialize(res, PolicyEngineJson.Options));
                }

                case IpcCommandType.RecordLocalReflectionNote:
                {
                    var dto = DeserializePayload<RecordLocalReflectionNoteDto>(request.PayloadJson);
                    await stateStore.MutateAsync(e =>
                    {
                        e.RecordLocalReflectionNote(dto.ChangeId, dto.Note, now);
                        return true;
                    }, cancellationToken);
                    return new IpcResponse(request.RequestId, Ok: true, Message: "Reflection note saved locally.");
                }

                case IpcCommandType.SendWitnessTestPing:
                {
                    var dto = DeserializePayload<SendWitnessTestPingDto>(request.PayloadJson);
                    var (ok, msg) = await witnessNotifier.SendTestPingAsync(dto.WebhookUrl, cancellationToken);
                    return new IpcResponse(request.RequestId, Ok: ok, Message: msg);
                }

                case IpcCommandType.ReportBlockedEvent:
                {
                    var record = DeserializePayload<BlockedEventRecord>(request.PayloadJson);
                    var target = record.Target.Length > 256 ? record.Target[..256] : record.Target;
                    var reason = record.Reason.Length > 512 ? record.Reason[..512] : record.Reason;
                    var groupKey = string.IsNullOrWhiteSpace(record.GroupKey)
                        ? null
                        : (record.GroupKey.Trim().Length > 256 ? record.GroupKey.Trim()[..256] : record.GroupKey.Trim());
                    var sanitized = record with { Target = target, Reason = reason, GroupKey = groupKey };
                    await stateStore.RecordBlockedEventAsync(sanitized, cancellationToken);
                    return new IpcResponse(request.RequestId, Ok: true, Message: "Event recorded.");
                }

                case IpcCommandType.RequestTemporaryAdminWindow:
                {
                    var durationMinutes = DeserializePayload<int>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        e => e.RequestTemporaryAdminWindow(durationMinutes, now), cancellationToken);
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetDnsCustomOverrides:
                {
                    var rules = DeserializePayload<List<CustomDnsOverrideRule>>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetDnsCustomOverrides(rules, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetDnsCustomOverrides");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetDnsAllowedDomains:
                {
                    var domains = DeserializePayload<List<string>>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetDnsAllowedDomains(domains, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetDnsAllowedDomains");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetNetworkBlockedApps:
                {
                    var appPaths = DeserializePayload<List<string>>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.SetNetworkBlockedApps(appPaths, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetNetworkBlockedApps");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.ProtectApp:
                {
                    var dto = DeserializePayload<ProtectAppDto>(request.PayloadJson);
                    var thumb = !string.IsNullOrWhiteSpace(dto.PinnedAuthenticodeThumbprint)
                        ? dto.PinnedAuthenticodeThumbprint
                        : authenticodeVerifier.VerifyFile(dto.ExecutablePath).ThumbprintSha1;
                    var res = await stateStore.MutateAsync(
                        e => e.ProtectApp(dto.ExecutablePath, dto.DisplayName, dto.ProtectExecutableImmutable, thumb, now),
                        cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC ProtectApp");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.UnprotectApp:
                {
                    var appIdOrPath = DeserializePayload<string>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e => e.UnprotectApp(appIdOrPath, now), cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC UnprotectApp");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.GrantAppUpdateWindow:
                {
                    var dto = DeserializePayload<GrantAppUpdateWindowDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(
                        e => e.GrantAppUpdateWindow(dto.AppId, dto.DurationMinutes, now), cancellationToken);
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.ApprovePendingNewApp:
                {
                    if (stateStore.PendingOnlineClockVerification)
                    {
                        return new IpcResponse(
                            request.RequestId,
                            Ok: false,
                            Message: "System clock changed while offline; briefly connect to internet time (or use Emergency Passcode) before approving.");
                    }

                    var token = DeserializePayload<string>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.ApprovePendingNewApp(token, now);
                    }, cancellationToken);
                    if (res.Succeeded) tamperWatcher.RequestImmediateReconcile("IPC ApprovePendingNewApp");
                    return new IpcResponse(request.RequestId, Ok: res.Succeeded, Message: res.Message);
                }

                case IpcCommandType.DismissPendingNewApp:
                {
                    var token = DeserializePayload<string>(request.PayloadJson);
                    var dismissed = await stateStore.MutateAsync(e => e.DismissPendingNewApp(token, now), cancellationToken);
                    return new IpcResponse(
                        request.RequestId,
                        Ok: dismissed,
                        Message: dismissed ? "Pending app entry dismissed." : "Pending app entry not found.");
                }

                case IpcCommandType.ApproveInboxApp:
                {
                    if (stateStore.PendingOnlineClockVerification)
                    {
                        return new IpcResponse(
                            request.RequestId,
                            Ok: false,
                            Message: "System clock changed while offline; briefly connect to internet time (or use Emergency Passcode) before approving.");
                    }

                    var dto = DeserializePayload<ApproveInboxAppDto>(request.PayloadJson);
                    var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                    var targetDrive = winDir.Length >= 2 && char.IsAsciiLetter(winDir[0]) ? winDir[0] : 'C';
                    var snapshotEntry = stateStore.CurrentSnapshot.Configuration.AppBlocker.BlockedAndQuarantinedApps
                        .FirstOrDefault(x => string.Equals(x.GroupKey, dto.GroupKey, StringComparison.OrdinalIgnoreCase));
                    var driveSourcePath = snapshotEntry?.InstallFolderRoot ?? snapshotEntry?.SampleExecutablePath;
                    if (!string.IsNullOrWhiteSpace(driveSourcePath))
                    {
                        var normSource = CoreGuard.Core.Processes.AppGroupKeyBuilder.NormalizePath(driveSourcePath);
                        if (normSource.Length >= 2 && char.IsAsciiLetter(normSource[0]) && normSource[1] == ':')
                        {
                            targetDrive = normSource[0];
                        }
                    }
                    else if (dto.GroupKey.StartsWith("folder:", StringComparison.OrdinalIgnoreCase) &&
                             dto.GroupKey.Length >= 9 &&
                             char.IsAsciiLetter(dto.GroupKey[7]) &&
                             dto.GroupKey[8] == ':')
                    {
                        targetDrive = dto.GroupKey[7];
                    }

                    var usnJournal = dto.Scope == CoreGuard.Core.Processes.AppTrustScope.InstallFolder
                        ? NtfsFileIdentityHelper.TryQueryVolumeUsnJournal(targetDrive)
                        : null;
                    CoreGuard.Core.Processes.BlockedOrQuarantinedAppEntry? approvedEntry = null;
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        approvedEntry = e.Configuration.AppBlocker.BlockedAndQuarantinedApps
                            .FirstOrDefault(x => string.Equals(x.GroupKey, dto.GroupKey, StringComparison.OrdinalIgnoreCase));
                        return e.ApproveInboxApp(
                            dto.GroupKey,
                            dto.Scope,
                            now,
                            dto.ConfirmedMegaPublisher,
                            approvedWatermarkUsn: usnJournal?.NextUsn,
                            volumeUsnJournalId: usnJournal?.UsnJournalId);
                    }, cancellationToken);
                    if (res.Succeeded)
                    {
                        if (approvedEntry is not null)
                        {
                            // Decision Q7: Capture live sandboxed PIDs (across SampleExecutablePath AND HelperExecutablePaths)
                            // and attach/arm ScopedInstallerTracker BEFORE ReleaseApprovedApp deletes the 4 Sublayer-2 WFP filters,
                            // eliminating any race window where a newly un-sandboxed installer spawns a child before the lease binds.
                            wfpOfflineSandboxManager.ClearOfflineDismissMute(approvedEntry.GroupKey);

                            var liveTargets = wfpOfflineSandboxManager.GetLiveSandboxedPidsForApprovedEntry(approvedEntry);
                            var liveTargetSet = new HashSet<(int Pid, long CreateTimeTicks)>(liveTargets);
                            foreach (var discovered in processEnforcer.TryFindLiveProcessesForExecutable(approvedEntry.SampleExecutablePath))
                            {
                                if (liveTargetSet.Add(discovered))
                                {
                                    liveTargets.Add(discovered);
                                }
                            }

                            foreach (var helperPath in approvedEntry.HelperExecutablePaths)
                            {
                                foreach (var discovered in processEnforcer.TryFindLiveProcessesForExecutable(helperPath))
                                {
                                    if (liveTargetSet.Add(discovered))
                                    {
                                        liveTargets.Add(discovered);
                                    }
                                }
                            }

                            foreach (var liveProc in liveTargets)
                            {
                                _ = scopedInstallerTracker.AttachToLiveProcess(approvedEntry, liveProc.Pid, liveProc.CreateTimeTicks, now);
                            }

                            scopedInstallerTracker.ArmForApprovedEntry(approvedEntry, now);

                            var releasedFilters = wfpOfflineSandboxManager.ReleaseApprovedApp(
                                approvedEntry,
                                stateStore.CurrentSnapshot.Configuration);
                            if (releasedFilters > 0)
                            {
                                logger.LogInformation(
                                    "Live Allow Internet Access immediately released {Count} sandboxed path(s) for '{Name}' (livePids={PidCount}).",
                                    releasedFilters, approvedEntry.DisplayName, liveTargets.Count);
                            }
                        }

                        tamperWatcher.RequestImmediateReconcile("IPC ApproveInboxApp");
                    }
                    return new IpcResponse(request.RequestId, Ok: res.Succeeded, Message: res.Message);
                }

                case IpcCommandType.DismissInboxApp:
                {
                    var groupKey = DeserializePayload<string>(request.PayloadJson);
                    CoreGuard.Core.Processes.BlockedOrQuarantinedAppEntry? dismissedEntry = null;
                    var dismissed = await stateStore.MutateAsync(e =>
                    {
                        dismissedEntry = e.Configuration.AppBlocker.BlockedAndQuarantinedApps
                            .FirstOrDefault(x => string.Equals(x.GroupKey, groupKey, StringComparison.OrdinalIgnoreCase));
                        return e.DismissInboxApp(groupKey, now);
                    }, cancellationToken);
                    if (dismissed &&
                        dismissedEntry is not null &&
                        (dismissedEntry.IsOfflineSandboxed || dismissedEntry.MatchedRule == CoreGuard.Core.Processes.ProcessRuleId.Tier6OfflineSandbox))
                    {
                        // User clicked "Keep Offline": keep WFP Sublayer-2 filters active and mute repeat Inbox/Toast
                        // nagging for this running process so background retry loops do not immediately re-pop the toast.
                        var mutePid = dismissedEntry.LiveProcessId ??
                                      wfpOfflineSandboxManager.TryGetLiveSandboxedPid(dismissedEntry.SampleExecutablePath, dismissedEntry.GroupKey)?.Pid;
                        wfpOfflineSandboxManager.MuteOfflineInboxResurface(dismissedEntry.GroupKey, mutePid, now);
                    }
                    return new IpcResponse(
                        request.RequestId,
                        Ok: dismissed,
                        Message: dismissed ? "Inbox app entry dismissed." : "Inbox app entry not found.");
                }

                case IpcCommandType.RemoveAppTrustRule:
                {
                    var ruleKey = DeserializePayload<string>(request.PayloadJson);
                    var removed = await stateStore.MutateAsync(e => e.RemoveAppTrustRule(ruleKey, now), cancellationToken);
                    if (removed) tamperWatcher.RequestImmediateReconcile("IPC RemoveAppTrustRule");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: removed,
                        Message: removed ? "App trust rule revoked." : "App trust rule not found.");
                }

                case IpcCommandType.SetAppProtectionMode:
                {
                    var dto = DeserializePayload<SetAppProtectionModeDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.SetAppProtectionMode(dto.Mode, now);
                    }, cancellationToken);
                    if (res.AppliedImmediately && dto.Mode != CoreGuard.Core.Processes.AppProtectionMode.Off)
                    {
                        var existingWms = stateStore.CurrentSnapshot.Configuration.AppBlocker.VolumeWatermarks;
                        var newWms = await Task.Run(() => usnOriginTracker.EnsureInitialized(existingWms), cancellationToken);
                        if (newWms.Count > 0)
                        {
                            await stateStore.MutateAsync(e => e.RecordVolumeWatermarks(newWms, now), changed => changed, cancellationToken);
                        }
                    }

                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetAppProtectionMode");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: res.AppliedImmediately || res.QueuedChange is not null,
                        Message: res.Message,
                        PayloadJson: JsonSerializer.Serialize(res, PolicyEngineJson.Options));
                }

                case IpcCommandType.SetUnknownSignedAppBehavior:
                {
                    var dto = DeserializePayload<SetUnknownSignedAppBehaviorDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.SetUnknownSignedAppBehavior(dto.Behavior, now);
                    }, cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetUnknownSignedAppBehavior");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.SetSmartQuarantineScope:
                {
                    var dto = DeserializePayload<SetSmartQuarantineScopeDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.SetSmartQuarantineScope(dto.Scope, now);
                    }, cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetSmartQuarantineScope");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.RequestInstallWindow:
                {
                    if (stateStore.PendingOnlineClockVerification)
                    {
                        return new IpcResponse(
                            request.RequestId,
                            Ok: false,
                            Message: "System clock changed while offline; briefly connect to internet time before opening an Install Window.");
                    }

                    var dto = DeserializePayload<RequestInstallWindowDto>(request.PayloadJson);
                    var startUsns = usnOriginTracker.CaptureCurrentVolumeUsnPositions();
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.RequestInstallWindow(dto.DurationMinutes, now, startUsns);
                    }, cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC RequestInstallWindow");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: res.AppliedImmediately || res.QueuedChange is not null,
                        Message: res.Message,
                        PayloadJson: JsonSerializer.Serialize(res, PolicyEngineJson.Options));
                }

                case IpcCommandType.EndInstallWindowEarly:
                {
                    var (ended, startUsns) = await stateStore.MutateAsync(
                        e => e.EndInstallWindowEarly(now),
                        r => r.Ended,
                        cancellationToken);
                    var discoveredCount = 0;
                    if (ended && startUsns.Count > 0)
                    {
                        var newRules = await Task.Run(() => usnOriginTracker.CollectInstallWindowNewAppRules(startUsns, now), cancellationToken);
                        if (newRules.Count > 0)
                        {
                            discoveredCount = await stateStore.MutateAsync(
                                e => e.RegisterScopedAutoDiscoveredRules(newRules, now, "Install New App Window"),
                                added => added > 0,
                                cancellationToken);
                        }
                    }

                    if (ended) tamperWatcher.RequestImmediateReconcile("IPC EndInstallWindowEarly");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: ended,
                        Message: ended
                            ? (discoveredCount > 0
                                ? $"Install window closed. Auto-registered {discoveredCount} newly installed app(s)."
                                : "Install window closed.")
                            : "No install window is currently active.");
                }

                case IpcCommandType.AddDeveloperWorkspace:
                {
                    var dto = DeserializePayload<DeveloperWorkspaceDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.AddDeveloperWorkspace(dto.FolderPath, dto.DisplayName, now);
                    }, cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC AddDeveloperWorkspace");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: res.AppliedImmediately || res.QueuedChange is not null,
                        Message: res.Message,
                        PayloadJson: JsonSerializer.Serialize(res, PolicyEngineJson.Options));
                }

                case IpcCommandType.RemoveDeveloperWorkspace:
                {
                    var idOrPath = DeserializePayload<string>(request.PayloadJson);
                    var removed = await stateStore.MutateAsync(e => e.RemoveDeveloperWorkspace(idOrPath, now), cancellationToken);
                    if (removed) tamperWatcher.RequestImmediateReconcile("IPC RemoveDeveloperWorkspace");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: removed,
                        Message: removed ? "Developer Workspace removed." : "Developer Workspace not found.");
                }

                case IpcCommandType.PromoteStrictLockdownNow:
                {
                    var res = await stateStore.MutateAsync(e => e.PromoteStrictLockdownNow(now), cancellationToken);
                    if (res.Succeeded) tamperWatcher.RequestImmediateReconcile("IPC PromoteStrictLockdownNow");
                    return new IpcResponse(request.RequestId, Ok: res.Succeeded, Message: res.Message);
                }

                case IpcCommandType.RearmBootCircuitBreaker:
                {
                    var rearmed = await stateStore.MutateAsync(e => e.RearmBootCircuitBreaker(now), cancellationToken);
                    bootCircuitBreaker.ClearTrippedState();
                    if (rearmed) tamperWatcher.RequestImmediateReconcile("IPC RearmBootCircuitBreaker");
                    return new IpcResponse(
                        request.RequestId,
                        Ok: true,
                        Message: rearmed
                            ? "Boot Health Circuit Breaker re-armed. Tier 6 guards resumed."
                            : "Boot Health Circuit Breaker is already armed.");
                }

                case IpcCommandType.ScanSystemBaseline:
                {
                    var cfg = await stateStore.ReadAsync(e => e.Configuration, cancellationToken);
                    var scanResult = await Task.Run(() => baselineBuilder.ScanBaseline(cfg, cancellationToken), cancellationToken);
                    return new IpcResponse(
                        request.RequestId,
                        Ok: true,
                        Message: $"Scanned {scanResult.Candidates.Count} grouped app(s) across services, MSIX packages, Program Files, and scheduled tasks.",
                        PayloadJson: JsonSerializer.Serialize(scanResult, PolicyEngineJson.Options));
                }

                case IpcCommandType.ApplyBaselineTrustRules:
                {
                    if (stateStore.PendingOnlineClockVerification)
                    {
                        return new IpcResponse(
                            request.RequestId,
                            Ok: false,
                            Message: "System clock changed while offline; briefly connect to internet time (or use Emergency Passcode) before applying baseline trust rules.");
                    }

                    var dto = DeserializePayload<ApplyBaselineTrustRulesDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.ApplyBaselineTrustRules(dto, now);
                    }, cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC ApplyBaselineTrustRules");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.CheckForUpdates:
                {
                    var cfg = await stateStore.ReadAsync(e => e.Configuration, cancellationToken);
                    var update = await verifiedUpdateManager.CheckForUpdatesAsync(cfg, cancellationToken, bypassCache: true);
                    return new IpcResponse(
                        request.RequestId,
                        Ok: update.State != "Error" && update.State != "BlockedByPolicy",
                        Message: update.StatusMessage,
                        PayloadJson: JsonSerializer.Serialize(update, PolicyEngineJson.Options));
                }

                case IpcCommandType.InstallVerifiedUpdate:
                {
                    var cfg = await stateStore.ReadAsync(e => e.Configuration, cancellationToken);
                    var (ok, message) = await verifiedUpdateManager.InstallOnlineUpdateAsync(cfg, cancellationToken);
                    return new IpcResponse(request.RequestId, Ok: ok, Message: message);
                }

                case IpcCommandType.InstallOfflineVerifiedUpdate:
                {
                    var dto = DeserializePayload<InstallOfflineUpdateDto>(request.PayloadJson);
                    var (ok, message) = await verifiedUpdateManager.InstallOfflineUpdateAsync(
                        dto.SignatureEnvelopePath,
                        dto.ZipPackagePath,
                        cancellationToken);
                    return new IpcResponse(request.RequestId, Ok: ok, Message: message);
                }

                case IpcCommandType.SetRemoteCommunityFeeds:
                {
                    var dto = DeserializePayload<SetRemoteCommunityFeedsDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.SetRemoteCommunityFeeds(dto, now);
                    }, cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC SetRemoteCommunityFeeds");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.UpsertIndependentBlockSet:
                {
                    var dto = DeserializePayload<UpsertIndependentBlockSetDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.UpsertIndependentBlockSet(dto.BlockSet, now);
                    }, cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC UpsertIndependentBlockSet");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.RemoveIndependentBlockSet:
                {
                    var dto = DeserializePayload<RemoveIndependentBlockSetDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.RemoveIndependentBlockSet(dto.BlockSetId, now);
                    }, cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC RemoveIndependentBlockSet");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.ReportForegroundActivity:
                {
                    var report = DeserializePayload<ForegroundActivityReport>(request.PayloadJson);
                    stateStore.LatestForegroundActivity = report with { ObservedAtUtc = now };
                    return new IpcResponse(request.RequestId, Ok: true);
                }

                case IpcCommandType.LockFrozenScreen:
                {
                    var dto = DeserializePayload<LockFrozenScreenDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.LockFrozenScreen(dto.UntilUtc, now);
                    }, cancellationToken);
                    if (res.AppliedImmediately) tamperWatcher.RequestImmediateReconcile("IPC LockFrozenScreen");
                    return BuildChangeResponse(request.RequestId, res);
                }

                case IpcCommandType.UnlockFrozenScreen:
                {
                    var dto = DeserializePayload<UnlockFrozenScreenDto>(request.PayloadJson);
                    var res = await stateStore.MutateAsync(e =>
                    {
                        DefendClockBeforeAction(e, now);
                        return e.UnlockFrozenScreen(dto.Passcode, DateTimeOffset.Now);
                    }, cancellationToken);
                    if (res.Succeeded)
                    {
                        stateStore.LastKnownFrozenScreenActive = false;
                        tamperWatcher.RequestImmediateReconcile("IPC UnlockFrozenScreen");
                        var acct = stateStore.CurrentSnapshot.Configuration.Accountability;
                        if (acct is { HasWitnessWebhook: true, WitnessNotifyOnOverride: true })
                        {
                            _ = witnessNotifier.SendEventAsync(acct, "Frozen Screen Unlocked", "Emergency passcode used to unlock Frozen Screen.", "high", CancellationToken.None);
                        }
                    }

                    return new IpcResponse(request.RequestId, Ok: res.Succeeded, Message: res.Message);
                }

                default:
                    return new IpcResponse(request.RequestId, Ok: false, Message: $"Unsupported command: {request.Command}");
            }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or JsonException)
        {
            logger.LogWarning(ex, "Rejected invalid IPC command {Command}.", request.Command);
            return new IpcResponse(request.RequestId, Ok: false, Message: ex.Message);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Unexpected error executing IPC command {Command}.", request.Command);
            return new IpcResponse(request.RequestId, Ok: false, Message: "Service failed to process request.");
        }
    }

    private static string[] SerializeCappedKeywords(IReadOnlySet<string> keywords)
    {
        if (keywords.Count == 0)
        {
            return [];
        }

        var list = new List<string>(Math.Min(keywords.Count, 128_000));
        var estimatedBytes = 2; // []
        foreach (var kw in keywords)
        {
            if (string.IsNullOrWhiteSpace(kw))
            {
                continue;
            }

            var byteCost = Encoding.UTF8.GetByteCount(kw) + 4; // quotes, comma, escaping slack
            if (estimatedBytes + byteCost > MaxRemoteKeywordsFramePayloadBytes)
            {
                break;
            }

            list.Add(kw);
            estimatedBytes += byteCost;
        }

        return [.. list];
    }

    private IpcResponse BuildChangeResponse(Guid requestId, ChangeSubmissionResult res)
    {
        if (res.QueuedChange is not null)
        {
            var acct = stateStore.CurrentSnapshot.Configuration.Accountability;
            if (acct is { HasWitnessWebhook: true, WitnessNotifyOnCooldown: true })
            {
                _ = witnessNotifier.SendEventAsync(
                    acct,
                    "Cooldown Requested",
                    res.QueuedChange.Summary,
                    "default",
                    CancellationToken.None);
            }
        }

        return new IpcResponse(
            requestId,
            Ok: res.AppliedImmediately || res.QueuedChange is not null,
            Message: res.Message,
            PayloadJson: JsonSerializer.Serialize(res, PolicyEngineJson.Options));
    }

    private static T DeserializePayload<T>(string? payloadJson)
    {
        if (string.IsNullOrWhiteSpace(payloadJson))
        {
            throw new ArgumentException($"Missing IPC payload for {typeof(T).Name}.");
        }

        return JsonSerializer.Deserialize<T>(payloadJson, PolicyEngineJson.Options)
            ?? throw new ArgumentException($"Invalid IPC payload for {typeof(T).Name}.");
    }
}
