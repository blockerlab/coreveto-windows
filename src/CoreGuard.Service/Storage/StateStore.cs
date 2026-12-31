using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using CoreGuard.Core;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace CoreGuard.Service.Storage;

/// <summary>
/// Immutable lock-free policy snapshot read by the 4-8 ETW process enforcement worker pool
/// with zero SemaphoreSlim contention on the hot path.
/// </summary>
public sealed record PolicySnapshot(
    PolicyConfiguration Configuration,
    bool BootCircuitBreakerTripped,
    bool IsUninstallAuthorized,
    long Version);

/// <summary>
/// Thread-safe, atomic state.json persistence store in C:\ProgramData\CoreGuard
/// with write-through fsync, .bak recovery fallback, and SYSTEM-only write NTFS ACLs.
/// </summary>
public sealed class StateStore(ILogger<StateStore> logger)
{
    private const uint RegOptionVolatile = 0x00000001;
    private const uint KeyAllAccess = 0x000F003F;
    private static readonly nint HkeyLocalMachine = new(unchecked((int)0x80000002));

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegCreateKeyExW(
        nint hKey,
        string lpSubKey,
        uint reserved,
        string? lpClass,
        uint dwOptions,
        uint samDesired,
        nint lpSecurityAttributes,
        out SafeRegistryHandle phkResult,
        out uint lpdwDisposition);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly ConcurrentDictionary<uint, long> _agentHeartbeatsBySession = new();
    private PolicyEngine _engine = new();
    private long _lastAgentHeartbeatTicks = -1;
    private int _statsDirty;
    private long _lastStatsFlushTicks = DateTimeOffset.UtcNow.UtcTicks;
    private volatile bool _wfpActive;
    private volatile bool _localDnsActive;
    private volatile bool _pendingOnlineClockVerification;
    private volatile ForegroundActivityReport? _latestForegroundActivity;
    private volatile IReadOnlyList<BrowserExtensionTamperAlert> _activeExtensionTamperAlerts = [];
    private volatile IReadOnlyList<BlockSetRuntimeStatus> _blockSetStatuses = [];
    private volatile bool _frozenScreenCrashLoopPausedForBoot;
    private volatile bool _lastKnownFrozenScreenActive;
    private volatile IReadOnlyDictionary<string, string> _activeDynamicBlockedApps = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyDictionary<string, string> ActiveDynamicBlockedApps
    {
        get => _activeDynamicBlockedApps;
        set => _activeDynamicBlockedApps = value;
    }

    public bool PendingOnlineClockVerification
    {
        get => _pendingOnlineClockVerification;
        set => _pendingOnlineClockVerification = value;
    }

    public ForegroundActivityReport? LatestForegroundActivity
    {
        get => _latestForegroundActivity;
        set => _latestForegroundActivity = value;
    }

    public IReadOnlyList<BrowserExtensionTamperAlert> ActiveExtensionTamperAlerts
    {
        get => _activeExtensionTamperAlerts;
        set => _activeExtensionTamperAlerts = value;
    }

    public IReadOnlyList<BlockSetRuntimeStatus> BlockSetStatuses
    {
        get => _blockSetStatuses;
        set => _blockSetStatuses = value;
    }

    public bool FrozenScreenCrashLoopPausedForBoot
    {
        get => _frozenScreenCrashLoopPausedForBoot;
        set => _frozenScreenCrashLoopPausedForBoot = value;
    }

    public bool LastKnownFrozenScreenActive
    {
        get => _lastKnownFrozenScreenActive;
        set => _lastKnownFrozenScreenActive = value;
    }

    // Kernel-volatile Registry boot session ID (survives clock syncs, VM suspend/resume,
    // and service restarts within the same OS boot, then resets automatically on true OS reboot).
    public string BootSessionId { get; } = GetOrCreateVolatileBootSessionId();

    private static string GetOrCreateVolatileBootSessionId()
    {
        try
        {
            var status = RegCreateKeyExW(
                HkeyLocalMachine,
                @"SOFTWARE\CoreGuard\RuntimeBoot",
                0,
                null,
                RegOptionVolatile,
                KeyAllAccess,
                nint.Zero,
                out var handle,
                out _);

            if (status == 0 && !handle.IsInvalid)
            {
                using (handle)
                using (var key = RegistryKey.FromHandle(handle))
                {
                    if (key.GetValue("BootSessionId") is string existing && !string.IsNullOrWhiteSpace(existing))
                    {
                        return existing;
                    }

                    var generated = $"kboot-{Guid.NewGuid():N}";
                    key.SetValue("BootSessionId", generated, RegistryValueKind.String);
                    TryHardenVolatileBootKeyAcl(key);
                    return generated;
                }
            }
        }
        catch
        {
            // Fall back to coarse timestamp if volatile HKLM key cannot be created (non-admin test host).
        }

        var bootUtc = DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
        var roundedSeconds = bootUtc.ToUnixTimeSeconds() / 30 * 30;
        return $"boot-{roundedSeconds}";
    }

    private static void TryHardenVolatileBootKeyAcl(RegistryKey key)
    {
        try
        {
            var sec = key.GetAccessControl();
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            try { sec.SetOwner(systemSid); } catch { /* Best-effort owner lock */ }
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (RegistryAccessRule existing in sec.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                sec.RemoveAccessRule(existing);
            }

            sec.AddAccessRule(new RegistryAccessRule(
                systemSid,
                RegistryRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            sec.AddAccessRule(new RegistryAccessRule(
                adminSid,
                RegistryRights.ReadKey,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            key.SetAccessControl(sec);
        }
        catch
        {
            // Best-effort ACL lock on HKLM\SOFTWARE\CoreGuard\RuntimeBoot.
        }
    }

    private volatile HashSet<string> _demotedAdminSidsCache = new(StringComparer.OrdinalIgnoreCase);
    private long _snapshotVersion;
    private volatile PolicySnapshot _currentSnapshot = new(new PolicyConfiguration(), false, false, 0);

    public PolicySnapshot CurrentSnapshot => _currentSnapshot;

    public bool IsDemotedAdminUserSid(string? sid) =>
        !string.IsNullOrWhiteSpace(sid) && _demotedAdminSidsCache.Contains(sid);

    private void RefreshEngineCaches()
    {
        _pendingOnlineClockVerification = _engine.ClockAnchor?.PendingOnlineClockVerification ?? false;
        _demotedAdminSidsCache = new HashSet<string>(_engine.DemotedAdminUserSids, StringComparer.OrdinalIgnoreCase);
        var nextVer = Interlocked.Increment(ref _snapshotVersion);
        // Deep-clone Configuration via PolicyEngineJson so the 4-8 lock-free ETW enforcement workers
        // read a 100% detached, normalized snapshot that can never observe in-place list mutations or torn reads.
        PolicyConfiguration detachedConfig;
        try
        {
            detachedConfig = PolicyEngineJson.DeserializeState(PolicyEngineJson.SerializeState(_engine)).Configuration;
        }
        catch
        {
            detachedConfig = _engine.Configuration;
        }

        _currentSnapshot = new PolicySnapshot(
            detachedConfig,
            _engine.BootCircuitBreaker?.IsTripped == true,
            _engine.IsUninstallAuthorized,
            nextVer);
    }
    public DateTimeOffset? LastAgentHeartbeatUtc
    {
        get
        {
            var ticks = Interlocked.Read(ref _lastAgentHeartbeatTicks);
            return ticks >= 0 ? new DateTimeOffset(ticks, TimeSpan.Zero) : null;
        }
    }

    public bool WfpActive
    {
        get => _wfpActive;
        set => _wfpActive = value;
    }

    public bool LocalDnsActive
    {
        get => _localDnsActive;
        set => _localDnsActive = value;
    }

    public string StateDirectory { get; init; } = CoreGuardConstants.Paths.ProgramDataRoot;
    public string StateFilePath => Path.Combine(StateDirectory, "state.json");
    private string BackupStateFilePath => StateFilePath + ".bak";

    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            Directory.CreateDirectory(StateDirectory);
            TryHardenDirectoryAcl(StateDirectory);

            if (File.Exists(StateFilePath))
            {
                try
                {
                    var json = await File.ReadAllTextAsync(StateFilePath, cancellationToken);
                    _engine = PolicyEngineJson.DeserializeState(json);
                    RefreshEngineCaches();
                    logger.LogInformation("Loaded CoreGuard state ({PendingCount} pending change(s), {AuditCount} audit entries).",
                        _engine.PendingChanges.Count, _engine.AuditLog.Count);
                    return;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    var corruptPath = $"{StateFilePath}.corrupt.{DateTimeOffset.UtcNow:yyyyMMddHHmmss}";
                    try { File.Move(StateFilePath, corruptPath, overwrite: true); } catch { /* ignore */ }
                    logger.LogError(ex, "Corrupt CoreGuard state.json backed up to {Backup}; checking .bak fallback.", corruptPath);

                    if (File.Exists(BackupStateFilePath))
                    {
                        try
                        {
                            var bakJson = await File.ReadAllTextAsync(BackupStateFilePath, cancellationToken);
                            _engine = PolicyEngineJson.DeserializeState(bakJson);
                            RefreshEngineCaches();
                            await PersistLockedAsync(CancellationToken.None);
                            logger.LogWarning("Recovered CoreGuard state from {BakPath} ({PendingCount} pending change(s)).",
                                BackupStateFilePath, _engine.PendingChanges.Count);
                            return;
                        }
                        catch (Exception bakEx) when (bakEx is not OperationCanceledException)
                        {
                            logger.LogError(bakEx, "Fallback state.json.bak also failed to parse; initializing safe default state.");
                        }
                    }

                    _engine = PolicyEngine.CreateRecommendedInitialState();
                    RefreshEngineCaches();
                    await PersistLockedAsync(CancellationToken.None);
                }
            }
            else if (File.Exists(BackupStateFilePath))
            {
                try
                {
                    var bakJson = await File.ReadAllTextAsync(BackupStateFilePath, cancellationToken);
                    _engine = PolicyEngineJson.DeserializeState(bakJson);
                    _pendingOnlineClockVerification = _engine.ClockAnchor?.PendingOnlineClockVerification ?? false;
                    await PersistLockedAsync(CancellationToken.None);
                    logger.LogWarning("Recovered missing state.json from {BakPath}.", BackupStateFilePath);
                    return;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "Failed to recover state.json from .bak; initializing safe default state.");
                }

                _engine = PolicyEngine.CreateRecommendedInitialState();
                _pendingOnlineClockVerification = false;
                await PersistLockedAsync(CancellationToken.None);
            }
            else
            {
                _engine = PolicyEngine.CreateRecommendedInitialState();
                _pendingOnlineClockVerification = false;
                await PersistLockedAsync(CancellationToken.None);
                logger.LogInformation("Initialized fresh CoreGuard state with recommended safe defaults at {Path}.", StateFilePath);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<T> ReadAsync<T>(Func<PolicyEngine, T> reader, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            return reader(_engine);
        }
        finally
        {
            _gate.Release();
        }
    }

    public Task<T> MutateAsync<T>(Func<PolicyEngine, T> mutator, CancellationToken cancellationToken) =>
        MutateAsync(mutator, static _ => true, cancellationToken);

    public async Task<T> MutateAsync<T>(
        Func<PolicyEngine, T> mutator,
        Func<T, bool> shouldPersist,
        CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var preMutationSnapshot = PolicyEngineJson.SerializeState(_engine);
            T result;
            try
            {
                result = mutator(_engine);
                if (_engine.ClockAnchor is not null)
                {
                    _pendingOnlineClockVerification = _engine.ClockAnchor.PendingOnlineClockVerification;
                }

                if (shouldPersist(result))
                {
                    await PersistLockedAsync(CancellationToken.None);
                    Volatile.Write(ref _statsDirty, 0);
                    Interlocked.Exchange(ref _lastStatsFlushTicks, DateTimeOffset.UtcNow.UtcTicks);
                }
                else
                {
                    RefreshEngineCaches();
                }
            }
            catch
            {
                // Roll back in-memory state if mutator or disk persistence failed so RAM and disk never diverge.
                _engine = PolicyEngineJson.DeserializeState(preMutationSnapshot);
                RefreshEngineCaches();
                throw;
            }

            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Fast path for high-frequency volatile counters (e.g. 1 Hz Block Set usage ticks) that do not
    /// modify PolicyConfiguration. Skips rollback JSON serialization and full-engine deep-cloning
    /// when `shouldPersist` returns `false`, while still persisting normally when `true`.
    /// </summary>
    public async Task<T> MutateVolatileAsync<T>(
        Func<PolicyEngine, T> mutator,
        Func<T, bool> shouldPersist,
        CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var result = mutator(_engine);
            if (shouldPersist(result))
            {
                await PersistLockedAsync(CancellationToken.None);
                Volatile.Write(ref _statsDirty, 0);
                Interlocked.Exchange(ref _lastStatsFlushTicks, DateTimeOffset.UtcNow.UtcTicks);
            }
            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SetPendingOnlineClockVerificationAsync(bool pending, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            _pendingOnlineClockVerification = pending;
            if (_engine.ClockAnchor is not null && _engine.ClockAnchor.PendingOnlineClockVerification != pending)
            {
                _engine.ClockAnchor = _engine.ClockAnchor with { PendingOnlineClockVerification = pending };
                await PersistLockedAsync(CancellationToken.None);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task RecordBlockedEventAsync(BlockedEventRecord record, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            _engine.Stats.Record(record);
            Volatile.Write(ref _statsDirty, 1);
            var nowTicks = DateTimeOffset.UtcNow.UtcTicks;
            var elapsed = TimeSpan.FromTicks(nowTicks - Interlocked.Read(ref _lastStatsFlushTicks));
            if (elapsed >= TimeSpan.FromSeconds(15))
            {
                await PersistLockedAsync(CancellationToken.None);
                Volatile.Write(ref _statsDirty, 0);
                Interlocked.Exchange(ref _lastStatsFlushTicks, nowTicks);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task FlushPendingStatsAsync(CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _statsDirty) == 0)
        {
            return;
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (Volatile.Read(ref _statsDirty) == 0)
            {
                return;
            }

            await PersistLockedAsync(CancellationToken.None);
            Volatile.Write(ref _statsDirty, 0);
            Interlocked.Exchange(ref _lastStatsFlushTicks, DateTimeOffset.UtcNow.UtcTicks);
        }
        finally
        {
            _gate.Release();
        }
    }

    public void RecordAgentHeartbeat(DateTimeOffset utcNow) =>
        RecordAgentHeartbeat(1, utcNow);

    public void RecordAgentHeartbeat(uint sessionId, DateTimeOffset utcNow)
    {
        _agentHeartbeatsBySession[sessionId] = utcNow.UtcTicks;
        Interlocked.Exchange(ref _lastAgentHeartbeatTicks, utcNow.UtcTicks);
    }

    public bool IsAgentConnectedForSession(uint sessionId, DateTimeOffset utcNow) =>
        _agentHeartbeatsBySession.TryGetValue(sessionId, out var ticks) &&
        (utcNow - new DateTimeOffset(ticks, TimeSpan.Zero)) <= TimeSpan.FromSeconds(30);

    public bool IsAgentConnected(DateTimeOffset utcNow)
    {
        if (LastAgentHeartbeatUtc is { } last && (utcNow - last) <= TimeSpan.FromSeconds(30))
        {
            return true;
        }

        foreach (var ticks in _agentHeartbeatsBySession.Values)
        {
            if ((utcNow - new DateTimeOffset(ticks, TimeSpan.Zero)) <= TimeSpan.FromSeconds(30))
            {
                return true;
            }
        }

        return false;
    }

    private async Task PersistLockedAsync(CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(StateDirectory);
        var tmpPath = StateFilePath + ".tmp";
        var json = PolicyEngineJson.SerializeState(_engine);
        var bytes = Encoding.UTF8.GetBytes(json);

        await using (var fs = new FileStream(
            tmpPath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 4096,
            FileOptions.WriteThrough))
        {
            await fs.WriteAsync(bytes, CancellationToken.None);
            fs.Flush(flushToDisk: true);
        }

        TryHardenFileAcl(tmpPath);

        if (File.Exists(StateFilePath))
        {
            File.Replace(tmpPath, StateFilePath, BackupStateFilePath, ignoreMetadataErrors: true);
            TryHardenFileAcl(BackupStateFilePath);
        }
        else
        {
            File.Move(tmpPath, StateFilePath, overwrite: true);
        }

        TryHardenFileAcl(StateFilePath);
        RefreshEngineCaches();
    }

    public void UnlockDataDirectoryForUninstall()
    {
        try
        {
            if (!Directory.Exists(StateDirectory))
            {
                return;
            }

            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

            var dirInfo = new DirectoryInfo(StateDirectory);
            var dirSec = dirInfo.GetAccessControl();
            try { dirSec.SetOwner(adminSid); } catch { /* Best-effort owner restore */ }
            dirSec.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
            dirSec.SetAccessRule(new FileSystemAccessRule(
                systemSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirSec.SetAccessRule(new FileSystemAccessRule(
                adminSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(dirSec);

            foreach (var subDirPath in Directory.EnumerateDirectories(StateDirectory, "*", SearchOption.AllDirectories))
            {
                try
                {
                    var subInfo = new DirectoryInfo(subDirPath);
                    var subSec = subInfo.GetAccessControl();
                    try { subSec.SetOwner(adminSid); } catch { /* Best-effort owner restore */ }
                    subSec.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
                    foreach (FileSystemAccessRule existingRule in subSec.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                    {
                        subSec.RemoveAccessRule(existingRule);
                    }
                    subSec.SetAccessRule(new FileSystemAccessRule(
                        systemSid,
                        FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AccessControlType.Allow));
                    subSec.SetAccessRule(new FileSystemAccessRule(
                        adminSid,
                        FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AccessControlType.Allow));
                    subInfo.SetAccessControl(subSec);
                }
                catch
                {
                    // Best-effort subdirectory unlock during uninstall.
                }
            }

            foreach (var filePath in Directory.EnumerateFiles(StateDirectory, "*", SearchOption.AllDirectories))
            {
                try
                {
                    var fi = new FileInfo(filePath);
                    var fSec = fi.GetAccessControl();
                    try { fSec.SetOwner(adminSid); } catch { /* Best-effort owner restore */ }
                    fSec.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
                    fSec.SetAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
                    fSec.SetAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, AccessControlType.Allow));
                    fi.SetAccessControl(fSec);
                }
                catch
                {
                    // Best-effort per-file unlock during uninstall.
                }
            }

            logger.LogInformation("Unlocked CoreGuard data directory ACLs at {Path} for authorized uninstall.", StateDirectory);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or IOException or PrivilegeNotHeldException)
        {
            logger.LogWarning(ex, "Could not unlock CoreGuard data directory {Path} during uninstall.", StateDirectory);
        }
    }

    private void TryHardenDirectoryAcl(string path)
    {
        try
        {
            var dirInfo = new DirectoryInfo(path);
            var security = dirInfo.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                security.RemoveAccessRule(rule);
            }

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            security.SetAccessRule(new FileSystemAccessRule(
                systemSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            security.SetAccessRule(new FileSystemAccessRule(
                adminSid,
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            dirInfo.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or IOException or PrivilegeNotHeldException)
        {
            logger.LogDebug(ex, "Skipping SYSTEM NTFS directory ACL hardening (requires elevated LocalSystem on Windows).");
        }
    }

    private void TryHardenFileAcl(string path)
    {
        try
        {
            var fileInfo = new FileInfo(path);
            var security = fileInfo.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                security.RemoveAccessRule(rule);
            }

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            security.SetAccessRule(new FileSystemAccessRule(
                systemSid,
                FileSystemRights.FullControl,
                AccessControlType.Allow));

            fileInfo.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or IOException or PrivilegeNotHeldException)
        {
            logger.LogDebug(ex, "Skipping SYSTEM NTFS file ACL hardening (requires elevated LocalSystem on Windows).");
        }
    }
}
