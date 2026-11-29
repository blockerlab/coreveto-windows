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
    private PolicyEngine _engine = new();
    private long _lastAgentHeartbeatTicks = -1;
    private volatile bool _wfpActive;
    private volatile bool _localDnsActive;
    private volatile bool _pendingOnlineClockVerification;

    public bool PendingOnlineClockVerification
    {
        get => _pendingOnlineClockVerification;
        set => _pendingOnlineClockVerification = value;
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
                            await PersistLockedAsync(cancellationToken);
                            logger.LogWarning("Recovered CoreGuard state from {BakPath} ({PendingCount} pending change(s)).",
                                BackupStateFilePath, _engine.PendingChanges.Count);
                            return;
                        }
                        catch (Exception bakEx) when (bakEx is not OperationCanceledException)
                        {
                            logger.LogError(bakEx, "Fallback state.json.bak also failed to parse; initializing clean state.");
                        }
                    }

                    _engine = new PolicyEngine();
                    await PersistLockedAsync(cancellationToken);
                }
            }
            else if (File.Exists(BackupStateFilePath))
            {
                try
                {
                    var bakJson = await File.ReadAllTextAsync(BackupStateFilePath, cancellationToken);
                    _engine = PolicyEngineJson.DeserializeState(bakJson);
                    await PersistLockedAsync(cancellationToken);
                    logger.LogWarning("Recovered missing state.json from {BakPath}.", BackupStateFilePath);
                    return;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "Failed to recover state.json from .bak; initializing fresh state.");
                }

                _engine = new PolicyEngine();
                await PersistLockedAsync(cancellationToken);
            }
            else
            {
                _engine = PolicyEngine.CreateRecommendedInitialState();
                await PersistLockedAsync(cancellationToken);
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
                if (shouldPersist(result))
                {
                    await PersistLockedAsync(cancellationToken);
                }
            }
            catch
            {
                // Roll back in-memory state if mutator or disk persistence failed so RAM and disk never diverge.
                _engine = PolicyEngineJson.DeserializeState(preMutationSnapshot);
                throw;
            }

            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void RecordAgentHeartbeat(DateTimeOffset utcNow) =>
        Interlocked.Exchange(ref _lastAgentHeartbeatTicks, utcNow.UtcTicks);

    public bool IsAgentConnected(DateTimeOffset utcNow) =>
        LastAgentHeartbeatUtc is { } last && (utcNow - last) <= TimeSpan.FromSeconds(30);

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
            await fs.WriteAsync(bytes, cancellationToken);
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
