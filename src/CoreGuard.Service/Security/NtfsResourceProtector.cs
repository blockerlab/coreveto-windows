using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using CoreGuard.Core.Models;
using CoreGuard.Service.Platform;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace CoreGuard.Service.Security;

/// <summary>
/// Windows NTFS App &amp; Folder Protector mirroring coreguard-mac ResourceProtectorManager.swift.
/// Applies protected SYSTEM-owned Allow-only NTFS ACLs (never relying on Deny ACEs), walks ancestor
/// directories &amp; GetFinalPathNameByHandleW against reparse-point traversal,
/// verifies pinned Authenticode thumbprints on ProtectedApps, and restores ACLs when unprotected or uninstalled.
/// </summary>
public sealed class NtfsResourceProtector(
    ILogger<NtfsResourceProtector> logger,
    AuthenticodeVerifier authenticodeVerifier)
{
    private const uint FileReadAttributes = 0x0080;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint VolumeNameDos = 0x0;
    private const uint TokenAdjustPrivileges = 0x0020;
    private const uint TokenQuery = 0x0008;
    private const uint SePrivilegeEnabled = 0x00000002;
    private const int MaxChildResetEntries = 10_000;

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public Luid Luid;
        public uint Attributes;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTimeRaw
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint dwFileAttributes;
        public FileTimeRaw ftCreationTime;
        public FileTimeRaw ftLastAccessTime;
        public FileTimeRaw ftLastWriteTime;
        public uint dwVolumeSerialNumber;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint nNumberOfLinks;
        public uint nFileIndexHigh;
        public uint nFileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle hFile,
        out ByHandleFileInformation lpFileInformation);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport("kernel32.dll")]
    private static extern nint GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(nint processHandle, uint desiredAccess, out nint tokenHandle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValueW(string? lpSystemName, string lpName, out Luid lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(
        nint tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        ref TokenPrivileges newState,
        uint bufferLength,
        nint previousState,
        nint returnLength);
    private const string ManagedStatePath = @"SOFTWARE\CoreGuard\ManagedState";
    private const string ProtectedFoldersValueName = "ProtectedFolders";
    private const string ProtectedExecutablesValueName = "ProtectedExecutables";
    private static readonly TimeSpan PeriodicReapplyInterval = TimeSpan.FromMinutes(5);
    private readonly HashSet<string> _trackedProtectedFolders = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (FolderProtectionMode Mode, DateTimeOffset AppliedAtUtc)> _appliedFolderModes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _appliedExecutableLocks = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _trackedProtectedApps = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, SecurityIdentifier> _originalOwners = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastTamperEventUtc = new(StringComparer.OrdinalIgnoreCase);
    private bool _hasLoadedPersisted;
    private bool _privilegesEnabled;

    public void Reconcile(
        ResourceProtectionPolicy policy,
        DateTimeOffset nowUtc,
        bool isUninstallAuthorized,
        Action<string, string?, string?, string?>? onAppVerification = null,
        Action<BlockedEventRecord>? onTamperEvent = null)
    {
        LoadPersistedTrackingIfNeeded();
        var currentFolderPaths = policy.ProtectedFolders
            .Select(f => f.Path)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Automatically clear NTFS protection rules for any folder removed from ProtectedFolders.
        foreach (var removed in _trackedProtectedFolders.Where(p => !currentFolderPaths.Contains(p)).ToList())
        {
            if (!Directory.Exists(removed))
            {
                _trackedProtectedFolders.Remove(removed);
                _appliedFolderModes.Remove(removed);
                continue;
            }

            if (!IsSafeNonReparseTarget(removed, isDirectory: true, out var canonicalRemoved))
            {
                logger.LogWarning("Refused NTFS folder restore on unsafe or reparse target {Path}.", removed);
                _trackedProtectedFolders.Remove(removed);
                _appliedFolderModes.Remove(removed);
                continue;
            }

            if (TryClearFolderDenyRules(canonicalRemoved))
            {
                _trackedProtectedFolders.Remove(removed);
                _appliedFolderModes.Remove(removed);
            }
        }

        foreach (var folder in policy.ProtectedFolders)
        {
            if (!IsSafeNonReparseTarget(folder.Path, isDirectory: true, out var canonicalFolder) ||
                !Directory.Exists(canonicalFolder))
            {
                continue;
            }

            var folderUpdateActive = folder.UpdateWindowUntil is { } folderUntil && nowUtc < folderUntil;
            if (isUninstallAuthorized || folderUpdateActive)
            {
                var cleared = TryClearFolderDenyRules(canonicalFolder);
                if (isUninstallAuthorized && cleared)
                {
                    _trackedProtectedFolders.Remove(folder.Path);
                }
                else
                {
                    _trackedProtectedFolders.Add(folder.Path);
                }

                if (cleared)
                {
                    _appliedFolderModes.Remove(folder.Path);
                }
            }
            else
            {
                var needsApply = !_appliedFolderModes.TryGetValue(folder.Path, out var prev) ||
                                 prev.Mode != folder.Mode ||
                                 nowUtc - prev.AppliedAtUtc >= PeriodicReapplyInterval;
                if (needsApply)
                {
                    TryApplyFolderProtection(canonicalFolder, folder.Mode);
                    _appliedFolderModes[folder.Path] = (folder.Mode, nowUtc);
                }
                _trackedProtectedFolders.Add(folder.Path);
            }
        }

        var currentAppPaths = policy.ProtectedApps
            .Select(a => a.ExecutablePath)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var removedApp in _trackedProtectedApps.Where(p => !currentAppPaths.Contains(p)).ToList())
        {
            if (!File.Exists(removedApp))
            {
                _trackedProtectedApps.Remove(removedApp);
                _appliedExecutableLocks.Remove(removedApp);
                continue;
            }

            if (!IsSafeNonReparseTarget(removedApp, isDirectory: false, out var canonicalRemovedApp))
            {
                logger.LogWarning("Refused NTFS executable restore on unsafe or reparse target {Path}.", removedApp);
                _trackedProtectedApps.Remove(removedApp);
                _appliedExecutableLocks.Remove(removedApp);
                continue;
            }

            if (TryClearFileDenyRules(canonicalRemovedApp))
            {
                _trackedProtectedApps.Remove(removedApp);
                _appliedExecutableLocks.Remove(removedApp);
            }
        }

        foreach (var app in policy.ProtectedApps)
        {
            if (string.IsNullOrWhiteSpace(app.ExecutablePath))
            {
                continue;
            }

            var inUpdateWindow = app.UpdateWindowUntil is { } until && nowUtc < until;
            if (!File.Exists(app.ExecutablePath))
            {
                if (!isUninstallAuthorized && !inUpdateWindow)
                {
                    var warn = $"Protected executable missing: {app.DisplayName}.";
                    onAppVerification?.Invoke(app.Id, null, warn, null);
                    if (!_lastTamperEventUtc.TryGetValue(app.Id, out var lastEvt) || nowUtc - lastEvt > TimeSpan.FromMinutes(5))
                    {
                        _lastTamperEventUtc[app.Id] = nowUtc;
                        onTamperEvent?.Invoke(new BlockedEventRecord(
                            Guid.NewGuid(),
                            DateTimeOffset.Now,
                            BlockedEventKind.TamperAttempt,
                            app.DisplayName,
                            warn));
                    }
                }

                continue;
            }

            if (!IsSafeNonReparseTarget(app.ExecutablePath, isDirectory: false, out var canonicalExe))
            {
                continue;
            }

            var sig = authenticodeVerifier.VerifyFile(canonicalExe);
            if (string.IsNullOrWhiteSpace(app.PinnedAuthenticodeThumbprint) && sig.IsValidSignature)
            {
                onAppVerification?.Invoke(app.Id, sig.ThumbprintSha1, null, sig.SignerSubject);
            }

            var recentUpdateWindow = app.UpdateWindowUntil is { } pastUntil &&
                                     nowUtc >= pastUntil &&
                                     nowUtc - pastUntil <= TimeSpan.FromMinutes(10);
            if (!isUninstallAuthorized &&
                !inUpdateWindow &&
                !string.IsNullOrWhiteSpace(app.PinnedAuthenticodeThumbprint))
            {
                if (!sig.IsValidSignature ||
                    !string.Equals(sig.ThumbprintSha1, app.PinnedAuthenticodeThumbprint, StringComparison.OrdinalIgnoreCase))
                {
                    // After an authorized update window ends, if the updated binary is signed by the same pinned publisher,
                    // automatically re-pin the new certificate thumbprint instead of raising a false tamper alert.
                    if (recentUpdateWindow &&
                        sig.IsValidSignature &&
                        !string.IsNullOrWhiteSpace(app.PinnedPublisherCn) &&
                        !string.IsNullOrWhiteSpace(sig.SignerSubject) &&
                        string.Equals(app.PinnedPublisherCn, sig.SignerSubject, StringComparison.OrdinalIgnoreCase))
                    {
                        onAppVerification?.Invoke(app.Id, sig.ThumbprintSha1, null, sig.SignerSubject);
                    }
                    else
                    {
                        var warn = $"Authenticode mismatch on protected executable {app.DisplayName}.";
                        onAppVerification?.Invoke(app.Id, null, warn, null);
                        if (!_lastTamperEventUtc.TryGetValue(app.Id, out var lastEvt) || nowUtc - lastEvt > TimeSpan.FromMinutes(5))
                        {
                            _lastTamperEventUtc[app.Id] = nowUtc;
                            onTamperEvent?.Invoke(new BlockedEventRecord(
                                Guid.NewGuid(),
                                DateTimeOffset.Now,
                                BlockedEventKind.TamperAttempt,
                                app.DisplayName,
                                warn));
                        }
                    }
                }
                else if (!string.IsNullOrEmpty(app.LastUpdateVerificationWarning) ||
                         (string.IsNullOrWhiteSpace(app.PinnedPublisherCn) && !string.IsNullOrWhiteSpace(sig.SignerSubject)))
                {
                    onAppVerification?.Invoke(app.Id, null, null, sig.SignerSubject);
                }
            }

            if (isUninstallAuthorized || !app.ProtectExecutableImmutable || inUpdateWindow)
            {
                if (_appliedExecutableLocks.ContainsKey(app.ExecutablePath) || _trackedProtectedApps.Contains(app.ExecutablePath) || isUninstallAuthorized || inUpdateWindow)
                {
                    if (TryClearFileDenyRules(canonicalExe))
                    {
                        _appliedExecutableLocks.Remove(app.ExecutablePath);
                        if (isUninstallAuthorized || !app.ProtectExecutableImmutable)
                        {
                            _trackedProtectedApps.Remove(app.ExecutablePath);
                        }
                    }
                }
            }
            else
            {
                var needsExeApply = !_appliedExecutableLocks.TryGetValue(app.ExecutablePath, out var lastExeUtc) ||
                                    nowUtc - lastExeUtc >= PeriodicReapplyInterval;
                if (needsExeApply)
                {
                    TryApplyExecutableProtection(canonicalExe);
                    _appliedExecutableLocks[app.ExecutablePath] = nowUtc;
                }
                _trackedProtectedApps.Add(app.ExecutablePath);
            }
        }

        PersistTrackingState();
    }

    private void LoadPersistedTrackingIfNeeded()
    {
        if (_hasLoadedPersisted)
        {
            return;
        }

        _hasLoadedPersisted = true;
        try
        {
            using var key = NativeRegistry.LocalMachine().OpenSubKey(ManagedStatePath, writable: false);
            if (key?.GetValue(ProtectedFoldersValueName) is string[] folders)
            {
                foreach (var f in folders.Where(s => !string.IsNullOrWhiteSpace(s)))
                {
                    _trackedProtectedFolders.Add(f);
                }
            }

            if (key?.GetValue(ProtectedExecutablesValueName) is string[] exes)
            {
                foreach (var e in exes.Where(s => !string.IsNullOrWhiteSpace(s)))
                {
                    _trackedProtectedApps.Add(e);
                }
            }
        }
        catch
        {
            // Non-Windows or uninitialized registry.
        }
    }

    private void PersistTrackingState()
    {
        try
        {
            var lm = NativeRegistry.LocalMachine();
            if (_trackedProtectedFolders.Count == 0 && _trackedProtectedApps.Count == 0)
            {
                using var key = lm.OpenSubKey(ManagedStatePath, writable: true);
                key?.DeleteValue(ProtectedFoldersValueName, throwOnMissingValue: false);
                key?.DeleteValue(ProtectedExecutablesValueName, throwOnMissingValue: false);
                return;
            }

            using var writeKey = lm.CreateSubKey(ManagedStatePath, writable: true);
            if (_trackedProtectedFolders.Count == 0)
            {
                writeKey.DeleteValue(ProtectedFoldersValueName, throwOnMissingValue: false);
            }
            else
            {
                writeKey.SetValue(
                    ProtectedFoldersValueName,
                    _trackedProtectedFolders.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToArray(),
                    RegistryValueKind.MultiString);
            }

            if (_trackedProtectedApps.Count == 0)
            {
                writeKey.DeleteValue(ProtectedExecutablesValueName, throwOnMissingValue: false);
            }
            else
            {
                writeKey.SetValue(
                    ProtectedExecutablesValueName,
                    _trackedProtectedApps.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToArray(),
                    RegistryValueKind.MultiString);
            }
        }
        catch
        {
            // Best-effort persistence across service restarts.
        }
    }

    private static bool IsSafeProtectableExecutablePath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath) || rawPath.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        try
        {
            var full = Path.GetFullPath(rawPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (full.Length < 4 || !char.IsAsciiLetter(full[0]) || full[1] != ':' || full[2] != '\\')
            {
                return false;
            }

            var windowsRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrWhiteSpace(windowsRoot) &&
                full.StartsWith(windowsRoot.TrimEnd('\\') + @"\", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            return !full.Contains(@"\CoreGuard\", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static bool IsSafeNonReparseTarget(string rawPath, bool isDirectory, out string canonicalPath)
    {
        canonicalPath = rawPath;
        if (string.IsNullOrWhiteSpace(rawPath) || rawPath.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        if (isDirectory && !ResourceProtectionPolicy.IsSafeProtectableFolderPath(rawPath))
        {
            return false;
        }

        if (!isDirectory && !IsSafeProtectableExecutablePath(rawPath))
        {
            return false;
        }

        try
        {
            var full = Path.GetFullPath(rawPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            // Walk every path segment from root to target checking for reparse points (junctions/symlinks).
            var root = Path.GetPathRoot(full);
            if (string.IsNullOrEmpty(root))
            {
                return false;
            }

            var current = full;
            while (!string.IsNullOrEmpty(current) &&
                   current.Length > root.TrimEnd(Path.DirectorySeparatorChar).Length)
            {
                if (File.Exists(current) || Directory.Exists(current))
                {
                    if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    {
                        return false;
                    }
                }

                current = Path.GetDirectoryName(current) ?? string.Empty;
            }

            if (OperatingSystem.IsWindows())
            {
                // Open with FILE_FLAG_OPEN_REPARSE_POINT first so a race to a reparse target fails immediately.
                var flags = (isDirectory ? FileFlagBackupSemantics : 0) | FileFlagOpenReparsePoint;
                using var handle = CreateFileW(
                    full,
                    FileReadAttributes,
                    7, // FILE_SHARE_READ | WRITE | DELETE
                    nint.Zero,
                    3, // OPEN_EXISTING
                    flags,
                    nint.Zero);
                if (handle.IsInvalid)
                {
                    return false;
                }

                if (!GetFileInformationByHandle(handle, out var handleInfo) ||
                    (handleInfo.dwFileAttributes & 0x0400u) != 0)
                {
                    return false;
                }

                var buf = new char[1024];
                var len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, VolumeNameDos);
                if (len == 0 || len >= buf.Length)
                {
                    return false;
                }

                var finalPath = new string(buf, 0, (int)len);
                if (finalPath.StartsWith(@"\\?\", StringComparison.Ordinal))
                {
                    finalPath = finalPath[4..];
                }

                finalPath = finalPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                if (!string.Equals(finalPath, full, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                if (isDirectory && !ResourceProtectionPolicy.IsSafeProtectableFolderPath(finalPath))
                {
                    return false;
                }

                if (!isDirectory && !IsSafeProtectableExecutablePath(finalPath))
                {
                    return false;
                }

                canonicalPath = finalPath;
                return true;
            }

            canonicalPath = full;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void TryEnableTakeOwnershipAndRestorePrivileges()
    {
        if (_privilegesEnabled || !OperatingSystem.IsWindows())
        {
            return;
        }

        nint token = nint.Zero;
        try
        {
            if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out token) || token == nint.Zero)
            {
                return;
            }

            var okTakeOwnership = EnablePrivilege(token, "SeTakeOwnershipPrivilege");
            var okRestore = EnablePrivilege(token, "SeRestorePrivilege");
            _privilegesEnabled = okTakeOwnership && okRestore;
        }
        catch
        {
            // Best effort when not running as LocalSystem.
        }
        finally
        {
            if (token != nint.Zero)
            {
                CloseHandle(token);
            }
        }
    }

    private static bool EnablePrivilege(nint token, string privilegeName)
    {
        if (!LookupPrivilegeValueW(null, privilegeName, out var luid))
        {
            return false;
        }

        var tp = new TokenPrivileges
        {
            PrivilegeCount = 1,
            Luid = luid,
            Attributes = SePrivilegeEnabled
        };
        if (!AdjustTokenPrivileges(token, disableAllPrivileges: false, ref tp, 0, nint.Zero, nint.Zero))
        {
            return false;
        }

        return Marshal.GetLastWin32Error() == 0;
    }

    private void TryApplyFolderProtection(string folderPath, FolderProtectionMode mode)
    {
        try
        {
            if (!IsSafeNonReparseTarget(folderPath, isDirectory: true, out var canonicalFolder))
            {
                return;
            }

            TryEnableTakeOwnershipAndRestorePrivileges();
            var dirInfo = new DirectoryInfo(canonicalFolder);
            var acl = dirInfo.GetAccessControl();
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            if (acl.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier existingOwner &&
                !existingOwner.Equals(systemSid) &&
                !_originalOwners.ContainsKey(canonicalFolder))
            {
                _originalOwners[canonicalFolder] = existingOwner;
            }

            RemoveExistingDenyRules(acl, usersSid);
            RemoveExistingDenyRules(acl, adminsSid);
            acl.SetOwner(systemSid);
            acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                acl.RemoveAccessRule(rule);
            }

            const InheritanceFlags inheritAll = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            acl.SetAccessRule(new FileSystemAccessRule(
                systemSid, FileSystemRights.FullControl, inheritAll, PropagationFlags.None, AccessControlType.Allow));

            switch (mode)
            {
                case FolderProtectionMode.StrictImmutableVault:
                {
                    const FileSystemRights readOnly = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
                    acl.AddAccessRule(new FileSystemAccessRule(adminsSid, readOnly, inheritAll, PropagationFlags.None, AccessControlType.Allow));
                    acl.AddAccessRule(new FileSystemAccessRule(usersSid, readOnly, inheritAll, PropagationFlags.None, AccessControlType.Allow));
                    break;
                }

                case FolderProtectionMode.PreserveContentsAppendFriendly:
                {
                    // Allow listing/reading everywhere and creating new files in directories, while disallowing deletion,
                    // ACL changes, and modifying/appending/attributing existing child files.
                    const FileSystemRights readOnly = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
                    const FileSystemRights dirCreateFiles = readOnly | FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories;
                    acl.AddAccessRule(new FileSystemAccessRule(
                        adminsSid, dirCreateFiles, InheritanceFlags.ContainerInherit, PropagationFlags.None, AccessControlType.Allow));
                    acl.AddAccessRule(new FileSystemAccessRule(
                        usersSid, dirCreateFiles, InheritanceFlags.ContainerInherit, PropagationFlags.None, AccessControlType.Allow));
                    acl.AddAccessRule(new FileSystemAccessRule(
                        adminsSid, readOnly, InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Allow));
                    acl.AddAccessRule(new FileSystemAccessRule(
                        usersSid, readOnly, InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Allow));
                    break;
                }

                default: // PreventFolderDeleteAllowAppWrites
                {
                    // Apps can create and edit files, while Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership are omitted.
                    const FileSystemRights writeNoDelete = FileSystemRights.ReadAndExecute | FileSystemRights.Write | FileSystemRights.Synchronize;
                    acl.AddAccessRule(new FileSystemAccessRule(adminsSid, writeNoDelete, inheritAll, PropagationFlags.None, AccessControlType.Allow));
                    acl.AddAccessRule(new FileSystemAccessRule(usersSid, writeNoDelete, inheritAll, PropagationFlags.None, AccessControlType.Allow));
                    break;
                }
            }

            dirInfo.SetAccessControl(acl);
            ResetNonReparseChildrenToInherit(canonicalFolder, systemSid, restoreOwner: null);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or PrivilegeNotHeldException)
        {
            logger.LogDebug(ex, "Skipping NTFS folder ACL lock on {Path}.", folderPath);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to apply NTFS folder protection on {Path}.", folderPath);
        }
    }

    private bool TryClearFolderDenyRules(string folderPath)
    {
        try
        {
            if (!IsSafeNonReparseTarget(folderPath, isDirectory: true, out var canonicalFolder))
            {
                return false;
            }

            TryEnableTakeOwnershipAndRestorePrivileges();
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var restoreOwner = _originalOwners.TryGetValue(canonicalFolder, out var trackedOwner)
                ? trackedOwner
                : adminsSid;

            var dirInfo = new DirectoryInfo(canonicalFolder);
            var acl = dirInfo.GetAccessControl();
            if (acl.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier curOwner && curOwner.Equals(systemSid))
            {
                acl.SetOwner(restoreOwner);
            }

            RemoveExistingDenyRules(acl, new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null));
            RemoveExistingDenyRules(acl, adminsSid);
            acl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                acl.RemoveAccessRule(rule);
            }

            dirInfo.SetAccessControl(acl);
            ResetNonReparseChildrenToInherit(canonicalFolder, systemSid, restoreOwner);
            _originalOwners.Remove(canonicalFolder);
            return true;
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not clear NTFS folder protection on {Path}.", folderPath);
            return false;
        }
    }

    private void ResetNonReparseChildrenToInherit(string rootFolder, SecurityIdentifier systemSid, SecurityIdentifier? restoreOwner)
    {
        var queue = new Queue<string>();
        queue.Enqueue(rootFolder);
        var processed = 0;

        while (queue.Count > 0 && processed < MaxChildResetEntries)
        {
            var dir = queue.Dequeue();
            IEnumerable<string> children;
            try
            {
                children = Directory.EnumerateFileSystemEntries(dir);
            }
            catch
            {
                continue;
            }

            foreach (var child in children)
            {
                if (processed >= MaxChildResetEntries)
                {
                    break;
                }

                try
                {
                    var attrs = File.GetAttributes(child);
                    if ((attrs & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }

                    processed++;
                    if ((attrs & FileAttributes.Directory) != 0)
                    {
                        var childDir = new DirectoryInfo(child);
                        var childAcl = childDir.GetAccessControl();
                        if (restoreOwner is null)
                        {
                            childAcl.SetOwner(systemSid);
                            childAcl.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
                        }
                        else
                        {
                            if (childAcl.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier co && co.Equals(systemSid))
                            {
                                childAcl.SetOwner(restoreOwner);
                            }

                            childAcl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
                        }

                        foreach (FileSystemAccessRule rule in childAcl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                        {
                            childAcl.RemoveAccessRule(rule);
                        }

                        childDir.SetAccessControl(childAcl);
                        queue.Enqueue(child);
                    }
                    else
                    {
                        var childFile = new FileInfo(child);
                        var childAcl = childFile.GetAccessControl();
                        if (restoreOwner is null)
                        {
                            childAcl.SetOwner(systemSid);
                            childAcl.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
                        }
                        else
                        {
                            if (childAcl.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier co && co.Equals(systemSid))
                            {
                                childAcl.SetOwner(restoreOwner);
                            }

                            childAcl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
                        }

                        foreach (FileSystemAccessRule rule in childAcl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                        {
                            childAcl.RemoveAccessRule(rule);
                        }

                        childFile.SetAccessControl(childAcl);
                    }
                }
                catch
                {
                    // Skip individual locked/inaccessible child entries without aborting the folder lock.
                }
            }
        }
    }

    private void TryApplyExecutableProtection(string executablePath)
    {
        try
        {
            if (!IsSafeNonReparseTarget(executablePath, isDirectory: false, out var canonicalExe))
            {
                return;
            }

            TryEnableTakeOwnershipAndRestorePrivileges();
            var fileInfo = new FileInfo(canonicalExe);
            var acl = fileInfo.GetAccessControl();
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            if (acl.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier existingOwner &&
                !existingOwner.Equals(systemSid) &&
                !_originalOwners.ContainsKey(canonicalExe))
            {
                _originalOwners[canonicalExe] = existingOwner;
            }

            RemoveExistingDenyRules(acl, usersSid);
            RemoveExistingDenyRules(acl, adminsSid);
            acl.SetOwner(systemSid);
            acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                acl.RemoveAccessRule(rule);
            }

            const FileSystemRights readOnly = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
            acl.SetAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            acl.SetAccessRule(new FileSystemAccessRule(adminsSid, readOnly, AccessControlType.Allow));
            acl.SetAccessRule(new FileSystemAccessRule(usersSid, readOnly, AccessControlType.Allow));
            fileInfo.SetAccessControl(acl);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or PrivilegeNotHeldException)
        {
            logger.LogDebug(ex, "Skipping NTFS executable ACL lock on {Path}.", executablePath);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to apply NTFS executable protection on {Path}.", executablePath);
        }
    }

    private bool TryClearFileDenyRules(string executablePath)
    {
        try
        {
            if (!IsSafeNonReparseTarget(executablePath, isDirectory: false, out var canonicalExe))
            {
                return false;
            }

            TryEnableTakeOwnershipAndRestorePrivileges();
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var restoreOwner = _originalOwners.TryGetValue(canonicalExe, out var trackedOwner)
                ? trackedOwner
                : adminsSid;

            var fileInfo = new FileInfo(canonicalExe);
            var acl = fileInfo.GetAccessControl();
            if (acl.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier curOwner && curOwner.Equals(systemSid))
            {
                acl.SetOwner(restoreOwner);
            }

            RemoveExistingDenyRules(acl, new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null));
            RemoveExistingDenyRules(acl, adminsSid);
            acl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                acl.RemoveAccessRule(rule);
            }

            fileInfo.SetAccessControl(acl);
            _originalOwners.Remove(canonicalExe);
            return true;
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not clear NTFS executable protection on {Path}.", executablePath);
            return false;
        }
    }

    private static void RemoveExistingDenyRules(FileSystemSecurity acl, SecurityIdentifier sid)
    {
        var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType == AccessControlType.Deny && rule.IdentityReference.Equals(sid))
            {
                acl.RemoveAccessRule(rule);
            }
        }
    }
}
