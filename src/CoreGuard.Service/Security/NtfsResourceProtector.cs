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
    private const uint VolumeNameDos = 0x0;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);
    private const string ManagedStatePath = @"SOFTWARE\CoreGuard\ManagedState";
    private const string ProtectedFoldersValueName = "ProtectedFolders";
    private const string ProtectedExecutablesValueName = "ProtectedExecutables";
    private static readonly TimeSpan PeriodicReapplyInterval = TimeSpan.FromMinutes(5);
    private readonly HashSet<string> _trackedProtectedFolders = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (FolderProtectionMode Mode, DateTimeOffset AppliedAtUtc)> _appliedFolderModes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _appliedExecutableLocks = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _trackedProtectedApps = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastTamperEventUtc = new(StringComparer.OrdinalIgnoreCase);
    private bool _hasLoadedPersisted;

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
            var cleared = !Directory.Exists(removed) || TryClearFolderDenyRules(removed);
            if (cleared)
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
            var cleared = !File.Exists(removedApp) || TryClearFileDenyRules(removedApp);
            if (cleared)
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

    private static bool IsSafeNonReparseTarget(string rawPath, bool isDirectory, out string canonicalPath)
    {
        canonicalPath = rawPath;
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return false;
        }

        if (isDirectory && !ResourceProtectionPolicy.IsSafeProtectableFolderPath(rawPath))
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
                using var handle = CreateFileW(
                    full,
                    FileReadAttributes,
                    7, // FILE_SHARE_READ | WRITE | DELETE
                    nint.Zero,
                    3, // OPEN_EXISTING
                    isDirectory ? FileFlagBackupSemantics : 0,
                    nint.Zero);
                if (!handle.IsInvalid)
                {
                    var buf = new char[1024];
                    var len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, VolumeNameDos);
                    if (len > 0 && len < buf.Length)
                    {
                        var finalPath = new string(buf, 0, (int)len);
                        if (finalPath.StartsWith(@"\\?\", StringComparison.Ordinal))
                        {
                            finalPath = finalPath[4..];
                        }

                        if (isDirectory && !ResourceProtectionPolicy.IsSafeProtectableFolderPath(finalPath))
                        {
                            return false;
                        }

                        canonicalPath = finalPath;
                        return true;
                    }
                }
            }

            canonicalPath = full;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void TryApplyFolderProtection(string folderPath, FolderProtectionMode mode)
    {
        try
        {
            var dirInfo = new DirectoryInfo(folderPath);
            var acl = dirInfo.GetAccessControl();
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            RemoveExistingDenyRules(acl, usersSid);
            RemoveExistingDenyRules(acl, adminsSid);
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
            var dirInfo = new DirectoryInfo(folderPath);
            var acl = dirInfo.GetAccessControl();
            RemoveExistingDenyRules(acl, new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null));
            RemoveExistingDenyRules(acl, new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            acl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                acl.RemoveAccessRule(rule);
            }

            dirInfo.SetAccessControl(acl);
            return true;
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not clear NTFS folder protection on {Path}.", folderPath);
            return false;
        }
    }

    private void TryApplyExecutableProtection(string executablePath)
    {
        try
        {
            var fileInfo = new FileInfo(executablePath);
            var acl = fileInfo.GetAccessControl();
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            RemoveExistingDenyRules(acl, usersSid);
            RemoveExistingDenyRules(acl, adminsSid);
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
            var fileInfo = new FileInfo(executablePath);
            var acl = fileInfo.GetAccessControl();
            RemoveExistingDenyRules(acl, new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null));
            RemoveExistingDenyRules(acl, new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            acl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                acl.RemoveAccessRule(rule);
            }

            fileInfo.SetAccessControl(acl);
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
