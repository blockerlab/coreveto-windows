using System.Security.AccessControl;
using System.Security.Principal;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Security;

/// <summary>
/// Windows NTFS App &amp; Folder Protector mirroring coreguard-mac ResourceProtectorManager.swift.
/// Applies SYSTEM-managed Deny-Delete / Deny-Write NTFS ACLs on user-chosen folders &amp; executables
/// while rejecting OS/profile roots and automatically restoring ACLs when folders are unprotected or uninstalled.
/// </summary>
public sealed class NtfsResourceProtector(ILogger<NtfsResourceProtector> logger)
{
    private readonly HashSet<string> _trackedProtectedFolders = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _trackedProtectedApps = new(StringComparer.OrdinalIgnoreCase);

    public void Reconcile(ResourceProtectionPolicy policy, DateTimeOffset nowUtc, bool isUninstallAuthorized)
    {
        var currentFolderPaths = policy.ProtectedFolders
            .Select(f => f.Path)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Automatically clear NTFS Deny rules for any folder removed from ProtectedFolders.
        foreach (var removed in _trackedProtectedFolders.Where(p => !currentFolderPaths.Contains(p)).ToList())
        {
            if (Directory.Exists(removed))
            {
                TryClearFolderDenyRules(removed);
            }

            _trackedProtectedFolders.Remove(removed);
        }

        foreach (var folder in policy.ProtectedFolders)
        {
            if (!ResourceProtectionPolicy.IsSafeProtectableFolderPath(folder.Path) || !Directory.Exists(folder.Path))
            {
                continue;
            }

            if (isUninstallAuthorized)
            {
                TryClearFolderDenyRules(folder.Path);
                _trackedProtectedFolders.Remove(folder.Path);
            }
            else
            {
                TryApplyFolderProtection(folder.Path, folder.Mode);
                _trackedProtectedFolders.Add(folder.Path);
            }
        }

        var currentAppPaths = policy.ProtectedApps
            .Select(a => a.ExecutablePath)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var removedApp in _trackedProtectedApps.Where(p => !currentAppPaths.Contains(p)).ToList())
        {
            if (File.Exists(removedApp))
            {
                TryClearFileDenyRules(removedApp);
            }

            _trackedProtectedApps.Remove(removedApp);
        }

        foreach (var app in policy.ProtectedApps)
        {
            if (string.IsNullOrWhiteSpace(app.ExecutablePath) || !File.Exists(app.ExecutablePath))
            {
                continue;
            }

            var inUpdateWindow = app.UpdateWindowUntil is { } until && nowUtc < until;
            if (isUninstallAuthorized || !app.ProtectExecutableImmutable || inUpdateWindow)
            {
                TryClearFileDenyRules(app.ExecutablePath);
            }
            else
            {
                TryApplyExecutableProtection(app.ExecutablePath);
                _trackedProtectedApps.Add(app.ExecutablePath);
            }
        }
    }

    private void TryApplyFolderProtection(string folderPath, FolderProtectionMode mode)
    {
        try
        {
            var dirInfo = new DirectoryInfo(folderPath);
            var acl = dirInfo.GetAccessControl();
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            RemoveExistingDenyRules(acl, usersSid);
            RemoveExistingDenyRules(acl, adminsSid);

            switch (mode)
            {
                case FolderProtectionMode.StrictImmutableVault:
                {
                    const FileSystemRights denyAll = FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles;
                    const InheritanceFlags inheritAll = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                    acl.AddAccessRule(new FileSystemAccessRule(usersSid, denyAll, inheritAll, PropagationFlags.None, AccessControlType.Deny));
                    acl.AddAccessRule(new FileSystemAccessRule(adminsSid, denyAll, inheritAll, PropagationFlags.None, AccessControlType.Deny));
                    break;
                }

                case FolderProtectionMode.PreserveContentsAppendFriendly:
                {
                    // Allow creating new files in the directory (do NOT deny WriteData/CreateFiles on folders),
                    // while denying deletion everywhere AND denying overwriting existing child files.
                    const FileSystemRights denyDelete = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles;
                    const InheritanceFlags inheritAll = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                    acl.AddAccessRule(new FileSystemAccessRule(usersSid, denyDelete, inheritAll, PropagationFlags.None, AccessControlType.Deny));
                    acl.AddAccessRule(new FileSystemAccessRule(adminsSid, denyDelete, inheritAll, PropagationFlags.None, AccessControlType.Deny));

                    acl.AddAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.WriteData, InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Deny));
                    acl.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.WriteData, InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Deny));
                    break;
                }

                default: // PreventFolderDeleteAllowAppWrites
                {
                    // Apps can create and edit files, while deleting the folder or its files/subfolders is denied.
                    const FileSystemRights denyDelete = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles;
                    const InheritanceFlags inheritAll = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                    acl.AddAccessRule(new FileSystemAccessRule(usersSid, denyDelete, inheritAll, PropagationFlags.None, AccessControlType.Deny));
                    acl.AddAccessRule(new FileSystemAccessRule(adminsSid, denyDelete, inheritAll, PropagationFlags.None, AccessControlType.Deny));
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

    private void TryClearFolderDenyRules(string folderPath)
    {
        try
        {
            var dirInfo = new DirectoryInfo(folderPath);
            var acl = dirInfo.GetAccessControl();
            RemoveExistingDenyRules(acl, new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null));
            RemoveExistingDenyRules(acl, new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            dirInfo.SetAccessControl(acl);
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not clear NTFS folder deny rules on {Path}.", folderPath);
        }
    }

    private void TryApplyExecutableProtection(string executablePath)
    {
        try
        {
            var fileInfo = new FileInfo(executablePath);
            var acl = fileInfo.GetAccessControl();
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            RemoveExistingDenyRules(acl, usersSid);
            RemoveExistingDenyRules(acl, adminsSid);

            const FileSystemRights denyRights = FileSystemRights.Write | FileSystemRights.Delete;
            acl.AddAccessRule(new FileSystemAccessRule(usersSid, denyRights, AccessControlType.Deny));
            acl.AddAccessRule(new FileSystemAccessRule(adminsSid, denyRights, AccessControlType.Deny));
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

    private void TryClearFileDenyRules(string executablePath)
    {
        try
        {
            var fileInfo = new FileInfo(executablePath);
            var acl = fileInfo.GetAccessControl();
            RemoveExistingDenyRules(acl, new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null));
            RemoveExistingDenyRules(acl, new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            fileInfo.SetAccessControl(acl);
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not clear NTFS executable deny rules on {Path}.", executablePath);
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
