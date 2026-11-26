using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Security;

/// <summary>
/// Windows NTFS App &amp; Folder Protector mirroring coreguard-mac ResourceProtectorManager.swift.
/// Applies SYSTEM-managed Deny-Delete / Deny-Write NTFS ACLs on user-chosen folders &amp; executables
/// while rejecting OS/profile roots and supporting Authenticode signer thumbprint verification.
/// </summary>
public sealed class NtfsResourceProtector(ILogger<NtfsResourceProtector> logger)
{
    public void Reconcile(ResourceProtectionPolicy policy, DateTimeOffset nowUtc, bool isUninstallAuthorized)
    {
        foreach (var folder in policy.ProtectedFolders)
        {
            if (!ResourceProtectionPolicy.IsSafeProtectableFolderPath(folder.Path) || !Directory.Exists(folder.Path))
            {
                continue;
            }

            if (isUninstallAuthorized)
            {
                TryClearFolderDenyRules(folder.Path);
            }
            else
            {
                TryApplyFolderProtection(folder.Path, folder.Mode);
            }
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
            }
        }
    }

    public static string? TryReadAuthenticodeThumbprint(string executablePath)
    {
        try
        {
            if (!File.Exists(executablePath))
            {
                return null;
            }

            using var cert = X509CertificateLoader.LoadCertificateFromFile(executablePath);
            return cert.Thumbprint;
        }
        catch (Exception)
        {
            return null;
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

            var denyRights = mode switch
            {
                FolderProtectionMode.StrictImmutableVault =>
                    FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles,
                FolderProtectionMode.PreserveContentsAppendFriendly =>
                    FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.WriteData,
                _ => FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles
            };

            var inheritance = mode == FolderProtectionMode.PreventFolderDeleteAllowAppWrites
                ? InheritanceFlags.None
                : InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

            acl.AddAccessRule(new FileSystemAccessRule(usersSid, denyRights, inheritance, PropagationFlags.None, AccessControlType.Deny));
            acl.AddAccessRule(new FileSystemAccessRule(adminsSid, denyRights, inheritance, PropagationFlags.None, AccessControlType.Deny));
            dirInfo.SetAccessControl(acl);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException)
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
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException)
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
