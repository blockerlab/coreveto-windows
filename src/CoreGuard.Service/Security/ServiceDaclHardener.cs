using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using CoreGuard.Core;
using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using CoreGuard.Service.Platform;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;

namespace CoreGuard.Service.Security;

/// <summary>
/// Hardens CoreGuardService's Service Control Manager DACL via SetServiceObjectSecurity
/// AND hardens HKLM\SYSTEM\CurrentControlSet\Services\CoreGuardService + SafeBoot registry key ACLs
/// (denying write/Start=4 tampering by Administrators) so neither `sc stop` nor `reg add ... /v Start /d 4`
/// can disable CoreGuardService while locked. Automatically restores standard DACLs when disabled or on uninstall.
/// </summary>
public sealed class ServiceDaclHardener(ILogger<ServiceDaclHardener> logger)
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ReadControl = 0x00020000;
    private const uint WriteDac = 0x00040000;
    private const uint WriteOwner = 0x00080000;
    private const uint SddlRevision1 = 1;
    private static readonly string ServiceRegistryKeyPath = $@"SYSTEM\CurrentControlSet\Services\{CoreGuardConstants.ServiceName}";

    private bool? _lastHardenedState;
    private bool? _lastSafeBootState;
    private bool? _lastSafeBootHardened;
    private bool? _lastInstallDirHardened;
    private bool? _lastWatchdogHardened;

    public void InvalidateCache()
    {
        _lastHardenedState = null;
        _lastSafeBootState = null;
        _lastSafeBootHardened = null;
        _lastInstallDirHardened = null;
        _lastWatchdogHardened = null;
    }

    public void Reconcile(ShieldProtectionPolicy shields, bool isUninstallAuthorized)
    {
        var shouldHarden = shields.ServiceDaclHardeningEnabled && !isUninstallAuthorized;
        if (_lastHardenedState != shouldHarden)
        {
            var scmOk = ApplyServiceDacl(
                shouldHarden ? ServiceHardeningDefinitions.HardenedServiceSddl : ServiceHardeningDefinitions.StandardServiceSddl,
                hardenOwner: shouldHarden);
            var regOk = ApplyRegistryKeyAcl(ServiceRegistryKeyPath, harden: shouldHarden);

            if (scmOk && regOk)
            {
                _lastHardenedState = shouldHarden;
            }
        }

        var shouldHardenInstallDir = shields.ServiceDaclHardeningEnabled && !isUninstallAuthorized;
        if (_lastInstallDirHardened != shouldHardenInstallDir)
        {
            ApplyInstallDirectoryAcl(harden: shouldHardenInstallDir);
            _lastInstallDirHardened = shouldHardenInstallDir;
        }

        var shouldRegisterSafeBoot =
            (shields.SafeModeRegistrationEnabled || shields.ProtectRecoveryAndBootEntryWhenLocked) &&
            !isUninstallAuthorized;
        var wantSafeBootHardened = shouldHarden && shouldRegisterSafeBoot;
        if (_lastSafeBootState != shouldRegisterSafeBoot || _lastSafeBootHardened != wantSafeBootHardened)
        {
            var sbOk = ApplySafeBootRegistration(shouldRegisterSafeBoot, hardenAcl: wantSafeBootHardened);
            if (sbOk)
            {
                _lastSafeBootState = shouldRegisterSafeBoot;
                _lastSafeBootHardened = wantSafeBootHardened;
            }
        }

        ReconcileWatchdogScheduledTask(hardenAcl: shouldHarden, isUninstallAuthorized: isUninstallAuthorized);
    }

    private unsafe bool ApplyServiceDacl(string sddl, bool hardenOwner)
    {
        try
        {
            using var scm = PInvoke.OpenSCManager(null, null, ScManagerConnect);
            if (scm.IsInvalid)
            {
                logger.LogDebug("OpenSCManager failed (Win32={Err}).", Marshal.GetLastWin32Error());
                return false;
            }

            var svc = PInvoke.OpenService(scm, CoreGuardConstants.ServiceName, ReadControl | WriteDac | WriteOwner);
            var includeOwner = !svc.IsInvalid;
            if (svc.IsInvalid)
            {
                svc = PInvoke.OpenService(scm, CoreGuardConstants.ServiceName, ReadControl | WriteDac);
            }

            if (svc.IsInvalid)
            {
                logger.LogDebug("OpenService({Name}) failed (Win32={Err}).",
                    CoreGuardConstants.ServiceName, Marshal.GetLastWin32Error());
                return false;
            }

            using (svc)
            {
                var effectiveSddl = includeOwner
                    ? (hardenOwner ? "O:SY" : "O:BA") + sddl
                    : sddl;
                if (!PInvoke.ConvertStringSecurityDescriptorToSecurityDescriptor(effectiveSddl, SddlRevision1, out var sd))
                {
                    logger.LogWarning("ConvertStringSecurityDescriptorToSecurityDescriptor failed (Win32={Err}).",
                        Marshal.GetLastWin32Error());
                    return false;
                }

                try
                {
                    var secInfo = includeOwner
                        ? OBJECT_SECURITY_INFORMATION.DACL_SECURITY_INFORMATION | OBJECT_SECURITY_INFORMATION.OWNER_SECURITY_INFORMATION
                        : OBJECT_SECURITY_INFORMATION.DACL_SECURITY_INFORMATION;
                    if (PInvoke.SetServiceObjectSecurity(svc, secInfo, sd))
                    {
                        logger.LogInformation("Applied Service DACL policy to {Service}.", CoreGuardConstants.ServiceName);
                        return true;
                    }

                    logger.LogWarning("SetServiceObjectSecurity failed (Win32={Err}).", Marshal.GetLastWin32Error());
                    return false;
                }
                finally
                {
                    if (sd.Value is not null)
                    {
                        PInvoke.LocalFree(new HLOCAL(sd.Value));
                    }
                }
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
        {
            logger.LogDebug(ex, "SCM DACL API unavailable on non-Windows host.");
            return true;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to update CoreGuardService DACL.");
            return false;
        }
    }

    private bool ApplySafeBootRegistration(bool register, bool hardenAcl)
    {
        string[] paths =
        [
            ServiceHardeningDefinitions.SafeBootMinimalKeyPath,
            ServiceHardeningDefinitions.SafeBootNetworkKeyPath
        ];

        var allOk = true;
        foreach (var path in paths)
        {
            try
            {
                var lm = NativeRegistry.LocalMachine();
                if (register)
                {
                    using var key = lm.CreateSubKey(path, writable: true);
                    if (!string.Equals(key.GetValue(string.Empty) as string, "Service", StringComparison.Ordinal))
                    {
                        key.SetValue(string.Empty, "Service", RegistryValueKind.String);
                    }

                    allOk &= ApplyRegistryKeyAcl(path, harden: hardenAcl);
                }
                else
                {
                    // Restore writable ACL before deleting so cleanup never fails with AccessDenied.
                    ApplyRegistryKeyAcl(path, harden: false);
                    lm.DeleteSubKeyTree(path, throwOnMissingSubKey: false);
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException)
            {
                logger.LogDebug(ex, "Skipping SafeBoot key update for {Path}.", path);
            }
            catch (Exception ex)
            {
                allOk = false;
                logger.LogWarning(ex, "Failed to update SafeBoot key {Path}.", path);
            }
        }

        return allOk;
    }

    private bool ApplyRegistryKeyAcl(string subKeyPath, bool harden)
    {
        try
        {
            var lm = NativeRegistry.LocalMachine();
            var rights = RegistryRights.ReadPermissions | RegistryRights.ChangePermissions | RegistryRights.TakeOwnership;
            using var key = lm.OpenSubKey(subKeyPath, RegistryKeyPermissionCheck.ReadWriteSubTree, rights)
                            ?? lm.OpenSubKey(subKeyPath, RegistryKeyPermissionCheck.ReadWriteSubTree,
                                RegistryRights.ReadPermissions | RegistryRights.ChangePermissions);
            if (key is null)
            {
                return false;
            }

            var sec = key.GetAccessControl();
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            if (IsRegistryKeyAclAlreadyMatching(sec, harden, systemSid, adminSid))
            {
                return true;
            }

            if (harden)
            {
                try { sec.SetOwner(systemSid); } catch { /* Best-effort owner hardening */ }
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
            }
            else
            {
                try { sec.SetOwner(adminSid); } catch { /* Best-effort owner restore */ }
                sec.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
                foreach (RegistryAccessRule existing in sec.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                {
                    sec.RemoveAccessRule(existing);
                }
                sec.SetAccessRule(new RegistryAccessRule(
                    adminSid,
                    RegistryRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            key.SetAccessControl(sec);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or PrivilegeNotHeldException)
        {
            logger.LogDebug(ex, "Skipping registry ACL update for HKLM\\{Path}.", subKeyPath);
            return ex is PlatformNotSupportedException;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to update registry ACL for HKLM\\{Path}.", subKeyPath);
            return false;
        }
    }

    private static bool IsRegistryKeyAclAlreadyMatching(
        RegistrySecurity sec,
        bool harden,
        SecurityIdentifier systemSid,
        SecurityIdentifier adminSid)
    {
        var currentOwner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        var rules = sec.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));

        if (!harden)
        {
            if (sec.AreAccessRulesProtected || (currentOwner is not null && !currentOwner.Equals(adminSid)))
            {
                return false;
            }

            foreach (RegistryAccessRule rule in rules)
            {
                if (rule.AccessControlType == AccessControlType.Allow &&
                    rule.IdentityReference.Equals(adminSid) &&
                    !rule.RegistryRights.HasFlag(RegistryRights.FullControl))
                {
                    return false;
                }
            }

            return true;
        }

        if (!sec.AreAccessRulesProtected || (currentOwner is not null && !currentOwner.Equals(systemSid)))
        {
            return false;
        }

        var hasSystemFull = false;
        var hasAdminRead = false;
        foreach (RegistryAccessRule rule in rules)
        {
            if (rule.AccessControlType != AccessControlType.Allow)
            {
                return false;
            }

            if (rule.IdentityReference.Equals(systemSid) && rule.RegistryRights.HasFlag(RegistryRights.FullControl))
            {
                hasSystemFull = true;
            }
            else if (rule.IdentityReference.Equals(adminSid) &&
                     (rule.RegistryRights & (RegistryRights.SetValue | RegistryRights.CreateSubKey | RegistryRights.Delete | RegistryRights.ChangePermissions | RegistryRights.TakeOwnership)) == 0 &&
                     rule.RegistryRights.HasFlag(RegistryRights.ReadKey))
            {
                hasAdminRead = true;
            }
            else
            {
                return false;
            }
        }

        return hasSystemFull && hasAdminRead;
    }

    private static bool IsDirectoryAclAlreadyHardened(
        DirectorySecurity acl,
        SecurityIdentifier systemSid,
        SecurityIdentifier adminsSid,
        SecurityIdentifier usersSid)
    {
        if (!acl.AreAccessRulesProtected)
        {
            return false;
        }

        var hasSystemFull = false;
        var hasAdminsRx = false;
        var hasUsersRx = false;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow)
            {
                return false;
            }

            if (rule.IdentityReference.Equals(systemSid) && rule.FileSystemRights.HasFlag(FileSystemRights.FullControl))
            {
                hasSystemFull = true;
            }
            else if (rule.IdentityReference.Equals(adminsSid) &&
                     (rule.FileSystemRights & FileSystemRights.Write) == 0 &&
                     rule.FileSystemRights.HasFlag(FileSystemRights.ReadAndExecute))
            {
                hasAdminsRx = true;
            }
            else if (rule.IdentityReference.Equals(usersSid) &&
                     (rule.FileSystemRights & FileSystemRights.Write) == 0 &&
                     rule.FileSystemRights.HasFlag(FileSystemRights.ReadAndExecute))
            {
                hasUsersRx = true;
            }
            else
            {
                return false;
            }
        }

        return hasSystemFull && hasAdminsRx && hasUsersRx;
    }

    private void ApplyInstallDirectoryAcl(bool harden)
    {
        try
        {
            var baseDir = Path.GetFullPath(AppContext.BaseDirectory)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var installRoot = Directory.GetParent(baseDir)?.FullName;
            if (string.IsNullOrWhiteSpace(installRoot) || !Directory.Exists(installRoot))
            {
                return;
            }

            // Only harden Program Files installs; dev bin\ folders belong to the user/IDE.
            var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            var underProgramFiles =
                (!string.IsNullOrWhiteSpace(pf) && installRoot.StartsWith(pf, StringComparison.OrdinalIgnoreCase)) ||
                (!string.IsNullOrWhiteSpace(pf86) && installRoot.StartsWith(pf86, StringComparison.OrdinalIgnoreCase));
            if (!underProgramFiles)
            {
                return;
            }

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

            foreach (var sub in new[] { installRoot, Path.Combine(installRoot, "Service"), Path.Combine(installRoot, "Agent"), Path.Combine(installRoot, "App") })
            {
                if (!Directory.Exists(sub)) continue;
                var info = new DirectoryInfo(sub);
                var acl = info.GetAccessControl();
                if (harden)
                {
                    if (IsDirectoryAclAlreadyHardened(acl, systemSid, adminsSid, usersSid))
                    {
                        continue;
                    }

                    acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                    foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                    {
                        acl.RemoveAccessRule(rule);
                    }

                    const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                    acl.SetAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                    acl.SetAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
                    acl.SetAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
                }
                else
                {
                    // Propagate inheritance reset to child subdirectories and files (e.g. App\cs\*.dll) so unlocked upgrades/uninstalls never hit Access Denied.
                    var dirsToReset = new List<string> { sub };
                    try
                    {
                        dirsToReset.AddRange(Directory.EnumerateDirectories(sub, "*", SearchOption.AllDirectories));
                    }
                    catch
                    {
                        // Best effort enumeration.
                    }

                    foreach (var dirPath in dirsToReset)
                    {
                        try
                        {
                            var childInfo = new DirectoryInfo(dirPath);
                            var childAcl = childInfo.GetAccessControl();
                            var changed = false;
                            if (childAcl.AreAccessRulesProtected)
                            {
                                childAcl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
                                changed = true;
                            }

                            foreach (FileSystemAccessRule rule in childAcl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                            {
                                childAcl.RemoveAccessRule(rule);
                                changed = true;
                            }

                            if (changed)
                            {
                                childInfo.SetAccessControl(childAcl);
                            }
                        }
                        catch
                        {
                            // Best-effort child dir reset.
                        }
                    }

                    try
                    {
                        foreach (var filePath in Directory.EnumerateFiles(sub, "*", SearchOption.AllDirectories))
                        {
                            try
                            {
                                var fi = new FileInfo(filePath);
                                var fAcl = fi.GetAccessControl();
                                var fChanged = false;
                                if (fAcl.AreAccessRulesProtected)
                                {
                                    fAcl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
                                    fChanged = true;
                                }

                                foreach (FileSystemAccessRule rule in fAcl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                                {
                                    fAcl.RemoveAccessRule(rule);
                                    fChanged = true;
                                }

                                if (fChanged)
                                {
                                    fi.SetAccessControl(fAcl);
                                }
                            }
                            catch
                            {
                                // Best-effort file reset.
                            }
                        }
                    }
                    catch
                    {
                        // Best-effort file enumeration.
                    }

                    continue;
                }

                info.SetAccessControl(acl);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or IOException or PrivilegeNotHeldException)
        {
            logger.LogDebug(ex, "Skipping install directory ACL hardening.");
        }
    }

    private void ReconcileWatchdogScheduledTask(bool hardenAcl, bool isUninstallAuthorized)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            var baseDir = Path.GetFullPath(AppContext.BaseDirectory)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var installRoot = Directory.GetParent(baseDir)?.FullName;
            var serviceExe = Path.Combine(baseDir, "CoreGuard.Service.exe");
            var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            var underProgramFiles = !string.IsNullOrWhiteSpace(installRoot) &&
                ((!string.IsNullOrWhiteSpace(pf) && installRoot.StartsWith(pf, StringComparison.OrdinalIgnoreCase)) ||
                 (!string.IsNullOrWhiteSpace(pf86) && installRoot.StartsWith(pf86, StringComparison.OrdinalIgnoreCase)));
            if (!underProgramFiles || !File.Exists(serviceExe))
            {
                return;
            }

            var tasksDir = Path.Combine(Environment.SystemDirectory, "Tasks");
            var taskFilePath = Path.Combine(tasksDir, "CoreGuardServiceWatchdog");

            if (!isUninstallAuthorized && !File.Exists(taskFilePath))
            {
                var schtasks = Path.Combine(Environment.SystemDirectory, "schtasks.exe");
                using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = schtasks,
                    Arguments = $"/Create /F /RU SYSTEM /SC MINUTE /MO 5 /TN \"CoreGuardServiceWatchdog\" /TR \"\\\"{serviceExe}\\\" --ensure-running\"",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                });
                proc?.WaitForExit(8000);
                _lastWatchdogHardened = null;
                logger.LogWarning("Self-healed missing CoreGuardServiceWatchdog scheduled task.");
            }

            if (File.Exists(taskFilePath) && _lastWatchdogHardened != hardenAcl)
            {
                var fi = new FileInfo(taskFilePath);
                var acl = fi.GetAccessControl();
                var changed = false;
                if (hardenAcl)
                {
                    var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                    var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                    var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                    if (!acl.AreAccessRulesProtected || acl.GetAccessRules(true, false, typeof(SecurityIdentifier)).Count != 3)
                    {
                        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                        {
                            acl.RemoveAccessRule(rule);
                        }
                        acl.SetAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
                        acl.SetAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
                        acl.SetAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
                        changed = true;
                    }
                }
                else
                {
                    if (acl.AreAccessRulesProtected)
                    {
                        acl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
                        changed = true;
                    }
                    foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                    {
                        acl.RemoveAccessRule(rule);
                        changed = true;
                    }
                }

                if (changed)
                {
                    fi.SetAccessControl(acl);
                }
                _lastWatchdogHardened = hardenAcl;
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or IOException or PrivilegeNotHeldException)
        {
            logger.LogDebug(ex, "Skipping CoreGuardServiceWatchdog task protection.");
        }
    }
}
