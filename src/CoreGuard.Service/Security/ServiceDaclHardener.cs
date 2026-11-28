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
    private const uint SddlRevision1 = 1;
    private static readonly string ServiceRegistryKeyPath = $@"SYSTEM\CurrentControlSet\Services\{CoreGuardConstants.ServiceName}";

    private bool? _lastHardenedState;
    private bool? _lastSafeBootState;
    private bool? _lastSafeBootHardened;

    public void InvalidateCache()
    {
        _lastHardenedState = null;
        _lastSafeBootState = null;
        _lastSafeBootHardened = null;
    }

    public void Reconcile(ShieldProtectionPolicy shields, bool isUninstallAuthorized)
    {
        var shouldHarden = shields.ServiceDaclHardeningEnabled && !isUninstallAuthorized;
        if (_lastHardenedState != shouldHarden)
        {
            var scmOk = ApplyServiceDacl(shouldHarden
                ? ServiceHardeningDefinitions.HardenedServiceSddl
                : ServiceHardeningDefinitions.StandardServiceSddl);
            ApplyRegistryKeyAcl(ServiceRegistryKeyPath, harden: shouldHarden);

            if (scmOk)
            {
                _lastHardenedState = shouldHarden;
            }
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
    }

    private unsafe bool ApplyServiceDacl(string sddl)
    {
        try
        {
            using var scm = PInvoke.OpenSCManager(null, null, ScManagerConnect);
            if (scm.IsInvalid)
            {
                logger.LogDebug("OpenSCManager failed (Win32={Err}).", Marshal.GetLastWin32Error());
                return false;
            }

            using var svc = PInvoke.OpenService(scm, CoreGuardConstants.ServiceName, ReadControl | WriteDac);
            if (svc.IsInvalid)
            {
                logger.LogDebug("OpenService({Name}) failed (Win32={Err}).",
                    CoreGuardConstants.ServiceName, Marshal.GetLastWin32Error());
                return false;
            }

            if (!PInvoke.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, SddlRevision1, out var sd))
            {
                logger.LogWarning("ConvertStringSecurityDescriptorToSecurityDescriptor failed (Win32={Err}).",
                    Marshal.GetLastWin32Error());
                return false;
            }

            try
            {
                if (PInvoke.SetServiceObjectSecurity(svc, OBJECT_SECURITY_INFORMATION.DACL_SECURITY_INFORMATION, sd))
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

                    ApplyRegistryKeyAcl(path, harden: hardenAcl);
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

    private void ApplyRegistryKeyAcl(string subKeyPath, bool harden)
    {
        try
        {
            using var key = NativeRegistry.LocalMachine().OpenSubKey(
                subKeyPath,
                RegistryKeyPermissionCheck.ReadWriteSubTree,
                RegistryRights.ReadPermissions | RegistryRights.ChangePermissions);
            if (key is null)
            {
                return;
            }

            var sec = key.GetAccessControl();
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            if (harden)
            {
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
                sec.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
                sec.SetAccessRule(new RegistryAccessRule(
                    adminSid,
                    RegistryRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            key.SetAccessControl(sec);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or PrivilegeNotHeldException)
        {
            logger.LogDebug(ex, "Skipping registry ACL update for HKLM\\{Path}.", subKeyPath);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to update registry ACL for HKLM\\{Path}.", subKeyPath);
        }
    }
}
