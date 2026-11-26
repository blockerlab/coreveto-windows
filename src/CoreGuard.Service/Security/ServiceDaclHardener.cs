using System.Runtime.InteropServices;
using CoreGuard.Core;
using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;

namespace CoreGuard.Service.Security;

/// <summary>
/// Hardens CoreGuardService's Service Control Manager DACL via SetServiceObjectSecurity
/// (denying SERVICE_STOP, DELETE, CHANGE_CONFIG, WRITE_DAC, WRITE_OWNER to non-SYSTEM callers)
/// and registers CoreGuardService under SafeBoot\Minimal and SafeBoot\Network.
/// Automatically restores standard DACL when hardening is disabled or uninstall is authorized.
/// </summary>
public sealed class ServiceDaclHardener(ILogger<ServiceDaclHardener> logger)
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ReadControl = 0x00020000;
    private const uint WriteDac = 0x00040000;
    private const uint SddlRevision1 = 1;

    private bool? _lastHardenedState;
    private bool? _lastSafeBootState;

    public void InvalidateCache()
    {
        _lastHardenedState = null;
        _lastSafeBootState = null;
    }

    public void Reconcile(ShieldProtectionPolicy shields, bool isUninstallAuthorized)
    {
        var shouldHarden = shields.ServiceDaclHardeningEnabled && !isUninstallAuthorized;
        if (_lastHardenedState != shouldHarden)
        {
            ApplyServiceDacl(shouldHarden
                ? ServiceHardeningDefinitions.HardenedServiceSddl
                : ServiceHardeningDefinitions.StandardServiceSddl);
            _lastHardenedState = shouldHarden;
        }

        var shouldRegisterSafeBoot = shields.SafeModeRegistrationEnabled && !isUninstallAuthorized;
        if (_lastSafeBootState != shouldRegisterSafeBoot)
        {
            ApplySafeBootRegistration(shouldRegisterSafeBoot);
            _lastSafeBootState = shouldRegisterSafeBoot;
        }
    }

    private unsafe void ApplyServiceDacl(string sddl)
    {
        try
        {
            using var scm = PInvoke.OpenSCManager(null, null, ScManagerConnect);
            if (scm.IsInvalid)
            {
                logger.LogDebug("OpenSCManager failed (Win32={Err}).", Marshal.GetLastWin32Error());
                return;
            }

            using var svc = PInvoke.OpenService(scm, CoreGuardConstants.ServiceName, ReadControl | WriteDac);
            if (svc.IsInvalid)
            {
                logger.LogDebug("OpenService({Name}) failed (Win32={Err}).",
                    CoreGuardConstants.ServiceName, Marshal.GetLastWin32Error());
                return;
            }

            if (!PInvoke.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, SddlRevision1, out var sd))
            {
                logger.LogWarning("ConvertStringSecurityDescriptorToSecurityDescriptor failed (Win32={Err}).",
                    Marshal.GetLastWin32Error());
                return;
            }

            try
            {
                if (PInvoke.SetServiceObjectSecurity(svc, OBJECT_SECURITY_INFORMATION.DACL_SECURITY_INFORMATION, sd))
                {
                    logger.LogInformation("Applied Service DACL policy to {Service}.", CoreGuardConstants.ServiceName);
                }
                else
                {
                    logger.LogWarning("SetServiceObjectSecurity failed (Win32={Err}).", Marshal.GetLastWin32Error());
                }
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
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to update CoreGuardService DACL.");
        }
    }

    private void ApplySafeBootRegistration(bool register)
    {
        string[] paths =
        [
            ServiceHardeningDefinitions.SafeBootMinimalKeyPath,
            ServiceHardeningDefinitions.SafeBootNetworkKeyPath
        ];

        foreach (var path in paths)
        {
            try
            {
                if (register)
                {
                    using var key = Registry.LocalMachine.CreateSubKey(path, writable: true);
                    key.SetValue(string.Empty, "Service", RegistryValueKind.String);
                }
                else
                {
                    Registry.LocalMachine.DeleteSubKeyTree(path, throwOnMissingSubKey: false);
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException)
            {
                logger.LogDebug(ex, "Skipping SafeBoot key update for {Path}.", path);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed to update SafeBoot key {Path}.", path);
            }
        }
    }
}
