using CoreGuard.Core.Models;
using CoreGuard.Service.Platform;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace CoreGuard.Service.Security;

/// <summary>
/// Applies optional, customizable OS tamper locks (works across Windows 10/11 Home, Pro, and Enterprise):
/// - DisableTaskMgr (Policies\System)
/// - DisableRegistryTools (Policies\System)
/// - DisableCMD (Policies\Microsoft\Windows\System)
/// - NoRun / NoControlPanel (Policies\Explorer)
///
/// IMPORTANT WINDOWS BEHAVIOR: DisableTaskMgr, DisableRegistryTools, and DisableCMD are evaluated by
/// TaskMgr/Regedit/CMD from per-user HKCU (HKEY_USERS\&lt;UserSID&gt;) rather than HKLM alone.
/// Therefore CoreGuard writes/clears BOTH HKLM and every loaded interactive user hive under HKEY_USERS
/// (S-1-5-21-* and Entra ID S-1-12-1-*, excluding *_Classes), and cleans up everything on disable/uninstall.
/// </summary>
public sealed class WindowsOsPolicyHardener(ILogger<WindowsOsPolicyHardener> logger)
{
    private const string SystemPoliciesPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string CmdPoliciesPath = @"SOFTWARE\Policies\Microsoft\Windows\System";
    private const string ExplorerPoliciesPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    private const string UsbStoragePoliciesPath =
        @"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";

    private OsTamperLockOptions? _lastApplied;
    private bool? _lastUninstallState;
    private string? _lastUserHivesKey;
    private bool? _lastUsbStorageLocked;

    public void InvalidateCache()
    {
        _lastApplied = null;
        _lastUninstallState = null;
        _lastUserHivesKey = null;
        _lastUsbStorageLocked = null;
    }

    public void ReconcileHardwareAntiBypass(ShieldProtectionPolicy shields, bool shieldsLocked, bool isUninstallAuthorized)
    {
        var lockUsb = shields.BlockRemovableUsbStorageWhenLocked && shieldsLocked && !isUninstallAuthorized;
        if (_lastUsbStorageLocked == lockUsb)
        {
            return;
        }

        try
        {
            int? policyVal = lockUsb ? 1 : null;
            var hklm = NativeRegistry.LocalMachine();
            SetOptionalDword(hklm, UsbStoragePoliciesPath, "Deny_Write", policyVal);
            SetOptionalDword(hklm, UsbStoragePoliciesPath, "Deny_Execute", policyVal);
            _lastUsbStorageLocked = lockUsb;
            logger.LogInformation(
                "Reconciled removable USB storage policy lock (Deny_Write & Deny_Execute = {Locked}).",
                lockUsb);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException)
        {
            logger.LogDebug(ex, "Skipping USB storage policy update (requires LocalSystem on Windows).");
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to update removable USB storage policy.");
        }
    }

    public void Reconcile(OsTamperLockOptions options, bool isUninstallAuthorized)
    {
        var effective = isUninstallAuthorized ? new OsTamperLockOptions() : options;
        var userSids = EnumerateLoadedUserHives();
        var hivesKey = string.Join('|', userSids);

        if (_lastUninstallState == isUninstallAuthorized &&
            string.Equals(hivesKey, _lastUserHivesKey, StringComparison.Ordinal) &&
            Equals(_lastApplied, effective))
        {
            return;
        }

        try
        {
            int? taskMgrVal = effective.DisableTaskManager ? 1 : null;
            int? regeditVal = effective.DisableRegistryTools ? 1 : null;
            int? cmdVal = effective.CommandPromptLock switch
            {
                CommandPromptLockMode.BlockInteractiveAllowScripts => 2,
                CommandPromptLockMode.BlockAll => 1,
                _ => null
            };
            int? noRunVal = effective.HideRunDialog ? 1 : null;
            int? noControlPanelVal = effective.DisableControlPanelAndSettings ? 1 : null;

            // Apply to HKLM (covers Explorer machine-wide policies)
            ApplyToHive(NativeRegistry.LocalMachine(), string.Empty, taskMgrVal, regeditVal, cmdVal, noRunVal, noControlPanelVal);

            // Apply to every loaded interactive user hive (required by Windows for DisableTaskMgr, DisableRegistryTools, DisableCMD)
            var usersHive = NativeRegistry.Users();
            foreach (var sid in userSids)
            {
                ApplyToHive(usersHive, sid + @"\", taskMgrVal, regeditVal, cmdVal, noRunVal, noControlPanelVal);
            }

            _lastApplied = effective;
            _lastUninstallState = isUninstallAuthorized;
            _lastUserHivesKey = hivesKey;
            logger.LogInformation(
                "Reconciled optional OS Tamper Locks across HKLM + {HiveCount} user hive(s) (TaskMgr={TM}, Regedit={Reg}, CMD={Cmd}, NoRun={Run}, NoCP={CP}).",
                userSids.Count, effective.DisableTaskManager, effective.DisableRegistryTools,
                effective.CommandPromptLock, effective.HideRunDialog, effective.DisableControlPanelAndSettings);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException)
        {
            logger.LogDebug(ex, "Skipping OS policy lock update (requires LocalSystem on Windows).");
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to update optional OS Tamper Locks.");
        }
    }

    private static void ApplyToHive(
        RegistryKey root,
        string prefix,
        int? taskMgr,
        int? regedit,
        int? cmd,
        int? noRun,
        int? noControlPanel)
    {
        SetOptionalDword(root, prefix + SystemPoliciesPath, "DisableTaskMgr", taskMgr);
        SetOptionalDword(root, prefix + SystemPoliciesPath, "DisableRegistryTools", regedit);
        SetOptionalDword(root, prefix + CmdPoliciesPath, "DisableCMD", cmd);
        SetOptionalDword(root, prefix + ExplorerPoliciesPath, "NoRun", noRun);
        SetOptionalDword(root, prefix + ExplorerPoliciesPath, "NoControlPanel", noControlPanel);
    }

    private static List<string> EnumerateLoadedUserHives()
    {
        var result = new List<string>();
        try
        {
            foreach (var name in NativeRegistry.Users().GetSubKeyNames())
            {
                if (name.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (name.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase))
                {
                    result.Add(name);
                }
            }

            result.Sort(StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception)
        {
            // Non-Windows or restricted environment.
        }

        return result;
    }

    private static void SetOptionalDword(RegistryKey root, string subKeyPath, string valueName, int? value)
    {
        using var existing = root.OpenSubKey(subKeyPath, writable: false);
        var current = existing?.GetValue(valueName) as int?;
        if (current == value)
        {
            return;
        }

        if (value is { } v)
        {
            using var key = root.CreateSubKey(subKeyPath, writable: true);
            key.SetValue(valueName, v, RegistryValueKind.DWord);
        }
        else
        {
            using var key = root.OpenSubKey(subKeyPath, writable: true);
            key?.DeleteValue(valueName, throwOnMissingValue: false);
        }
    }
}
