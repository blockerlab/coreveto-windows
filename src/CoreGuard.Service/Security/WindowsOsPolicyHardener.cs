using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace CoreGuard.Service.Security;

/// <summary>
/// Applies optional, customizable HKLM OS tamper locks (works across Windows 10/11 Home, Pro, and Enterprise):
/// - DisableTaskMgr (HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System)
/// - DisableRegistryTools (HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System)
/// - DisableCMD (HKLM\SOFTWARE\Policies\Microsoft\Windows\System)
/// - NoRun / NoControlPanel (HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer)
/// Automatically removes all CoreGuard-set restrictions when unchecked or on uninstall authorization.
/// </summary>
public sealed class WindowsOsPolicyHardener(ILogger<WindowsOsPolicyHardener> logger)
{
    private const string SystemPoliciesPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string CmdPoliciesPath = @"SOFTWARE\Policies\Microsoft\Windows\System";
    private const string ExplorerPoliciesPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";

    private OsTamperLockOptions? _lastApplied;
    private bool? _lastUninstallState;

    public void InvalidateCache()
    {
        _lastApplied = null;
        _lastUninstallState = null;
    }

    public void Reconcile(OsTamperLockOptions options, bool isUninstallAuthorized)
    {
        var effective = isUninstallAuthorized ? new OsTamperLockOptions() : options;
        if (_lastUninstallState == isUninstallAuthorized && Equals(_lastApplied, effective))
        {
            return;
        }

        try
        {
            SetOptionalDword(SystemPoliciesPath, "DisableTaskMgr", effective.DisableTaskManager ? 1 : null);
            SetOptionalDword(SystemPoliciesPath, "DisableRegistryTools", effective.DisableRegistryTools ? 1 : null);

            int? cmdValue = effective.CommandPromptLock switch
            {
                CommandPromptLockMode.BlockInteractiveAllowScripts => 2,
                CommandPromptLockMode.BlockAll => 1,
                _ => null
            };
            SetOptionalDword(CmdPoliciesPath, "DisableCMD", cmdValue);

            SetOptionalDword(ExplorerPoliciesPath, "NoRun", effective.HideRunDialog ? 1 : null);
            SetOptionalDword(ExplorerPoliciesPath, "NoControlPanel", effective.DisableControlPanelAndSettings ? 1 : null);

            _lastApplied = effective;
            _lastUninstallState = isUninstallAuthorized;
            logger.LogInformation(
                "Reconciled optional OS Tamper Locks (TaskMgr={TM}, Regedit={Reg}, CMD={Cmd}, NoRun={Run}).",
                effective.DisableTaskManager, effective.DisableRegistryTools,
                effective.CommandPromptLock, effective.HideRunDialog);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException)
        {
            logger.LogDebug(ex, "Skipping HKLM OS policy lock update (requires LocalSystem on Windows).");
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to update HKLM optional OS Tamper Locks.");
        }
    }

    private static void SetOptionalDword(string subKeyPath, string valueName, int? value)
    {
        using var existing = Registry.LocalMachine.OpenSubKey(subKeyPath, writable: false);
        var current = existing?.GetValue(valueName) as int?;
        if (current == value)
        {
            return;
        }

        if (value is { } v)
        {
            using var key = Registry.LocalMachine.CreateSubKey(subKeyPath, writable: true);
            key.SetValue(valueName, v, RegistryValueKind.DWord);
        }
        else
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKeyPath, writable: true);
            key?.DeleteValue(valueName, throwOnMissingValue: false);
        }
    }
}
