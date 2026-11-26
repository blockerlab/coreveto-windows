using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace CoreGuard.Service.Security;

/// <summary>
/// Applies HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\SettingsPageVisibility
/// to natively hide Date &amp; Time, Proxy, VPN, Other Users, and Recovery pages in Windows Settings
/// with zero CPU overhead and full locale independence.
/// </summary>
public sealed class WindowsSettingsVisibilityWriter(ILogger<WindowsSettingsVisibilityWriter> logger)
{
    private const string ExplorerPoliciesPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    private const string ValueName = "SettingsPageVisibility";
    private string? _lastAppliedValue;
    private bool _hasAppliedOnce;

    public void Reconcile(PolicyConfiguration config)
    {
        var desired = SettingsGuardRules.BuildSettingsPageVisibilityValue(config);
        if (_hasAppliedOnce && string.Equals(desired, _lastAppliedValue, StringComparison.Ordinal))
        {
            return;
        }

        try
        {
            using var key = Registry.LocalMachine.CreateSubKey(ExplorerPoliciesPath, writable: true);
            if (string.IsNullOrEmpty(desired))
            {
                key.DeleteValue(ValueName, throwOnMissingValue: false);
            }
            else
            {
                key.SetValue(ValueName, desired, RegistryValueKind.String);
            }

            _lastAppliedValue = desired;
            _hasAppliedOnce = true;
            logger.LogInformation("Updated Windows SettingsPageVisibility: {Value}.", desired ?? "<cleared>");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException)
        {
            logger.LogDebug(ex, "Skipping SettingsPageVisibility update (requires LocalSystem on Windows).");
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to update HKLM\\{Path}\\{Value}.", ExplorerPoliciesPath, ValueName);
        }
    }
}
