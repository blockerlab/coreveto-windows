using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using CoreGuard.Service.Platform;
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

    public void InvalidateCache()
    {
        _hasAppliedOnce = false;
        _lastAppliedValue = null;
    }

    public void Reconcile(PolicyConfiguration config)
    {
        var desired = SettingsGuardRules.BuildSettingsPageVisibilityValue(config);
        if (_hasAppliedOnce && string.Equals(desired, _lastAppliedValue, StringComparison.Ordinal))
        {
            return;
        }

        try
        {
            var lm = NativeRegistry.LocalMachine();
            using var existingKey = lm.OpenSubKey(ExplorerPoliciesPath, writable: false);
            var current = existingKey?.GetValue(ValueName) as string;

            if (string.IsNullOrEmpty(desired))
            {
                if (current is not null)
                {
                    using var key = lm.OpenSubKey(ExplorerPoliciesPath, writable: true);
                    key?.DeleteValue(ValueName, throwOnMissingValue: false);
                    logger.LogInformation("Cleared Windows SettingsPageVisibility.");
                }
            }
            else if (!string.Equals(current, desired, StringComparison.Ordinal))
            {
                using var key = lm.CreateSubKey(ExplorerPoliciesPath, writable: true);
                key.SetValue(ValueName, desired, RegistryValueKind.String);
                logger.LogInformation("Updated Windows SettingsPageVisibility: {Value}.", desired);
            }

            _lastAppliedValue = desired;
            _hasAppliedOnce = true;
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
