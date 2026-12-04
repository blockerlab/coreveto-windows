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
    private HashSet<string> _lastCoreGuardPages = new(StringComparer.OrdinalIgnoreCase);

    public void InvalidateCache()
    {
        _hasAppliedOnce = false;
        _lastAppliedValue = null;
    }

    public void Reconcile(PolicyConfiguration config)
    {
        var rawDesired = SettingsGuardRules.BuildSettingsPageVisibilityValue(config);
        var coreGuardPages = ParseHideTokens(rawDesired);
        var cacheKey = string.Join(';', coreGuardPages.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        if (_hasAppliedOnce && string.Equals(cacheKey, _lastAppliedValue, StringComparison.Ordinal))
        {
            return;
        }

        try
        {
            var lm = NativeRegistry.LocalMachine();
            using var existingKey = lm.OpenSubKey(ExplorerPoliciesPath, writable: false);
            var current = existingKey?.GetValue(ValueName) as string;

            // Preserve any existing third-party/GPO hidden settings pages when merging CoreGuard's pages.
            string? effectiveValue;
            if (!string.IsNullOrWhiteSpace(current) &&
                current.StartsWith("showonly:", StringComparison.OrdinalIgnoreCase))
            {
                // Do not clobber an enterprise showonly: policy unless CoreGuard needs nothing hidden.
                effectiveValue = current;
            }
            else
            {
                var nonCoreGuard = ParseHideTokens(current)
                    .Where(t => !_lastCoreGuardPages.Contains(t) && !coreGuardPages.Contains(t))
                    .ToList();
                var merged = nonCoreGuard
                    .Concat(coreGuardPages)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .OrderBy(t => t, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                effectiveValue = merged.Count == 0 ? null : $"hide:{string.Join(';', merged)}";
            }

            if (string.IsNullOrEmpty(effectiveValue))
            {
                if (current is not null)
                {
                    using var key = lm.OpenSubKey(ExplorerPoliciesPath, writable: true);
                    key?.DeleteValue(ValueName, throwOnMissingValue: false);
                    logger.LogInformation("Cleared Windows SettingsPageVisibility.");
                }
            }
            else if (!string.Equals(current, effectiveValue, StringComparison.Ordinal))
            {
                using var key = lm.CreateSubKey(ExplorerPoliciesPath, writable: true);
                key.SetValue(ValueName, effectiveValue, RegistryValueKind.String);
                logger.LogInformation("Updated Windows SettingsPageVisibility: {Value}.", effectiveValue);
            }

            _lastCoreGuardPages = coreGuardPages;
            _lastAppliedValue = cacheKey;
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

    private static HashSet<string> ParseHideTokens(string? rawValue)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(rawValue))
        {
            return result;
        }

        var trimmed = rawValue.Trim();
        if (!trimmed.StartsWith("hide:", StringComparison.OrdinalIgnoreCase))
        {
            return result;
        }

        foreach (var part in trimmed["hide:".Length..].Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            result.Add(part);
        }

        return result;
    }
}
