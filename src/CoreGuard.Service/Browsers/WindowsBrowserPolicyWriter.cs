using System.Security.AccessControl;
using System.Security.Principal;
using CoreGuard.Core.Browsers;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace CoreGuard.Service.Browsers;

/// <summary>
/// Writes live HKLM enterprise policies for Chrome, Edge, and Brave, atomic distribution\policies.json
/// for Mozilla Firefox, and disables Smart Multi-Homed Name Resolution (SMHNR) when DNS lock is active.
/// </summary>
public sealed class WindowsBrowserPolicyWriter(ILogger<WindowsBrowserPolicyWriter> logger) : IBrowserPolicyWriter
{
    private const string ChromePolicyPath = @"SOFTWARE\Policies\Google\Chrome";
    private const string EdgePolicyPath = @"SOFTWARE\Policies\Microsoft\Edge";
    private const string BravePolicyPath = @"SOFTWARE\Policies\BraveSoftware\Brave";
    private const string DnsClientPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";

    private static readonly string[] ManagedDwordNames =
    [
        "IncognitoModeAvailability",
        "InPrivateModeAvailability",
        "AllowDeletingBrowserHistory",
        "BrowserGuestModeEnabled",
        "BrowserAddPersonEnabled",
        "DeveloperToolsAvailability",
        "DefaultImagesSetting",
        "ForceGoogleSafeSearch",
        "ForceBingSafeSearch",
        "ForceYouTubeRestrict"
    ];

    private static readonly string[] ManagedStringNames =
    [
        "DnsOverHttpsMode",
        "DnsOverHttpsTemplates",
        "ExtensionSettings"
    ];

    private static readonly string[] ManagedListSubKeys =
    [
        "URLBlocklist",
        "URLAllowlist",
        "ImagesAllowedForUrls",
        "ExtensionInstallForcelist",
        "ExtensionInstallBlocklist"
    ];

    private static readonly string[] FirefoxInstallDirs =
    [
        @"C:\Program Files\Mozilla Firefox",
        @"C:\Program Files (x86)\Mozilla Firefox"
    ];

    public async Task ApplyAsync(PolicyConfiguration config, CancellationToken cancellationToken)
    {
        ApplyDnsClientHardening(config.Dns);

        ApplyChromiumPolicy(ChromePolicyPath, BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Chrome));
        ApplyChromiumPolicy(EdgePolicyPath, BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Edge));
        ApplyChromiumPolicy(BravePolicyPath, BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Brave));

        await ApplyFirefoxPoliciesAsync(config, cancellationToken);
    }

    private void ApplyDnsClientHardening(DnsPolicy dns)
    {
        try
        {
            using var key = Registry.LocalMachine.CreateSubKey(DnsClientPolicyPath, writable: true);
            if (dns.Enabled && dns.DisableSmartMultiHomedNameResolution)
            {
                key.SetValue("DisableSmartNameResolution", 1, RegistryValueKind.DWord);
            }
            else
            {
                key.DeleteValue("DisableSmartNameResolution", throwOnMissingValue: false);
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to update HKLM\\{Path}\\DisableSmartNameResolution.", DnsClientPolicyPath);
        }
    }

    private void ApplyChromiumPolicy(string registrySubKeyPath, ChromiumPolicyPlan plan)
    {
        try
        {
            using var baseKey = Registry.LocalMachine.CreateSubKey(registrySubKeyPath, writable: true);

            foreach (var name in ManagedDwordNames)
            {
                if (plan.DwordPolicies.TryGetValue(name, out var value))
                {
                    baseKey.SetValue(name, value, RegistryValueKind.DWord);
                }
                else
                {
                    baseKey.DeleteValue(name, throwOnMissingValue: false);
                }
            }

            foreach (var name in ManagedStringNames)
            {
                if (name == "ExtensionSettings")
                {
                    if (!string.IsNullOrEmpty(plan.ExtensionSettingsJson))
                    {
                        baseKey.SetValue(name, plan.ExtensionSettingsJson, RegistryValueKind.String);
                    }
                    else
                    {
                        baseKey.DeleteValue(name, throwOnMissingValue: false);
                    }
                }
                else if (plan.StringPolicies.TryGetValue(name, out var value))
                {
                    baseKey.SetValue(name, value, RegistryValueKind.String);
                }
                else
                {
                    baseKey.DeleteValue(name, throwOnMissingValue: false);
                }
            }

            WriteIndexedList(baseKey, "URLBlocklist", plan.UrlBlocklist);
            WriteIndexedList(baseKey, "URLAllowlist", plan.UrlAllowlist);
            WriteIndexedList(baseKey, "ImagesAllowedForUrls", plan.ImagesAllowedForUrls);
            WriteIndexedList(baseKey, "ExtensionInstallForcelist", plan.ExtensionInstallForcelist);
            WriteIndexedList(baseKey, "ExtensionInstallBlocklist", plan.ExtensionInstallBlocklist);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to apply Chromium HKLM policies at {Path}.", registrySubKeyPath);
        }
    }

    private static void WriteIndexedList(RegistryKey baseKey, string subKeyName, IReadOnlyList<string> values)
    {
        baseKey.DeleteSubKeyTree(subKeyName, throwOnMissingSubKey: false);
        if (values.Count == 0)
        {
            return;
        }

        using var listKey = baseKey.CreateSubKey(subKeyName, writable: true);
        for (var i = 0; i < values.Count; i++)
        {
            listKey.SetValue((i + 1).ToString(), values[i], RegistryValueKind.String);
        }
    }

    private async Task ApplyFirefoxPoliciesAsync(PolicyConfiguration config, CancellationToken cancellationToken)
    {
        var json = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(config);

        foreach (var installDir in FirefoxInstallDirs)
        {
            if (!Directory.Exists(installDir))
            {
                continue;
            }

            var distDir = Path.Combine(installDir, "distribution");
            var policiesPath = Path.Combine(distDir, "policies.json");

            try
            {
                Directory.CreateDirectory(distDir);

                if (File.Exists(policiesPath))
                {
                    var existing = await File.ReadAllTextAsync(policiesPath, cancellationToken);
                    if (string.Equals(existing, json, StringComparison.Ordinal))
                    {
                        continue;
                    }
                }

                var tmp = policiesPath + ".tmp";
                await File.WriteAllTextAsync(tmp, json, cancellationToken);
                File.Move(tmp, policiesPath, overwrite: true);

                if (config.Shields.LockEnforcementFilesImmutable)
                {
                    TryLockReadOnlyForNonSystem(policiesPath);
                }
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed to update Firefox policies.json at {Path}.", policiesPath);
            }
        }
    }

    private void TryLockReadOnlyForNonSystem(string filePath)
    {
        try
        {
            var info = new FileInfo(filePath);
            var acl = info.GetAccessControl();
            acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            acl.SetAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            acl.SetAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute,
                AccessControlType.Allow));
            acl.SetAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.ReadAndExecute,
                AccessControlType.Allow));
            info.SetAccessControl(acl);
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not harden NTFS ACL on {Path}.", filePath);
        }
    }
}
