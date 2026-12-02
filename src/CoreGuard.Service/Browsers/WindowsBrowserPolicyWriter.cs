using System.Security.AccessControl;
using System.Security.Principal;
using CoreGuard.Core.Browsers;
using CoreGuard.Core.Models;
using CoreGuard.Service.Platform;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace CoreGuard.Service.Browsers;

/// <summary>
/// Writes live HKLM enterprise policies for Chrome, Edge, and Brave, atomic distribution\policies.json
/// for Mozilla Firefox, and disables Smart Multi-Homed Name Resolution (SMHNR) when DNS lock is active.
/// Compares existing registry values before writing/deleting so TamperWatcherService never enters a self-heal loop.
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
            var shouldSet = dns.Enabled && dns.DisableSmartMultiHomedNameResolution;
            var lm = NativeRegistry.LocalMachine();
            using var existingKey = lm.OpenSubKey(DnsClientPolicyPath, writable: false);
            var currentVal = existingKey?.GetValue("DisableSmartNameResolution") as int?;

            if (shouldSet)
            {
                if (currentVal == 1) return;
                using var key = lm.CreateSubKey(DnsClientPolicyPath, writable: true);
                key.SetValue("DisableSmartNameResolution", 1, RegistryValueKind.DWord);
            }
            else
            {
                if (currentVal is null) return;
                using var key = lm.OpenSubKey(DnsClientPolicyPath, writable: true);
                key?.DeleteValue("DisableSmartNameResolution", throwOnMissingValue: false);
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
            using var baseKey = NativeRegistry.LocalMachine().CreateSubKey(registrySubKeyPath, writable: true);

            foreach (var name in ManagedDwordNames)
            {
                var current = baseKey.GetValue(name) as int?;
                if (plan.DwordPolicies.TryGetValue(name, out var value))
                {
                    if (current != value)
                    {
                        baseKey.SetValue(name, value, RegistryValueKind.DWord);
                    }
                }
                else if (current is not null)
                {
                    baseKey.DeleteValue(name, throwOnMissingValue: false);
                }
            }

            foreach (var name in ManagedStringNames)
            {
                var current = baseKey.GetValue(name) as string;
                string? desired = null;
                if (name == "ExtensionSettings")
                {
                    desired = string.IsNullOrEmpty(plan.ExtensionSettingsJson) ? null : plan.ExtensionSettingsJson;
                }
                else if (plan.StringPolicies.TryGetValue(name, out var value))
                {
                    desired = value;
                }

                if (desired is not null)
                {
                    if (!string.Equals(current, desired, StringComparison.Ordinal))
                    {
                        baseKey.SetValue(name, desired, RegistryValueKind.String);
                    }
                }
                else if (current is not null)
                {
                    baseKey.DeleteValue(name, throwOnMissingValue: false);
                }
            }

            WriteIndexedListIfChanged(baseKey, "URLBlocklist", plan.UrlBlocklist);
            WriteIndexedListIfChanged(baseKey, "URLAllowlist", plan.UrlAllowlist);
            WriteIndexedListIfChanged(baseKey, "ImagesAllowedForUrls", plan.ImagesAllowedForUrls);
            WriteIndexedListIfChanged(baseKey, "ExtensionInstallForcelist", plan.ExtensionInstallForcelist);
            WriteIndexedListIfChanged(baseKey, "ExtensionInstallBlocklist", plan.ExtensionInstallBlocklist);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to apply Chromium HKLM policies at {Path}.", registrySubKeyPath);
        }
    }

    private static void WriteIndexedListIfChanged(RegistryKey baseKey, string subKeyName, IReadOnlyList<string> values)
    {
        using (var existing = baseKey.OpenSubKey(subKeyName, writable: false))
        {
            if (values.Count == 0)
            {
                if (existing is null)
                {
                    return;
                }
            }
            else if (existing is not null && existing.ValueCount == values.Count)
            {
                var allMatch = true;
                for (var i = 0; i < values.Count; i++)
                {
                    if (!string.Equals(existing.GetValue((i + 1).ToString()) as string, values[i], StringComparison.Ordinal))
                    {
                        allMatch = false;
                        break;
                    }
                }

                if (allMatch)
                {
                    return;
                }
            }
        }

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
                var lockOnDisk = config.Shields.LockEnforcementFilesImmutable ||
                                 config.BrowserHardening.ProtectForcedExtensionSettingsOnDisk;

                var contentMatches = false;
                if (File.Exists(policiesPath))
                {
                    var existing = await File.ReadAllTextAsync(policiesPath, cancellationToken);
                    contentMatches = string.Equals(existing, json, StringComparison.Ordinal);
                }

                var wroteFile = false;
                if (!contentMatches)
                {
                    var tmp = policiesPath + ".tmp";
                    await File.WriteAllTextAsync(tmp, json, cancellationToken);
                    File.Move(tmp, policiesPath, overwrite: true);
                    wroteFile = true;
                }

                if (lockOnDisk && (wroteFile || !IsLockedReadOnlyForNonSystem(policiesPath)))
                {
                    TryLockReadOnlyForNonSystem(policiesPath);
                }
                else if (!lockOnDisk && File.Exists(policiesPath) && IsLockedReadOnlyForNonSystem(policiesPath))
                {
                    TryRestoreInheritedAcl(policiesPath);
                }
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed to update Firefox policies.json at {Path}.", policiesPath);
            }
        }
    }

    private static bool IsLockedReadOnlyForNonSystem(string filePath)
    {
        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists) return false;
            var acl = info.GetAccessControl();
            if (!acl.AreAccessRulesProtected) return false;

            var hasSystemFull = false;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                if (rule.IdentityReference is not SecurityIdentifier sid) continue;
                if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) &&
                    rule.AccessControlType == AccessControlType.Allow &&
                    rule.FileSystemRights.HasFlag(FileSystemRights.FullControl))
                {
                    hasSystemFull = true;
                }
                else if (rule.AccessControlType == AccessControlType.Allow &&
                         (rule.FileSystemRights & (FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.Modify)) != 0)
                {
                    return false;
                }
            }

            return hasSystemFull;
        }
        catch
        {
            return false;
        }
    }

    private void TryLockReadOnlyForNonSystem(string filePath)
    {
        try
        {
            var info = new FileInfo(filePath);
            var acl = info.GetAccessControl();
            acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule existing in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                acl.RemoveAccessRule(existing);
            }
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

    private void TryRestoreInheritedAcl(string filePath)
    {
        try
        {
            var info = new FileInfo(filePath);
            var acl = info.GetAccessControl();
            acl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                acl.RemoveAccessRule(rule);
            }
            info.SetAccessControl(acl);
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not restore inherited ACL on {Path}.", filePath);
        }
    }
}
