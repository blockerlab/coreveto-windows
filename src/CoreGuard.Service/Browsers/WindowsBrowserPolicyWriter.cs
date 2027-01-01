using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using CoreGuard.Core.Browsers;
using CoreGuard.Core.Models;
using CoreGuard.Service.Platform;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace CoreGuard.Service.Browsers;

/// <summary>
/// Writes live HKLM enterprise policies for Chrome, Edge, Brave, and Mozilla Firefox
/// (both native HKLM\SOFTWARE\Policies\Mozilla\Firefox and Program Files distribution\policies.json),
/// hardens policy registry/disk ACLs, and disables Smart Multi-Homed Name Resolution (SMHNR) when DNS lock is active.
/// Compares existing registry values before writing/deleting so TamperWatcherService never enters a self-heal loop.
/// </summary>
public sealed class WindowsBrowserPolicyWriter(ILogger<WindowsBrowserPolicyWriter> logger) : IBrowserPolicyWriter
{
    private const string ChromePolicyPath = @"SOFTWARE\Policies\Google\Chrome";
    private const string ChromiumPolicyPath = @"SOFTWARE\Policies\Chromium";
    private const string EdgePolicyPath = @"SOFTWARE\Policies\Microsoft\Edge";
    private const string BravePolicyPath = @"SOFTWARE\Policies\BraveSoftware\Brave";
    private const string FirefoxPolicyPath = @"SOFTWARE\Policies\Mozilla\Firefox";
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
        "ForceYouTubeRestrict",
        "BuiltInDnsClientEnabled",
        "QuicAllowed",
        "EncryptedClientHelloEnabled",
        "RemoteDebuggingAllowed",
        "ExtensionDeveloperModeSettings",
        "BlockExternalExtensions",
        "DownloadRestrictions",
        "HubsSidebarEnabled",
        "TorDisabled",
        "BraveVPNDisabled",
        "BraveAIChatEnabled"
    ];

    private static readonly string[] ManagedStringNames =
    [
        "DnsOverHttpsMode",
        "DnsOverHttpsTemplates",
        "ProxyMode",
        "ExtensionSettings"
    ];

    private static readonly string[] FirefoxInstallDirs =
    [
        @"C:\Program Files\Mozilla Firefox",
        @"C:\Program Files (x86)\Mozilla Firefox"
    ];

    public async Task ApplyAsync(
        PolicyConfiguration config,
        CancellationToken cancellationToken,
        IReadOnlyCollection<string>? remoteKeywords = null,
        IReadOnlyCollection<string>? remoteDomains = null)
    {
        var lockRegistryAcls = config.Shields.LockEnforcementFilesImmutable ||
                               config.BrowserHardening.ProtectForcedExtensionSettingsOnDisk;

        ApplyDnsClientHardening(config.Dns, lockRegistryAcls);

        var provisionCompanion = BrowserPolicyPayloadBuilder.ShouldProvisionBuiltInCoreVetoPolicy(config);
        var companionPayload = provisionCompanion
            ? BrowserPolicyPayloadBuilder.BuildCompanionManagedPolicyPayload(config, DateTimeOffset.UtcNow, remoteKeywords, remoteDomains)
            : null;
        var customCompanionId = config.BrowserHardening.CompanionExtensionId?.Trim();

        ApplyChromiumPolicy(ChromePolicyPath, BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Chrome), lockRegistryAcls, companionPayload, BrowserExtensionParser.CoreVetoChromeExtensionId, customCompanionId);
        ApplyChromiumPolicy(ChromiumPolicyPath, BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Chrome), lockRegistryAcls, companionPayload, BrowserExtensionParser.CoreVetoChromeExtensionId, customCompanionId);
        ApplyChromiumPolicy(EdgePolicyPath, BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Edge), lockRegistryAcls, companionPayload, BrowserExtensionParser.CoreVetoEdgeExtensionId, customCompanionId);
        ApplyChromiumPolicy(BravePolicyPath, BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Brave), lockRegistryAcls, companionPayload, BrowserExtensionParser.CoreVetoChromeExtensionId, customCompanionId);

        await ApplyFirefoxPoliciesAsync(config, lockRegistryAcls, cancellationToken, remoteKeywords, remoteDomains);
    }

    private void ApplyDnsClientHardening(DnsPolicy dns, bool lockRegistryAcl)
    {
        try
        {
            var shouldSetSmhnr = dns.Enabled && dns.DisableSmartMultiHomedNameResolution;
            var shouldDisableOsDoh = dns.Enabled;
            var anyDesired = shouldSetSmhnr || shouldDisableOsDoh;
            var lm = NativeRegistry.LocalMachine();
            using var existingKey = lm.OpenSubKey(DnsClientPolicyPath, writable: false);
            var currentSmhnr = existingKey?.GetValue("DisableSmartNameResolution") as int?;
            var currentDohPolicy = existingKey?.GetValue("DoHPolicy") as int?;
            var currentAutoDoh = existingKey?.GetValue("EnableAutoDoh") as int?;

            if (anyDesired)
            {
                var needWrite =
                    (shouldSetSmhnr && currentSmhnr != 1) ||
                    (!shouldSetSmhnr && currentSmhnr is not null) ||
                    (shouldDisableOsDoh && (currentDohPolicy != 1 || currentAutoDoh != 0));
                if (needWrite)
                {
                    using var key = lm.CreateSubKey(DnsClientPolicyPath, writable: true);
                    if (shouldSetSmhnr)
                    {
                        if (currentSmhnr != 1) key.SetValue("DisableSmartNameResolution", 1, RegistryValueKind.DWord);
                    }
                    else if (currentSmhnr is not null)
                    {
                        key.DeleteValue("DisableSmartNameResolution", throwOnMissingValue: false);
                    }

                    if (shouldDisableOsDoh)
                    {
                        if (currentDohPolicy != 1) key.SetValue("DoHPolicy", 1, RegistryValueKind.DWord);
                        if (currentAutoDoh != 0) key.SetValue("EnableAutoDoh", 0, RegistryValueKind.DWord);
                    }
                }

                ReconcileRegistryKeyAcl(DnsClientPolicyPath, lockReadOnlyForNonSystem: lockRegistryAcl);
            }
            else
            {
                if (currentSmhnr is not null || currentDohPolicy is not null || currentAutoDoh is not null)
                {
                    ReconcileRegistryKeyAcl(DnsClientPolicyPath, lockReadOnlyForNonSystem: false);
                    using var key = lm.OpenSubKey(DnsClientPolicyPath, writable: true);
                    key?.DeleteValue("DisableSmartNameResolution", throwOnMissingValue: false);
                    key?.DeleteValue("DoHPolicy", throwOnMissingValue: false);
                    key?.DeleteValue("EnableAutoDoh", throwOnMissingValue: false);
                }
                else if (!lockRegistryAcl)
                {
                    ReconcileRegistryKeyAcl(DnsClientPolicyPath, lockReadOnlyForNonSystem: false);
                }
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to update HKLM\\{Path} DNSClient policies.", DnsClientPolicyPath);
        }
    }

    private void ApplyChromiumPolicy(
        string registrySubKeyPath,
        ChromiumPolicyPlan plan,
        bool lockRegistryAcl,
        Dictionary<string, object>? companionPayload = null,
        string? builtInCompanionExtensionId = null,
        string? customCompanionExtensionId = null)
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
            WriteIndexedListIfChanged(baseKey, "ExtensionInstallAllowlist", plan.ExtensionInstallAllowlist ?? []);
            WriteIndexedListIfChanged(baseKey, "ExtensionInstallBlocklist", plan.ExtensionInstallBlocklist);

            var targetExtIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrWhiteSpace(builtInCompanionExtensionId))
            {
                targetExtIds.Add(builtInCompanionExtensionId.Trim());
            }

            if (!string.IsNullOrWhiteSpace(customCompanionExtensionId) &&
                BrowserExtensionParser.IsValidChromiumExtensionId(customCompanionExtensionId.Trim()))
            {
                targetExtIds.Add(customCompanionExtensionId.Trim());
            }

            foreach (var extId in targetExtIds)
            {
                var extPolicySubPath = $@"3rdparty\extensions\{extId}\policy";
                if (companionPayload is not null)
                {
                    using var extKey = baseKey.CreateSubKey(extPolicySubPath, writable: true);
                    WriteCompanionPolicyValues(extKey, companionPayload);
                }
                else if (baseKey.OpenSubKey(extPolicySubPath, writable: false) is not null)
                {
                    try
                    {
                        baseKey.DeleteSubKeyTree($@"3rdparty\extensions\{extId}", throwOnMissingSubKey: false);
                    }
                    catch
                    {
                        using var extKey = baseKey.OpenSubKey(extPolicySubPath, writable: true);
                        extKey?.DeleteValue("commitmentNote", throwOnMissingValue: false);
                    }
                }
            }

            var hasAnyPolicy = plan.DwordPolicies.Count > 0 ||
                               plan.StringPolicies.Count > 0 ||
                               !string.IsNullOrEmpty(plan.ExtensionSettingsJson) ||
                               plan.UrlBlocklist.Count > 0 ||
                               plan.UrlAllowlist.Count > 0 ||
                               plan.ImagesAllowedForUrls.Count > 0 ||
                               plan.ExtensionInstallForcelist.Count > 0 ||
                               (plan.ExtensionInstallAllowlist?.Count ?? 0) > 0 ||
                               plan.ExtensionInstallBlocklist.Count > 0 ||
                               (companionPayload is not null && targetExtIds.Count > 0);
            ReconcileRegistryKeyAcl(registrySubKeyPath, lockReadOnlyForNonSystem: lockRegistryAcl && hasAnyPolicy);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to apply Chromium HKLM policies at {Path}.", registrySubKeyPath);
        }
    }

    private static void WriteCompanionPolicyValues(RegistryKey extKey, Dictionary<string, object> payload)
    {
        foreach (var existingName in extKey.GetValueNames())
        {
            if (!payload.ContainsKey(existingName))
            {
                extKey.DeleteValue(existingName, throwOnMissingValue: false);
            }
        }

        foreach (var kv in payload)
        {
            switch (kv.Value)
            {
                case int intVal:
                    if (extKey.GetValue(kv.Key) is not int existingInt || existingInt != intVal)
                    {
                        extKey.SetValue(kv.Key, intVal, RegistryValueKind.DWord);
                    }
                    break;
                case bool boolVal:
                    var dwordVal = boolVal ? 1 : 0;
                    if (extKey.GetValue(kv.Key) is not int existingBool || existingBool != dwordVal)
                    {
                        extKey.SetValue(kv.Key, dwordVal, RegistryValueKind.DWord);
                    }
                    break;
                case string strVal:
                    if (!string.Equals(extKey.GetValue(kv.Key) as string, strVal, StringComparison.Ordinal))
                    {
                        extKey.SetValue(kv.Key, strVal, RegistryValueKind.String);
                    }
                    break;
                default:
                    var jsonVal = JsonSerializer.Serialize(kv.Value);
                    if (!string.Equals(extKey.GetValue(kv.Key) as string, jsonVal, StringComparison.Ordinal))
                    {
                        extKey.SetValue(kv.Key, jsonVal, RegistryValueKind.String);
                    }
                    break;
            }
        }
    }

    private static void WriteIndexedListIfChanged(RegistryKey baseKey, string subKeyName, IReadOnlyList<string> values)
    {
        if (values.Count == 0)
        {
            if (baseKey.OpenSubKey(subKeyName, writable: false) is not null)
            {
                baseKey.DeleteSubKeyTree(subKeyName, throwOnMissingSubKey: false);
            }

            return;
        }

        using var listKey = baseKey.CreateSubKey(subKeyName, writable: true);
        for (var i = 0; i < values.Count; i++)
        {
            var keyName = (i + 1).ToString();
            if (!string.Equals(listKey.GetValue(keyName) as string, values[i], StringComparison.Ordinal))
            {
                listKey.SetValue(keyName, values[i], RegistryValueKind.String);
            }
        }

        var desiredCount = values.Count;
        foreach (var existingName in listKey.GetValueNames())
        {
            if (!int.TryParse(existingName, out var index) || index < 1 || index > desiredCount)
            {
                listKey.DeleteValue(existingName, throwOnMissingValue: false);
            }
        }
    }

    private async Task ApplyFirefoxPoliciesAsync(
        PolicyConfiguration config,
        bool lockRegistryAcl,
        CancellationToken cancellationToken,
        IReadOnlyCollection<string>? remoteKeywords = null,
        IReadOnlyCollection<string>? remoteDomains = null)
    {
        var json = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(config, remoteKeywords, remoteDomains);
        var hasPolicies = ApplyFirefoxRegistryPolicies(json, lockRegistryAcl);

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
                if (!hasPolicies)
                {
                    if (File.Exists(policiesPath))
                    {
                        TryRestoreInheritedAcl(policiesPath);
                        TryRestoreDirectoryAcl(distDir);
                        File.Delete(policiesPath);
                    }

                    continue;
                }

                Directory.CreateDirectory(distDir);
                var lockOnDisk = lockRegistryAcl;

                var contentMatches = false;
                if (File.Exists(policiesPath))
                {
                    var existing = await File.ReadAllTextAsync(policiesPath, cancellationToken);
                    contentMatches = string.Equals(existing, json, StringComparison.Ordinal);
                }

                var wroteFile = false;
                if (!contentMatches)
                {
                    TryRestoreDirectoryAcl(distDir);
                    if (File.Exists(policiesPath))
                    {
                        TryRestoreInheritedAcl(policiesPath);
                    }

                    var tmp = policiesPath + ".tmp";
                    await File.WriteAllTextAsync(tmp, json, cancellationToken);
                    File.Move(tmp, policiesPath, overwrite: true);
                    wroteFile = true;
                }

                if (lockOnDisk)
                {
                    if (wroteFile || !IsLockedReadOnlyForNonSystem(policiesPath))
                    {
                        TryLockReadOnlyForNonSystem(policiesPath);
                    }

                    TryLockDirectoryReadOnlyForNonSystem(distDir);
                }
                else
                {
                    if (File.Exists(policiesPath) && IsLockedReadOnlyForNonSystem(policiesPath))
                    {
                        TryRestoreInheritedAcl(policiesPath);
                    }

                    TryRestoreDirectoryAcl(distDir);
                }
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed to update Firefox policies.json at {Path}.", policiesPath);
            }
        }
    }

    private bool ApplyFirefoxRegistryPolicies(string policiesJson, bool lockRegistryAcl)
    {
        try
        {
            using var doc = JsonDocument.Parse(policiesJson);
            if (!doc.RootElement.TryGetProperty("policies", out var policiesObj) ||
                policiesObj.ValueKind != JsonValueKind.Object ||
                !policiesObj.EnumerateObject().Any())
            {
                ReconcileRegistryKeyAcl(FirefoxPolicyPath, lockReadOnlyForNonSystem: false);
                NativeRegistry.LocalMachine().DeleteSubKeyTree(FirefoxPolicyPath, throwOnMissingSubKey: false);
                return false;
            }

            using var rootKey = NativeRegistry.LocalMachine().CreateSubKey(FirefoxPolicyPath, writable: true);
            SyncJsonObjectToRegistry(rootKey, policiesObj, isTopLevelFirefoxPolicies: true);
            ReconcileRegistryKeyAcl(FirefoxPolicyPath, lockReadOnlyForNonSystem: lockRegistryAcl);
            return true;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to apply Firefox HKLM registry policies at {Path}.", FirefoxPolicyPath);
            return true;
        }
    }

    private static void SyncJsonObjectToRegistry(RegistryKey key, JsonElement obj, bool isTopLevelFirefoxPolicies = false)
    {
        var desiredKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var prop in obj.EnumerateObject())
        {
            desiredKeys.Add(prop.Name);
            switch (prop.Value.ValueKind)
            {
                case JsonValueKind.True:
                case JsonValueKind.False:
                    var dVal = prop.Value.GetBoolean() ? 1 : 0;
                    if (key.GetValue(prop.Name) as int? != dVal)
                    {
                        key.SetValue(prop.Name, dVal, RegistryValueKind.DWord);
                    }
                    break;

                case JsonValueKind.Number when prop.Value.TryGetInt32(out var intVal):
                    if (key.GetValue(prop.Name) as int? != intVal)
                    {
                        key.SetValue(prop.Name, intVal, RegistryValueKind.DWord);
                    }
                    break;

                case JsonValueKind.String:
                    var sVal = prop.Value.GetString() ?? string.Empty;
                    if (!string.Equals(key.GetValue(prop.Name) as string, sVal, StringComparison.Ordinal))
                    {
                        key.SetValue(prop.Name, sVal, RegistryValueKind.String);
                    }
                    break;

                case JsonValueKind.Array:
                    var items = prop.Value.EnumerateArray()
                        .Select(e => e.ValueKind == JsonValueKind.String ? e.GetString() ?? string.Empty : e.GetRawText())
                        .ToList();
                    WriteIndexedListIfChanged(key, prop.Name, items);
                    break;

                case JsonValueKind.Object:
                    // Mozilla ADMX stores ExtensionSettings and Preferences as JSON REG_SZ or typed subkeys:
                    // Preferences subkey uses typed subkeys; ExtensionSettings expects a REG_SZ JSON blob.
                    if (isTopLevelFirefoxPolicies && string.Equals(prop.Name, "ExtensionSettings", StringComparison.OrdinalIgnoreCase))
                    {
                        var jsonBlob = prop.Value.GetRawText();
                        if (!string.Equals(key.GetValue(prop.Name) as string, jsonBlob, StringComparison.Ordinal))
                        {
                            key.SetValue(prop.Name, jsonBlob, RegistryValueKind.String);
                        }
                        break;
                    }

                    using (var subKey = key.CreateSubKey(prop.Name, writable: true))
                    {
                        SyncJsonObjectToRegistry(subKey, prop.Value);
                    }
                    break;
            }
        }

        foreach (var existingVal in key.GetValueNames())
        {
            if (!desiredKeys.Contains(existingVal))
            {
                key.DeleteValue(existingVal, throwOnMissingValue: false);
            }
        }

        foreach (var existingSub in key.GetSubKeyNames())
        {
            if (!desiredKeys.Contains(existingSub))
            {
                key.DeleteSubKeyTree(existingSub, throwOnMissingSubKey: false);
            }
        }
    }

    private static readonly SecurityIdentifier AllAppPackagesSid = new("S-1-15-2-1");

    private void ReconcileRegistryKeyAcl(string subKeyPath, bool lockReadOnlyForNonSystem)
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
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

            if (lockReadOnlyForNonSystem)
            {
                if (IsRegistryKeyAclAlreadyLocked(sec, systemSid, adminsSid, usersSid, AllAppPackagesSid))
                {
                    return;
                }

                sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                foreach (RegistryAccessRule r in sec.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                {
                    sec.RemoveAccessRule(r);
                }

                sec.SetAccessRule(new RegistryAccessRule(
                    systemSid, RegistryRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
                sec.SetAccessRule(new RegistryAccessRule(
                    adminsSid, RegistryRights.ReadKey,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
                sec.SetAccessRule(new RegistryAccessRule(
                    usersSid, RegistryRights.ReadKey,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
                sec.SetAccessRule(new RegistryAccessRule(
                    AllAppPackagesSid, RegistryRights.ReadKey,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
            }
            else
            {
                if (!sec.AreAccessRulesProtected)
                {
                    return;
                }

                sec.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
                foreach (RegistryAccessRule r in sec.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                {
                    sec.RemoveAccessRule(r);
                }
            }

            key.SetAccessControl(sec);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or System.Security.SecurityException)
        {
            logger.LogDebug(ex, "Could not update registry ACL on HKLM\\{Path}.", subKeyPath);
        }
    }

    private static bool IsRegistryKeyAclAlreadyLocked(
        RegistrySecurity sec,
        SecurityIdentifier systemSid,
        SecurityIdentifier adminsSid,
        SecurityIdentifier usersSid,
        SecurityIdentifier allAppPackagesSid)
    {
        if (!sec.AreAccessRulesProtected)
        {
            return false;
        }

        var hasSystemFull = false;
        var hasAdminsRead = false;
        var hasUsersRead = false;
        var hasAppPackagesRead = false;

        foreach (RegistryAccessRule rule in sec.GetAccessRules(true, false, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow)
            {
                return false;
            }

            if (rule.IdentityReference.Equals(systemSid) && rule.RegistryRights.HasFlag(RegistryRights.FullControl))
            {
                hasSystemFull = true;
            }
            else if (rule.IdentityReference.Equals(adminsSid) &&
                     (rule.RegistryRights & (RegistryRights.SetValue | RegistryRights.CreateSubKey | RegistryRights.Delete | RegistryRights.ChangePermissions | RegistryRights.TakeOwnership)) == 0 &&
                     rule.RegistryRights.HasFlag(RegistryRights.ReadKey))
            {
                hasAdminsRead = true;
            }
            else if (rule.IdentityReference.Equals(usersSid) &&
                     (rule.RegistryRights & (RegistryRights.SetValue | RegistryRights.CreateSubKey | RegistryRights.Delete | RegistryRights.ChangePermissions | RegistryRights.TakeOwnership)) == 0 &&
                     rule.RegistryRights.HasFlag(RegistryRights.ReadKey))
            {
                hasUsersRead = true;
            }
            else if (rule.IdentityReference.Equals(allAppPackagesSid) &&
                     (rule.RegistryRights & (RegistryRights.SetValue | RegistryRights.CreateSubKey | RegistryRights.Delete | RegistryRights.ChangePermissions | RegistryRights.TakeOwnership)) == 0 &&
                     rule.RegistryRights.HasFlag(RegistryRights.ReadKey))
            {
                hasAppPackagesRead = true;
            }
            else
            {
                return false;
            }
        }

        return hasSystemFull && hasAdminsRead && hasUsersRead && hasAppPackagesRead;
    }

    private void TryLockDirectoryReadOnlyForNonSystem(string dirPath)
    {
        try
        {
            var info = new DirectoryInfo(dirPath);
            if (!info.Exists) return;
            var acl = info.GetAccessControl();
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

            if (IsDirectoryAclAlreadyLocked(acl, systemSid, adminsSid, usersSid, AllAppPackagesSid))
            {
                return;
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
            acl.SetAccessRule(new FileSystemAccessRule(AllAppPackagesSid, FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
            info.SetAccessControl(acl);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or IOException or PrivilegeNotHeldException)
        {
            logger.LogDebug(ex, "Could not lock Firefox distribution directory ACL at {Path}.", dirPath);
        }
    }

    private static bool IsDirectoryAclAlreadyLocked(
        DirectorySecurity acl,
        SecurityIdentifier systemSid,
        SecurityIdentifier adminsSid,
        SecurityIdentifier usersSid,
        SecurityIdentifier allAppPackagesSid)
    {
        if (!acl.AreAccessRulesProtected)
        {
            return false;
        }

        var hasSystemFull = false;
        var hasAdminsRx = false;
        var hasUsersRx = false;
        var hasAppPackagesRx = false;

        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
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
            else if (rule.IdentityReference.Equals(allAppPackagesSid) &&
                     (rule.FileSystemRights & FileSystemRights.Write) == 0 &&
                     rule.FileSystemRights.HasFlag(FileSystemRights.ReadAndExecute))
            {
                hasAppPackagesRx = true;
            }
            else
            {
                return false;
            }
        }

        return hasSystemFull && hasAdminsRx && hasUsersRx && hasAppPackagesRx;
    }

    private void TryRestoreDirectoryAcl(string dirPath)
    {
        try
        {
            var info = new DirectoryInfo(dirPath);
            if (!info.Exists) return;
            var acl = info.GetAccessControl();
            if (!acl.AreAccessRulesProtected) return;
            acl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                acl.RemoveAccessRule(rule);
            }

            info.SetAccessControl(acl);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or IOException or PrivilegeNotHeldException)
        {
            logger.LogDebug(ex, "Could not restore Firefox distribution directory ACL at {Path}.", dirPath);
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
            var hasAppPackagesRx = false;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                if (rule.IdentityReference is not SecurityIdentifier sid) continue;
                if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) &&
                    rule.AccessControlType == AccessControlType.Allow &&
                    rule.FileSystemRights.HasFlag(FileSystemRights.FullControl))
                {
                    hasSystemFull = true;
                }
                else if (sid.Equals(AllAppPackagesSid) &&
                         rule.AccessControlType == AccessControlType.Allow &&
                         (rule.FileSystemRights & FileSystemRights.Write) == 0 &&
                         rule.FileSystemRights.HasFlag(FileSystemRights.ReadAndExecute))
                {
                    hasAppPackagesRx = true;
                }
                else if (rule.AccessControlType == AccessControlType.Allow &&
                         (rule.FileSystemRights & (FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.Modify)) != 0)
                {
                    return false;
                }
            }

            return hasSystemFull && hasAppPackagesRx;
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
            acl.SetAccessRule(new FileSystemAccessRule(
                AllAppPackagesSid,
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
