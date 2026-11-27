using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using CoreGuard.Core;
using CoreGuard.Core.Hosts;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

/// <summary>
/// Manages the surgical # BEGIN/END COREGUARD HOSTS block in C:\Windows\System32\drivers\etc\hosts,
/// mirrors custom static-IP overrides, optionally locks the hosts file with SYSTEM-only NTFS write ACLs,
/// and flushes the Windows DNS client resolver cache immediately after updates.
/// </summary>
public sealed partial class WindowsHostsFileManager(ILogger<WindowsHostsFileManager> logger)
{
    private const int MaxHostsDomainsWhenLocalDnsActive = 5_000;
    private const int MaxHostsDomainsFallback = 20_000;

    public string HostsFilePath { get; init; } = CoreGuardConstants.Paths.HostsFile;
    public bool IsHostsLockedImmutable { get; private set; }

    [LibraryImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DnsFlushResolverCache();

    public async Task ReconcileAsync(
        WebFilterPolicy webFilter,
        IReadOnlySet<string>? remoteDomains,
        CancellationToken cancellationToken,
        bool localDnsActive = false,
        IReadOnlySet<string>? highPriorityRemoteDomains = null,
        IReadOnlyList<CustomDnsOverrideRule>? customOverrides = null,
        bool lockImmutable = false,
        bool isUninstallAuthorized = false)
    {
        try
        {
            var existing = File.Exists(HostsFilePath)
                ? await File.ReadAllTextAsync(HostsFilePath, cancellationToken)
                : string.Empty;

            var combined = webFilter.EffectiveHostBlockedDomains();
            var cap = localDnsActive ? MaxHostsDomainsWhenLocalDnsActive : MaxHostsDomainsFallback;

            // When LocalDnsServer is NOT running, fold high-priority remote domains up to a safe Dnscache cap.
            if (!localDnsActive && webFilter.HostsProtectionEnabled && combined.Count < cap)
            {
                var exceptionHosts = webFilter.AllowedWebPatterns
                    .Select(WebFilterPolicy.ExtractHost)
                    .Where(h => !string.IsNullOrEmpty(h))
                    .Select(h => h!)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                var source = (highPriorityRemoteDomains is { Count: > 0 } ? highPriorityRemoteDomains : remoteDomains);
                if (source is not null)
                {
                    foreach (var d in source)
                    {
                        if (combined.Count >= cap) break;
                        if (!WebFilterPolicy.IsHostSparedByExceptions(d, exceptionHosts))
                        {
                            combined.Add(d);
                        }
                    }
                }
            }

            if (combined.Count > cap)
            {
                combined = combined.Take(cap).ToHashSet(StringComparer.OrdinalIgnoreCase);
            }

            var updated = HostsFileFormatter.MergeHostsContent(
                existing,
                combined,
                enabled: webFilter.HostsProtectionEnabled && !isUninstallAuthorized,
                staticIpOverrides: isUninstallAuthorized ? null : customOverrides);

            var shouldLockAcl = lockImmutable && !isUninstallAuthorized;

            if (!string.Equals(existing, updated, StringComparison.Ordinal))
            {
                if (File.Exists(HostsFilePath))
                {
                    TryClearImmutableAcl();
                    var attrs = File.GetAttributes(HostsFilePath);
                    if ((attrs & FileAttributes.ReadOnly) != 0)
                    {
                        File.SetAttributes(HostsFilePath, attrs & ~FileAttributes.ReadOnly);
                    }
                }

                var tmpPath = HostsFilePath + ".coreguard.tmp";
                await File.WriteAllTextAsync(tmpPath, updated, cancellationToken);
                File.Move(tmpPath, HostsFilePath, overwrite: true);

                TryFlushDnsCache();
                logger.LogInformation("Updated hosts file ({Count} blocked domains, {Overrides} static overrides).",
                    webFilter.HostsProtectionEnabled && !isUninstallAuthorized ? combined.Count : 0,
                    isUninstallAuthorized ? 0 : (customOverrides?.Count(o => o.Kind == DnsOverrideKind.StaticIp && o.MirrorToHosts) ?? 0));
            }

            if (shouldLockAcl && File.Exists(HostsFilePath) && !IsHostsLockedImmutable)
            {
                TryApplyImmutableAcl();
            }
            else if (!shouldLockAcl && File.Exists(HostsFilePath) && IsHostsLockedImmutable)
            {
                TryClearImmutableAcl();
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to reconcile hosts file at {Path}.", HostsFilePath);
        }
    }

    private void TryApplyImmutableAcl()
    {
        try
        {
            var info = new FileInfo(HostsFilePath);
            var acl = info.GetAccessControl();
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            RemoveExistingDenyRules(acl, usersSid);
            RemoveExistingDenyRules(acl, adminsSid);

            const FileSystemRights denyRights = FileSystemRights.Write | FileSystemRights.Delete |
                                                FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            acl.AddAccessRule(new FileSystemAccessRule(usersSid, denyRights, AccessControlType.Deny));
            acl.AddAccessRule(new FileSystemAccessRule(adminsSid, denyRights, AccessControlType.Deny));
            info.SetAccessControl(acl);
            IsHostsLockedImmutable = true;
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not lock hosts file immutable at {Path}.", HostsFilePath);
        }
    }

    private void TryClearImmutableAcl()
    {
        try
        {
            var info = new FileInfo(HostsFilePath);
            var acl = info.GetAccessControl();
            RemoveExistingDenyRules(acl, new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null));
            RemoveExistingDenyRules(acl, new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            info.SetAccessControl(acl);
            IsHostsLockedImmutable = false;
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not clear immutable ACL on hosts file at {Path}.", HostsFilePath);
        }
    }

    private static void RemoveExistingDenyRules(FileSystemSecurity acl, SecurityIdentifier sid)
    {
        var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType == AccessControlType.Deny && rule.IdentityReference.Equals(sid))
            {
                acl.RemoveAccessRule(rule);
            }
        }
    }

    private void TryFlushDnsCache()
    {
        try
        {
            DnsFlushResolverCache();
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "DnsFlushResolverCache failed.");
        }
    }
}
