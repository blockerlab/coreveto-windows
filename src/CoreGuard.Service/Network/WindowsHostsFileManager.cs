using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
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
    private readonly SemaphoreSlim _reconcileGate = new(1, 1);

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
        bool isUninstallAuthorized = false,
        bool dnsEnabled = true)
    {
        await _reconcileGate.WaitAsync(cancellationToken);
        try
        {
            var existing = File.Exists(HostsFilePath)
                ? await File.ReadAllTextAsync(HostsFilePath, cancellationToken)
                : string.Empty;

            var explicitDomains = webFilter.EffectiveHostBlockedDomains();
            var cap = localDnsActive ? MaxHostsDomainsWhenLocalDnsActive : MaxHostsDomainsFallback;
            HashSet<string> hostsTargets;
            bool hostsBlockEnabled;

            if (localDnsActive && webFilter.HostsProtectionEnabled && !isUninstallAuthorized)
            {
                var exceptionHosts = webFilter.AllowedWebPatterns
                    .Select(WebFilterPolicy.ExtractHost)
                    .Where(h => !string.IsNullOrEmpty(h))
                    .Select(h => h!)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                bool IsHostBlocked(string host)
                {
                    if (WebFilterPolicy.IsHostSparedByExceptions(host, exceptionHosts))
                    {
                        return false;
                    }

                    var current = host;
                    while (!string.IsNullOrEmpty(current))
                    {
                        if (explicitDomains.Contains(current) ||
                            (highPriorityRemoteDomains is not null && highPriorityRemoteDomains.Contains(current)) ||
                            (remoteDomains is not null && remoteDomains.Contains(current)))
                        {
                            return true;
                        }

                        var dot = current.IndexOf('.');
                        if (dot < 0 || dot + 1 >= current.Length)
                        {
                            break;
                        }

                        current = current[(dot + 1)..];
                    }

                    return false;
                }

                // When LocalDnsServer handles blocking cleanly, avoid modifying hosts content unless
                // pre-existing bypass entries outside the CoreGuard block need to be neutralized.
                hostsTargets = HostsFileFormatter.FindBypassedHostnames(existing, IsHostBlocked);
                hostsBlockEnabled = hostsTargets.Count > 0;
            }
            else
            {
                var allowFallbackRemoteHostsDump =
                    webFilter.HostsProtectionEnabled &&
                    !isUninstallAuthorized &&
                    (dnsEnabled || localDnsActive || explicitDomains.Count > 0 || (customOverrides?.Count ?? 0) > 0);

                hostsTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var d in explicitDomains)
                {
                    if (hostsTargets.Count >= cap) break;
                    hostsTargets.Add(d);
                }

                // When LocalDnsServer is temporarily down while DNS Lock / explicit hosts blocking is active,
                // fold high-priority remote domains up to a safe Dnscache cap. On a fresh install where DNS Lock
                // is not enabled yet and no explicit hosts/overrides exist, leave hosts untouched.
                if (allowFallbackRemoteHostsDump && !localDnsActive && hostsTargets.Count < cap)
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
                            if (hostsTargets.Count >= cap) break;
                            if (!WebFilterPolicy.IsHostSparedByExceptions(d, exceptionHosts))
                            {
                                hostsTargets.Add(d);
                            }
                        }
                    }
                }

                hostsBlockEnabled = webFilter.HostsProtectionEnabled &&
                                    !isUninstallAuthorized &&
                                    (dnsEnabled || localDnsActive || hostsTargets.Count > 0 || (customOverrides?.Count ?? 0) > 0);
            }

            var updated = HostsFileFormatter.MergeHostsContent(
                existing,
                hostsTargets,
                enabled: hostsBlockEnabled,
                staticIpOverrides: isUninstallAuthorized ? null : customOverrides);

            var shouldLockAcl = lockImmutable &&
                                !isUninstallAuthorized &&
                                (dnsEnabled || localDnsActive || hostsBlockEnabled || (customOverrides?.Count ?? 0) > 0);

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

                await WriteHostsInPlaceWithRetryAsync(updated, cancellationToken);

                var staleTmp = HostsFilePath + ".coreguard.tmp";
                try
                {
                    if (File.Exists(staleTmp)) File.Delete(staleTmp);
                }
                catch
                {
                    // Best-effort cleanup of any legacy temp file.
                }

                TryFlushDnsCache();
                logger.LogInformation("Updated hosts file ({Count} blocked domains, {Overrides} static overrides).",
                    hostsBlockEnabled ? hostsTargets.Count : 0,
                    isUninstallAuthorized ? 0 : (customOverrides?.Count(o => o.Kind == DnsOverrideKind.StaticIp && o.MirrorToHosts) ?? 0));
            }

            if (shouldLockAcl && File.Exists(HostsFilePath) && (!IsHostsLockedImmutable || !string.Equals(existing, updated, StringComparison.Ordinal)))
            {
                TryApplyImmutableAcl();
            }
            else if (!shouldLockAcl && File.Exists(HostsFilePath) && IsHostsLockedImmutable)
            {
                TryClearImmutableAcl();
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to reconcile hosts file at {Path}.", HostsFilePath);
        }
        finally
        {
            _reconcileGate.Release();
        }
    }

    private async Task WriteHostsInPlaceWithRetryAsync(string updatedContent, CancellationToken cancellationToken)
    {
        var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var bytes = utf8NoBom.GetBytes(updatedContent);
        var parentDir = Path.GetDirectoryName(HostsFilePath);
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        const int maxAttempts = 5;
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                // Write in-place with FileShare.ReadWrite so Windows Dnscache open handles never trigger MoveFile AccessDenied.
                using var fs = new FileStream(
                    HostsFilePath,
                    FileMode.OpenOrCreate,
                    FileAccess.Write,
                    FileShare.ReadWrite,
                    bufferSize: 4096,
                    useAsync: true);
                fs.SetLength(0);
                fs.Seek(0, SeekOrigin.Begin);
                await fs.WriteAsync(bytes, cancellationToken);
                await fs.FlushAsync(cancellationToken);
                return;
            }
            catch (Exception ex) when ((ex is UnauthorizedAccessException or IOException) && attempt < maxAttempts)
            {
                TryClearImmutableAcl();
                await Task.Delay(attempt * 100, cancellationToken);
            }
        }
    }

    private void TryApplyImmutableAcl()
    {
        try
        {
            var info = new FileInfo(HostsFilePath);
            var acl = info.GetAccessControl();
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

            if (IsAclAlreadyHardened(acl, systemSid, adminsSid, usersSid))
            {
                IsHostsLockedImmutable = true;
                return;
            }

            acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier)))
            {
                acl.RemoveAccessRule(rule);
            }

            acl.SetAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            acl.SetAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            acl.SetAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            info.SetAccessControl(acl);
            IsHostsLockedImmutable = true;
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not lock hosts file immutable at {Path}.", HostsFilePath);
        }
    }

    private static bool IsAclAlreadyHardened(
        FileSecurity acl,
        SecurityIdentifier systemSid,
        SecurityIdentifier adminsSid,
        SecurityIdentifier usersSid)
    {
        if (!acl.AreAccessRulesProtected)
        {
            return false;
        }

        var hasSystemFull = false;
        var hasAdminsRx = false;
        var hasUsersRx = false;
        var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (FileSystemAccessRule rule in rules)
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
            else
            {
                return false;
            }
        }

        return hasSystemFull && hasAdminsRx && hasUsersRx;
    }

    private void TryClearImmutableAcl()
    {
        try
        {
            var info = new FileInfo(HostsFilePath);
            var acl = info.GetAccessControl();
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

            RemoveExistingDenyRules(acl, usersSid);
            RemoveExistingDenyRules(acl, adminsSid);
            acl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier)))
            {
                acl.RemoveAccessRule(rule);
            }

            acl.SetAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            acl.SetAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, AccessControlType.Allow));
            acl.SetAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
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
