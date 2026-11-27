using System.Runtime.InteropServices;
using CoreGuard.Core;
using CoreGuard.Core.Hosts;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

/// <summary>
/// Manages the surgical # BEGIN/END COREGUARD HOSTS block in C:\Windows\System32\drivers\etc\hosts
/// and flushes the Windows DNS client resolver cache immediately after updates.
/// Caps hosts entries to prevent Windows Dnscache CPU/RAM thrashing (100k+ remote domains are enforced
/// in O(1) memory inside LocalDnsServer instead of bloating the hosts file).
/// </summary>
public sealed partial class WindowsHostsFileManager(ILogger<WindowsHostsFileManager> logger)
{
    private const int MaxHostsDomainsWhenLocalDnsActive = 5_000;
    private const int MaxHostsDomainsFallback = 20_000;

    public string HostsFilePath { get; init; } = CoreGuardConstants.Paths.HostsFile;

    [LibraryImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DnsFlushResolverCache();

    public async Task ReconcileAsync(
        WebFilterPolicy webFilter,
        IReadOnlySet<string>? remoteDomains,
        CancellationToken cancellationToken,
        bool localDnsActive = false,
        IReadOnlySet<string>? highPriorityRemoteDomains = null)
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
                enabled: webFilter.HostsProtectionEnabled);

            if (string.Equals(existing, updated, StringComparison.Ordinal))
            {
                return;
            }

            var tmpPath = HostsFilePath + ".coreguard.tmp";
            await File.WriteAllTextAsync(tmpPath, updated, cancellationToken);
            if (File.Exists(HostsFilePath))
            {
                var attrs = File.GetAttributes(HostsFilePath);
                if ((attrs & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(HostsFilePath, attrs & ~FileAttributes.ReadOnly);
                }
            }

            File.Move(tmpPath, HostsFilePath, overwrite: true);

            TryFlushDnsCache();
            logger.LogInformation("Updated hosts file with {Count} blocked domain(s).",
                webFilter.HostsProtectionEnabled ? combined.Count : 0);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to reconcile hosts file at {Path}.", HostsFilePath);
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
