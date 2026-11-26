using System.Runtime.InteropServices;
using CoreGuard.Core;
using CoreGuard.Core.Hosts;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

/// <summary>
/// Manages the surgical # BEGIN/END COREGUARD HOSTS block in C:\Windows\System32\drivers\etc\hosts
/// and flushes the Windows DNS client resolver cache immediately after updates.
/// </summary>
public sealed partial class WindowsHostsFileManager(ILogger<WindowsHostsFileManager> logger)
{
    public string HostsFilePath { get; init; } = CoreGuardConstants.Paths.HostsFile;

    [LibraryImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DnsFlushResolverCache();

    public async Task ReconcileAsync(
        WebFilterPolicy webFilter,
        IReadOnlySet<string>? remoteDomains,
        CancellationToken cancellationToken)
    {
        try
        {
            var existing = File.Exists(HostsFilePath)
                ? await File.ReadAllTextAsync(HostsFilePath, cancellationToken)
                : string.Empty;

            var combined = webFilter.EffectiveHostBlockedDomains();
            if (remoteDomains is not null && webFilter.HostsProtectionEnabled)
            {
                var exceptionHosts = webFilter.AllowedWebPatterns
                    .Select(WebFilterPolicy.ExtractHost)
                    .Where(h => !string.IsNullOrEmpty(h))
                    .Select(h => h!)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                foreach (var d in remoteDomains)
                {
                    if (!WebFilterPolicy.IsHostSparedByExceptions(d, exceptionHosts))
                    {
                        combined.Add(d);
                    }
                }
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
