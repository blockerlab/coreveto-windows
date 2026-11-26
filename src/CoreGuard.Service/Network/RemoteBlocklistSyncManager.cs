using System.Net;
using System.Text.Json;
using CoreGuard.Core;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

public sealed record RemoteSyncSnapshot(
    RemoteRuleBundle RuleBundle,
    IReadOnlySet<string> DohBypassIps,
    IReadOnlySet<string> UnmanagedBrowserTokens,
    DateTimeOffset? LastSyncedUtc);

/// <summary>
/// Downloads, caches, and compiles the shared 14-feed CoreDPC blocklist catalog
/// (https://gitlab.com/blockerguy/coredpc/-/raw/main/lists) plus HaGeZi's DoH bypass IP list.
/// </summary>
public sealed class RemoteBlocklistSyncManager(
    HttpClient httpClient,
    ILogger<RemoteBlocklistSyncManager> logger)
{
    private const int MaxFeedBytes = 15 * 1024 * 1024;

    public string CacheDirectory { get; init; } = CoreGuardConstants.Paths.RemoteListsDirectory;

    public RemoteSyncSnapshot CurrentSnapshot { get; private set; } = new(
        RemoteRuleBundle.Empty,
        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        LastSyncedUtc: null);

    public async Task<RemoteSyncSnapshot> SyncIfDueAsync(
        RemoteBlocklistsPolicy policy,
        bool forceRefresh,
        CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(CacheDirectory);

        if (!policy.Enabled)
        {
            CurrentSnapshot = new RemoteSyncSnapshot(
                RemoteRuleBundle.Empty,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                CurrentSnapshot.LastSyncedUtc);
            return CurrentSnapshot;
        }

        var interval = TimeSpan.FromHours(Math.Clamp(policy.AutoSyncIntervalHours, 1, 168));
        var shouldFetch = forceRefresh ||
                          CurrentSnapshot.LastSyncedUtc is null ||
                          (policy.AutoSyncEnabled && DateTimeOffset.UtcNow - CurrentSnapshot.LastSyncedUtc >= interval);

        if (shouldFetch)
        {
            await FetchEnabledFeedsAsync(policy, cancellationToken);
        }

        CurrentSnapshot = await CompileFromCacheAsync(policy, cancellationToken);
        return CurrentSnapshot;
    }

    private async Task FetchEnabledFeedsAsync(RemoteBlocklistsPolicy policy, CancellationToken cancellationToken)
    {
        foreach (var feed in SelectEnabledFeeds(policy))
        {
            var uri = feed.ResolveUri(policy.BaseUrl);
            var targetPath = Path.Combine(CacheDirectory, feed.FileName);
            await TryDownloadFeedAsync(uri, targetPath, cancellationToken);
        }

        if (policy.SyncHageziDohBypassIps)
        {
            var dohPath = Path.Combine(CacheDirectory, "doh_bypass_ips.txt");
            await TryDownloadFeedAsync(new Uri(CoreGuardConstants.HageziDohBypassIpsUrl), dohPath, cancellationToken);
        }

        var manifestPath = Path.Combine(CacheDirectory, "manifest.json");
        var manifestJson = JsonSerializer.Serialize(new { lastSyncedUtc = DateTimeOffset.UtcNow });
        await File.WriteAllTextAsync(manifestPath, manifestJson, cancellationToken);
    }

    private async Task TryDownloadFeedAsync(Uri uri, string destinationPath, CancellationToken cancellationToken)
    {
        try
        {
            using var resp = await httpClient.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (!resp.IsSuccessStatusCode)
            {
                logger.LogWarning("Feed download returned {Status} for {Uri}.", resp.StatusCode, uri);
                return;
            }

            if (resp.Content.Headers.ContentLength is > MaxFeedBytes)
            {
                logger.LogWarning("Skipping oversized feed {Uri} ({Bytes} bytes).", uri, resp.Content.Headers.ContentLength);
                return;
            }

            var content = await resp.Content.ReadAsStringAsync(cancellationToken);
            if (content.Length > MaxFeedBytes)
            {
                return;
            }

            var tmp = destinationPath + ".tmp";
            await File.WriteAllTextAsync(tmp, content, cancellationToken);
            File.Move(tmp, destinationPath, overwrite: true);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to sync remote feed {Uri}; using cached copy if present.", uri);
        }
    }

    private async Task<RemoteSyncSnapshot> CompileFromCacheAsync(
        RemoteBlocklistsPolicy policy,
        CancellationToken cancellationToken)
    {
        var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var highPriority = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var urlSubstrings = new List<string>();
        var keywords = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var browserTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var feed in SelectEnabledFeeds(policy))
        {
            var path = Path.Combine(CacheDirectory, feed.FileName);
            if (!File.Exists(path))
            {
                continue;
            }

            var lines = await File.ReadAllLinesAsync(path, cancellationToken);
            foreach (var raw in lines)
            {
                var line = raw.Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith('#'))
                {
                    continue;
                }

                if (feed.Id.EndsWith("_keywords", StringComparison.Ordinal))
                {
                    keywords.Add(line.ToLowerInvariant());
                }
                else if (feed.Id == "adult_subreddits")
                {
                    urlSubstrings.Add(line.ToLowerInvariant());
                }
                else if (feed.Id == "unmanaged_proxy_browsers")
                {
                    foreach (var token in RemoteBlocklistCatalog.MapBrowserIdentifierToWindowsTokens(line))
                    {
                        browserTokens.Add(token);
                    }
                }
                else
                {
                    var normalizedDomain = ParseDomainLine(line);
                    if (normalizedDomain is null)
                    {
                        continue;
                    }

                    domains.Add(normalizedDomain);
                    if (feed.Id.Contains("high_priority", StringComparison.Ordinal))
                    {
                        highPriority.Add(normalizedDomain);
                    }
                }
            }
        }

        var dohIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var dohPath = Path.Combine(CacheDirectory, "doh_bypass_ips.txt");
        if (policy.SyncHageziDohBypassIps && File.Exists(dohPath))
        {
            foreach (var raw in await File.ReadAllLinesAsync(dohPath, cancellationToken))
            {
                var token = raw.Split('#')[0].Trim();
                if (IPAddress.TryParse(token, out var ip))
                {
                    dohIps.Add(ip.ToString());
                }
            }
        }

        return new RemoteSyncSnapshot(
            new RemoteRuleBundle
            {
                Domains = domains,
                HighPriorityDomains = highPriority,
                UrlSubstrings = urlSubstrings,
                Keywords = keywords
            },
            dohIps,
            browserTokens,
            DateTimeOffset.UtcNow);
    }

    private static IEnumerable<RemoteBlocklistFeed> SelectEnabledFeeds(RemoteBlocklistsPolicy policy)
    {
        foreach (var feed in RemoteBlocklistCatalog.AllFeeds)
        {
            var include = feed.Id switch
            {
                "adult_domains" or "adult_high_priority_domains" or "adult_keywords" or "adult_subreddits" => policy.SyncAdultFeeds,
                "proxy_domains" or "proxy_high_priority_domains" or "proxy_keywords" => policy.SyncProxyFeeds,
                "ai_nsfw_domains" or "ai_nsfw_high_priority_domains" or "ai_nsfw_keywords" => policy.SyncAiNsfwFeeds,
                "anon_viewer_domains" => policy.SyncAnonViewerFeeds,
                "search_engines_high_priority_domains" => policy.SearchEngineFeedMode != RemoteSearchEngineFeedMode.Off,
                "search_engines_domains" => policy.SearchEngineFeedMode == RemoteSearchEngineFeedMode.AllDomains,
                "unmanaged_proxy_browsers" => policy.SyncUnmanagedProxyBrowsers,
                _ => false
            };

            if (include)
            {
                yield return feed;
            }
        }
    }

    private static string? ParseDomainLine(string line)
    {
        var withoutComment = line.Split('#')[0].Trim();
        if (string.IsNullOrEmpty(withoutComment))
        {
            return null;
        }

        var parts = withoutComment.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        var candidate = parts.Length >= 2 && (parts[0] is "0.0.0.0" or "127.0.0.1" or "::")
            ? parts[1]
            : parts[0];

        candidate = candidate.Trim().TrimEnd('.').ToLowerInvariant();
        if (candidate.StartsWith("||", StringComparison.Ordinal))
        {
            candidate = candidate[2..].TrimEnd('^');
        }

        return candidate.Contains('.') && !candidate.Contains('/') ? candidate : null;
    }
}
