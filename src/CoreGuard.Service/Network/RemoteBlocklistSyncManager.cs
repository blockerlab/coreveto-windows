using System.Net;
using System.Text.Json;
using CoreGuard.Core;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using CoreGuard.Core.Services;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

public sealed record RemoteSyncSnapshot(
    RemoteRuleBundle RuleBundle,
    IReadOnlySet<string> DohBypassIps,
    IReadOnlySet<string> UnmanagedBrowserTokens,
    DateTimeOffset? LastSyncedUtc);

/// <summary>
/// Downloads, caches, and compiles the shared 14-feed community blocklist catalog plus DoH bypass IPs.
/// Retries quickly (2m) when offline at boot instead of waiting 6h, and safely parses hosts,
/// Adblock (skipping @@ exceptions &amp; ! comments), and wildcard formats.
/// </summary>
public sealed class RemoteBlocklistSyncManager(
    HttpClient httpClient,
    ILogger<RemoteBlocklistSyncManager> logger)
{
    private const int MaxFeedBytes = 15 * 1024 * 1024;
    private static readonly TimeSpan FailedRetryBackoff = TimeSpan.FromMinutes(2);

    private readonly SemaphoreSlim _syncGate = new(1, 1);
    private DateTimeOffset _lastAttemptUtc = DateTimeOffset.MinValue;
    private string? _lastCompiledPolicyJson;
    private bool _hasSeededManifest;
    private bool _hasCompiledOnce;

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
        await _syncGate.WaitAsync(cancellationToken);
        try
        {
            return await SyncIfDueCoreAsync(policy, forceRefresh, cancellationToken);
        }
        finally
        {
            _syncGate.Release();
        }
    }

    private async Task<RemoteSyncSnapshot> SyncIfDueCoreAsync(
        RemoteBlocklistsPolicy policy,
        bool forceRefresh,
        CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(CacheDirectory);

        if (!_hasSeededManifest)
        {
            _hasSeededManifest = true;
            var manifestSyncedAt = await TryReadManifestSyncTimeAsync(cancellationToken);
            if (manifestSyncedAt is { } synced)
            {
                CurrentSnapshot = CurrentSnapshot with { LastSyncedUtc = synced };
            }
        }

        if (!policy.Enabled)
        {
            _lastCompiledPolicyJson = null;
            _hasCompiledOnce = false;
            CurrentSnapshot = new RemoteSyncSnapshot(
                RemoteRuleBundle.Empty,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                CurrentSnapshot.LastSyncedUtc);
            return CurrentSnapshot;
        }

        var policyJson = JsonSerializer.Serialize(policy, PolicyEngineJson.Options);
        var now = DateTimeOffset.UtcNow;
        var interval = TimeSpan.FromHours(Math.Clamp(policy.AutoSyncIntervalHours, 1, 168));
        var shouldFetch = forceRefresh ||
                          (CurrentSnapshot.LastSyncedUtc is null && now - _lastAttemptUtc >= FailedRetryBackoff) ||
                          (policy.AutoSyncEnabled && CurrentSnapshot.LastSyncedUtc is { } last && now - last >= interval);

        DateTimeOffset? syncedAt = CurrentSnapshot.LastSyncedUtc;
        var fetchedAny = false;
        if (shouldFetch)
        {
            _lastAttemptUtc = now;
            fetchedAny = await FetchEnabledFeedsAsync(policy, cancellationToken);
            if (fetchedAny)
            {
                syncedAt = DateTimeOffset.UtcNow;
            }
        }

        if (fetchedAny || !_hasCompiledOnce || !string.Equals(policyJson, _lastCompiledPolicyJson, StringComparison.Ordinal))
        {
            CurrentSnapshot = await CompileFromCacheAsync(policy, syncedAt, cancellationToken);
            _lastCompiledPolicyJson = policyJson;
            _hasCompiledOnce = true;
        }

        return CurrentSnapshot;
    }

    private async Task<DateTimeOffset?> TryReadManifestSyncTimeAsync(CancellationToken cancellationToken)
    {
        try
        {
            var manifestPath = Path.Combine(CacheDirectory, "manifest.json");
            if (!File.Exists(manifestPath))
            {
                return null;
            }

            using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(manifestPath, cancellationToken));
            if (doc.RootElement.TryGetProperty("lastSyncedUtc", out var prop) &&
                prop.TryGetDateTimeOffset(out var dt))
            {
                return dt;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogDebug(ex, "Could not read remote-lists manifest.json.");
        }

        return null;
    }

    private async Task<bool> FetchEnabledFeedsAsync(RemoteBlocklistsPolicy policy, CancellationToken cancellationToken)
    {
        var succeeded = 0;
        foreach (var feed in SelectEnabledFeeds(policy))
        {
            var uri = feed.ResolveUri(policy.BaseUrl);
            var targetPath = Path.Combine(CacheDirectory, feed.FileName);
            if (await TryDownloadFeedAsync(uri, targetPath, cancellationToken))
            {
                succeeded++;
            }
        }

        if (policy.SyncHageziDohBypassIps)
        {
            var dohPath = Path.Combine(CacheDirectory, "doh_bypass_ips.txt");
            if (await TryDownloadFeedAsync(new Uri(CoreGuardConstants.HageziDohBypassIpsUrl), dohPath, cancellationToken))
            {
                succeeded++;
            }
        }

        if (succeeded > 0)
        {
            try
            {
                var manifestPath = Path.Combine(CacheDirectory, "manifest.json");
                var manifestJson = JsonSerializer.Serialize(new { lastSyncedUtc = DateTimeOffset.UtcNow, feedsSynced = succeeded });
                await File.WriteAllTextAsync(manifestPath, manifestJson, cancellationToken);
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Could not write remote-lists manifest.json.");
            }
        }

        return succeeded > 0;
    }

    private async Task<bool> TryDownloadFeedAsync(Uri uri, string destinationPath, CancellationToken cancellationToken)
    {
        var tmp = destinationPath + ".tmp";
        try
        {
            using var resp = await httpClient.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (!resp.IsSuccessStatusCode)
            {
                logger.LogWarning("Feed download returned {Status} for {Uri}.", resp.StatusCode, uri);
                return false;
            }

            if (resp.Content.Headers.ContentLength is > MaxFeedBytes)
            {
                logger.LogWarning("Skipping oversized feed {Uri} ({Bytes} bytes).", uri, resp.Content.Headers.ContentLength);
                return false;
            }

            await using (var remoteStream = await resp.Content.ReadAsStreamAsync(cancellationToken))
            await using (var outStream = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true))
            {
                var buffer = new byte[16384];
                var totalRead = 0L;
                while (true)
                {
                    var read = await remoteStream.ReadAsync(buffer, cancellationToken);
                    if (read == 0)
                    {
                        break;
                    }

                    totalRead += read;
                    if (totalRead > MaxFeedBytes)
                    {
                        logger.LogWarning("Aborting oversized streamed feed {Uri} (exceeded {Limit} bytes).", uri, MaxFeedBytes);
                        outStream.Close();
                        try { File.Delete(tmp); } catch { /* ignore */ }
                        return false;
                    }

                    await outStream.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                }
            }

            File.Move(tmp, destinationPath, overwrite: true);
            return true;
        }
        catch (Exception ex)
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { /* ignore */ }
            logger.LogWarning(ex, "Failed to sync remote feed {Uri}; using cached copy if present.", uri);
            return false;
        }
    }

    private async Task<RemoteSyncSnapshot> CompileFromCacheAsync(
        RemoteBlocklistsPolicy policy,
        DateTimeOffset? lastSyncedUtc,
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

            string[] lines;
            try
            {
                lines = await File.ReadAllLinesAsync(path, cancellationToken);
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Skipping unreadable cached feed {Path}.", path);
                continue;
            }

            foreach (var raw in lines)
            {
                var line = raw.Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith('#') || line.StartsWith('!'))
                {
                    continue;
                }

                if (feed.Id.EndsWith("_keywords", StringComparison.Ordinal))
                {
                    if (!RemoteKeywordFilter.ShouldExcludeRemoteKeyword(line))
                    {
                        keywords.Add(line.ToLowerInvariant());
                    }
                }
                else if (feed.Id == "adult_subreddits")
                {
                    urlSubstrings.Add(line.ToLowerInvariant());
                }
                else if (feed.Id == "unmanaged_proxy_browsers")
                {
                    foreach (var token in RemoteBlocklistCatalog.MapBrowserIdentifierToWindowsTokens(line))
                    {
                        if (!token.Contains('\\') && !token.Contains('/'))
                        {
                            browserTokens.Add(token);
                        }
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
            try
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
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Could not parse cached doh_bypass_ips.txt.");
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
            lastSyncedUtc);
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

    public static string? ParseDomainLine(string line)
    {
        var trimmed = line.Trim();
        if (string.IsNullOrEmpty(trimmed) ||
            trimmed.StartsWith('#') ||
            trimmed.StartsWith('!') ||
            trimmed.StartsWith("@@", StringComparison.Ordinal))
        {
            return null;
        }

        var withoutComment = trimmed.Split('#')[0].Trim();
        if (string.IsNullOrEmpty(withoutComment))
        {
            return null;
        }

        var parts = withoutComment.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        var candidate = parts.Length >= 2 && (parts[0] is "0.0.0.0" or "127.0.0.1" or "127.0.1.1" or "::" or "::1")
            ? parts[1]
            : parts[0];

        // Strip Adblock modifiers ($third-party, $important, etc.)
        var dollarIdx = candidate.IndexOf('$');
        if (dollarIdx >= 0)
        {
            candidate = candidate[..dollarIdx];
        }

        candidate = candidate.Trim().ToLowerInvariant();
        if (candidate.StartsWith("||", StringComparison.Ordinal))
        {
            candidate = candidate[2..];
        }

        var caretIdx = candidate.IndexOf('^');
        if (caretIdx >= 0)
        {
            candidate = candidate[..caretIdx];
        }

        if (candidate.StartsWith("*.", StringComparison.Ordinal))
        {
            candidate = candidate[2..];
        }

        candidate = candidate.Trim().TrimEnd('.');
        return candidate.Contains('.') && !candidate.Contains('/') && !candidate.Contains('*') ? candidate : null;
    }
}
