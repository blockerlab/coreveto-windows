using System.Net;
using System.Text.Json;
using CoreGuard.Core;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using CoreGuard.Core.Network;
using CoreGuard.Core.Security;
using CoreGuard.Core.Services;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

public sealed record RemoteSyncSnapshot(
    RemoteRuleBundle RuleBundle,
    IReadOnlySet<string> DohBypassIps,
    IReadOnlySet<string> UnmanagedBrowserTokens,
    DateTimeOffset? LastSyncedUtc,
    long KeywordsVersion = 0);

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
    private long _keywordsVersion;
    private SyncManifestState _manifestState = new();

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
            _manifestState = TryReadManifestState();
            if (_manifestState.LastSyncedUtc is { } synced)
            {
                CurrentSnapshot = CurrentSnapshot with { LastSyncedUtc = synced };
            }
        }

        if (!policy.Enabled)
        {
            _lastCompiledPolicyJson = null;
            _hasCompiledOnce = false;
            var dohOnlyIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (policy.SyncHageziDohBypassIps)
            {
                var dohPath = Path.Combine(CacheDirectory, "doh_bypass_ips.txt");
                var nowDisabled = DateTimeOffset.UtcNow;
                var dohInterval = TimeSpan.FromHours(Math.Clamp(policy.AutoSyncIntervalHours, 1, 168));
                var lastDohSync = _manifestState.DohBypassLastSyncedUtc
                    ?? (File.Exists(dohPath) ? File.GetLastWriteTimeUtc(dohPath) : (DateTimeOffset?)null);
                var dohDue = forceRefresh || !File.Exists(dohPath) ||
                             lastDohSync is null || (nowDisabled - lastDohSync.Value) >= dohInterval;
                if (dohDue &&
                    !HttpRateLimitBackoff.IsRateLimited(_manifestState.RateLimitedUntilUtc, nowDisabled, out _) &&
                    (nowDisabled - _lastAttemptUtc >= FailedRetryBackoff || forceRefresh))
                {
                    _lastAttemptUtc = nowDisabled;
                    if (await TryDownloadFeedAsync(new Uri(CoreGuardConstants.HageziDohBypassIpsUrl), dohPath, cancellationToken))
                    {
                        _manifestState = _manifestState with
                        {
                            RateLimitedUntilUtc = null,
                            ConsecutiveRateLimits = 0,
                            DohBypassLastSyncedUtc = DateTimeOffset.UtcNow
                        };
                        PersistManifestState();
                    }
                }

                dohOnlyIps = await ReadDohBypassIpsAsync(dohPath, cancellationToken);
            }

            var nextVersion = CurrentSnapshot.RuleBundle.Keywords.Count > 0
                ? Interlocked.Increment(ref _keywordsVersion)
                : CurrentSnapshot.KeywordsVersion;
            CurrentSnapshot = new RemoteSyncSnapshot(
                RemoteRuleBundle.Empty,
                dohOnlyIps,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                CurrentSnapshot.LastSyncedUtc,
                nextVersion);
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

    private SyncManifestState TryReadManifestState()
    {
        try
        {
            var manifestPath = Path.Combine(CacheDirectory, "manifest.json");
            return HttpRateLimitBackoff.TryLoadJson<SyncManifestState>(manifestPath) ?? new SyncManifestState();
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not read remote-lists manifest.json.");
            return new SyncManifestState();
        }
    }

    private void PersistManifestState()
    {
        var manifestPath = Path.Combine(CacheDirectory, "manifest.json");
        HttpRateLimitBackoff.TrySaveJsonAtomic(manifestPath, _manifestState);
    }

    private async Task<bool> FetchEnabledFeedsAsync(RemoteBlocklistsPolicy policy, CancellationToken cancellationToken)
    {
        if (HttpRateLimitBackoff.IsRateLimited(_manifestState.RateLimitedUntilUtc, DateTimeOffset.UtcNow, out var remainingWait))
        {
            logger.LogDebug(
                "Skipping remote feed sync while honoring persisted HTTP 429 backoff for {Remaining} (until {Until:O}).",
                remainingWait,
                _manifestState.RateLimitedUntilUtc);
            return false;
        }

        var succeeded = 0;
        var hitRateLimit = false;
        var dohSynced = false;
        var first = true;
        foreach (var feed in SelectEnabledFeeds(policy))
        {
            if (!first)
            {
                await Task.Delay(150, cancellationToken);
            }

            first = false;
            var uri = feed.ResolveUri(policy.BaseUrl);
            var fallbackUri = feed.ResolveFallbackUri(policy.BaseUrl);
            var targetPath = Path.Combine(CacheDirectory, feed.FileName);
            var fetchedOk = await TryDownloadFeedAsync(
                uri,
                targetPath,
                cancellationToken,
                useConditionalHeaders: true,
                recordRateLimitBackoff: fallbackUri is null);
            if (!fetchedOk && fallbackUri is not null)
            {
                logger.LogWarning("Primary feed {Feed} failed on GitLab; trying GitHub mirror.", feed.FileName);
                fetchedOk = await TryDownloadFeedAsync(
                    fallbackUri,
                    targetPath,
                    cancellationToken,
                    useConditionalHeaders: false,
                    recordRateLimitBackoff: true);
            }
            if (fetchedOk)
            {
                succeeded++;
            }

            if (HttpRateLimitBackoff.IsRateLimited(_manifestState.RateLimitedUntilUtc, DateTimeOffset.UtcNow, out _))
            {
                hitRateLimit = true;
                break;
            }
        }

        if (policy.SyncHageziDohBypassIps && !hitRateLimit)
        {
            if (!first)
            {
                await Task.Delay(150, cancellationToken);
            }

            var dohPath = Path.Combine(CacheDirectory, "doh_bypass_ips.txt");
            if (await TryDownloadFeedAsync(new Uri(CoreGuardConstants.HageziDohBypassIpsUrl), dohPath, cancellationToken))
            {
                succeeded++;
                dohSynced = true;
            }
            else if (HttpRateLimitBackoff.IsRateLimited(_manifestState.RateLimitedUntilUtc, DateTimeOffset.UtcNow, out _))
            {
                hitRateLimit = true;
            }
        }

        if (succeeded > 0)
        {
            var completedAt = DateTimeOffset.UtcNow;
            _manifestState = _manifestState with
            {
                LastSyncedUtc = completedAt,
                FeedsSynced = succeeded,
                RateLimitedUntilUtc = hitRateLimit ? _manifestState.RateLimitedUntilUtc : null,
                ConsecutiveRateLimits = hitRateLimit ? _manifestState.ConsecutiveRateLimits : 0,
                DohBypassLastSyncedUtc = dohSynced ? completedAt : _manifestState.DohBypassLastSyncedUtc
            };
            PersistManifestState();
        }

        return succeeded > 0;
    }

    private sealed record FeedCacheMeta(string? ETag, DateTimeOffset? LastModified);

    private async Task<bool> TryDownloadFeedAsync(
        Uri uri,
        string destinationPath,
        CancellationToken cancellationToken,
        bool useConditionalHeaders = true,
        bool recordRateLimitBackoff = true)
    {
        var tmp = destinationPath + ".tmp";
        var metaPath = destinationPath + ".meta.json";
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            if (useConditionalHeaders && File.Exists(destinationPath) && File.Exists(metaPath))
            {
                try
                {
                    var metaJson = await File.ReadAllTextAsync(metaPath, cancellationToken);
                    var meta = JsonSerializer.Deserialize<FeedCacheMeta>(metaJson);
                    if (!string.IsNullOrWhiteSpace(meta?.ETag) &&
                        System.Net.Http.Headers.EntityTagHeaderValue.TryParse(meta.ETag, out var etagVal))
                    {
                        req.Headers.IfNoneMatch.Add(etagVal);
                    }
                    else if (meta?.LastModified is { } lastMod)
                    {
                        req.Headers.IfModifiedSince = lastMod;
                    }
                }
                catch
                {
                    // Ignore stale meta file.
                }
            }

            using var resp = await httpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (resp.StatusCode == HttpStatusCode.NotModified && File.Exists(destinationPath))
            {
                var returnedEtag = resp.Headers.ETag?.ToString();
                var returnedLastMod = resp.Content.Headers.LastModified;
                if (!string.IsNullOrWhiteSpace(returnedEtag) || returnedLastMod is not null)
                {
                    try
                    {
                        FeedCacheMeta? existingMeta = File.Exists(metaPath)
                            ? JsonSerializer.Deserialize<FeedCacheMeta>(await File.ReadAllTextAsync(metaPath, cancellationToken))
                            : null;
                        var refreshedMeta = new FeedCacheMeta(
                            returnedEtag ?? existingMeta?.ETag,
                            returnedLastMod ?? existingMeta?.LastModified);
                        await File.WriteAllTextAsync(metaPath, JsonSerializer.Serialize(refreshedMeta), cancellationToken);
                    }
                    catch
                    {
                        // Metadata refresh is best-effort.
                    }
                }

                return true;
            }

            if (resp.StatusCode == HttpStatusCode.TooManyRequests)
            {
                if (!recordRateLimitBackoff)
                {
                    logger.LogWarning("Remote feed rate-limited (HTTP 429) for {Uri}; trying fallback mirror before backing off.", uri);
                    return false;
                }

                var nowUtc = DateTimeOffset.UtcNow;
                var hint = HttpRateLimitBackoff.ParseRetryAfter(
                    resp.Headers.RetryAfter?.Delta,
                    resp.Headers.RetryAfter?.Date,
                    nowUtc);
                var (untilUtc, nextCount, appliedDelay) = HttpRateLimitBackoff.ComputeNextRateLimit(
                    _manifestState.ConsecutiveRateLimits,
                    hint,
                    nowUtc);
                _manifestState = _manifestState with
                {
                    RateLimitedUntilUtc = untilUtc,
                    ConsecutiveRateLimits = nextCount
                };
                PersistManifestState();
                logger.LogWarning(
                    "Remote feed rate-limited (HTTP 429) for {Uri}; persisted backoff #{Count} for {Backoff} (until {Until:O}).",
                    uri,
                    nextCount,
                    appliedDelay,
                    untilUtc);
                return false;
            }

            if (!resp.IsSuccessStatusCode)
            {
                logger.LogWarning("Feed download returned {Status} for {Uri}.", resp.StatusCode, uri);
                return false;
            }

            var mediaType = resp.Content.Headers.ContentType?.MediaType;
            if (string.Equals(mediaType, "text/html", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(mediaType, "application/xhtml+xml", StringComparison.OrdinalIgnoreCase))
            {
                logger.LogWarning("Rejected HTML response (captive portal / error page) for feed {Uri} (Content-Type: {MediaType}).", uri, mediaType);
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
                var checkedPrefix = false;
                while (true)
                {
                    var read = await remoteStream.ReadAsync(buffer, cancellationToken);
                    if (read == 0)
                    {
                        break;
                    }

                    if (!checkedPrefix)
                    {
                        checkedPrefix = true;
                        var sample = System.Text.Encoding.UTF8.GetString(buffer, 0, Math.Min(read, 512)).TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
                        if (sample.StartsWith("<!doctype", StringComparison.OrdinalIgnoreCase) ||
                            sample.StartsWith("<html", StringComparison.OrdinalIgnoreCase) ||
                            sample.StartsWith("<head", StringComparison.OrdinalIgnoreCase) ||
                            sample.StartsWith("<body", StringComparison.OrdinalIgnoreCase) ||
                            sample.StartsWith("<script", StringComparison.OrdinalIgnoreCase))
                        {
                            logger.LogWarning("Rejected HTML payload (captive portal / error page) while streaming feed {Uri}.", uri);
                            outStream.Close();
                            try { File.Delete(tmp); } catch { /* ignore */ }
                            return false;
                        }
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

            try
            {
                var meta = new FeedCacheMeta(resp.Headers.ETag?.ToString(), resp.Content.Headers.LastModified);
                await File.WriteAllTextAsync(metaPath, JsonSerializer.Serialize(meta), cancellationToken);
            }
            catch
            {
                // Metadata persistence is best-effort.
            }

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
                    var hashIdx = line.IndexOf('#');
                    if (hashIdx >= 0)
                    {
                        line = line[..hashIdx].Trim();
                    }

                    if (!RemoteKeywordFilter.ShouldExcludeRemoteKeyword(line))
                    {
                        keywords.Add(line.ToLowerInvariant());
                    }
                }
                else if (feed.Id.EndsWith("_url_substrings", StringComparison.Ordinal))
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

        var dohPath = Path.Combine(CacheDirectory, "doh_bypass_ips.txt");
        var dohIps = policy.SyncHageziDohBypassIps
            ? await ReadDohBypassIpsAsync(dohPath, cancellationToken)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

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
            lastSyncedUtc,
            Interlocked.Increment(ref _keywordsVersion));
    }

    private async Task<HashSet<string>> ReadDohBypassIpsAsync(string dohPath, CancellationToken cancellationToken)
    {
        var dohIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(dohPath))
        {
            return dohIps;
        }

        try
        {
            foreach (var raw in await File.ReadAllLinesAsync(dohPath, cancellationToken))
            {
                var token = raw.Split('#')[0].Trim();
                if (WfpFilterPlanBuilder.TryParseIpOrCidr(token, out _, out _, out var normalized))
                {
                    dohIps.Add(normalized);
                }
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not parse cached doh_bypass_ips.txt.");
        }

        return dohIps;
    }

    private static IEnumerable<RemoteBlocklistFeed> SelectEnabledFeeds(RemoteBlocklistsPolicy policy)
    {
        foreach (var feed in RemoteBlocklistCatalog.AllFeeds)
        {
            var include = feed.Id switch
            {
                "adult_domains" or "adult_high_priority_domains" or "adult_keywords" or "adult_url_substrings" => policy.SyncAdultFeeds,
                "proxy_domains" or "proxy_high_priority_domains" or "proxy_keywords" or "proxy_url_substrings" => policy.SyncProxyFeeds,
                "ai_nsfw_domains" or "ai_nsfw_high_priority_domains" or "ai_nsfw_keywords" or "ai_nsfw_url_substrings" => policy.SyncAiNsfwFeeds,
                "anon_viewer_domains" or "anon_viewer_url_substrings" => policy.SyncAnonViewerFeeds,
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
