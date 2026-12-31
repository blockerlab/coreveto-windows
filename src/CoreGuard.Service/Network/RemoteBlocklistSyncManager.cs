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
    long KeywordsVersion = 0,
    IReadOnlySet<string>? DohVpnBypassDomains = null,
    IReadOnlySet<string>? CommunityDnsDomains = null)
{
    public IReadOnlySet<string> EffectiveDohVpnBypassDomains { get; } =
        DohVpnBypassDomains ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    public IReadOnlySet<string> EffectiveCommunityDnsDomains { get; } =
        CommunityDnsDomains ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    private IReadOnlySet<string>? _cachedWithoutDohBypass;
    private IReadOnlySet<string>? _cachedWithDohBypass;

    public IReadOnlySet<string> GetDnsBlockedDomains(bool includeDohBypassDomains)
    {
        if (includeDohBypassDomains)
        {
            if (_cachedWithDohBypass is not null)
            {
                return _cachedWithDohBypass;
            }

            if (EffectiveCommunityDnsDomains.Count == 0 && EffectiveDohVpnBypassDomains.Count == 0)
            {
                return _cachedWithDohBypass = RuleBundle.Domains;
            }

            var combined = new HashSet<string>(RuleBundle.Domains, StringComparer.OrdinalIgnoreCase);
            combined.UnionWith(EffectiveCommunityDnsDomains);
            combined.UnionWith(EffectiveDohVpnBypassDomains);
            return _cachedWithDohBypass = combined;
        }

        if (_cachedWithoutDohBypass is not null)
        {
            return _cachedWithoutDohBypass;
        }

        if (EffectiveCommunityDnsDomains.Count == 0)
        {
            return _cachedWithoutDohBypass = RuleBundle.Domains;
        }

        var combinedNoDoh = new HashSet<string>(RuleBundle.Domains, StringComparer.OrdinalIgnoreCase);
        combinedNoDoh.UnionWith(EffectiveCommunityDnsDomains);
        return _cachedWithoutDohBypass = combinedNoDoh;
    }

    public IReadOnlySet<string> CombinedBlockedDomains() => GetDnsBlockedDomains(includeDohBypassDomains: true);
}

/// <summary>
/// Downloads, caches, and compiles the shared 14-feed community blocklist catalog,
/// optional community DNS feeds (HaGeZi Multi PRO/Gambling/TIF, OISD Big — kept out of hosts),
/// plus HaGeZi DoH bypass IPs &amp; DoH/VPN/proxy bypass domains.
/// </summary>
public sealed class RemoteBlocklistSyncManager(
    HttpClient httpClient,
    ILogger<RemoteBlocklistSyncManager> logger)
{
    private const int MaxFeedBytes = 15 * 1024 * 1024;
    private const int MaxCommunityFeedBytes = 25 * 1024 * 1024;
    private const int MaxDohBypassDomainsBytes = 8 * 1024 * 1024;
    private const int MaxDohBypassDomainEntries = 200_000;
    private static readonly TimeSpan FailedRetryBackoff = TimeSpan.FromMinutes(2);

    private readonly SemaphoreSlim _syncGate = new(1, 1);
    private DateTimeOffset _lastAttemptUtc = DateTimeOffset.MinValue;
    private string? _lastCompiledPolicyJson;
    private bool _hasSeededManifest;
    private bool _hasCompiledOnce;
    private long _keywordsVersion;
    private SyncManifestState _manifestState = new();
    private (DateTime WriteUtc, long Length) _cachedDohIpStamp;
    private HashSet<string> _cachedDohIps = new(StringComparer.OrdinalIgnoreCase);
    private (DateTime WriteUtc, long Length) _cachedDohDomainStamp;
    private HashSet<string> _cachedDohDomains = new(StringComparer.OrdinalIgnoreCase);

    public string CacheDirectory { get; init; } = CoreGuardConstants.Paths.RemoteListsDirectory;

    public RemoteSyncSnapshot CurrentSnapshot { get; private set; } = new(
        RemoteRuleBundle.Empty,
        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        LastSyncedUtc: null);

    private static (DateTime WriteUtc, long Length) GetFileStamp(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            return fi.Exists ? (fi.LastWriteTimeUtc, fi.Length) : default;
        }
        catch
        {
            return default;
        }
    }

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

        if (!policy.Enabled && !policy.HasActiveCommunityDnsFeeds)
        {
            _lastCompiledPolicyJson = null;
            _hasCompiledOnce = false;
            var dohOnlyIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var dohOnlyDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (policy.SyncHageziDohBypassIps)
            {
                var dohPath = Path.Combine(CacheDirectory, "doh_bypass_ips.txt");
                var dohDomainsPath = Path.Combine(CacheDirectory, "doh_vpn_bypass_domains.txt");
                var nowDisabled = DateTimeOffset.UtcNow;
                var dohInterval = TimeSpan.FromHours(Math.Clamp(policy.AutoSyncIntervalHours, 1, 168));
                var lastDohSync = _manifestState.DohBypassLastSyncedUtc
                    ?? (File.Exists(dohPath) ? File.GetLastWriteTimeUtc(dohPath) : (DateTimeOffset?)null);
                var dohDue = forceRefresh || !File.Exists(dohPath) || !File.Exists(dohDomainsPath) ||
                             lastDohSync is null || (nowDisabled - lastDohSync.Value) >= dohInterval;
                if (dohDue &&
                    !HttpRateLimitBackoff.IsRateLimited(_manifestState.RateLimitedUntilUtc, nowDisabled, out _) &&
                    (nowDisabled - _lastAttemptUtc >= FailedRetryBackoff || forceRefresh))
                {
                    _lastAttemptUtc = nowDisabled;
                    var ipOk = await TryDownloadWithFallbackAsync(
                        new Uri(CoreGuardConstants.HageziDohBypassIpsUrl),
                        new Uri(CoreGuardConstants.HageziDohBypassIpsFallbackUrl),
                        dohPath,
                        MaxFeedBytes,
                        cancellationToken);
                    var domOk = !HttpRateLimitBackoff.IsRateLimited(_manifestState.RateLimitedUntilUtc, DateTimeOffset.UtcNow, out _) &&
                                await TryDownloadWithFallbackAsync(
                                    new Uri(CoreGuardConstants.HageziDohVpnBypassDomainsUrl),
                                    new Uri(CoreGuardConstants.HageziDohVpnBypassDomainsFallbackUrl),
                                    dohDomainsPath,
                                    MaxDohBypassDomainsBytes,
                                    cancellationToken);
                    if (ipOk || domOk)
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

                var ipStamp = GetFileStamp(dohPath);
                if (ipStamp != _cachedDohIpStamp || _cachedDohIps.Count == 0 && ipStamp.Length > 0)
                {
                    _cachedDohIps = await ReadDohBypassIpsAsync(dohPath, cancellationToken);
                    _cachedDohIpStamp = ipStamp;
                }
                dohOnlyIps = _cachedDohIps;

                var domStamp = GetFileStamp(dohDomainsPath);
                if (domStamp != _cachedDohDomainStamp || _cachedDohDomains.Count == 0 && domStamp.Length > 0)
                {
                    _cachedDohDomains = await ReadDohBypassDomainsAsync(dohDomainsPath, cancellationToken);
                    _cachedDohDomainStamp = domStamp;
                }
                dohOnlyDomains = _cachedDohDomains;
            }

            var nextVersion = CurrentSnapshot.RuleBundle.Keywords.Count > 0
                ? Interlocked.Increment(ref _keywordsVersion)
                : CurrentSnapshot.KeywordsVersion;
            CurrentSnapshot = new RemoteSyncSnapshot(
                RemoteRuleBundle.Empty,
                dohOnlyIps,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                CurrentSnapshot.LastSyncedUtc,
                nextVersion,
                dohOnlyDomains,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase));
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
            var maxBytes = feed.EntryKind == RemoteFeedEntryKind.CommunityDnsDomain ? MaxCommunityFeedBytes : MaxFeedBytes;
            var fetchedOk = await TryDownloadWithFallbackAsync(uri, fallbackUri, targetPath, maxBytes, cancellationToken);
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
            var ipOk = await TryDownloadWithFallbackAsync(
                new Uri(CoreGuardConstants.HageziDohBypassIpsUrl),
                new Uri(CoreGuardConstants.HageziDohBypassIpsFallbackUrl),
                dohPath,
                MaxFeedBytes,
                cancellationToken);
            if (ipOk)
            {
                succeeded++;
                dohSynced = true;
            }
            else if (HttpRateLimitBackoff.IsRateLimited(_manifestState.RateLimitedUntilUtc, DateTimeOffset.UtcNow, out _))
            {
                hitRateLimit = true;
            }

            if (!hitRateLimit)
            {
                await Task.Delay(150, cancellationToken);
                var dohDomainsPath = Path.Combine(CacheDirectory, "doh_vpn_bypass_domains.txt");
                var domOk = await TryDownloadWithFallbackAsync(
                    new Uri(CoreGuardConstants.HageziDohVpnBypassDomainsUrl),
                    new Uri(CoreGuardConstants.HageziDohVpnBypassDomainsFallbackUrl),
                    dohDomainsPath,
                    MaxDohBypassDomainsBytes,
                    cancellationToken);
                if (domOk)
                {
                    succeeded++;
                    dohSynced = true;
                }
                else if (HttpRateLimitBackoff.IsRateLimited(_manifestState.RateLimitedUntilUtc, DateTimeOffset.UtcNow, out _))
                {
                    hitRateLimit = true;
                }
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

    private async Task<bool> TryDownloadWithFallbackAsync(
        Uri primaryUri,
        Uri? fallbackUri,
        string destinationPath,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        var fetchedOk = await TryDownloadFeedAsync(
            primaryUri,
            destinationPath,
            cancellationToken,
            useConditionalHeaders: true,
            recordRateLimitBackoff: fallbackUri is null,
            maxBytes: maxBytes);
        if (!fetchedOk && fallbackUri is not null)
        {
            logger.LogWarning("Primary feed {Uri} failed; trying fallback mirror {Fallback}.", primaryUri, fallbackUri);
            fetchedOk = await TryDownloadFeedAsync(
                fallbackUri,
                destinationPath,
                cancellationToken,
                useConditionalHeaders: false,
                recordRateLimitBackoff: true,
                maxBytes: maxBytes);
        }

        return fetchedOk;
    }

    private async Task<bool> TryDownloadFeedAsync(
        Uri uri,
        string destinationPath,
        CancellationToken cancellationToken,
        bool useConditionalHeaders = true,
        bool recordRateLimitBackoff = true,
        int maxBytes = MaxFeedBytes)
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

            if (resp.Content.Headers.ContentLength > maxBytes)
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
                    if (totalRead > maxBytes)
                    {
                        logger.LogWarning("Aborting oversized streamed feed {Uri} (exceeded {Limit} bytes).", uri, maxBytes);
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
                if (useConditionalHeaders)
                {
                    var meta = new FeedCacheMeta(resp.Headers.ETag?.ToString(), resp.Content.Headers.LastModified);
                    await File.WriteAllTextAsync(metaPath, JsonSerializer.Serialize(meta), cancellationToken);
                }
                else if (File.Exists(metaPath))
                {
                    // Never send a fallback mirror's ETag to the primary origin on the next sync.
                    File.Delete(metaPath);
                }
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
        var communityDnsDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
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

                    if (feed.EntryKind == RemoteFeedEntryKind.CommunityDnsDomain)
                    {
                        communityDnsDomains.Add(normalizedDomain);
                    }
                    else
                    {
                        domains.Add(normalizedDomain);
                        if (feed.Id.Contains("high_priority", StringComparison.Ordinal))
                        {
                            highPriority.Add(normalizedDomain);
                        }
                    }
                }
            }
        }

        var dohPath = Path.Combine(CacheDirectory, "doh_bypass_ips.txt");
        var dohIps = policy.SyncHageziDohBypassIps
            ? await ReadDohBypassIpsAsync(dohPath, cancellationToken)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var dohDomainsPath = Path.Combine(CacheDirectory, "doh_vpn_bypass_domains.txt");
        var dohDomains = policy.SyncHageziDohBypassIps
            ? await ReadDohBypassDomainsAsync(dohDomainsPath, cancellationToken)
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
            Interlocked.Increment(ref _keywordsVersion),
            dohDomains,
            communityDnsDomains);
    }

    private async Task<HashSet<string>> ReadDohBypassDomainsAsync(string dohDomainsPath, CancellationToken cancellationToken)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(dohDomainsPath))
        {
            return result;
        }

        try
        {
            foreach (var raw in await File.ReadAllLinesAsync(dohDomainsPath, cancellationToken))
            {
                if (result.Count >= MaxDohBypassDomainEntries)
                {
                    break;
                }

                var domain = ParseDomainLine(raw);
                if (domain is not null)
                {
                    result.Add(domain);
                }
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not parse cached doh_vpn_bypass_domains.txt.");
        }

        return result;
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
        foreach (var feed in RemoteBlocklistCatalog.AllFeedsWithCommunity)
        {
            var include = feed.Id switch
            {
                "adult_domains" or "adult_high_priority_domains" or "adult_keywords" or "adult_url_substrings" => policy.Enabled && policy.SyncAdultFeeds,
                "proxy_domains" or "proxy_high_priority_domains" or "proxy_keywords" or "proxy_url_substrings" => policy.Enabled && policy.SyncProxyFeeds,
                "ai_nsfw_domains" or "ai_nsfw_high_priority_domains" or "ai_nsfw_keywords" or "ai_nsfw_url_substrings" => policy.Enabled && policy.SyncAiNsfwFeeds,
                "anon_viewer_domains" or "anon_viewer_url_substrings" => policy.Enabled && policy.SyncAnonViewerFeeds,
                "search_engines_high_priority_domains" => policy.Enabled && policy.SearchEngineFeedMode != RemoteSearchEngineFeedMode.Off,
                "search_engines_domains" => policy.Enabled && policy.SearchEngineFeedMode == RemoteSearchEngineFeedMode.AllDomains,
                "unmanaged_proxy_browsers" => policy.Enabled && policy.SyncUnmanagedProxyBrowsers,
                "community_hagezi_multi_pro" => policy.SyncHageziMultiPro,
                "community_hagezi_gambling" => policy.SyncHageziGambling,
                "community_hagezi_threat_intel" => policy.SyncHageziThreatIntel,
                "community_oisd_big" => policy.SyncOisdBig,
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
            trimmed.StartsWith("//", StringComparison.Ordinal) ||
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
