using System;
using System.IO;
using System.Text.Json;

namespace CoreGuard.Core.Security;

/// <summary>
/// Persisted state for remote blocklist &amp; DoH bypass IP feed syncs (<c>remote-lists/manifest.json</c>).
/// Backward-compatible with legacy <c>{ lastSyncedUtc, feedsSynced }</c> payloads.
/// </summary>
public sealed record SyncManifestState(
    DateTimeOffset? LastSyncedUtc = null,
    int FeedsSynced = 0,
    DateTimeOffset? RateLimitedUntilUtc = null,
    int ConsecutiveRateLimits = 0,
    DateTimeOffset? DohBypassLastSyncedUtc = null);

/// <summary>
/// Persisted conditional-request (<c>ETag</c> / <c>Last-Modified</c>) and HTTP 429 backoff cache
/// for GitLab Release update probes (<c>updates/update-check-cache.json</c>).
/// </summary>
public sealed record ReleaseCheckCacheState(
    string? ReleaseApiETag = null,
    DateTimeOffset? ReleaseApiLastModified = null,
    string? CachedReleaseJson = null,
    string? SignatureETag = null,
    DateTimeOffset? SignatureLastModified = null,
    string? CachedSignatureBase64 = null,
    DateTimeOffset? LastCheckedUtc = null,
    DateTimeOffset? RateLimitedUntilUtc = null,
    int ConsecutiveRateLimits = 0);

/// <summary>
/// Shared exponential HTTP 429 Retry-After backoff calculator and atomic JSON cache persistence
/// backing both <c>RemoteBlocklistSyncManager</c> and <c>VerifiedUpdateManager</c>.
/// </summary>
public static class HttpRateLimitBackoff
{
    public static readonly TimeSpan DefaultBaseBackoff = TimeSpan.FromMinutes(30);
    public static readonly TimeSpan DefaultMaxBackoff = TimeSpan.FromHours(6);
    public static readonly TimeSpan MinimumFloor = TimeSpan.FromSeconds(30);

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    /// <summary>
    /// Extracts a positive wait interval from either <c>Retry-After</c> delta-seconds or HTTP-date.
    /// Returns <see langword="null"/> if neither yields a future duration.
    /// </summary>
    public static TimeSpan? ParseRetryAfter(
        TimeSpan? delta,
        DateTimeOffset? date,
        DateTimeOffset nowUtc)
    {
        if (delta is { } d && d > TimeSpan.Zero)
        {
            return d;
        }

        if (date is { } dt)
        {
            var diff = dt - nowUtc;
            if (diff > TimeSpan.Zero)
            {
                return diff;
            }
        }

        return null;
    }

    /// <summary>
    /// Computes the next exponential HTTP 429 wait window clamped to <c>[30s, maxBackoff]</c>.
    /// </summary>
    public static (DateTimeOffset UntilUtc, int NextConsecutive429s, TimeSpan AppliedDelay) ComputeNextRateLimit(
        int previousConsecutive429s,
        TimeSpan? retryAfterHint,
        DateTimeOffset nowUtc,
        TimeSpan? baseBackoff = null,
        TimeSpan? maxBackoff = null)
    {
        var baseDelay = baseBackoff is { } b && b > TimeSpan.Zero ? b : DefaultBaseBackoff;
        var maxDelay = maxBackoff is { } m && m >= MinimumFloor ? m : DefaultMaxBackoff;
        if (baseDelay > maxDelay)
        {
            baseDelay = maxDelay;
        }

        var nextCount = Math.Max(0, previousConsecutive429s) + 1;
        var exponent = Math.Min(nextCount - 1, 4);
        var exponential = TimeSpan.FromSeconds(baseDelay.TotalSeconds * (1 << exponent));

        var chosen = retryAfterHint is { } hint && hint > TimeSpan.Zero
            ? (hint > exponential ? hint : exponential)
            : exponential;

        if (chosen < MinimumFloor)
        {
            chosen = MinimumFloor;
        }
        else if (chosen > maxDelay)
        {
            chosen = maxDelay;
        }

        return (nowUtc + chosen, nextCount, chosen);
    }

    /// <summary>
    /// Returns <see langword="true"/> when an active rate-limit window extends beyond <paramref name="nowUtc"/>.
    /// </summary>
    public static bool IsRateLimited(
        DateTimeOffset? rateLimitedUntilUtc,
        DateTimeOffset nowUtc,
        out TimeSpan remaining)
    {
        if (rateLimitedUntilUtc is { } until && until > nowUtc)
        {
            remaining = until - nowUtc;
            return true;
        }

        remaining = TimeSpan.Zero;
        return false;
    }

    public static T? TryLoadJson<T>(string path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                return default;
            }

            var json = File.ReadAllText(path);
            if (string.IsNullOrWhiteSpace(json))
            {
                return default;
            }

            return JsonSerializer.Deserialize<T>(json, JsonOptions);
        }
        catch
        {
            return default;
        }
    }

    public static void TrySaveJsonAtomic<T>(string path, T value)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var tmpPath = $"{path}.{Guid.NewGuid():N}.tmp";
            var json = JsonSerializer.Serialize(value, JsonOptions);
            File.WriteAllText(tmpPath, json);
            File.Move(tmpPath, path, overwrite: true);
        }
        catch
        {
            // Best-effort cache write; never fail caller workflow.
        }
    }
}
