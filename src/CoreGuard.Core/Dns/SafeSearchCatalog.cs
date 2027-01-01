using System.Text.RegularExpressions;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Dns;

/// <summary>
/// DNS-level SafeSearch and YouTube Restricted Mode CNAME/VIP rewrite catalog.
/// Ensures SafeSearch works across ALL browsers (including Firefox, which lacks native SafeSearch policies).
/// </summary>
public static partial class SafeSearchDnsCatalog
{
    public const string GoogleSafeSearchTarget = "forcesafesearch.google.com";
    public const string BingSafeSearchTarget = "strict.bing.com";
    public const string DuckDuckGoSafeSearchTarget = "safe.duckduckgo.com";
    public const string BraveSafeSearchTarget = "forcesafe.search.brave.com";
    public const string YandexSafeSearchTarget = "familysearch.yandex.com";
    public const string PixabaySafeSearchTarget = "safesearch.pixabay.com";
    public const string YouTubeStrictTarget = "restrict.youtube.com";
    public const string YouTubeModerateTarget = "restrictmoderate.youtube.com";

    [GeneratedRegex(@"^(www\.|images\.|encrypted\.|news\.|video\.|maps\.|scholar\.|lens\.)?google\.(com|cat|[a-z]{2}|com?\.[a-z]{2})$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GoogleSearchHostRegex();

    [GeneratedRegex(@"^(www\.|m\.|images\.|video\.)?(yandex\.(com|ru|eu|kz|by|uz|ua|az|fr|org|net|tj|tm|kg|md|ge|ee|lt|lv|com\.tr|co\.il)|ya\.ru)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex YandexSearchHostRegex();

    public static bool IsGoogleSearchHost(string host)
    {
        var normalized = host.Trim().TrimEnd('.');
        return !string.IsNullOrEmpty(normalized) && GoogleSearchHostRegex().IsMatch(normalized);
    }

    public static bool IsYandexSearchHost(string host)
    {
        var normalized = host.Trim().TrimEnd('.');
        return !string.IsNullOrEmpty(normalized) && YandexSearchHostRegex().IsMatch(normalized);
    }

    private static readonly HashSet<string> BingDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "bing.com", "www.bing.com", "www2.bing.com", "www4.bing.com", "m.bing.com", "global.bing.com", "cn.bing.com"
    };

    private static readonly HashSet<string> DuckDuckGoDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "duckduckgo.com", "www.duckduckgo.com", "start.duckduckgo.com",
        "html.duckduckgo.com", "lite.duckduckgo.com", "duck.com", "www.duck.com"
    };

    private static readonly HashSet<string> YouTubeDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "youtube.com", "www.youtube.com", "m.youtube.com", "music.youtube.com",
        "kids.youtube.com", "tv.youtube.com", "gaming.youtube.com",
        "youtubei.googleapis.com", "youtube.googleapis.com",
        "youtube-nocookie.com", "www.youtube-nocookie.com", "youtu.be"
    };

    public static bool IsYouTubeDomain(string qname)
    {
        var normalized = qname.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(normalized))
        {
            return false;
        }

        if (YouTubeDomains.Contains(normalized))
        {
            return true;
        }

        foreach (var yt in YouTubeDomains)
        {
            if (normalized.EndsWith("." + yt, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsSafeSearchOrYouTubeHost(string qname)
    {
        var normalized = qname.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(normalized))
        {
            return false;
        }

        return YouTubeDomains.Contains(normalized) ||
               IsGoogleSearchHost(normalized) ||
               BingDomains.Contains(normalized) ||
               DuckDuckGoDomains.Contains(normalized) ||
               normalized == "search.brave.com" ||
               IsYandexSearchHost(normalized) ||
               normalized is "pixabay.com" or "www.pixabay.com";
    }

    public static string? ResolveSafeSearchCnameTarget(
        string qname,
        bool enforceSafeSearch,
        YouTubeRestrictionMode youtubeMode)
    {
        var normalized = qname.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(normalized))
        {
            return null;
        }

        if (youtubeMode != YouTubeRestrictionMode.Unrestricted && YouTubeDomains.Contains(normalized))
        {
            return youtubeMode == YouTubeRestrictionMode.Strict
                ? YouTubeStrictTarget
                : YouTubeModerateTarget;
        }

        if (!enforceSafeSearch)
        {
            return null;
        }

        if (IsGoogleSearchHost(normalized))
        {
            return GoogleSafeSearchTarget;
        }

        if (BingDomains.Contains(normalized))
        {
            return BingSafeSearchTarget;
        }

        if (DuckDuckGoDomains.Contains(normalized))
        {
            return DuckDuckGoSafeSearchTarget;
        }

        if (normalized == "search.brave.com")
        {
            return BraveSafeSearchTarget;
        }

        if (IsYandexSearchHost(normalized))
        {
            return YandexSafeSearchTarget;
        }

        if (normalized is "pixabay.com" or "www.pixabay.com")
        {
            return PixabaySafeSearchTarget;
        }

        return null;
    }

    /// <summary>
    /// Returns true when the given DNS provider enforces YouTube Restricted Mode upstream
    /// (requiring Split-DNS routing when the user explicitly selects YouTube Normal / Unrestricted).
    /// </summary>
    public static bool ForcesUpstreamYouTubeRestriction(DnsProvider? provider) =>
        GetUnrestrictedYouTubeUpstreamOverride(provider) is not null;

    /// <summary>
    /// Routes YouTube DNS queries to a safe family-filtered endpoint that does not force YouTube
    /// Restricted Mode upstream when the user selects <see cref="YouTubeRestrictionMode.Unrestricted"/>.
    /// </summary>
    public static (string ServerUrl, IReadOnlyList<string> ServerAddresses)? GetUnrestrictedYouTubeUpstreamOverride(
        DnsProvider? provider)
    {
        if (provider is null)
        {
            return null;
        }

        return provider.Kind switch
        {
            DnsProviderKind.CleanBrowsingFamily =>
                (DnsProvider.CleanBrowsingAdult.ServerUrl, DnsProvider.CleanBrowsingAdult.ServerAddresses),
            DnsProviderKind.ControlDFamily =>
                ("https://freedns.controld.com/p2", provider.ServerAddresses),
            DnsProviderKind.AdGuardFamily =>
                (DnsProvider.CloudflareFamily.ServerUrl, DnsProvider.CloudflareFamily.ServerAddresses),
            _ => null
        };
    }

    /// <summary>
    /// CleanBrowsing Family blocks Reddit and mixed sites server-side; when Reddit is allowed by
    /// CoreVeto policy, route Reddit domains (NEVER <c>redgifs.com</c>) through CleanBrowsing Adult.
    /// </summary>
    public static bool ForcesUpstreamMixedSiteBlocking(DnsProvider? provider) =>
        provider?.Kind == DnsProviderKind.CleanBrowsingFamily;

    public static (string ServerUrl, IReadOnlyList<string> ServerAddresses)? GetAllowedMixedSiteUpstreamOverride(
        DnsProvider? provider)
    {
        if (!ForcesUpstreamMixedSiteBlocking(provider))
        {
            return null;
        }

        return (DnsProvider.CleanBrowsingAdult.ServerUrl, DnsProvider.CleanBrowsingAdult.ServerAddresses);
    }

    public static bool IsRedditDomain(string? rawHost)
    {
        if (string.IsNullOrWhiteSpace(rawHost))
        {
            return false;
        }

        var host = rawHost.Trim().TrimEnd('.').ToLowerInvariant();
        if (host == "redgifs.com" || host.EndsWith(".redgifs.com", StringComparison.Ordinal))
        {
            return false;
        }

        return host is "reddit.com" or "redd.it" or "redditstatic.com" or "redditmedia.com" ||
               host.EndsWith(".reddit.com", StringComparison.Ordinal) ||
               host.EndsWith(".redd.it", StringComparison.Ordinal) ||
               host.EndsWith(".redditstatic.com", StringComparison.Ordinal) ||
               host.EndsWith(".redditmedia.com", StringComparison.Ordinal);
    }
}
