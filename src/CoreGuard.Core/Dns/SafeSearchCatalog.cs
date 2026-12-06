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
}
