using CoreGuard.Core.Models;

namespace CoreGuard.Core.Dns;

/// <summary>
/// DNS-level SafeSearch and YouTube Restricted Mode CNAME/VIP rewrite catalog.
/// Ensures SafeSearch works across ALL browsers (including Firefox, which lacks native SafeSearch policies).
/// </summary>
public static class SafeSearchDnsCatalog
{
    public const string GoogleSafeSearchTarget = "forcesafesearch.google.com";
    public const string BingSafeSearchTarget = "strict.bing.com";
    public const string DuckDuckGoSafeSearchTarget = "safe.duckduckgo.com";
    public const string BraveSafeSearchTarget = "forcesafe.search.brave.com";
    public const string PixabaySafeSearchTarget = "safesearch.pixabay.com";
    public const string YouTubeStrictTarget = "restrict.youtube.com";
    public const string YouTubeModerateTarget = "restrictmoderate.youtube.com";

    private static readonly HashSet<string> GoogleSearchDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "google.com", "www.google.com", "google.co.uk", "www.google.co.uk",
        "google.ca", "www.google.ca", "google.de", "www.google.de",
        "google.fr", "www.google.fr", "google.it", "www.google.it",
        "google.es", "www.google.es", "google.nl", "www.google.nl",
        "google.com.au", "www.google.com.au", "google.co.in", "www.google.co.in",
        "google.co.jp", "www.google.co.jp", "google.com.br", "www.google.com.br",
        "google.com.mx", "www.google.com.mx", "google.pl", "www.google.pl",
        "google.com.eg", "www.google.com.eg", "google.com.sa", "www.google.com.sa",
        "google.ae", "www.google.ae"
    };

    private static readonly HashSet<string> BingDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "bing.com", "www.bing.com"
    };

    private static readonly HashSet<string> DuckDuckGoDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "duckduckgo.com", "www.duckduckgo.com", "start.duckduckgo.com",
        "html.duckduckgo.com", "lite.duckduckgo.com", "duck.com", "www.duck.com"
    };

    private static readonly HashSet<string> YouTubeDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com",
        "youtube.googleapis.com", "www.youtube-nocookie.com"
    };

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

        if (GoogleSearchDomains.Contains(normalized))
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

        if (normalized is "pixabay.com" or "www.pixabay.com")
        {
            return PixabaySafeSearchTarget;
        }

        return null;
    }
}
