namespace CoreGuard.Core.Models;

public sealed record RemoteBlocklistFeed(
    string Id,
    string FileName,
    string Category,
    string Description)
{
    public Uri ResolveUri(string baseUrl = CoreGuardConstants.DefaultRemoteListsBaseUrl)
    {
        var normalized = baseUrl.TrimEnd('/');
        return new Uri($"{normalized}/{FileName}");
    }

    public Uri? ResolveFallbackUri(string baseUrl = CoreGuardConstants.DefaultRemoteListsBaseUrl)
    {
        var normalized = baseUrl.TrimEnd('/');
        if (string.Equals(normalized, CoreGuardConstants.DefaultRemoteListsBaseUrl, StringComparison.OrdinalIgnoreCase))
        {
            return new Uri($"{CoreGuardConstants.DefaultRemoteListsFallbackBaseUrl}/{FileName}");
        }

        return null;
    }
}

/// <summary>
/// Shared 14-feed community blocklist catalog synchronized with CoreGuard for macOS.
/// </summary>
public static class RemoteBlocklistCatalog
{
    public static IReadOnlyList<RemoteBlocklistFeed> AllFeeds { get; } =
    [
        new("adult_domains", "adult_domains.txt", "Adult", "Primary adult domains"),
        new("adult_url_substrings", "adult_url_substrings.txt", "Adult", "Adult URL substring patterns"),
        new("adult_keywords", "adult_keywords.txt", "Adult", "Adult URL & content keywords"),
        new("anon_viewer_url_substrings", "anon_viewer_url_substrings.txt", "Anonymous Viewers", "Anonymous viewer URL substrings"),
        new("proxy_domains", "proxy_domains.txt", "Proxy", "Web proxy & circumvention domains"),
        new("proxy_url_substrings", "proxy_url_substrings.txt", "Proxy", "Proxy & VPN URL substrings"),
        new("proxy_keywords", "proxy_keywords.txt", "Proxy", "Proxy & VPN keywords"),
        new("ai_nsfw_domains", "ai_nsfw_domains.txt", "AI NSFW", "Unmoderated NSFW AI domains"),
        new("ai_nsfw_url_substrings", "ai_nsfw_url_substrings.txt", "AI NSFW", "NSFW AI URL substrings"),
        new("ai_nsfw_keywords", "ai_nsfw_keywords.txt", "AI NSFW", "NSFW AI keywords"),
        new("anon_viewer_domains", "anon_viewer_domains.txt", "Anonymous Viewers", "Anonymous social media viewer domains"),
        new("search_engines_domains", "search_engines_domains.txt", "Search Engines", "Unfiltered search engine domains"),
        new("search_engines_high_priority_domains", "search_engines_high_priority_domains.txt", "Search Engines", "High-priority unfiltered search engines"),
        new("unmanaged_proxy_browsers", "unmanaged_proxy_browsers.txt", "Browsers", "Unmanaged & proxy browser identifiers")
    ];

    /// <summary>
    /// Maps mobile browser identifiers from the remote unmanaged browser feed to Windows executable tokens.
    /// </summary>
    public static IReadOnlyList<string> MapBrowserIdentifierToWindowsTokens(string entry)
    {
        var token = entry.Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(token) || token.StartsWith('#'))
        {
            return [];
        }

        return token switch
        {
            "org.torproject.torbrowser" or "org.torproject.android" => ["tor.exe", "firefox.exe\\torbrowser", "torbrowser"],
            "com.opera.browser" or "com.opera.mini.native" => ["opera.exe", "launcher.exe\\opera"],
            "com.opera.gx" => ["opera.exe\\opera gx", "operagx"],
            "com.vivaldi.browser" => ["vivaldi.exe"],
            "com.duckduckgo.mobile.android" => ["duckduckgo.exe"],
            "com.yandex.browser" => ["browser.exe\\yandex", "yandexbrowser"],
            "net.mullvad.mullvadbrowser" => ["mullvadbrowser.exe"],
            "io.github.forkmaintainers.iceraven" or "org.mozilla.fennec_fdroid" => ["librewolf.exe", "waterfox.exe"],
            "com.kiwibrowser.browser" or "com.ucmobile.intl" => ["ucbrowser.exe", "maxthon.exe"],
            _ => [token]
        };
    }
}
