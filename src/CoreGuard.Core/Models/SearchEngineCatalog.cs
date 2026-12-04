namespace CoreGuard.Core.Models;

public enum SearchEngineEnforcementMode
{
    Unrestricted = 0,
    BlockAlternativeEngines = 1,
    StrictAllowlist = 2
}

public sealed record ApprovedSearchEngine(
    string Id,
    string DisplayName,
    string Summary,
    IReadOnlyList<string> Domains,
    bool SupportsSafeSearch = true);

public sealed record SafeSearchBypassSpec(
    string Pattern,
    Func<string, bool> HostPredicate,
    string ParamName,
    string ParamValue);

public static class SearchEngineCatalog
{
    public static IReadOnlySet<string> DefaultApprovedEngineIds { get; } =
        new HashSet<string>(["google", "duckduckgo", "bing", "brave"], StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<ApprovedSearchEngine> MajorEngines { get; } =
    [
        new("google", "Google Search", "Google web search with SafeSearch support.",
            ["google.com", "google.co.uk", "google.ca", "google.de", "google.fr", "google.it", "google.es",
             "google.nl", "google.com.au", "google.co.in", "google.co.jp", "google.com.br", "google.com.mx",
             "google.pl", "cse.google.com"]),
        new("duckduckgo", "DuckDuckGo", "DuckDuckGo search with strict SafeSearch VIP.",
            ["duckduckgo.com", "duck.com", "start.duckduckgo.com", "html.duckduckgo.com",
             "lite.duckduckgo.com", "safe.duckduckgo.com"]),
        new("bing", "Microsoft Bing", "Microsoft Bing search with strict SafeSearch VIP.",
            ["bing.com", "www.bing.com", "cn.bing.com"]),
        new("brave", "Brave Search", "Brave Search with SafeSearch support.",
            ["search.brave.com"]),
        new("ecosia", "Ecosia", "Ecosia search with SafeSearch support.",
            ["ecosia.org"]),
        new("qwant", "Qwant", "Qwant search with SafeSearch support.",
            ["qwant.com", "lite.qwant.com"]),
        new("yahoo", "Yahoo Search", "Yahoo Search.",
            ["search.yahoo.com"])
    ];

    public static IReadOnlyList<string> AlternativeSearchDomains { get; } =
    [
        "yandex.com", "yandex.ru", "yandex.eu", "ya.ru",
        "yandex.com.tr", "yandex.kz", "yandex.by", "yandex.uz", "yandex.ua",
        "yandex.az", "yandex.fr", "yandex.co.il", "yandex.org", "yandex.net",
        "yandex.tj", "yandex.tm", "yandex.kg", "yandex.md", "yandex.ge",
        "yandex.ee", "yandex.lt", "yandex.lv", "dzen.ru",
        "startpage.com", "eu.startpage.com", "us.startpage.com",
        "searx.org", "searx.be", "searx.space", "searxng.org",
        "metager.org", "mojeek.com", "swisscows.com", "gibiru.com",
        "presearch.com", "presearch.io",
        "ask.com", "search.aol.com", "dogpile.com", "webcrawler.com", "yippy.com",
        "peekier.com", "lukol.com", "petalsearch.com",
        "you.com", "phind.com", "perplexity.ai", "kagi.com",
        "baidu.com", "sogou.com", "so.com", "rambler.ru", "mail.ru"
    ];

    public static IReadOnlyList<string> ICloudPrivateRelayCanaryDomains { get; } =
    [
        "mask.icloud.com",
        "mask-h2.icloud.com"
    ];

    public static IReadOnlyList<SafeSearchBypassSpec> SafeSearchBypassSpecs { get; } =
    [
        new("*://*.google.com/*safe=off*",
            h => h.StartsWith("google.", StringComparison.Ordinal) || h.Contains(".google.", StringComparison.Ordinal),
            "safe", "off"),
        new("*://*.google.co.uk/*safe=off*",
            h => h.StartsWith("google.", StringComparison.Ordinal) || h.Contains(".google.", StringComparison.Ordinal),
            "safe", "off"),
        new("*://*.google.de/*safe=off*",
            h => h.StartsWith("google.", StringComparison.Ordinal) || h.Contains(".google.", StringComparison.Ordinal),
            "safe", "off"),
        new("*://*.google.fr/*safe=off*",
            h => h.StartsWith("google.", StringComparison.Ordinal) || h.Contains(".google.", StringComparison.Ordinal),
            "safe", "off"),
        new("*://*.google.ca/*safe=off*",
            h => h.StartsWith("google.", StringComparison.Ordinal) || h.Contains(".google.", StringComparison.Ordinal),
            "safe", "off"),
        new("*://*.google.com.au/*safe=off*",
            h => h.StartsWith("google.", StringComparison.Ordinal) || h.Contains(".google.", StringComparison.Ordinal),
            "safe", "off"),
        new("*://*.google.co.in/*safe=off*",
            h => h.StartsWith("google.", StringComparison.Ordinal) || h.Contains(".google.", StringComparison.Ordinal),
            "safe", "off"),
        new("*://*.google.co.jp/*safe=off*",
            h => h.StartsWith("google.", StringComparison.Ordinal) || h.Contains(".google.", StringComparison.Ordinal),
            "safe", "off"),
        new("*://*.google.com.br/*safe=off*",
            h => h.StartsWith("google.", StringComparison.Ordinal) || h.Contains(".google.", StringComparison.Ordinal),
            "safe", "off"),
        new("*://*.google.com/*safe=images*",
            h => h.StartsWith("google.", StringComparison.Ordinal) || h.Contains(".google.", StringComparison.Ordinal),
            "safe", "images"),
        new("*://*.google.co.uk/*safe=images*",
            h => h.StartsWith("google.", StringComparison.Ordinal) || h.Contains(".google.", StringComparison.Ordinal),
            "safe", "images"),
        new("*://*.google.de/*safe=images*",
            h => h.StartsWith("google.", StringComparison.Ordinal) || h.Contains(".google.", StringComparison.Ordinal),
            "safe", "images"),
        new("*://*.bing.com/*adlt=off*",
            h => h == "bing.com" || h.EndsWith(".bing.com", StringComparison.Ordinal),
            "adlt", "off"),
        new("*://*.bing.com/*adlt=demote*",
            h => h == "bing.com" || h.EndsWith(".bing.com", StringComparison.Ordinal),
            "adlt", "demote"),
        new("*://duckduckgo.com/*kp=-1*",
            h => h == "duckduckgo.com" || h.EndsWith(".duckduckgo.com", StringComparison.Ordinal),
            "kp", "-1"),
        new("*://duckduckgo.com/*kp=-2*",
            h => h == "duckduckgo.com" || h.EndsWith(".duckduckgo.com", StringComparison.Ordinal),
            "kp", "-2"),
        new("*://search.brave.com/*safesearch=off*",
            h => h == "search.brave.com",
            "safesearch", "off"),
        new("*://search.brave.com/*safesearch=moderate*",
            h => h == "search.brave.com",
            "safesearch", "moderate"),
        new("*://*.ecosia.org/*safesearch=0*",
            h => h == "ecosia.org" || h.EndsWith(".ecosia.org", StringComparison.Ordinal),
            "safesearch", "0"),
        new("*://*.qwant.com/*s=0*",
            h => h == "qwant.com" || h.EndsWith(".qwant.com", StringComparison.Ordinal),
            "s", "0"),
        new("*://*.yandex.com/*family=no*",
            h => h == "ya.ru" || h.StartsWith("yandex.", StringComparison.Ordinal) || h.Contains(".yandex.", StringComparison.Ordinal),
            "family", "no"),
        new("*://*.yandex.ru/*family=no*",
            h => h == "ya.ru" || h.StartsWith("yandex.", StringComparison.Ordinal) || h.Contains(".yandex.", StringComparison.Ordinal),
            "family", "no"),
        new("*://ya.ru/*family=no*",
            h => h == "ya.ru" || h.StartsWith("yandex.", StringComparison.Ordinal) || h.Contains(".yandex.", StringComparison.Ordinal),
            "family", "no"),
        new("*://*.yandex.com/*fyandex=0*",
            h => h == "ya.ru" || h.StartsWith("yandex.", StringComparison.Ordinal) || h.Contains(".yandex.", StringComparison.Ordinal),
            "fyandex", "0"),
        new("*://*.yandex.ru/*fyandex=0*",
            h => h == "ya.ru" || h.StartsWith("yandex.", StringComparison.Ordinal) || h.Contains(".yandex.", StringComparison.Ordinal),
            "fyandex", "0")
    ];

    public static IReadOnlyList<string> SafeSearchBypassUrlPatterns { get; } =
        SafeSearchBypassSpecs.Select(s => s.Pattern).ToArray();

    public static string? MatchedSafeSearchBypassPattern(string rawUrl)
    {
        var trimmed = rawUrl.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return null;
        }

        var candidate = trimmed.Contains("://", StringComparison.Ordinal) ? trimmed : $"https://{trimmed}";
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri) || string.IsNullOrWhiteSpace(uri.Host))
        {
            return null;
        }

        var host = uri.Host.ToLowerInvariant();
        var queryParams = ParseQueryParameters(uri.Query);
        var fragmentLower = uri.Fragment.ToLowerInvariant();

        foreach (var spec in SafeSearchBypassSpecs)
        {
            if (!spec.HostPredicate(host))
            {
                continue;
            }

            if (queryParams.Any(kv => kv.Key == spec.ParamName && kv.Value == spec.ParamValue))
            {
                return spec.Pattern;
            }

            if (fragmentLower.Contains($"{spec.ParamName}={spec.ParamValue}", StringComparison.Ordinal))
            {
                return spec.Pattern;
            }
        }

        return null;
    }

    public static HashSet<string> BlockedSearchDomains(
        SearchEngineEnforcementMode mode,
        IReadOnlySet<string> approvedEngineIds)
    {
        var blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (mode == SearchEngineEnforcementMode.Unrestricted)
        {
            return blocked;
        }

        blocked.UnionWith(AlternativeSearchDomains);

        if (mode == SearchEngineEnforcementMode.StrictAllowlist)
        {
            foreach (var engine in MajorEngines)
            {
                if (!approvedEngineIds.Contains(engine.Id))
                {
                    blocked.UnionWith(engine.Domains);
                }
            }
        }

        return blocked;
    }

    private static List<KeyValuePair<string, string>> ParseQueryParameters(string query)
    {
        var list = new List<KeyValuePair<string, string>>();
        if (string.IsNullOrEmpty(query))
        {
            return list;
        }

        var span = query.StartsWith('?') ? query[1..] : query;
        foreach (var part in span.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = part.IndexOf('=');
            var rawKey = eq >= 0 ? part[..eq] : part;
            var rawVal = eq >= 0 ? part[(eq + 1)..] : string.Empty;

            var key = SafeUnescape(rawKey).ToLowerInvariant();
            var val = SafeUnescape(rawVal).ToLowerInvariant();
            list.Add(new KeyValuePair<string, string>(key, val));
        }

        return list;
    }

    private static string SafeUnescape(string value)
    {
        try
        {
            return Uri.UnescapeDataString(value.Replace('+', ' '));
        }
        catch (UriFormatException)
        {
            return value;
        }
    }
}
