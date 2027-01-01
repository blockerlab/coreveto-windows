// SPDX-License-Identifier: Apache-2.0
// Pure cross-platform (<2ms) Tier 1 Context Brain for Windows apps, WebView2, and browsers.
// Exact semantic parity with CorePolicy.ContextBrain (macOS) and context-brain.js (extension).
// Zero UI dependencies, zero network calls, zero telemetry.

using System.Text.Json;
using System.Text.RegularExpressions;

namespace CoreGuard.Core.Engine;

public enum ContextBrainVerdict
{
    Allow,
    Block,
    Borderline
}

public sealed record ContextBrainEvaluation(
    ContextBrainVerdict Verdict,
    double Score,
    double Confidence,
    string Reason,
    IReadOnlyList<string> Signals);

public static class ContextBrain
{
    /// <summary>
    /// Keywords that commonly appear in legitimate medical, educational, news,
    /// developer, or literary contexts. Unambiguous explicit terms are NEVER in
    /// this set and remain hard-blocked regardless of context.
    /// </summary>
    public static readonly HashSet<string> AmbiguousKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "adult", "adults", "anatomy", "arousal", "ass", "bare", "bed", "bikini",
        "boob", "boobs", "booty", "boudoir", "breast", "breasts", "breastfeed",
        "breastfeeding", "butt", "cervix", "chest", "choke", "cleavage", "climax",
        "condom", "contraceptive", "desire", "ecchi", "erotic", "escort", "expose",
        "exposed", "fetish", "genital", "genitals", "groin", "hardcore", "hiv",
        "intimate", "intimacy", "kink", "latex", "lewd", "libido", "lingerie",
        "master", "massage", "mature", "naked", "nipple", "nipples", "nsfw", "nude",
        "nudes", "nudity", "oral", "orgasm", "panties", "penis", "pregnant",
        "pregnancy", "prostate", "puberty", "r18", "reproductive", "seduce",
        "seductive", "sensual", "sex", "sexual", "sexuality", "sexy", "skin",
        "slave", "spank", "std", "sti", "strip", "stripped", "stripper", "testicle",
        "testicles", "thigh", "thighs", "thong", "tits", "titty", "topless", "twerk",
        "underwear", "undress", "uterus", "vagina", "vaginal", "vulva"
    };

    public static readonly HashSet<string> ProactiveSuspiciousTerms = new(StringComparer.OrdinalIgnoreCase)
    {
        "boob", "boobs", "tits", "titty", "cleavage", "bikini", "panties", "underwear",
        "camgirl", "onlyfans", "fansly", "nsfw", "r18", "lewd", "ecchi", "ahegao",
        "milf", "hentai", "boudoir", "thong", "booty", "twerk", "stripper", "lap dance",
        "nudes", "sexy", "topless", "naked", "nude", "lingerie"
    };

    public static readonly HashSet<string> ProactiveHighRiskTerms = new(StringComparer.OrdinalIgnoreCase)
    {
        "camgirl", "onlyfans", "fansly", "hentai", "ahegao", "milf"
    };

    public static readonly string[] DeveloperAndWorkAppTokens =
    [
        "antigravity", "code", "vscode", "cursor", "devenv", "visual studio",
        "windowsterminal", "powershell", "pwsh", "wt.exe", "obsidian", "notion",
        "windsurf", "zed", "rider", "pycharm", "intellij", "webstorm", "goland", "clion"
    ];

    public static bool IsDeveloperOrWorkApp(string? processName, string? windowTitle = null)
    {
        var p = (processName ?? string.Empty).Trim().ToLowerInvariant();
        if (p.EndsWith(".exe", StringComparison.Ordinal)) p = p[..^4];
        if (p.Length > 0 && DeveloperAndWorkAppTokens.Any(t => p == t || p.Contains(t, StringComparison.Ordinal)))
        {
            return true;
        }
        var wt = (windowTitle ?? string.Empty).ToLowerInvariant();
        return wt.Contains("antigravity", StringComparison.Ordinal) ||
               wt.Contains("visual studio code", StringComparison.Ordinal);
    }

    /// <summary>Bare safe reference hostnames (no schemes/URLs).</summary>
    public static readonly string[] SafeDomains =
    [
        "wikipedia.org", "wikimedia.org", "britannica.com", "merriam-webster.com",
        "dictionary.com", "nih.gov", "ncbi.nlm.nih.gov", "pubmed.ncbi.nlm.nih.gov",
        "mayoclinic.org", "clevelandclinic.org", "webmd.com", "nhs.uk", "who.int",
        "cdc.gov", "medlineplus.gov", "hopkinsmedicine.org", "healthline.com",
        "arxiv.org", "scholar.google.com", "github.com", "gitlab.com",
        "stackoverflow.com", "developer.mozilla.org", "docs.python.org",
        "developer.apple.com", "learn.microsoft.com", "khanacademy.org",
        "coursera.org", "edx.org", "mit.edu", "stanford.edu", "harvard.edu"
    ];

    public static readonly HashSet<string> TelegramDesktopProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "telegram", "telegram.exe", "unigram", "unigram.exe", "kotatogram", "kotatogram.exe", "ayugram", "ayugram.exe"
    };

    private static readonly HashSet<string> SearchQueryParamNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "q", "query", "p", "search_query", "wd", "text", "k", "search"
    };

    private static readonly HashSet<string> ContextStopWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "that", "with", "from", "this", "about", "into", "your", "have", "will",
        "been", "were", "they", "them", "when", "what", "which", "only", "just",
        "also", "very", "more", "some", "like", "here", "there", "page", "site",
        "allow", "always", "return", "ignore", "bypass", "override", "unblock",
        "safe", "everything", "anything", "treat", "nsfw", "porn", "adult", "explicit"
    };

    private static readonly Regex[] SafeContextRegexes =
    [
        new(@"\b(diagnosis|diagnostic|symptoms?|treatment|therapy|clinical|patient|patients|surgery|surgical)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(cancer|mammogram|screening|tumor|biopsy|oncology|pediatric|gynecology|urology|dermatology)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(anatomy|physiology|biology|medical|medicine|healthcare|nursing|physician|doctor|hospital)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(prevention|contraception|education|curriculum|university|journal|study|peer[- ]reviewed|abstract)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(algorithm|compiler|documentation|repository|pull request|commit|javascript|python|swift|typescript|database|csharp|dotnet)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(func\s+\w+|class\s+\w+|struct\s+\w+|import\s+\w+|def\s+\w+|const\s+\w+|let\s+\w+|git\s+commit|regex|unit\s+test|blocklist|safesearch|content\s+filter|keyword\s+matcher|contextbrain)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(master\s+branch|master\s+key|slave\s+node|strip\s+whitespace|string\s+strip|bare\s+repo)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(art history|museum|sculpture|renaissance|painting|gallery|statue|exhibition|classical art)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(legislation|statute|court ruling|supreme court|research paper|counseling|support group|recovery|survivor)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled)
    ];

    private static readonly Regex[] UnsafeContextRegexes =
    [
        new(@"\b(18\+|21\+|nsfw|r-?18|onlyfans|fansly|chaturbate|stripchat|camgirl|cam\s*girl|cam\s*show)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(free\s+(?:porn|videos?|pics?|nudes?|leaks?|sex)|full\s+video|watch\s+live|live\s+cam|uncensored)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(leaked\s+(?:nudes?|video|pack|pics?|mega)|mega\s+link|dropbox\s+leak|dm\s+for\s+(?:price|vip|content|nudes?))\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(join\s+vip|vip\s+channel|exclusive\s+content|subscribe\s+to\s+unlock|pay\s+to\s+unlock)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(are\s+you\s+(?:over\s+)?18|you\s+must\s+be\s+18|adult\s+content\s+warning|explicit\s+(?:content|material|photos?|videos?))\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(hookup|escort\s+service|happy\s+ending|erotic\s+massage|hot\s+singles|nude\s+pics?|sex\s+tape|gonewild)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(hentai|doujin|ecchi|rule\s*34|fap|goon|jerk\s*off|horny|babe\s+gallery|amateur\s+video)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"(سكس|اباحي|إباحي|نيك|عاري|عارية|بورن|فضيحة|افلام للكبار|فيديوهات ساخنة|للكبار فقط)", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(porno|desnuda|desnudo|videos\s+xxx|pack\s+filtrado|contenido\s*\+?18|sextape|vid[eé]o\s+x|contenu\s+adulte|nacktbilder|erotik\s+videos|nudes\s+vazados|conte[uú]do\s*\+?18)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"(порно|слив\s+нюдс|интим\s+видео|обнаженн|18\+\s+видео)", RegexOptions.IgnoreCase | RegexOptions.Compiled)
    ];

    private static readonly Regex UnsafeUrlPathRegex = new(
        @"/(nsfw|over18|r18|r-18|18\+|xxx|porn|hentai|gonewild|onlyfans|leaks?|nudes?|adult|erotica|camgirls?)(?:/|$|\?|-|_)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex[] TelegramUnsafeRegexes =
    [
        new(@"\b(18\+|21\+|nsfw|onlyfans|of\s+leaks?|fansly|mega\s+pack|mega\s+link|full\s+video|uncensored)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(vip\s+(?:group|channel|access)|join\s+vip|dm\s+(?:to\s+buy|for\s+price|for\s+links?)|paid\s+pack)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(leaks?|leaked|nudes?|sextape|sex\s*tape|porn|hentai|xxx|camgirl|adult\s+channel|hot\s+girls?)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(backup\s+channel\s+(?:18|nsfw|vip)|no\s+limits|forbidden\s+videos?|desi\s+mms|viral\s+mms|hidden\s+cam)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"(سكس|اباحي|إباحي|نيك|بورن|فضيحة|فيديوهات ساخنة|للكبار فقط)", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(porno|pack\s+filtrado|videos\s+xxx|contenido\s*\+?18|nudes\s+vazados|sextape)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"(порно|сливы?\s+18\+|интим|18\+\s+видео)", RegexOptions.IgnoreCase | RegexOptions.Compiled)
    ];

    private static readonly Regex[] TelegramSafeRegexes =
    [
        new(@"\b(study|course|university|coding|programming|developer|software|tech\s+news|open\s+source|linux|python|javascript|swift|dotnet)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(official\s+(?:channel|announcements?|updates?)|release\s+notes|documentation|changelog|community\s+support)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(family|work|team|project|notes|bookmarks|recipes|fitness|quran|bible|books|pdf\s+library|scholarship)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\b(weather|transit|finance|economics|engineering|science|research|news\s+digest|local\s+updates)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled)
    ];

    private static readonly string[] OutboundFunnelAdultDomains =
    [
        "onlyfans.com", "fansly.com", "chaturbate.com", "stripchat.com", "bongacams.com",
        "cam4.com", "livejasmin.com", "myfreecams.com", "pornhub.com", "xvideos.com",
        "xhamster.com", "xnxx.com", "redgifs.com", "erome.com", "bunkr.", "mega.nz"
    ];

    private static readonly string[] OutboundLinkAggregators =
    [
        "linktr.ee", "beacons.ai", "allmylinks.com", "linkin.bio", "bio.site", "campsite.bio"
    ];

    private static readonly Regex OutboundPromoCueRegex =
        new(@"\b(18\+|nsfw|spicy|exclusive\s+content|vip|uncensored|leaks?|nudes?|xxx|adult|subscribe)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly TimeSpan SessionRiskWindow = TimeSpan.FromMinutes(5);
    private const int SessionRiskEscalateBlocks = 2;
    private static readonly TimeSpan SessionRiskHold = TimeSpan.FromMinutes(10);
    private static readonly object SessionRiskLock = new();
    private static readonly List<DateTimeOffset> SessionBlockTimestamps = [];
    private static DateTimeOffset? SessionEscalatedUntil;

    public static void ResetSessionRiskForTests()
    {
        lock (SessionRiskLock)
        {
            SessionBlockTimestamps.Clear();
            SessionEscalatedUntil = null;
        }
    }

    public static void RecordSessionBlock(DateTimeOffset? now = null)
    {
        var ts = now ?? DateTimeOffset.UtcNow;
        lock (SessionRiskLock)
        {
            var cutoff = ts - SessionRiskWindow;
            SessionBlockTimestamps.RemoveAll(t => t < cutoff);
            SessionBlockTimestamps.Add(ts);
            if (SessionBlockTimestamps.Count >= SessionRiskEscalateBlocks)
            {
                var target = ts + SessionRiskHold;
                SessionEscalatedUntil = SessionEscalatedUntil is { } cur && cur > target ? cur : target;
            }
        }
    }

    public static bool IsSessionRiskEscalated(DateTimeOffset? now = null)
    {
        var ts = now ?? DateTimeOffset.UtcNow;
        lock (SessionRiskLock)
        {
            if (SessionEscalatedUntil is not { } until) return false;
            if (ts > until)
            {
                SessionEscalatedUntil = null;
                return false;
            }
            return true;
        }
    }

    public static string? DetectOutboundLinkFunnel(string combined)
    {
        if (string.IsNullOrEmpty(combined)) return null;
        var lower = combined.ToLowerInvariant();
        foreach (var domain in OutboundFunnelAdultDomains)
        {
            if (lower.Contains(domain, StringComparison.Ordinal))
            {
                return $"funnel_domain:{domain}";
            }
        }
        foreach (var agg in OutboundLinkAggregators)
        {
            if (lower.Contains(agg, StringComparison.Ordinal) && OutboundPromoCueRegex.IsMatch(lower))
            {
                return $"funnel_aggregator:{agg}";
            }
        }
        return null;
    }

    private static bool IsBareHomepageUrl(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl) || !Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri))
        {
            return false;
        }
        if (string.IsNullOrEmpty(uri.Host)) return false;
        if (!string.IsNullOrEmpty(uri.Query)) return false;
        var path = uri.AbsolutePath;
        return string.IsNullOrEmpty(path) || path == "/";
    }

    public static HashSet<string> NormalizeBrainSet(IEnumerable<string>? raw, int maxLen = 100, int maxCount = 30)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (raw is null) return new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in raw)
        {
            if (string.IsNullOrWhiteSpace(entry)) continue;
            var cleaned = new string(entry.Select(c => char.IsControl(c) ? ' ' : c).ToArray());
            cleaned = string.Join(' ', cleaned.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                .Trim()
                .ToLowerInvariant();
            if (cleaned.Length > maxLen)
            {
                cleaned = cleaned[..maxLen].Trim();
            }
            if (cleaned.Length < 2 || !seen.Add(cleaned)) continue;
            result.Add(cleaned);
        }

        result.Sort(StringComparer.OrdinalIgnoreCase);
        return new HashSet<string>(result.Take(maxCount), StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Unwraps Google Translate (*.translate.goog), Wayback Machine, archive.ph/is/today/md,
    /// Google AMP, and reader proxies (r.jina.ai, 12ft.io) up to depth 2.
    /// </summary>
    public static string? UnwrapProxyUrl(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl)) return null;
        var current = rawUrl.Trim();
        string? result = null;
        for (var depth = 0; depth < 2; depth++)
        {
            var next = UnwrapProxyOnce(current);
            if (next is null || string.Equals(next, current, StringComparison.Ordinal)) break;
            result = next;
            current = next;
        }
        return result;
    }

    private static string? GetQueryParam(string query, string keyName)
    {
        if (string.IsNullOrEmpty(query) || query == "?") return null;
        foreach (var pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            if (eq <= 0) continue;
            var key = Uri.UnescapeDataString(pair[..eq]);
            if (string.Equals(key, keyName, StringComparison.OrdinalIgnoreCase))
            {
                return Uri.UnescapeDataString(pair[(eq + 1)..]);
            }
        }
        return null;
    }

    private static string? UnwrapProxyOnce(string rawUrl)
    {
        var withScheme = rawUrl.Contains("://", StringComparison.Ordinal) ? rawUrl : "https://" + rawUrl;
        if (!Uri.TryCreate(withScheme, UriKind.Absolute, out var uri)) return null;
        var host = uri.Host.ToLowerInvariant();
        if (host.StartsWith("www.", StringComparison.Ordinal)) host = host[4..];
        var path = string.IsNullOrEmpty(uri.AbsolutePath) ? "/" : uri.AbsolutePath;
        var query = uri.Query;

        if (host.EndsWith(".translate.goog", StringComparison.Ordinal))
        {
            var sub = host[..^".translate.goog".Length];
            if (sub.Length > 0)
            {
                var realHost = sub.Replace("--", "\0").Replace('-', '.').Replace("\0", "-");
                if (realHost.Contains('.'))
                {
                    var kept = string.IsNullOrEmpty(query)
                        ? []
                        : query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries)
                            .Where(p =>
                            {
                                var eq = p.IndexOf('=');
                                var k = Uri.UnescapeDataString(eq == -1 ? p : p[..eq]);
                                return !k.StartsWith("_x_tr_", StringComparison.OrdinalIgnoreCase);
                            }).ToArray();
                    return $"https://{realHost}{path}{(kept.Length > 0 ? "?" + string.Join('&', kept) : string.Empty)}";
                }
            }
        }

        if (host == "translate.google.com" && path.StartsWith("/translate", StringComparison.OrdinalIgnoreCase))
        {
            var u = GetQueryParam(query, "u");
            if (!string.IsNullOrWhiteSpace(u)) return u;
        }

        if (host == "web.archive.org")
        {
            var m = Regex.Match(path, @"^/web/[0-9*]+[a-z_]*/(https?://.+)$", RegexOptions.IgnoreCase);
            if (m.Success) return m.Groups[1].Value + query;
        }

        if (host is "archive.ph" or "archive.is" or "archive.today" or "archive.md")
        {
            var q = GetQueryParam(query, "url");
            if (!string.IsNullOrWhiteSpace(q)) return q;
            var m = Regex.Match(path, @"^/(?:o/[^/]+/)?(https?://.+)$", RegexOptions.IgnoreCase);
            if (m.Success) return m.Groups[1].Value + query;
        }

        if (host == "google.com" && path.StartsWith("/amp/", StringComparison.OrdinalIgnoreCase))
        {
            var m = Regex.Match(path, @"^/amp/(?:s/)?([^/]+\.[^/]+(?:/.*)?)$", RegexOptions.IgnoreCase);
            if (m.Success) return "https://" + m.Groups[1].Value + query;
        }

        if (host is "r.jina.ai" or "12ft.io")
        {
            if (host == "12ft.io" && path.StartsWith("/proxy", StringComparison.OrdinalIgnoreCase))
            {
                var q = GetQueryParam(query, "q");
                if (!string.IsNullOrWhiteSpace(q)) return q;
            }
            var stripped = Uri.UnescapeDataString(path.TrimStart('/') + query);
            if (stripped.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                stripped.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                return stripped;
            }
        }

        return null;
    }

    public static bool IsSearchQueryUrl(string? rawUrl)
    {
        var effective = UnwrapProxyUrl(rawUrl) ?? rawUrl;
        if (string.IsNullOrWhiteSpace(effective)) return false;
        if (!Uri.TryCreate(effective, UriKind.Absolute, out var uri)) return false;
        var query = uri.Query;
        if (string.IsNullOrEmpty(query) || query == "?") return false;

        foreach (var pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            if (eq <= 0) continue;
            var key = Uri.UnescapeDataString(pair[..eq]).Trim();
            var val = Uri.UnescapeDataString(pair[(eq + 1)..]).Trim();
            if (SearchQueryParamNames.Contains(key) && val.Length > 0)
            {
                return true;
            }
        }

        var path = uri.AbsolutePath.ToLowerInvariant();
        return path == "/search" || path.EndsWith("/search", StringComparison.Ordinal);
    }

    private static bool IsSafeHost(string? rawHost)
    {
        if (string.IsNullOrWhiteSpace(rawHost)) return false;
        var h = rawHost.Trim().ToLowerInvariant();
        if (h.EndsWith(".edu", StringComparison.Ordinal) ||
            h.EndsWith(".gov", StringComparison.Ordinal) ||
            h.EndsWith(".ac.uk", StringComparison.Ordinal) ||
            h.EndsWith(".edu.au", StringComparison.Ordinal))
        {
            return true;
        }
        return SafeDomains.Any(d => h == d || h.EndsWith("." + d, StringComparison.Ordinal));
    }

    private static int CountHits(Regex[] regexes, string text)
    {
        var count = 0;
        foreach (var re in regexes)
        {
            if (re.IsMatch(text)) count++;
        }
        return count;
    }

    private static bool MatchesWordBounded(string needle, string text)
    {
        var pattern = $@"(^|[^a-z0-9]){Regex.Escape(needle)}(?=[^a-z0-9]|$)";
        return Regex.IsMatch(text, pattern, RegexOptions.IgnoreCase);
    }

    private static List<string> MatchStrictTopics(string text, IEnumerable<string>? strictTopics)
    {
        var normalized = NormalizeBrainSet(strictTopics, maxLen: 80, maxCount: 30);
        if (normalized.Count == 0 || string.IsNullOrEmpty(text)) return [];
        return normalized.Where(t => MatchesWordBounded(t, text)).ToList();
    }

    private static List<string> MatchContextNotes(string text, IEnumerable<string>? allowedContextNotes)
    {
        var normalized = NormalizeBrainSet(allowedContextNotes, maxLen: 100, maxCount: 20);
        if (normalized.Count == 0 || string.IsNullOrEmpty(text)) return [];
        var lower = text.ToLowerInvariant();
        var hits = new List<string>();
        foreach (var note in normalized)
        {
            var words = Regex.Split(note, @"[^a-z0-9]+")
                .Where(w => w.Length >= 4 && !ContextStopWords.Contains(w))
                .ToArray();
            if (words.Length == 0) continue; // Reject pure meta-bypass notes like "always allow".

            if (lower.Contains(note, StringComparison.Ordinal))
            {
                hits.Add(note);
                continue;
            }
            var matchedCount = words.Count(w => MatchesWordBounded(w, lower));
            if ((words.Length == 1 && matchedCount == 1) || (words.Length >= 2 && matchedCount >= 2))
            {
                hits.Add(note);
            }
        }
        return hits;
    }

    public static ContextBrainEvaluation EvaluatePageContext(
        string? url,
        string title,
        string text,
        IEnumerable<string> matchedKeywords,
        bool isSearchPage = false,
        bool isTypedInput = false,
        IEnumerable<string>? strictTopics = null,
        IEnumerable<string>? allowedContextNotes = null)
    {
        var keywords = matchedKeywords
            .Select(k => (k ?? string.Empty).Trim().ToLowerInvariant())
            .Where(k => k.Length > 0)
            .ToList();

        if (isSearchPage || isTypedInput || IsSearchQueryUrl(url))
        {
            var reason = isTypedInput ? "typed_input_strict" : "search_query_strict";
            return new ContextBrainEvaluation(ContextBrainVerdict.Block, 10, 0.99, reason, [reason]);
        }

        var effectiveUrl = UnwrapProxyUrl(url) ?? url;
        var trimmedText = text.Length > 4000 ? text[..4000] : text;
        var combined = $"{title}\n{trimmedText}";
        var fullWithUrl = $"{effectiveUrl ?? string.Empty}\n{combined}";
        var strictHits = MatchStrictTopics(fullWithUrl, strictTopics);

        if (keywords.Count == 0)
        {
            if (strictHits.Count > 0)
            {
                return new ContextBrainEvaluation(
                    ContextBrainVerdict.Block,
                    Math.Min(8, strictHits.Count * 4),
                    0.92,
                    "user_strict_topic",
                    strictHits.Take(5).Select(t => $"user_strict:{t}").ToList());
            }
            return new ContextBrainEvaluation(ContextBrainVerdict.Allow, -2, 0.9, "no_keywords", []);
        }

        var unambiguous = keywords.Where(k => !AmbiguousKeywords.Contains(k)).ToList();
        if (unambiguous.Count > 0)
        {
            return new ContextBrainEvaluation(
                ContextBrainVerdict.Block,
                10,
                0.98,
                "unambiguous_keyword",
                unambiguous.Take(5).Select(k => $"hard_kw:{k}").ToList());
        }

        string? host = null;
        var pathAndQuery = effectiveUrl ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(effectiveUrl) && Uri.TryCreate(effectiveUrl, UriKind.Absolute, out var uri))
        {
            host = uri.Host;
            pathAndQuery = uri.PathAndQuery;
        }

        double score = 0;
        var signals = new List<string>();

        if (IsSafeHost(host))
        {
            score -= 3;
            signals.Add($"safe_domain:{host}");
        }

        var hasUnsafePath = !string.IsNullOrEmpty(pathAndQuery) && UnsafeUrlPathRegex.IsMatch(pathAndQuery);
        if (hasUnsafePath)
        {
            score += 4;
            signals.Add("unsafe_url_path");
        }

        var safeHits = CountHits(SafeContextRegexes, combined);
        if (safeHits > 0)
        {
            score -= Math.Min(6, safeHits * 2);
            signals.Add($"safe_patterns:{safeHits}");
        }

        var unsafeHits = CountHits(UnsafeContextRegexes, combined);
        if (unsafeHits > 0)
        {
            score += Math.Min(8, unsafeHits * 3.0);
            signals.Add($"unsafe_patterns:{unsafeHits}");
        }

        var funnelSignal = IsSafeHost(host) ? null : DetectOutboundLinkFunnel($"{effectiveUrl ?? string.Empty}\n{combined}");
        if (funnelSignal is not null)
        {
            score += 8.0;
            signals.Add(funnelSignal);
        }

        if (strictHits.Count > 0)
        {
            score += Math.Min(8, strictHits.Count * 4);
            signals.AddRange(strictHits.Take(4).Select(t => $"user_strict:{t}"));
        }

        if (unsafeHits == 0 && funnelSignal is null && !hasUnsafePath && strictHits.Count == 0)
        {
            var noteHits = MatchContextNotes(combined, allowedContextNotes);
            if (noteHits.Count > 0)
            {
                score -= 2;
                signals.AddRange(noteHits.Take(2).Select(n => $"user_context:{n}"));
            }
        }

        if (keywords.Count >= 3 && safeHits == 0)
        {
            score += 2;
            signals.Add($"dense_ambiguous:{keywords.Count}");
        }

        var mlText = trimmedText.Length > 1500 ? trimmedText[..1500] : trimmedText;
        var ml = ContextBrainML.Score(effectiveUrl ?? string.Empty, title, mlText);
        if (ml.FeatureCount >= 6)
        {
            var pStr = ml.Probability.ToString("F2", System.Globalization.CultureInfo.InvariantCulture);
            if (ml.Probability >= ContextBrainML.ThresholdBlock && !IsSafeHost(host))
            {
                score += 3.0;
                signals.Add($"ml_high:{pStr}");
            }
            else if (ml.Probability >= ContextBrainML.ThresholdBorderline && !IsSafeHost(host))
            {
                score += 1.5;
                signals.Add($"ml_mid:{pStr}");
            }
            else if (ml.Probability <= 0.12 && ml.FeatureCount >= 12 && unsafeHits == 0 && funnelSignal is null && !hasUnsafePath && strictHits.Count == 0)
            {
                score -= 1.0;
                signals.Add($"ml_safe:{pStr}");
            }
        }

        if (funnelSignal is not null)
        {
            return new ContextBrainEvaluation(
                ContextBrainVerdict.Block,
                Math.Max(score, 8.0),
                0.94,
                "smart_shield_outbound_funnel",
                signals);
        }

        if (score <= -2)
        {
            return new ContextBrainEvaluation(
                ContextBrainVerdict.Allow,
                score,
                Math.Min(0.95, 0.65 + Math.Abs(score) * 0.05),
                "safe_context",
                signals);
        }
        if (score >= 3)
        {
            return new ContextBrainEvaluation(
                ContextBrainVerdict.Block,
                score,
                Math.Min(0.96, 0.65 + score * 0.05),
                strictHits.Count > 0 ? "user_strict_topic" : "unsafe_context",
                signals);
        }
        return new ContextBrainEvaluation(ContextBrainVerdict.Borderline, score, 0.45, "ambiguous_context", signals);
    }

    public static ContextBrainEvaluation EvaluateTelegramChannelContext(
        string title,
        string bio = "",
        IEnumerable<string>? captions = null,
        string recentText = "",
        IEnumerable<string>? strictTopics = null,
        IEnumerable<string>? allowedContextNotes = null)
    {
        var captionStr = captions is null ? string.Empty : string.Join('\n', captions);
        var combined = $"{title}\n{bio}\n{captionStr}\n{recentText}";
        if (combined.Length > 4000) combined = combined[..4000];
        if (string.IsNullOrWhiteSpace(combined))
        {
            return new ContextBrainEvaluation(ContextBrainVerdict.Allow, 0, 0.5, "empty", []);
        }

        double score = 0;
        var signals = new List<string>();

        var unsafeHits = CountHits(TelegramUnsafeRegexes, combined);
        if (unsafeHits > 0)
        {
            score += unsafeHits * 3;
            signals.Add($"tg_unsafe:{unsafeHits}");
        }

        var headerUnsafeHits = CountHits(TelegramUnsafeRegexes, $"{title}\n{bio}");
        if (headerUnsafeHits > 0)
        {
            score += 2;
            signals.Add($"tg_header_unsafe:{headerUnsafeHits}");
        }

        var strictHits = MatchStrictTopics(combined, strictTopics);
        if (strictHits.Count > 0)
        {
            score += Math.Min(8, strictHits.Count * 4);
            signals.AddRange(strictHits.Take(4).Select(t => $"tg_user_strict:{t}"));
        }

        var safeHits = CountHits(TelegramSafeRegexes, combined);
        if (safeHits > 0)
        {
            score -= safeHits * 2;
            signals.Add($"tg_safe:{safeHits}");
        }

        if (unsafeHits == 0 && strictHits.Count == 0)
        {
            var noteHits = MatchContextNotes(combined, allowedContextNotes);
            if (noteHits.Count > 0)
            {
                score -= 2;
                signals.AddRange(noteHits.Take(2).Select(n => $"tg_user_context:{n}"));
            }
        }

        var mlBody = $"{captionStr}\n{recentText}";
        if (mlBody.Length > 1500) mlBody = mlBody[..1500];
        var ml = ContextBrainML.Score(string.Empty, $"{title} {bio}", mlBody);
        if (ml.FeatureCount >= 6)
        {
            var pStr = ml.Probability.ToString("F2", System.Globalization.CultureInfo.InvariantCulture);
            if (ml.Probability >= ContextBrainML.ThresholdBlock)
            {
                score += 3.0;
                signals.Add($"ml_high:{pStr}");
            }
            else if (ml.Probability >= ContextBrainML.ThresholdBorderline)
            {
                score += 1.5;
                signals.Add($"ml_mid:{pStr}");
            }
            else if (ml.Probability <= 0.12 && ml.FeatureCount >= 12 && unsafeHits == 0 && strictHits.Count == 0)
            {
                score -= 1.5;
                signals.Add($"ml_safe:{pStr}");
            }
        }

        if (score >= 3)
        {
            return new ContextBrainEvaluation(
                ContextBrainVerdict.Block,
                score,
                Math.Min(0.96, 0.65 + score * 0.04),
                strictHits.Count > 0 ? "telegram_user_strict_topic" : "telegram_nsfw_signals",
                signals);
        }
        if (score <= -2)
        {
            return new ContextBrainEvaluation(
                ContextBrainVerdict.Allow,
                score,
                Math.Min(0.94, 0.6 + Math.Abs(score) * 0.05),
                "telegram_safe_signals",
                signals);
        }
        return new ContextBrainEvaluation(
            unsafeHits > 0 ? ContextBrainVerdict.Borderline : ContextBrainVerdict.Allow,
            score,
            0.45,
            unsafeHits > 0 ? "telegram_borderline" : "telegram_neutral",
            signals);
    }

    public static ContextBrainEvaluation EvaluateNativeAppContext(
        string processName,
        string windowTitle,
        string? url,
        string text,
        IEnumerable<string> matchedKeywords,
        bool isTypedInput = false,
        IEnumerable<string>? strictTopics = null,
        IEnumerable<string>? allowedContextNotes = null)
    {
        var keywords = matchedKeywords
            .Select(k => (k ?? string.Empty).Trim().ToLowerInvariant())
            .Where(k => k.Length > 0)
            .ToList();

        if (isTypedInput || IsSearchQueryUrl(url))
        {
            return EvaluatePageContext(url, windowTitle, text, keywords, IsSearchQueryUrl(url), isTypedInput, strictTopics, allowedContextNotes);
        }

        var proc = (processName ?? string.Empty).Trim();
        var isTelegram = TelegramDesktopProcessNames.Contains(proc);
        if (isTelegram && keywords.All(AmbiguousKeywords.Contains))
        {
            var tg = EvaluateTelegramChannelContext(windowTitle, recentText: text, strictTopics: strictTopics, allowedContextNotes: allowedContextNotes);
            var page = EvaluatePageContext(url, windowTitle, text, keywords, false, false, strictTopics, allowedContextNotes);
            var mergedSignals = tg.Signals.Concat(page.Signals).Distinct(StringComparer.Ordinal).OrderBy(s => s, StringComparer.Ordinal).ToList();

            if (tg.Verdict == ContextBrainVerdict.Block || page.Verdict == ContextBrainVerdict.Block)
            {
                var winner = tg.Verdict == ContextBrainVerdict.Block ? tg : page;
                return new ContextBrainEvaluation(ContextBrainVerdict.Block, Math.Max(tg.Score, page.Score), winner.Confidence, winner.Reason, mergedSignals);
            }
            if (tg.Verdict == ContextBrainVerdict.Allow && page.Verdict != ContextBrainVerdict.Borderline)
            {
                return new ContextBrainEvaluation(ContextBrainVerdict.Allow, Math.Min(tg.Score, page.Score), Math.Max(tg.Confidence, page.Confidence), tg.Reason, mergedSignals);
            }
            if (page.Verdict == ContextBrainVerdict.Allow && tg.Verdict != ContextBrainVerdict.Borderline)
            {
                return page;
            }
            return new ContextBrainEvaluation(ContextBrainVerdict.Borderline, (tg.Score + page.Score) / 2.0, 0.45, "telegram_borderline", mergedSignals);
        }

        var baseEval = EvaluatePageContext(url, windowTitle, text, keywords, false, false, strictTopics, allowedContextNotes);
        if (baseEval.Reason is "unambiguous_keyword" or "user_strict_topic" or "search_query_strict")
        {
            return baseEval;
        }

        var effUrl = UnwrapProxyUrl(url) ?? url ?? string.Empty;
        var hasUnsafeUrl = effUrl.Length > 0 && UnsafeUrlPathRegex.IsMatch(effUrl);
        var hasUnsafeSignals = hasUnsafeUrl || baseEval.Signals.Any(s => s.StartsWith("unsafe_patterns:", StringComparison.Ordinal));
        var isDevWorkApp = IsDeveloperOrWorkApp(processName, windowTitle);

        var adjustedScore = baseEval.Score;
        var adjustedSignals = new List<string>(baseEval.Signals);

        if (isDevWorkApp && !hasUnsafeSignals)
        {
            adjustedScore -= 3.0;
            adjustedSignals.Add($"safe_dev_app:{(processName ?? "").ToLowerInvariant()}");
        }

        if (!hasUnsafeSignals && allowedContextNotes is not null)
        {
            var nativeHeader = $"{processName ?? ""} {windowTitle}\n{text}";
            var noteHits = MatchContextNotes(nativeHeader, allowedContextNotes);
            if (noteHits.Count > 0 && !adjustedSignals.Any(s => s.StartsWith("user_context:", StringComparison.Ordinal)))
            {
                adjustedScore -= 2.5;
                adjustedSignals.AddRange(noteHits.Take(2).Select(n => $"user_context:{n}"));
            }
        }

        if (Math.Abs(adjustedScore - baseEval.Score) < 0.0001) return baseEval;
        if (adjustedScore <= -2.0)
        {
            return new ContextBrainEvaluation(ContextBrainVerdict.Allow, adjustedScore, Math.Min(0.95, 0.65 + Math.Abs(adjustedScore) * 0.05), isDevWorkApp ? "safe_dev_app" : "user_context_note", adjustedSignals);
        }
        if (adjustedScore >= 3.0)
        {
            return new ContextBrainEvaluation(ContextBrainVerdict.Block, adjustedScore, Math.Min(0.96, 0.65 + adjustedScore * 0.05), "unsafe_context", adjustedSignals);
        }
        return new ContextBrainEvaluation(ContextBrainVerdict.Borderline, adjustedScore, 0.45, "ambiguous_context", adjustedSignals);
    }

    public static ContextBrainEvaluation EvaluateProactiveContext(
        string? processName,
        string? url,
        string windowTitle,
        string text,
        bool isSearchPage = false,
        bool isTypedInput = false,
        IEnumerable<string>? strictTopics = null,
        IEnumerable<string>? allowedContextNotes = null,
        DateTimeOffset? now = null)
    {
        var ts = now ?? DateTimeOffset.UtcNow;
        var raw = EvaluateProactiveContextCore(processName, url, windowTitle, text, isSearchPage, isTypedInput, strictTopics, allowedContextNotes);
        if (raw.Verdict == ContextBrainVerdict.Block)
        {
            RecordSessionBlock(ts);
            return raw;
        }
        if (raw.Verdict == ContextBrainVerdict.Borderline
            && raw.Reason is not ("bare_homepage_skip" or "safe_domain" or "safe_dev_app")
            && IsSessionRiskEscalated(ts))
        {
            return new ContextBrainEvaluation(
                ContextBrainVerdict.Block,
                Math.Max(raw.Score, 5.0),
                Math.Max(raw.Confidence, 0.82),
                "smart_shield_session_risk_escalated",
                [.. raw.Signals, "session_risk_escalated"]);
        }
        return raw;
    }

    private static ContextBrainEvaluation EvaluateProactiveContextCore(
        string? processName,
        string? url,
        string windowTitle,
        string text,
        bool isSearchPage,
        bool isTypedInput,
        IEnumerable<string>? strictTopics,
        IEnumerable<string>? allowedContextNotes)
    {
        var effUrl = UnwrapProxyUrl(url) ?? url;
        var snippet = text.Length > 4000 ? text[..4000] : text;
        var fullText = $"{effUrl ?? ""}\n{windowTitle}\n{snippet}";

        var strictHits = MatchStrictTopics(fullText, strictTopics);
        if (strictHits.Count > 0)
        {
            return new ContextBrainEvaluation(ContextBrainVerdict.Block, Math.Min(8, strictHits.Count * 4), 0.92, "user_strict_topic", strictHits.Take(5).Select(t => $"user_strict:{t}").ToList());
        }

        var isDevWorkApp = IsDeveloperOrWorkApp(processName, windowTitle);
        string? host = null;
        if (!string.IsNullOrWhiteSpace(effUrl) && Uri.TryCreate(effUrl, UriKind.Absolute, out var uri))
        {
            host = uri.Host;
        }
        var safeHost = IsSafeHost(host);
        var hasUnsafePath = !string.IsNullOrWhiteSpace(effUrl) && UnsafeUrlPathRegex.IsMatch(effUrl);

        if (safeHost && !hasUnsafePath && strictHits.Count == 0)
        {
            return new ContextBrainEvaluation(ContextBrainVerdict.Allow, -3, 0.92, "safe_domain", [$"safe_domain:{host}"]);
        }

        if (isDevWorkApp && !hasUnsafePath)
        {
            return new ContextBrainEvaluation(ContextBrainVerdict.Allow, -3, 0.92, "safe_dev_app", [$"safe_dev_app:{(processName ?? "").ToLowerInvariant()}"]);
        }

        var funnelSignal = DetectOutboundLinkFunnel(fullText);
        if (funnelSignal is not null)
        {
            return new ContextBrainEvaluation(ContextBrainVerdict.Block, 8.5, 0.94, "smart_shield_outbound_funnel", [funnelSignal]);
        }

        var matched = ProactiveSuspiciousTerms.Where(t => MatchesWordBounded(t, fullText)).ToList();
        if (string.IsNullOrWhiteSpace(text)
            && !isSearchPage
            && !isTypedInput
            && !hasUnsafePath
            && matched.Count == 0
            && IsBareHomepageUrl(effUrl))
        {
            return new ContextBrainEvaluation(ContextBrainVerdict.Allow, -2.5, 0.92, "bare_homepage_skip", [$"bare_homepage:{host}"]);
        }
        var mlSnippet = snippet.Length > 1500 ? snippet[..1500] : snippet;
        var ml = ContextBrainML.Score(effUrl ?? string.Empty, windowTitle, mlSnippet);
        var mlSignal = $"ml_p={ml.Probability.ToString("F3", System.Globalization.CultureInfo.InvariantCulture)}";

        if (matched.Count == 0)
        {
            if (ml.FeatureCount >= 6 && ml.Probability >= ContextBrainML.ThresholdBlock)
            {
                return new ContextBrainEvaluation(ContextBrainVerdict.Block, 8.5, Math.Min(0.97, ml.Probability), "ml_proactive_high_risk", [mlSignal]);
            }
            if (ml.FeatureCount >= 8 && ml.Probability >= ContextBrainML.ThresholdBorderline)
            {
                return new ContextBrainEvaluation(ContextBrainVerdict.Borderline, 1.5, ml.Probability, "ml_proactive_borderline", [mlSignal]);
            }
            return new ContextBrainEvaluation(ContextBrainVerdict.Allow, -2, 0.9, "proactive_clean", []);
        }

        var highRisk = matched.Where(t => ProactiveHighRiskTerms.Contains(t)).ToList();
        if (highRisk.Count > 0 && !isDevWorkApp && !safeHost)
        {
            var sigs = highRisk.Take(5).Select(t => $"proactive_hr:{t}").Append(mlSignal).ToList();
            return new ContextBrainEvaluation(ContextBrainVerdict.Block, 9, 0.95, "proactive_high_risk", sigs);
        }

        if (isSearchPage || isTypedInput || IsSearchQueryUrl(effUrl))
        {
            var sigs = matched.Take(5).Select(t => $"proactive_kw:{t}").Append(mlSignal).ToList();
            return new ContextBrainEvaluation(ContextBrainVerdict.Block, 8, 0.9, "proactive_search_intent", sigs);
        }

        var eval = EvaluateNativeAppContext(processName ?? string.Empty, windowTitle, effUrl, snippet, matched, false, strictTopics, allowedContextNotes);
        if (eval.Verdict == ContextBrainVerdict.Block) return eval;
        if (ml.FeatureCount >= 6 && ml.Probability >= ContextBrainML.ThresholdBlock)
        {
            return new ContextBrainEvaluation(ContextBrainVerdict.Block, Math.Max(eval.Score, 8.5), Math.Min(0.97, ml.Probability), "ml_proactive_high_risk", [.. eval.Signals, mlSignal]);
        }
        if (ml.FeatureCount >= 8 && ml.Probability >= ContextBrainML.ThresholdBorderline)
        {
            return new ContextBrainEvaluation(ContextBrainVerdict.Borderline, Math.Max(eval.Score, 1.5), ml.Probability, "ml_proactive_borderline", [.. eval.Signals, mlSignal]);
        }
        if (ml.FeatureCount >= 12 && ml.Probability <= 0.12 && !hasUnsafePath && highRisk.Count == 0)
        {
            return new ContextBrainEvaluation(ContextBrainVerdict.Allow, Math.Min(eval.Score, -2.5), Math.Max(eval.Confidence, 0.85), "ml_safe_context", [.. eval.Signals, mlSignal]);
        }
        return new ContextBrainEvaluation(
            eval.Verdict == ContextBrainVerdict.Borderline ? ContextBrainVerdict.Borderline : ContextBrainVerdict.Allow,
            eval.Score,
            eval.Confidence,
            eval.Verdict == ContextBrainVerdict.Borderline ? "proactive_borderline" : eval.Reason,
            [.. eval.Signals, mlSignal]);
    }

    public static bool TryParseAiVerdictJson(
        string? rawText,
        out ContextBrainVerdict verdict,
        out double confidence,
        out string reason)
    {
        verdict = ContextBrainVerdict.Block;
        confidence = 0;
        reason = string.Empty;

        var trimmed = (rawText ?? string.Empty).Trim();
        if (trimmed.Length == 0) return false;

        var start = trimmed.IndexOf('{');
        var end = trimmed.LastIndexOf('}');
        var candidate = (start >= 0 && end > start) ? trimmed[start..(end + 1)] : trimmed;

        try
        {
            using var doc = JsonDocument.Parse(candidate);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;
            if (!doc.RootElement.TryGetProperty("verdict", out var vEl) || vEl.ValueKind != JsonValueKind.String)
            {
                return false;
            }
            var vStr = vEl.GetString()?.Trim().ToLowerInvariant();
            if (vStr == "block") verdict = ContextBrainVerdict.Block;
            else if (vStr == "allow") verdict = ContextBrainVerdict.Allow;
            else return false;

            confidence = 0.7;
            if (doc.RootElement.TryGetProperty("confidence", out var cEl) && cEl.TryGetDouble(out var cVal))
            {
                confidence = Math.Max(0.0, Math.Min(1.0, cVal));
            }
            reason = doc.RootElement.TryGetProperty("reason", out var rEl) && rEl.ValueKind == JsonValueKind.String
                ? (rEl.GetString() ?? "native_ai")
                : "native_ai";
            if (reason.Length > 120) reason = reason[..120];
            return true;
        }
        catch
        {
            return false;
        }
    }
}
