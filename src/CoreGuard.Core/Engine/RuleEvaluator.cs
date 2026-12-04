using CoreGuard.Core.Models;

namespace CoreGuard.Core.Engine;

public sealed record RemoteRuleBundle
{
    public static RemoteRuleBundle Empty { get; } = new();

    public IReadOnlySet<string> Domains { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public IReadOnlySet<string> HighPriorityDomains { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public IReadOnlyList<string> UrlSubstrings { get; init; } = [];
    public IReadOnlySet<string> Keywords { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
}

public sealed record UrlEvaluationResult(
    bool IsBlocked,
    string Summary,
    IReadOnlyList<string> BlockingReasons,
    IReadOnlyList<string> LayerNotes);

/// <summary>
/// Evaluates a candidate URL or domain across Firewall/Schedule blackout, Allowlist-Only mode,
/// Website Exceptions, hosts file, Browser URLBlocklist/SafeSearch/Installer rules, and KeywordMatcher.
/// Matches CoreGuard for macOS (RuleEvaluator.swift) with Windows installer extensions (.exe/.msi/.msix).
/// </summary>
public static class RuleEvaluator
{
    private static readonly string[] BlockedInstallerExtensions =
    [
        ".exe", ".msi", ".msix", ".msixbundle", ".appx", ".appxbundle", ".bat", ".cmd", ".ps1", ".dmg", ".pkg"
    ];

    public static UrlEvaluationResult EvaluateUrl(
        string rawInput,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        RemoteRuleBundle? remoteBundle = null,
        bool enforceActiveBrowserGuard = false)
    {
        var cleaned = rawInput.Trim();
        if (string.IsNullOrEmpty(cleaned))
        {
            return new UrlEvaluationResult(false, "Enter a URL or domain to test.", [], []);
        }

        remoteBundle ??= RemoteRuleBundle.Empty;
        var normalizedUrl = WebFilterPolicy.NormalizeWebPattern(cleaned);
        var host = WebFilterPolicy.ExtractHost(normalizedUrl) ?? normalizedUrl;

        var blockingReasons = new List<string>();
        var notes = new List<string>();

        // 1. Firewall & Schedule Blackout
        var scheduleActive = config.AppBlocker.DailySchedule.IsActive(localNow);
        if (config.Dns.FirewallMode == FirewallMode.InternetBlackout ||
            (scheduleActive && config.AppBlocker.DailySchedule.EnforcesInternetBlackout))
        {
            blockingReasons.Add("Blocked by WFP Internet Blackout mode.");
        }
        else if (config.Dns.FirewallMode == FirewallMode.AllowlistOnly)
        {
            var inDnsAllowlist = config.Dns.AllowedDomains.Any(a =>
            {
                var allow = a.Trim().ToLowerInvariant();
                return !string.IsNullOrEmpty(allow) &&
                       (host == allow || host.EndsWith("." + allow, StringComparison.Ordinal));
            });

            if (!inDnsAllowlist)
            {
                blockingReasons.Add("Blocked by WFP Allowlist-Only mode (domain not in DNS allowlist).");
            }
            else
            {
                notes.Add("Permitted by WFP Allowlist-Only domain allowlist.");
            }
        }

        // 2. Website Exceptions
        var matchesException = config.WebFilter.AllowedWebPatterns.Any(rawPat =>
            MatchesUrlOrHostPattern(normalizedUrl, host, rawPat));

        var exceptionHosts = config.WebFilter.AllowedWebPatterns
            .Select(WebFilterPolicy.ExtractHost)
            .Where(h => !string.IsNullOrEmpty(h))
            .Select(h => h!)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var hostExempted = WebFilterPolicy.IsHostSparedByExceptions(host, exceptionHosts);

        // 3. Hosts File / Local Bulk DNS Layer
        if (config.WebFilter.HostsProtectionEnabled)
        {
            var hostBlocked = config.WebFilter.EffectiveHostBlockedDomains();
            var matchedHostDomain = FindMatchingDomain(host, hostBlocked);
            if (matchedHostDomain is not null)
            {
                blockingReasons.Add($"Blocked by hosts/local DNS rule: {matchedHostDomain}");
            }
            else if (!hostExempted)
            {
                var matchedRemote = FindMatchingDomain(host, remoteBundle.Domains);
                if (matchedRemote is not null)
                {
                    blockingReasons.Add($"Blocked by remote blocklist feed: {matchedRemote}");
                }
            }
        }

        // 4. Browser Enterprise Policy Layer
        if ((config.BrowserHardening.ManagedBrowsersEnabled || enforceActiveBrowserGuard) && !matchesException)
        {
            var effectiveDomains = config.WebFilter.EffectiveBlockedDomains();
            if (effectiveDomains.Contains("*"))
            {
                blockingReasons.Add("Blocked by Browser wildcard (*) URLBlocklist.");
            }
            else
            {
                var matchedBrowserPattern = effectiveDomains.FirstOrDefault(rawP =>
                    MatchesUrlOrHostPattern(normalizedUrl, host, rawP));

                if (matchedBrowserPattern is not null)
                {
                    blockingReasons.Add($"Blocked by Browser URLBlocklist rule: {matchedBrowserPattern}");
                }
                else if (FindMatchingDomain(host, remoteBundle.HighPriorityDomains) is { } hpHit)
                {
                    blockingReasons.Add($"Blocked by remote high-priority feed: {hpHit}");
                }
                else if (FindMatchingDomain(host, remoteBundle.Domains) is { } remHit)
                {
                    blockingReasons.Add($"Blocked by remote domain feed: {remHit}");
                }
                else if (remoteBundle.UrlSubstrings.FirstOrDefault(
                    sub => !string.IsNullOrEmpty(sub) &&
                           normalizedUrl.Contains(sub.ToLowerInvariant(), StringComparison.Ordinal)) is { } subHit)
                {
                    blockingReasons.Add($"Blocked by remote URL substring rule: {subHit}");
                }
            }

            if (config.BrowserHardening.BlockInstallerDownloads && IsInstallerDownloadUrl(cleaned))
            {
                blockingReasons.Add("Blocked by Browser Installer Download Protection.");
            }

            if (config.WebFilter.SafeSearchEnforced &&
                config.BrowserHardening.LockSafeSearchUrlParameters &&
                SearchEngineCatalog.MatchedSafeSearchBypassPattern(cleaned) is { } bypassPattern)
            {
                blockingReasons.Add($"Blocked SafeSearch URL bypass attempt ({bypassPattern}).");
            }
        }

        // 5. Keyword Matcher Layer
        var combinedKeywords = new HashSet<string>(config.WebFilter.BlockedKeywords, StringComparer.OrdinalIgnoreCase);
        combinedKeywords.UnionWith(remoteBundle.Keywords);

        if (combinedKeywords.Count > 0)
        {
            var kwHit = CompiledKeywordMatcher.FindMatch(
                [normalizedUrl],
                combinedKeywords,
                config.WebFilter.IgnoredKeywords,
                config.WebFilter.AllowedWebPatterns,
                config.WebFilter.AllowlistExemptsKeywords);

            if (kwHit is not null)
            {
                blockingReasons.Add($"Blocked by Keyword Filter match: \"{kwHit}\"");
            }
        }

        var isBlocked = blockingReasons.Count > 0;
        var layerNotes = blockingReasons.Concat(notes).ToList();

        string summary;
        if (isBlocked)
        {
            summary = blockingReasons[0];
        }
        else if (matchesException)
        {
            summary = "Allowed — matched Website Exception (bypassing DNS/Browser blocks).";
        }
        else
        {
            summary = $"Allowed by local rules (upstream Filtering DNS preset {config.Dns.Provider.DisplayName} still screens domain categories).";
        }

        return new UrlEvaluationResult(isBlocked, summary, blockingReasons, layerNotes);
    }

    public static bool IsInstallerDownloadUrl(string rawUrl)
    {
        var lower = rawUrl.Trim().ToLowerInvariant();
        var candidate = lower.Contains("://", StringComparison.Ordinal) ? lower : $"https://{lower}";

        if (Uri.TryCreate(candidate, UriKind.Absolute, out var uri))
        {
            var path = uri.AbsolutePath.ToLowerInvariant();
            if (BlockedInstallerExtensions.Any(ext => path.EndsWith(ext, StringComparison.Ordinal)))
            {
                return true;
            }
        }

        return BlockedInstallerExtensions.Any(ext =>
            lower.EndsWith(ext, StringComparison.Ordinal) ||
            lower.Contains(ext + "?", StringComparison.Ordinal));
    }

    public static bool MatchesUrlOrHostPattern(string normalizedUrl, string host, string rawPattern)
    {
        var p = CanonicalizeUrlPattern(WebFilterPolicy.NormalizeWebPattern(rawPattern));
        if (string.IsNullOrEmpty(p) || p == "*")
        {
            return false;
        }

        var canonicalUrl = CanonicalizeUrlPattern(normalizedUrl);

        if (p.Contains('/'))
        {
            var pNoWww = p.StartsWith("www.", StringComparison.Ordinal) ? p[4..] : p;
            var uNoWww = canonicalUrl.StartsWith("www.", StringComparison.Ordinal) ? canonicalUrl[4..] : canonicalUrl;
            return uNoWww == pNoWww ||
                   uNoWww.StartsWith(pNoWww + "/", StringComparison.Ordinal) ||
                   uNoWww.StartsWith(pNoWww + "?", StringComparison.Ordinal) ||
                   uNoWww.StartsWith(pNoWww + "#", StringComparison.Ordinal);
        }

        return host == p || host.EndsWith("." + p, StringComparison.Ordinal);
    }

    private static string CanonicalizeUrlPattern(string normalized)
    {
        if (string.IsNullOrEmpty(normalized))
        {
            return normalized;
        }

        if (Uri.TryCreate($"https://{normalized}", UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
        {
            var path = uri.AbsolutePath;
            try
            {
                path = Uri.UnescapeDataString(path);
            }
            catch (UriFormatException)
            {
            }

            path = path.ToLowerInvariant();
            var combined = $"{uri.Host.ToLowerInvariant()}{path}{uri.Query.ToLowerInvariant()}{uri.Fragment.ToLowerInvariant()}";
            while (combined.Length > 1 && combined.EndsWith('/'))
            {
                combined = combined[..^1];
            }

            return combined;
        }

        return normalized;
    }

    private static string? FindMatchingDomain(string host, IReadOnlySet<string> domains)
    {
        if (domains.Count == 0)
        {
            return null;
        }

        if (domains.Contains(host))
        {
            return host;
        }

        var dotIdx = host.IndexOf('.');
        while (dotIdx >= 0 && dotIdx + 1 < host.Length)
        {
            var parent = host[(dotIdx + 1)..];
            if (domains.Contains(parent))
            {
                return parent;
            }

            dotIdx = host.IndexOf('.', dotIdx + 1);
        }

        return null;
    }
}
