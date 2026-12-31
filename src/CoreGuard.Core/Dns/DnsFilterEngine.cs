using System.Net;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Dns;

public enum DnsDecisionKind
{
    ForwardUpstream,
    BlockSinkhole,
    RewriteSafeSearchCname,
    ReturnNodata,
    RewriteStaticIps
}

public sealed record DnsFilterDecision(
    DnsDecisionKind Kind,
    string Reason,
    string? MatchedRule = null,
    string? SafeSearchTarget = null,
    IReadOnlyList<IPAddress>? StaticAddresses = null);

/// <summary>
/// Thread-safe lock-free snapshot DNS filter engine supporting instant atomic reloads of
/// 100k+ remote blocklist domains, allowlist precedence, AllowlistOnly/InternetBlackout firewall modes,
/// SafeSearch/YouTube CNAME overrides, and user-defined custom DNS CNAME/static IP overrides.
/// </summary>
public sealed class DnsFilterEngine
{
    private static readonly string[] SharedHostDohDomains =
    [
        "doh.cleanbrowsing.org",
        "dns.nextdns.io",
        "freedns.controld.com",
        "dns.adguard-dns.com",
        "dns-unfiltered.adguard-dns.com",
        "cloudflare-dns.com",
        "dns.google",
        "dns.quad9.net",
        "dns9.quad9.net",
        "dns10.quad9.net",
        "dns11.quad9.net",
        "use-application-dns.net",
        "_dns.resolver.arpa",
        "mask.icloud.com",
        "mask-h2.icloud.com",
        "doh.dns.apple.com",
        "dns.controld.com",
        "doh.opendns.com",
        "doh.mullvad.net"
    ];

    private sealed record CompiledCustomOverride(
        string BareDomain,
        bool IsWildcard,
        DnsOverrideKind Kind,
        string? CnameTarget,
        IReadOnlyList<IPAddress> StaticAddresses);

    private sealed record Snapshot(
        HashSet<string> BlockedDomains,
        HashSet<string> AllowedDomains,
        HashSet<string> SparedExceptionHosts,
        Dictionary<string, CompiledCustomOverride> ExactOverrides,
        List<CompiledCustomOverride> WildcardOverrides,
        FirewallMode FirewallMode,
        bool EnforceSafeSearch,
        YouTubeRestrictionMode YouTubeMode,
        bool CaptivePortalGraceActive,
        bool BlockQuicAndDohBypassIps);

    private volatile Snapshot _snapshot = new(
        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        new Dictionary<string, CompiledCustomOverride>(StringComparer.OrdinalIgnoreCase),
        [],
        FirewallMode.Standard,
        EnforceSafeSearch: false,
        YouTubeMode: YouTubeRestrictionMode.Unrestricted,
        CaptivePortalGraceActive: false,
        BlockQuicAndDohBypassIps: false);

    public void UpdateSnapshot(
        PolicyConfiguration config,
        IReadOnlySet<string>? remoteDomains = null,
        bool captivePortalGraceActive = false,
        IReadOnlyCollection<string>? extraBlockedDomains = null)
    {
        var blocked = config.WebFilter.EffectiveHostBlockedDomains();
        var exceptionHosts = config.WebFilter.AllowedWebPatterns
            .Select(WebFilterPolicy.ExtractHost)
            .Where(h => !string.IsNullOrEmpty(h))
            .Select(h => h!)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        if (remoteDomains is not null)
        {
            foreach (var raw in remoteDomains)
            {
                var d = raw.Trim().TrimEnd('.').ToLowerInvariant();
                if (!string.IsNullOrEmpty(d) && !WebFilterPolicy.IsHostSparedByExceptions(d, exceptionHosts))
                {
                    blocked.Add(d);
                }
            }
        }

        if (extraBlockedDomains is not null)
        {
            foreach (var raw in extraBlockedDomains)
            {
                var d = raw.Trim().TrimEnd('.').ToLowerInvariant();
                if (!string.IsNullOrEmpty(d) && !WebFilterPolicy.IsHostSparedByExceptions(d, exceptionHosts))
                {
                    blocked.Add(d);
                }
            }
        }

        var allowed = config.Dns.AllowedDomains
            .Select(d => d.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(d => !string.IsNullOrEmpty(d))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        if (config.Dns.Enabled)
        {
            foreach (var dohHost in SharedHostDohDomains)
            {
                if (!allowed.Contains(dohHost) && !WebFilterPolicy.IsHostSparedByExceptions(dohHost, exceptionHosts))
                {
                    blocked.Add(dohHost);
                }
            }

            if (Uri.TryCreate(config.Dns.Provider.ServerUrl, UriKind.Absolute, out var providerUri) &&
                !string.IsNullOrWhiteSpace(providerUri.Host))
            {
                var providerHost = providerUri.Host.Trim().TrimEnd('.').ToLowerInvariant();
                var isCustomDohWithoutPinnedIps =
                    config.Dns.Provider.Kind == DnsProviderKind.CustomDoH &&
                    config.Dns.Provider.ServerAddresses.Count == 0;
                if (isCustomDohWithoutPinnedIps)
                {
                    allowed.Add(providerHost);
                }
                else if (!allowed.Contains(providerHost) && !WebFilterPolicy.IsHostSparedByExceptions(providerHost, exceptionHosts))
                {
                    blocked.Add(providerHost);
                }
            }
        }

        var exactOverrides = new Dictionary<string, CompiledCustomOverride>(StringComparer.OrdinalIgnoreCase);
        var wildcardOverrides = new List<CompiledCustomOverride>();

        foreach (var rawRule in config.Dns.CustomOverrides)
        {
            if (!DnsOverrideValidator.TryNormalize(rawRule, out var norm, out _) || norm is null)
            {
                continue;
            }

            var isWildcard = norm.DomainPattern.StartsWith("*.", StringComparison.Ordinal);
            var bare = isWildcard ? norm.DomainPattern[2..] : norm.DomainPattern;
            var compiled = norm.Kind == DnsOverrideKind.Cname
                ? new CompiledCustomOverride(bare, isWildcard, DnsOverrideKind.Cname, norm.Target, [])
                : new CompiledCustomOverride(bare, isWildcard, DnsOverrideKind.StaticIp, null, DnsOverrideValidator.ParseTargetAddresses(norm.Target));

            if (isWildcard)
            {
                wildcardOverrides.Add(compiled);
            }
            else
            {
                exactOverrides[bare] = compiled;
            }
        }

        // Most-specific suffix first for deterministic wildcard resolution.
        wildcardOverrides.Sort((a, b) => b.BareDomain.Length.CompareTo(a.BareDomain.Length));

        _snapshot = new Snapshot(
            BlockedDomains: blocked,
            AllowedDomains: allowed,
            SparedExceptionHosts: exceptionHosts,
            ExactOverrides: exactOverrides,
            WildcardOverrides: wildcardOverrides,
            FirewallMode: config.Dns.FirewallMode,
            EnforceSafeSearch: config.Dns.EnforceSafeSearchAtDns || config.WebFilter.SafeSearchEnforced,
            YouTubeMode: config.BrowserHardening.YouTubeMode,
            CaptivePortalGraceActive: captivePortalGraceActive,
            BlockQuicAndDohBypassIps: config.Dns.BlockQuicAndDohBypassIps);
    }

    public DnsFilterDecision Evaluate(string qname, DnsRecordType qtype = DnsRecordType.A)
    {
        var snap = _snapshot;
        var host = qname.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(host))
        {
            return new DnsFilterDecision(DnsDecisionKind.ForwardUpstream, "Empty query");
        }

        // Always allow Microsoft NCSI connectivity probe during captive portal grace.
        if (snap.CaptivePortalGraceActive &&
            (host == "www.msftconnecttest.com" || host == "msftconnecttest.com" || host == "www.msftncsi.com"))
        {
            return new DnsFilterDecision(DnsDecisionKind.ForwardUpstream, "Captive portal probe exemption");
        }

        if (!snap.CaptivePortalGraceActive)
        {
            if (snap.FirewallMode == FirewallMode.InternetBlackout)
            {
                return new DnsFilterDecision(DnsDecisionKind.BlockSinkhole, "Internet Blackout mode active", "*");
            }

            if (snap.FirewallMode == FirewallMode.AllowlistOnly)
            {
                if (MatchesDomainSet(host, snap.AllowedDomains) is null &&
                    MatchesDomainSet(host, snap.SparedExceptionHosts) is null)
                {
                    return new DnsFilterDecision(DnsDecisionKind.BlockSinkhole, "Allowlist-Only mode active", "allowlist-only");
                }
            }
        }

        // Explicit DNS allowlist / Website Exception host sparing takes precedence over blocklists.
        if (MatchesDomainSet(host, snap.AllowedDomains) is { } allowedRule)
        {
            return CheckSafeSearchOrForward(host, qtype, snap, $"Allowed by DNS allowlist ({allowedRule})");
        }

        if (MatchesDomainSet(host, snap.SparedExceptionHosts) is { } sparedRule)
        {
            return CheckSafeSearchOrForward(host, qtype, snap, $"Allowed by Website Exception ({sparedRule})");
        }

        if (MatchesDomainSet(host, snap.BlockedDomains) is { } blockedRule)
        {
            return new DnsFilterDecision(DnsDecisionKind.BlockSinkhole, $"Blocked domain ({blockedRule})", blockedRule);
        }

        return CheckSafeSearchOrForward(host, qtype, snap, "Permitted");
    }

    public DnsFilterDecision EvaluateCnameTarget(string cname)
    {
        var snap = _snapshot;
        var host = cname.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(host))
        {
            return new DnsFilterDecision(DnsDecisionKind.ForwardUpstream, "Empty CNAME target");
        }

        if (!snap.CaptivePortalGraceActive && snap.FirewallMode == FirewallMode.InternetBlackout)
        {
            return new DnsFilterDecision(DnsDecisionKind.BlockSinkhole, "Internet Blackout mode active", "*");
        }

        if (MatchesDomainSet(host, snap.AllowedDomains) is { } allowedRule)
        {
            return new DnsFilterDecision(DnsDecisionKind.ForwardUpstream, $"Allowed CNAME target ({allowedRule})");
        }

        if (MatchesDomainSet(host, snap.SparedExceptionHosts) is { } sparedRule)
        {
            return new DnsFilterDecision(DnsDecisionKind.ForwardUpstream, $"Spared CNAME target ({sparedRule})");
        }

        if (MatchesDomainSet(host, snap.BlockedDomains) is { } blockedRule)
        {
            return new DnsFilterDecision(DnsDecisionKind.BlockSinkhole, $"Blocked CNAME target ({blockedRule})", blockedRule);
        }

        return new DnsFilterDecision(DnsDecisionKind.ForwardUpstream, "Permitted CNAME target");
    }

    private static DnsFilterDecision CheckSafeSearchOrForward(
        string host,
        DnsRecordType qtype,
        Snapshot snap,
        string defaultReason)
    {
        if (MatchCustomOverride(host, snap) is { } customRule)
        {
            if (qtype is DnsRecordType.HTTPS or DnsRecordType.SVCB)
            {
                return new DnsFilterDecision(
                    DnsDecisionKind.ReturnNodata,
                    $"Custom override NODATA ({customRule.BareDomain})",
                    customRule.IsWildcard ? $"*.{customRule.BareDomain}" : customRule.BareDomain);
            }

            if (customRule.Kind == DnsOverrideKind.Cname && !string.IsNullOrEmpty(customRule.CnameTarget))
            {
                return new DnsFilterDecision(
                    DnsDecisionKind.RewriteSafeSearchCname,
                    $"Custom CNAME override -> {customRule.CnameTarget}",
                    customRule.IsWildcard ? $"*.{customRule.BareDomain}" : customRule.BareDomain,
                    customRule.CnameTarget);
            }

            if (customRule.Kind == DnsOverrideKind.StaticIp && customRule.StaticAddresses.Count > 0)
            {
                return new DnsFilterDecision(
                    DnsDecisionKind.RewriteStaticIps,
                    $"Custom IP override -> {string.Join(", ", customRule.StaticAddresses.Select(ip => ip.ToString()))}",
                    customRule.IsWildcard ? $"*.{customRule.BareDomain}" : customRule.BareDomain,
                    StaticAddresses: customRule.StaticAddresses);
            }
        }

        if (SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget(host, snap.EnforceSafeSearch, snap.YouTubeMode) is { } target)
        {
            if (qtype is DnsRecordType.HTTPS or DnsRecordType.SVCB)
            {
                return new DnsFilterDecision(
                    DnsDecisionKind.ReturnNodata,
                    $"SafeSearch/Restricted NODATA -> {target}",
                    host,
                    target);
            }

            return new DnsFilterDecision(
                DnsDecisionKind.RewriteSafeSearchCname,
                $"SafeSearch/Restricted rewrite -> {target}",
                host,
                target);
        }

        if (qtype is DnsRecordType.HTTPS or DnsRecordType.SVCB &&
            (snap.BlockQuicAndDohBypassIps || snap.FirewallMode is FirewallMode.StrictAntiBypass or FirewallMode.AllowlistOnly))
        {
            return new DnsFilterDecision(
                DnsDecisionKind.ReturnNodata,
                $"Stripped HTTPS/SVCB DoH/ECH hints in {snap.FirewallMode} mode",
                host);
        }

        return new DnsFilterDecision(DnsDecisionKind.ForwardUpstream, defaultReason);
    }

    private static CompiledCustomOverride? MatchCustomOverride(string host, Snapshot snap)
    {
        if (snap.ExactOverrides.TryGetValue(host, out var exact))
        {
            return exact;
        }

        foreach (var wc in snap.WildcardOverrides)
        {
            if (string.Equals(host, wc.BareDomain, StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith("." + wc.BareDomain, StringComparison.OrdinalIgnoreCase))
            {
                return wc;
            }
        }

        return null;
    }

    private static string? MatchesDomainSet(string host, HashSet<string> set)
    {
        if (set.Count == 0)
        {
            return null;
        }

        if (set.Contains(host))
        {
            return host;
        }

        var dot = host.IndexOf('.');
        while (dot >= 0 && dot + 1 < host.Length)
        {
            var parent = host[(dot + 1)..];
            if (set.Contains(parent))
            {
                return parent;
            }

            dot = host.IndexOf('.', dot + 1);
        }

        return null;
    }
}
