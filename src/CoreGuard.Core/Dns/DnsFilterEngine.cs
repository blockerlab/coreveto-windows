using CoreGuard.Core.Models;

namespace CoreGuard.Core.Dns;

public enum DnsDecisionKind
{
    ForwardUpstream,
    BlockSinkhole,
    RewriteSafeSearchCname,
    ReturnNodata
}

public sealed record DnsFilterDecision(
    DnsDecisionKind Kind,
    string Reason,
    string? MatchedRule = null,
    string? SafeSearchTarget = null);

/// <summary>
/// Thread-safe lock-free snapshot DNS filter engine supporting instant atomic reloads of
/// 100k+ coredpc/HaGeZi domains, allowlist precedence, AllowlistOnly/InternetBlackout firewall modes,
/// and SafeSearch/YouTube CNAME overrides.
/// </summary>
public sealed class DnsFilterEngine
{
    private sealed record Snapshot(
        HashSet<string> BlockedDomains,
        HashSet<string> AllowedDomains,
        HashSet<string> SparedExceptionHosts,
        FirewallMode FirewallMode,
        bool EnforceSafeSearch,
        YouTubeRestrictionMode YouTubeMode,
        bool CaptivePortalGraceActive);

    private volatile Snapshot _snapshot = new(
        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        FirewallMode.Standard,
        EnforceSafeSearch: false,
        YouTubeMode: YouTubeRestrictionMode.Unrestricted,
        CaptivePortalGraceActive: false);

    public void UpdateSnapshot(
        PolicyConfiguration config,
        IReadOnlySet<string>? remoteDomains = null,
        bool captivePortalGraceActive = false)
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

        var allowed = config.Dns.AllowedDomains
            .Select(d => d.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(d => !string.IsNullOrEmpty(d))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        _snapshot = new Snapshot(
            BlockedDomains: blocked,
            AllowedDomains: allowed,
            SparedExceptionHosts: exceptionHosts,
            FirewallMode: config.Dns.FirewallMode,
            EnforceSafeSearch: config.Dns.EnforceSafeSearchAtDns || config.WebFilter.SafeSearchEnforced,
            YouTubeMode: config.BrowserHardening.YouTubeMode,
            CaptivePortalGraceActive: captivePortalGraceActive);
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

    private static DnsFilterDecision CheckSafeSearchOrForward(
        string host,
        DnsRecordType qtype,
        Snapshot snap,
        string defaultReason)
    {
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

        return new DnsFilterDecision(DnsDecisionKind.ForwardUpstream, defaultReason);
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
