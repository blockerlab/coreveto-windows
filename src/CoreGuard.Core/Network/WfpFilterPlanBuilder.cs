using System.Net;
using System.Net.Sockets;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Network;

public sealed record WfpFilterPlan(
    bool EnforcementActive,
    bool PermitLoopbackAndDhcp,
    bool BlockExternalDnsPorts,
    bool BlockQuicUdp443,
    bool BlockAllOutboundWeb,
    bool AllowlistOnlyWeb,
    IReadOnlyList<IPAddress> PermittedUpstreamDnsIps,
    IReadOnlyList<IPAddress> BlockedDohIpv4,
    IReadOnlyList<IPAddress> BlockedDohIpv6,
    IReadOnlyList<IPAddress>? AllowlistPermittedIpv4 = null,
    IReadOnlyList<IPAddress>? AllowlistPermittedIpv6 = null,
    IReadOnlyList<string>? BlockedAppExecutablePaths = null,
    bool BlockVpnTunnelPorts = false,
    bool ScopeUpstreamDohToServiceOnly = false);

/// <summary>
/// Pure deterministic planner that converts CoreGuard policy + HaGeZi DoH bypass IPs + Captive Portal state
/// into exact WFP IPv4 &amp; IPv6 rule sets, guaranteeing active upstream DNS IPs are NEVER self-blocked.
/// </summary>
public static class WfpFilterPlanBuilder
{
    // Well-known unfiltered or sibling-tier public DoH/DNS resolver endpoints blocked in StrictAntiBypass mode
    // (automatically exempted if chosen as the active CoreGuard DNS provider).
    private static readonly string[] DefaultUnfilteredDohIps =
    [
        "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "2606:4700:4700::1111", "2606:4700:4700::1001", "2606:4700:4700::1112", "2606:4700:4700::1002",
        "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
        "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "2620:fe::fe", "2620:fe::9", "2620:fe::10",
        "94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
        "208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53",
        "45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::",
        "185.228.168.9", "185.228.169.9", "185.228.168.10", "185.228.169.10",
        "185.228.168.168", "185.228.169.168",
        "2a0d:2a00:1::", "2a0d:2a00:2::",
        "2a0d:2a00:1::1", "2a0d:2a00:2::1",
        "2a0d:2a00:1::2", "2a0d:2a00:2::2",
        "76.76.2.0", "76.76.10.0", "76.76.2.1", "76.76.10.1",
        "76.76.2.2", "76.76.10.2", "76.76.2.3", "76.76.10.3", "76.76.2.11", "76.76.10.11"
    ];

    public static WfpFilterPlan Build(
        DnsPolicy dnsPolicy,
        IReadOnlyCollection<string> hageziDohBypassIps,
        bool captivePortalGraceActive,
        bool scheduleBlackoutActive = false,
        IReadOnlyCollection<IPAddress>? allowlistResolvedIps = null)
    {
        var blockedAppPaths = dnsPolicy.NetworkBlockedAppPaths
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var blackout = dnsPolicy.FirewallMode == FirewallMode.InternetBlackout || scheduleBlackoutActive;
        if (captivePortalGraceActive && !blackout)
        {
            return new WfpFilterPlan(
                EnforcementActive: blockedAppPaths.Count > 0,
                PermitLoopbackAndDhcp: true,
                BlockExternalDnsPorts: false,
                BlockQuicUdp443: false,
                BlockAllOutboundWeb: false,
                AllowlistOnlyWeb: false,
                PermittedUpstreamDnsIps: [],
                BlockedDohIpv4: [],
                BlockedDohIpv6: [],
                BlockedAppExecutablePaths: blockedAppPaths);
        }

        var allowlistOnly = !blackout && dnsPolicy.FirewallMode == FirewallMode.AllowlistOnly;
        var blockVpnPorts = dnsPolicy.BlockVpnTunnelPorts || blackout;
        var enforcementActive = dnsPolicy.Enabled || dnsPolicy.WfpPortBlockEnabled || dnsPolicy.BlockVpnTunnelPorts || blackout || allowlistOnly || blockedAppPaths.Count > 0;

        if (!enforcementActive)
        {
            return new WfpFilterPlan(
                EnforcementActive: false,
                PermitLoopbackAndDhcp: true,
                BlockExternalDnsPorts: false,
                BlockQuicUdp443: false,
                BlockAllOutboundWeb: false,
                AllowlistOnlyWeb: false,
                PermittedUpstreamDnsIps: [],
                BlockedDohIpv4: [],
                BlockedDohIpv6: []);
        }

        var activeUpstreams = new List<IPAddress>();
        var activeUpstreamStrings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in dnsPolicy.Provider.ServerAddresses)
        {
            if (IPAddress.TryParse(raw.Trim(), out var ip))
            {
                activeUpstreams.Add(ip);
                activeUpstreamStrings.Add(ip.ToString());
            }
        }

        var strictDohBlock = blackout ||
                             dnsPolicy.FirewallMode >= FirewallMode.StrictAntiBypass ||
                             dnsPolicy.BlockQuicAndDohBypassIps;
        var blockedV4 = new List<IPAddress>();
        var blockedV6 = new List<IPAddress>();
        var blockedDohStrings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (strictDohBlock)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var raw in DefaultUnfilteredDohIps.Concat(hageziDohBypassIps))
            {
                var trimmed = raw.Trim();
                if (!IPAddress.TryParse(trimmed, out var ip))
                {
                    continue;
                }

                var canonical = ip.ToString();
                if (activeUpstreamStrings.Contains(canonical) ||
                    IPAddress.IsLoopback(ip) ||
                    !seen.Add(canonical))
                {
                    continue;
                }

                blockedDohStrings.Add(canonical);
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    blockedV4.Add(ip);
                }
                else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    blockedV6.Add(ip);
                }
            }
        }

        var allowV4 = new List<IPAddress>();
        var allowV6 = new List<IPAddress>();
        if (allowlistOnly && allowlistResolvedIps is not null)
        {
            var seenAllow = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ip in allowlistResolvedIps)
            {
                var canonical = ip.ToString();
                if (IPAddress.IsLoopback(ip) ||
                    ip.Equals(IPAddress.Any) ||
                    ip.Equals(IPAddress.IPv6Any) ||
                    blockedDohStrings.Contains(canonical) ||
                    !seenAllow.Add(canonical))
                {
                    continue;
                }

                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    allowV4.Add(ip);
                }
                else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    allowV6.Add(ip);
                }
            }
        }

        return new WfpFilterPlan(
            EnforcementActive: true,
            PermitLoopbackAndDhcp: true,
            BlockExternalDnsPorts: dnsPolicy.Enabled || dnsPolicy.WfpPortBlockEnabled || blackout || allowlistOnly,
            BlockQuicUdp443: strictDohBlock,
            BlockAllOutboundWeb: blackout,
            AllowlistOnlyWeb: allowlistOnly,
            PermittedUpstreamDnsIps: activeUpstreams,
            BlockedDohIpv4: blockedV4,
            BlockedDohIpv6: blockedV6,
            AllowlistPermittedIpv4: allowV4,
            AllowlistPermittedIpv6: allowV6,
            BlockedAppExecutablePaths: blockedAppPaths,
            BlockVpnTunnelPorts: blockVpnPorts,
            ScopeUpstreamDohToServiceOnly: dnsPolicy.Enabled);
    }
}
