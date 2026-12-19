using System.Net;
using System.Net.Sockets;
using CoreGuard.Core.Dns;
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
    bool ScopeUpstreamDohToServiceOnly = false,
    IReadOnlyList<string>? BlockedDohCidrsV4 = null,
    IReadOnlyList<string>? BlockedDohCidrsV6 = null);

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
        "94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141",
        "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff", "2a10:50c0::1:ff", "2a10:50c0::2:ff", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff",
        "208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53",
        "45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::",
        "185.228.168.9", "185.228.169.9", "185.228.168.10", "185.228.169.10",
        "185.228.168.168", "185.228.169.168",
        "2a0d:2a00:1::", "2a0d:2a00:2::",
        "2a0d:2a00:1::1", "2a0d:2a00:2::1",
        "2a0d:2a00:1::2", "2a0d:2a00:2::2",
        "76.76.2.0", "76.76.10.0", "76.76.2.1", "76.76.10.1",
        "76.76.2.2", "76.76.10.2", "76.76.2.3", "76.76.10.3", "76.76.2.11", "76.76.10.11",
        "2606:1a40::", "2606:1a40:1::", "2606:1a40::1", "2606:1a40:1::1",
        "2606:1a40::2", "2606:1a40:1::2", "2606:1a40::3", "2606:1a40:1::3",
        "2606:1a40::11", "2606:1a40:1::11"
    ];

    public static bool TryParseIpOrCidr(string raw, out IPAddress networkAddress, out byte prefixLength, out string normalized)
    {
        networkAddress = IPAddress.None;
        prefixLength = 0;
        normalized = string.Empty;

        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var trimmed = raw.Trim();
        var slashIdx = trimmed.IndexOf('/');
        if (slashIdx < 0)
        {
            if (!IPAddress.TryParse(trimmed, out var ip) || !IsUsableRemoteAddress(ip))
            {
                return false;
            }

            networkAddress = ip;
            prefixLength = ip.AddressFamily == AddressFamily.InterNetwork ? (byte)32 : (byte)128;
            normalized = ip.ToString();
            return true;
        }

        var ipPart = trimmed[..slashIdx].Trim();
        var prefixPart = trimmed[(slashIdx + 1)..].Trim();
        if (!IPAddress.TryParse(ipPart, out var baseIp) ||
            !byte.TryParse(prefixPart, out var parsedPrefix) ||
            parsedPrefix == 0)
        {
            return false;
        }

        var maxPrefix = baseIp.AddressFamily switch
        {
            AddressFamily.InterNetwork => (byte)32,
            AddressFamily.InterNetworkV6 => (byte)128,
            _ => (byte)0
        };

        if (maxPrefix == 0 || parsedPrefix > maxPrefix)
        {
            return false;
        }

        var bytes = baseIp.GetAddressBytes();
        var fullBytes = parsedPrefix / 8;
        var remBits = parsedPrefix % 8;
        if (remBits > 0 && fullBytes < bytes.Length)
        {
            var mask = (byte)(0xFF << (8 - remBits));
            bytes[fullBytes] &= mask;
            for (var i = fullBytes + 1; i < bytes.Length; i++)
            {
                bytes[i] = 0;
            }
        }
        else
        {
            for (var i = fullBytes; i < bytes.Length; i++)
            {
                bytes[i] = 0;
            }
        }

        var masked = new IPAddress(bytes);
        if (!IsUsableRemoteAddress(masked))
        {
            return false;
        }

        networkAddress = masked;
        prefixLength = parsedPrefix;
        normalized = parsedPrefix == maxPrefix ? masked.ToString() : $"{masked}/{parsedPrefix}";
        return true;
    }

    public static bool CidrContainsIp(IPAddress networkAddress, byte prefixLength, IPAddress candidate)
    {
        if (networkAddress.AddressFamily != candidate.AddressFamily)
        {
            return false;
        }

        var netBytes = networkAddress.GetAddressBytes();
        var candBytes = candidate.GetAddressBytes();
        var fullBytes = prefixLength / 8;
        var remBits = prefixLength % 8;

        for (var i = 0; i < fullBytes && i < netBytes.Length; i++)
        {
            if (netBytes[i] != candBytes[i])
            {
                return false;
            }
        }

        if (remBits > 0 && fullBytes < netBytes.Length)
        {
            var mask = (byte)(0xFF << (8 - remBits));
            if ((netBytes[fullBytes] & mask) != (candBytes[fullBytes] & mask))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsUsableRemoteAddress(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var bytes = ip.GetAddressBytes();
            if (bytes[0] == 127 || bytes[0] == 0)
            {
                return false;
            }

            return true;
        }

        return ip.AddressFamily == AddressFamily.InterNetworkV6;
    }

    public static WfpFilterPlan Build(
        DnsPolicy dnsPolicy,
        IReadOnlyCollection<string> hageziDohBypassIps,
        bool captivePortalGraceActive,
        bool scheduleBlackoutActive = false,
        IReadOnlyCollection<IPAddress>? allowlistResolvedIps = null,
        bool youTubeUnrestrictedSplitDns = false)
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
        foreach (var raw in dnsPolicy.Provider.ServerAddresses)
        {
            if (IPAddress.TryParse(raw.Trim(), out var ip) && !activeUpstreams.Contains(ip))
            {
                activeUpstreams.Add(ip);
            }
        }

        if (youTubeUnrestrictedSplitDns &&
            dnsPolicy.Enabled &&
            SafeSearchDnsCatalog.GetUnrestrictedYouTubeUpstreamOverride(dnsPolicy.Provider) is { } ytOverride)
        {
            foreach (var raw in ytOverride.ServerAddresses)
            {
                if (IPAddress.TryParse(raw.Trim(), out var ip) && !activeUpstreams.Contains(ip))
                {
                    activeUpstreams.Add(ip);
                }
            }
        }

        var strictDohBlock = blackout ||
                             dnsPolicy.FirewallMode >= FirewallMode.StrictAntiBypass ||
                             dnsPolicy.BlockQuicAndDohBypassIps;
        var quicOptOutEffective = dnsPolicy.AllowQuicCompatibilityOptOut &&
                                  !dnsPolicy.IsEmergencyLockdownActive &&
                                  !blackout;
        var blockedV4 = new List<IPAddress>();
        var blockedV6 = new List<IPAddress>();
        var blockedCidrsV4 = new List<string>();
        var blockedCidrsV6 = new List<string>();
        var blockedNetworks = new List<(IPAddress Network, byte Prefix)>();
        var blockedDohStrings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (strictDohBlock)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var raw in DefaultUnfilteredDohIps.Concat(hageziDohBypassIps))
            {
                if (!TryParseIpOrCidr(raw, out var netAddr, out var prefixLen, out var canonical))
                {
                    continue;
                }

                if (activeUpstreams.Any(upIp => CidrContainsIp(netAddr, prefixLen, upIp)) ||
                    !seen.Add(canonical))
                {
                    continue;
                }

                blockedDohStrings.Add(canonical);
                blockedNetworks.Add((netAddr, prefixLen));
                if (netAddr.AddressFamily == AddressFamily.InterNetwork)
                {
                    if (prefixLen == 32)
                    {
                        blockedV4.Add(netAddr);
                    }
                    else
                    {
                        blockedCidrsV4.Add(canonical);
                    }
                }
                else if (netAddr.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    if (prefixLen == 128)
                    {
                        blockedV6.Add(netAddr);
                    }
                    else
                    {
                        blockedCidrsV6.Add(canonical);
                    }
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
                    blockedNetworks.Any(n => CidrContainsIp(n.Network, n.Prefix, ip)) ||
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
            BlockQuicUdp443: strictDohBlock && !quicOptOutEffective,
            BlockAllOutboundWeb: blackout,
            AllowlistOnlyWeb: allowlistOnly,
            PermittedUpstreamDnsIps: activeUpstreams,
            BlockedDohIpv4: blockedV4,
            BlockedDohIpv6: blockedV6,
            AllowlistPermittedIpv4: allowV4,
            AllowlistPermittedIpv6: allowV6,
            BlockedAppExecutablePaths: blockedAppPaths,
            BlockVpnTunnelPorts: blockVpnPorts,
            ScopeUpstreamDohToServiceOnly: dnsPolicy.Enabled,
            BlockedDohCidrsV4: blockedCidrsV4,
            BlockedDohCidrsV6: blockedCidrsV6);
    }
}
