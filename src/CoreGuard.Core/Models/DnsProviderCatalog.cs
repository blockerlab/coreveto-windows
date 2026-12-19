using System.Net;
using System.Net.Sockets;

namespace CoreGuard.Core.Models;

public enum DnsProviderKind
{
    CleanBrowsingFamily,
    CleanBrowsingAdult,
    CleanBrowsingSecurity,
    CloudflareFamily,
    AdGuardFamily,
    ControlDFamily,
    Quad9,
    CustomDoH
}

public sealed record DnsProvider
{
    public required DnsProviderKind Kind { get; init; }
    public required string DisplayName { get; init; }
    public required string ServerUrl { get; init; }
    public required IReadOnlyList<string> ServerAddresses { get; init; }

    public static DnsProvider CleanBrowsingFamily { get; } = new()
    {
        Kind = DnsProviderKind.CleanBrowsingFamily,
        DisplayName = "CleanBrowsing Family",
        ServerUrl = "https://doh.cleanbrowsing.org/doh/family-filter/",
        ServerAddresses = ["185.228.168.168", "185.228.169.168", "2a0d:2a00:1::", "2a0d:2a00:2::"]
    };

    public static DnsProvider CleanBrowsingAdult { get; } = new()
    {
        Kind = DnsProviderKind.CleanBrowsingAdult,
        DisplayName = "CleanBrowsing Adult",
        ServerUrl = "https://doh.cleanbrowsing.org/doh/adult-filter/",
        ServerAddresses = ["185.228.168.168", "185.228.169.168", "2a0d:2a00:1::1", "2a0d:2a00:2::1"]
    };

    public static DnsProvider CleanBrowsingSecurity { get; } = new()
    {
        Kind = DnsProviderKind.CleanBrowsingSecurity,
        DisplayName = "CleanBrowsing Security",
        ServerUrl = "https://doh.cleanbrowsing.org/doh/security-filter/",
        ServerAddresses = ["185.228.168.168", "185.228.169.168", "185.228.169.9", "2a0d:2a00:1::2", "2a0d:2a00:2::2"]
    };

    public static DnsProvider CloudflareFamily { get; } = new()
    {
        Kind = DnsProviderKind.CloudflareFamily,
        DisplayName = "Cloudflare Family (1.1.1.3)",
        ServerUrl = "https://family.cloudflare-dns.com/dns-query",
        ServerAddresses = ["1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003"]
    };

    public static DnsProvider AdGuardFamily { get; } = new()
    {
        Kind = DnsProviderKind.AdGuardFamily,
        DisplayName = "AdGuard Family",
        ServerUrl = "https://family.adguard-dns.com/dns-query",
        ServerAddresses = ["94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"]
    };

    public static DnsProvider ControlDFamily { get; } = new()
    {
        Kind = DnsProviderKind.ControlDFamily,
        DisplayName = "Control D Family",
        ServerUrl = "https://freedns.controld.com/family",
        ServerAddresses = ["76.76.2.4", "76.76.10.4", "2606:1a40::4", "2606:1a40:1::4"]
    };

    public static DnsProvider Quad9 { get; } = new()
    {
        Kind = DnsProviderKind.Quad9,
        DisplayName = "Quad9 Security",
        ServerUrl = "https://dns.quad9.net/dns-query",
        ServerAddresses = ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"]
    };

    public static IReadOnlyList<DnsProvider> BuiltInPresets { get; } =
    [
        CleanBrowsingFamily,
        CleanBrowsingAdult,
        CleanBrowsingSecurity,
        CloudflareFamily,
        AdGuardFamily,
        ControlDFamily,
        Quad9
    ];

    public static IReadOnlyList<string> NextDnsServerAddresses { get; } =
        ["45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::"];

    public static string? NormalizeNextDnsProfileId(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim();
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) &&
            string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(uri.Host, "dns.nextdns.io", StringComparison.OrdinalIgnoreCase))
        {
            var pathPart = uri.AbsolutePath.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            trimmed = pathPart ?? string.Empty;
        }
        else if (trimmed.StartsWith("dns.nextdns.io/", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed["dns.nextdns.io/".Length..].Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
        }

        if (trimmed.Length != 6)
        {
            return null;
        }

        foreach (var ch in trimmed)
        {
            if (!Uri.IsHexDigit(ch))
            {
                return null;
            }
        }

        return trimmed.ToLowerInvariant();
    }

    public static DnsProvider? CreateNextDns(string? rawProfileId)
    {
        var id = NormalizeNextDnsProfileId(rawProfileId);
        if (id is null)
        {
            return null;
        }

        return new DnsProvider
        {
            Kind = DnsProviderKind.CustomDoH,
            DisplayName = $"NextDNS ({id})",
            ServerUrl = $"https://dns.nextdns.io/{id}",
            ServerAddresses = NextDnsServerAddresses
        };
    }

    public static string? ExtractNextDnsProfileId(DnsProvider? provider)
    {
        if (provider is null || provider.Kind != DnsProviderKind.CustomDoH)
        {
            return null;
        }

        if (!Uri.TryCreate(provider.ServerUrl?.Trim(), UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(uri.Host, "dns.nextdns.io", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var pathPart = uri.AbsolutePath.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        return NormalizeNextDnsProfileId(pathPart);
    }

    public static DnsProvider Custom(string displayName, string serverUrl, IReadOnlyList<string> serverAddresses) => new()
    {
        Kind = DnsProviderKind.CustomDoH,
        DisplayName = displayName.Trim(),
        ServerUrl = serverUrl.Trim(),
        ServerAddresses = serverAddresses.Select(a => a.Trim()).Where(a => !string.IsNullOrEmpty(a)).ToArray()
    };

    public bool Equals(DnsProvider? other)
    {
        if (other is null)
        {
            return false;
        }

        if (ReferenceEquals(this, other))
        {
            return true;
        }

        return Kind == other.Kind &&
               string.Equals(DisplayName, other.DisplayName, StringComparison.Ordinal) &&
               string.Equals(ServerUrl, other.ServerUrl, StringComparison.OrdinalIgnoreCase) &&
               ServerAddresses.SequenceEqual(other.ServerAddresses, StringComparer.OrdinalIgnoreCase);
    }

    public override int GetHashCode()
    {
        var hc = new HashCode();
        hc.Add(Kind);
        hc.Add(DisplayName, StringComparer.Ordinal);
        hc.Add(ServerUrl, StringComparer.OrdinalIgnoreCase);
        foreach (var addr in ServerAddresses)
        {
            hc.Add(addr, StringComparer.OrdinalIgnoreCase);
        }

        return hc.ToHashCode();
    }

    public bool TryValidate(out string? error)
    {
        if (Kind != DnsProviderKind.CustomDoH)
        {
            error = null;
            return true;
        }

        if (string.IsNullOrWhiteSpace(DisplayName))
        {
            error = "Custom DoH provider requires a non-empty display name.";
            return false;
        }

        if (!Uri.TryCreate(ServerUrl, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            (uri.Port != 443 && !uri.IsDefaultPort))
        {
            error = "Custom DoH server URL must be a valid https:// URL on port 443 with a host.";
            return false;
        }

        if (ServerAddresses.Count == 0 || ServerAddresses.Any(string.IsNullOrWhiteSpace))
        {
            error = "Custom DoH provider requires at least one non-empty upstream IP address.";
            return false;
        }

        foreach (var rawAddr in ServerAddresses)
        {
            if (!IPAddress.TryParse(rawAddr.Trim(), out var ip) || !IsPublicUnicastIp(ip))
            {
                error = $"Custom DoH upstream IP '{rawAddr}' must be a valid public unicast IPv4 or IPv6 address.";
                return false;
            }
        }

        error = null;
        return true;
    }

    private static bool IsPublicUnicastIp(IPAddress ip)
    {
        if (ip.Equals(IPAddress.Any) ||
            ip.Equals(IPAddress.IPv6Any) ||
            IPAddress.IsLoopback(ip) ||
            ip.IsIPv6LinkLocal ||
            ip.IsIPv6Multicast ||
            ip.IsIPv6SiteLocal)
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            return IsPublicUnicastIp(ip.MapToIPv4());
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b[0] is 0 or 10 or 127 ||
                (b[0] == 100 && b[1] is >= 64 and <= 127) ||
                (b[0] == 169 && b[1] == 254) ||
                (b[0] == 172 && b[1] is >= 16 and <= 31) ||
                (b[0] == 192 && b[1] == 168) ||
                (b[0] == 192 && b[1] == 0 && b[2] is 0 or 2) ||
                (b[0] == 198 && b[1] is 18 or 19) ||
                b[0] >= 224)
            {
                return false;
            }

            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            // Reject ULA (fc00::/7) and unspecified/reserved
            if ((b[0] & 0xFE) == 0xFC)
            {
                return false;
            }

            return true;
        }

        return false;
    }
}
