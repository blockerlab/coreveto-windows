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
            string.IsNullOrWhiteSpace(uri.Host))
        {
            error = "Custom DoH server URL must be a valid https:// URL with a host.";
            return false;
        }

        if (ServerAddresses.Count == 0 || ServerAddresses.Any(string.IsNullOrWhiteSpace))
        {
            error = "Custom DoH provider requires at least one non-empty upstream IP address.";
            return false;
        }

        error = null;
        return true;
    }
}
