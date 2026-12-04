using System.Net;
using System.Net.Sockets;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Dns;

public static class DnsOverrideValidator
{
    public static bool TryNormalize(
        CustomDnsOverrideRule raw,
        out CustomDnsOverrideRule? normalized,
        out string? error)
    {
        normalized = null;
        if (raw is null)
        {
            error = "Override rule cannot be null.";
            return false;
        }

        var domain = (raw.DomainPattern ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(domain))
        {
            error = "Domain pattern cannot be empty.";
            return false;
        }

        if (domain.StartsWith("http://", StringComparison.Ordinal) ||
            domain.StartsWith("https://", StringComparison.Ordinal) ||
            domain.Contains('/') ||
            domain.Contains(':'))
        {
            error = $"Domain pattern \"{domain}\" must be a host name (optional '*.' prefix), without scheme, port, or path.";
            return false;
        }

        var isWildcard = domain.StartsWith("*.", StringComparison.Ordinal);
        var bareDomain = isWildcard ? domain[2..] : domain;
        if (domain.IndexOf('*', isWildcard ? 2 : 0) >= 0 || !IsValidHostName(bareDomain))
        {
            error = $"Invalid domain pattern \"{raw.DomainPattern}\".";
            return false;
        }

        if (raw.Kind == DnsOverrideKind.Cname)
        {
            var target = (raw.Target ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
            if (!IsValidHostName(target))
            {
                error = $"Invalid CNAME target host \"{raw.Target}\".";
                return false;
            }

            if (string.Equals(target, bareDomain, StringComparison.OrdinalIgnoreCase))
            {
                error = $"CNAME target \"{target}\" cannot point to the same domain (loop).";
                return false;
            }

            normalized = new CustomDnsOverrideRule
            {
                DomainPattern = isWildcard ? $"*.{bareDomain}" : bareDomain,
                Kind = DnsOverrideKind.Cname,
                Target = target,
                MirrorToHosts = raw.MirrorToHosts,
                Note = string.IsNullOrWhiteSpace(raw.Note) ? null : raw.Note.Trim()
            };
            error = null;
            return true;
        }

        var parsed = ParseTargetAddresses(raw.Target ?? string.Empty);
        if (parsed.Count == 0)
        {
            error = $"Static IP override for \"{domain}\" must specify at least one valid non-zero IPv4 or IPv6 address.";
            return false;
        }

        normalized = new CustomDnsOverrideRule
        {
            DomainPattern = isWildcard ? $"*.{bareDomain}" : bareDomain,
            Kind = DnsOverrideKind.StaticIp,
            Target = string.Join(", ", parsed.Select(ip => ip.ToString())),
            MirrorToHosts = raw.MirrorToHosts,
            Note = string.IsNullOrWhiteSpace(raw.Note) ? null : raw.Note.Trim()
        };
        error = null;
        return true;
    }

    public static IReadOnlyList<IPAddress> ParseTargetAddresses(string target)
    {
        if (string.IsNullOrWhiteSpace(target))
        {
            return [];
        }

        var results = new List<IPAddress>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var tokens = target.Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var token in tokens)
        {
            if (IPAddress.TryParse(token.Trim(), out var ip) &&
                IsAllowedOverrideAddress(ip) &&
                seen.Add(ip.ToString()))
            {
                results.Add(ip);
            }
        }

        return results;
    }

    public static bool IsAllowedOverrideAddress(IPAddress ip)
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
            return IsAllowedOverrideAddress(ip.MapToIPv4());
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            // Reject 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 (link-local), 224.0.0.0/4+ (multicast/reserved)
            if (b[0] is 0 or 127 || (b[0] == 169 && b[1] == 254) || b[0] >= 224)
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsValidHostName(string host)
    {
        if (string.IsNullOrWhiteSpace(host) || host.Length > 253 || !host.Contains('.'))
        {
            return false;
        }

        var labels = host.Split('.');
        if (labels.Length < 2)
        {
            return false;
        }

        foreach (var label in labels)
        {
            if (label.Length is 0 or > 63 || label.StartsWith('-') || label.EndsWith('-'))
            {
                return false;
            }

            foreach (var ch in label)
            {
                if (!((ch is >= 'a' and <= 'z') || (ch is >= '0' and <= '9') || ch == '-'))
                {
                    return false;
                }
            }
        }

        var tld = labels[^1];
        return tld.Any(c => c is >= 'a' and <= 'z');
    }
}
