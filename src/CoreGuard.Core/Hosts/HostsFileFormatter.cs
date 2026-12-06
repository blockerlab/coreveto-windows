using System.Text;
using CoreGuard.Core.Dns;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Hosts;

/// <summary>
/// Manages the surgical # BEGIN/END COREGUARD HOSTS section inside C:\Windows\System32\drivers\etc\hosts,
/// preserving all unrelated user entries while writing static IP overrides and 0.0.0.0 / :: sinkholes.
/// </summary>
public static class HostsFileFormatter
{
    public const string BeginMarker = "# BEGIN COREGUARD HOSTS";
    public const string EndMarker = "# END COREGUARD HOSTS";

    private static readonly HashSet<string> ProtectedSystemHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft.com",
        "windowsupdate.com",
        "windows.com",
        "msftconnecttest.com",
        "msftncsi.com",
        "microsoftonline.com",
        "live.com",
        "msedge.net",
        "digicert.com"
    };

    public static bool IsProtectedSystemHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var normalized = host.Trim().TrimEnd('.');
        foreach (var protectedHost in ProtectedSystemHosts)
        {
            if (string.Equals(normalized, protectedHost, StringComparison.OrdinalIgnoreCase) ||
                normalized.EndsWith("." + protectedHost, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static HashSet<string> FindBypassedHostnames(string existingContent, Func<string, bool> isDomainBlocked)
    {
        var bypassed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(existingContent))
        {
            return bypassed;
        }

        var preservedLines = StripCoreGuardBlock(existingContent);
        foreach (var rawLine in preservedLines)
        {
            var line = rawLine;
            var hashIdx = line.IndexOf('#');
            if (hashIdx >= 0)
            {
                line = line[..hashIdx];
            }

            line = line.Trim();
            if (string.IsNullOrEmpty(line))
            {
                continue;
            }

            var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
            {
                continue;
            }

            var ip = parts[0];
            if (ip is "0.0.0.0" or "::" or "::0" or "0:0:0:0:0:0:0:0")
            {
                continue;
            }

            for (var i = 1; i < parts.Length; i++)
            {
                var host = parts[i].Trim().TrimEnd('.').ToLowerInvariant();
                if (IsValidHostsDomain(host) && !IsProtectedSystemHost(host) && isDomainBlocked(host))
                {
                    bypassed.Add(host);
                }
            }
        }

        return bypassed;
    }

    public static string MergeHostsContent(
        string existingContent,
        IEnumerable<string> domainsToBlock,
        bool enabled) =>
        MergeHostsContent(existingContent, domainsToBlock, enabled, staticIpOverrides: null);

    public static string MergeHostsContent(
        string existingContent,
        IEnumerable<string> domainsToBlock,
        bool enabled,
        IEnumerable<CustomDnsOverrideRule>? staticIpOverrides)
    {
        var preservedLines = StripCoreGuardBlock(existingContent);
        var overrideEntries = new List<(string Domain, IReadOnlyList<System.Net.IPAddress> Addresses)>();
        var overriddenHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (staticIpOverrides is not null)
        {
            foreach (var rawRule in staticIpOverrides)
            {
                if (!rawRule.MirrorToHosts || rawRule.Kind != DnsOverrideKind.StaticIp)
                {
                    continue;
                }

                if (!DnsOverrideValidator.TryNormalize(rawRule, out var norm, out _) ||
                    norm is null ||
                    norm.DomainPattern.StartsWith("*.", StringComparison.Ordinal) ||
                    !IsValidHostsDomain(norm.DomainPattern))
                {
                    continue;
                }

                var addresses = DnsOverrideValidator.ParseTargetAddresses(norm.Target);
                if (addresses.Count == 0)
                {
                    continue;
                }

                overrideEntries.Add((norm.DomainPattern, addresses));
                overriddenHosts.Add(norm.DomainPattern);
                if (!norm.DomainPattern.StartsWith("www.", StringComparison.Ordinal) &&
                    norm.DomainPattern.Split('.').Length == 2)
                {
                    overriddenHosts.Add($"www.{norm.DomainPattern}");
                }
            }
        }

        var normalizedBlocks = enabled
            ? domainsToBlock
                .Select(d => d.Trim().TrimEnd('.').ToLowerInvariant())
                .Where(d => IsValidHostsDomain(d) && !IsProtectedSystemHost(d) && !overriddenHosts.Contains(d))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
                .ToList()
            : [];

        var sb = new StringBuilder();
        if (overrideEntries.Count > 0 || normalizedBlocks.Count > 0)
        {
            sb.Append(BeginMarker).Append('\n');
            foreach (var (domain, addresses) in overrideEntries.OrderBy(o => o.Domain, StringComparer.OrdinalIgnoreCase))
            {
                foreach (var ip in addresses)
                {
                    sb.Append(ip).Append(' ').Append(domain).Append('\n');
                    if (!domain.StartsWith("www.", StringComparison.Ordinal) && domain.Split('.').Length == 2)
                    {
                        sb.Append(ip).Append(" www.").Append(domain).Append('\n');
                    }
                }
            }

            foreach (var domain in normalizedBlocks)
            {
                sb.Append("0.0.0.0 ").Append(domain).Append('\n');
                sb.Append(":: ").Append(domain).Append('\n');

                if (!domain.StartsWith("www.", StringComparison.Ordinal) &&
                    !overriddenHosts.Contains($"www.{domain}"))
                {
                    sb.Append("0.0.0.0 www.").Append(domain).Append('\n');
                    sb.Append(":: www.").Append(domain).Append('\n');
                }
            }

            sb.Append(EndMarker).Append('\n');
            if (preservedLines.Count > 0)
            {
                sb.Append('\n');
            }
        }

        foreach (var line in preservedLines)
        {
            sb.Append(line).Append('\n');
        }

        return sb.ToString();
    }

    public static List<string> StripCoreGuardBlock(string existingContent)
    {
        var lines = existingContent.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
        var result = new List<string>(lines.Length);

        for (var i = 0; i < lines.Length; i++)
        {
            var trimmed = lines[i].Trim();
            if (string.Equals(trimmed, BeginMarker, StringComparison.Ordinal))
            {
                var endIdx = -1;
                for (var j = i + 1; j < lines.Length; j++)
                {
                    if (string.Equals(lines[j].Trim(), EndMarker, StringComparison.Ordinal))
                    {
                        endIdx = j;
                        break;
                    }
                }

                if (endIdx >= 0)
                {
                    i = endIdx;
                    continue;
                }

                // Missing EndMarker: only skip lines that look like CoreGuard sinkhole entries until first unrelated line.
                while (i + 1 < lines.Length)
                {
                    var nextTrimmed = lines[i + 1].Trim();
                    if (nextTrimmed.StartsWith("0.0.0.0 ", StringComparison.Ordinal) ||
                        nextTrimmed.StartsWith(":: ", StringComparison.Ordinal))
                    {
                        i++;
                        continue;
                    }

                    break;
                }

                continue;
            }

            if (string.Equals(trimmed, EndMarker, StringComparison.Ordinal))
            {
                continue;
            }

            result.Add(lines[i]);
        }

        while (result.Count > 0 && string.IsNullOrEmpty(result[^1]))
        {
            result.RemoveAt(result.Count - 1);
        }

        return result;
    }

    private static bool IsValidHostsDomain(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain) ||
            domain.Length > 253 ||
            domain.Contains('*') ||
            domain.Contains('/') ||
            domain.Contains('#') ||
            domain.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch)) ||
            domain is "localhost" or "localhost.localdomain")
        {
            return false;
        }

        return DnsOverrideValidator.IsValidHostName(domain);
    }
}
