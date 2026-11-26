using System.Text;

namespace CoreGuard.Core.Hosts;

/// <summary>
/// Manages the surgical # BEGIN/END COREGUARD HOSTS section inside C:\Windows\System32\drivers\etc\hosts,
/// preserving all unrelated user entries while writing 0.0.0.0 and :: sinkholes for apex and www. subdomains.
/// </summary>
public static class HostsFileFormatter
{
    public const string BeginMarker = "# BEGIN COREGUARD HOSTS";
    public const string EndMarker = "# END COREGUARD HOSTS";

    public static string MergeHostsContent(
        string existingContent,
        IEnumerable<string> domainsToBlock,
        bool enabled)
    {
        var preservedLines = StripCoreGuardBlock(existingContent);
        var sb = new StringBuilder();

        foreach (var line in preservedLines)
        {
            sb.Append(line).Append('\n');
        }

        if (!enabled)
        {
            return sb.ToString();
        }

        var normalized = domainsToBlock
            .Select(d => d.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(IsValidHostsDomain)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (normalized.Count == 0)
        {
            return sb.ToString();
        }

        if (sb.Length > 0 && !sb.ToString().EndsWith("\n\n", StringComparison.Ordinal))
        {
            sb.Append('\n');
        }

        sb.Append(BeginMarker).Append('\n');
        foreach (var domain in normalized)
        {
            sb.Append("0.0.0.0 ").Append(domain).Append('\n');
            sb.Append(":: ").Append(domain).Append('\n');

            if (!domain.StartsWith("www.", StringComparison.Ordinal))
            {
                sb.Append("0.0.0.0 www.").Append(domain).Append('\n');
                sb.Append(":: www.").Append(domain).Append('\n');
            }
        }

        sb.Append(EndMarker).Append('\n');
        return sb.ToString();
    }

    public static List<string> StripCoreGuardBlock(string existingContent)
    {
        var lines = existingContent.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
        var result = new List<string>(lines.Length);
        var inside = false;

        foreach (var line in lines)
        {
            var trimmed = line.Trim();
            if (string.Equals(trimmed, BeginMarker, StringComparison.Ordinal))
            {
                inside = true;
                continue;
            }

            if (string.Equals(trimmed, EndMarker, StringComparison.Ordinal))
            {
                inside = false;
                continue;
            }

            if (!inside)
            {
                result.Add(line);
            }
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
            domain.Any(char.IsWhiteSpace) ||
            domain is "localhost" or "localhost.localdomain")
        {
            return false;
        }

        return domain.Contains('.');
    }
}
