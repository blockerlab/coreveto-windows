using System.Globalization;

namespace CoreGuard.Core.Models;

public enum ExtensionStoreKind
{
    ChromeWebStore,
    EdgeAddons,
    FirefoxAddons,
    BuiltInPreset,
    Custom
}

public sealed record ParsedBrowserExtension(
    string NormalizedRule,
    string? ExtensionId,
    string? UpdateUrl,
    ExtensionStoreKind Store,
    string? FriendlyName);

/// <summary>
/// Parses browser extension presets, Chrome Web Store / Edge Add-ons URLs, Chromium ID;update_url rules,
/// and Firefox Gecko IDs with parity to CoreGuard for macOS (BrowserExtensionParser.swift).
/// </summary>
public static class BrowserExtensionParser
{
    public const string ChromeUpdateUrl = "https://clients2.google.com/service/update2/crx";
    public const string EdgeUpdateUrl = "https://edge.microsoft.com/extensionwebstorebase/v1/crx";

    private static readonly Dictionary<string, string> BuiltInPresets = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ublock origin"] = "uBlock Origin",
        ["ublock origin lite"] = "uBlock Origin Lite",
        ["plucky lite"] = "Plucky Lite",
        ["plucky"] = "Plucky Lite"
    };

    private static readonly Dictionary<string, IReadOnlyList<string>> BuiltInChromiumExtensionIds =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["ublock origin"] = ["cjpalhdlnbpafiamejdnhcphjbkeiagm", "odfafepnkmbhccpbejgmiehpchacaeak"],
            ["ublock origin lite"] = ["ddkjiahejlhfcafbddmgiahcphecmpfh", "ddkjannfhhnihujecfhbmklehcfjeoed"],
            ["plucky lite"] = ["mbiehjpcjnckjbpegnahbjgeddpmeigj"],
            ["plucky"] = ["mbiehjpcjnckjbpegnahbjgeddpmeigj"]
        };

    private static readonly HashSet<string> ChromeIgnoredSlugs = new(StringComparer.OrdinalIgnoreCase)
    {
        "detail", "webstore", "category", "extensions"
    };

    private static readonly HashSet<string> EdgeIgnoredSlugs = new(StringComparer.OrdinalIgnoreCase)
    {
        "detail", "addons", "category"
    };

    public static bool IsValidChromiumExtensionId(string candidate)
    {
        if (candidate.Length != 32)
        {
            return false;
        }

        foreach (var c in candidate)
        {
            if (c < 'a' || c > 'p')
            {
                return false;
            }
        }

        return true;
    }

    public static ParsedBrowserExtension? Parse(string rawInput)
    {
        var trimmed = rawInput.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return null;
        }

        if (BuiltInPresets.TryGetValue(trimmed, out var canonicalPreset))
        {
            return new ParsedBrowserExtension(
                NormalizedRule: canonicalPreset,
                ExtensionId: null,
                UpdateUrl: null,
                Store: ExtensionStoreKind.BuiltInPreset,
                FriendlyName: canonicalPreset);
        }

        var semicolonIdx = trimmed.IndexOf(';');
        if (semicolonIdx >= 0)
        {
            var left = trimmed[..semicolonIdx].Trim().ToLowerInvariant();
            var right = trimmed[(semicolonIdx + 1)..].Trim();
            if (IsValidChromiumExtensionId(left) && !string.IsNullOrEmpty(right))
            {
                var rightLower = right.ToLowerInvariant();
                var store = rightLower.Contains("edge.microsoft.com", StringComparison.Ordinal)
                    ? ExtensionStoreKind.EdgeAddons
                    : rightLower.Contains("clients2.google.com", StringComparison.Ordinal)
                        ? ExtensionStoreKind.ChromeWebStore
                        : ExtensionStoreKind.Custom;

                return new ParsedBrowserExtension(
                    NormalizedRule: $"{left};{right}",
                    ExtensionId: left,
                    UpdateUrl: right,
                    Store: store,
                    FriendlyName: null);
            }
        }

        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
        {
            var host = uri.Host.ToLowerInvariant();
            var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);

            if (host is "chromewebstore.google.com" or "chrome.google.com")
            {
                var match = ExtractStoreMatch(segments, ChromeIgnoredSlugs);
                if (match is not null)
                {
                    return new ParsedBrowserExtension(
                        NormalizedRule: $"{match.Value.Id};{ChromeUpdateUrl}",
                        ExtensionId: match.Value.Id,
                        UpdateUrl: ChromeUpdateUrl,
                        Store: ExtensionStoreKind.ChromeWebStore,
                        FriendlyName: match.Value.FriendlyName);
                }
            }
            else if (host == "microsoftedge.microsoft.com")
            {
                var match = ExtractStoreMatch(segments, EdgeIgnoredSlugs);
                if (match is not null)
                {
                    return new ParsedBrowserExtension(
                        NormalizedRule: $"{match.Value.Id};{EdgeUpdateUrl}",
                        ExtensionId: match.Value.Id,
                        UpdateUrl: EdgeUpdateUrl,
                        Store: ExtensionStoreKind.EdgeAddons,
                        FriendlyName: match.Value.FriendlyName);
                }
            }
        }

        var lower = trimmed.ToLowerInvariant();
        if (IsValidChromiumExtensionId(lower))
        {
            return new ParsedBrowserExtension(
                NormalizedRule: lower,
                ExtensionId: lower,
                UpdateUrl: null,
                Store: ExtensionStoreKind.Custom,
                FriendlyName: null);
        }

        if (trimmed.Contains('@') &&
            !trimmed.Contains("://", StringComparison.Ordinal) &&
            !trimmed.Any(char.IsWhiteSpace))
        {
            return new ParsedBrowserExtension(
                NormalizedRule: trimmed,
                ExtensionId: trimmed,
                UpdateUrl: null,
                Store: ExtensionStoreKind.FirefoxAddons,
                FriendlyName: null);
        }

        return new ParsedBrowserExtension(
            NormalizedRule: trimmed,
            ExtensionId: null,
            UpdateUrl: null,
            Store: ExtensionStoreKind.Custom,
            FriendlyName: null);
    }

    public static IReadOnlyList<string> KnownExtensionIds(string rawInput)
    {
        var trimmed = rawInput.Trim();
        if (BuiltInChromiumExtensionIds.TryGetValue(trimmed, out var ids))
        {
            return ids;
        }

        var parsed = Parse(trimmed);
        if (parsed?.ExtensionId is { } id && IsValidChromiumExtensionId(id))
        {
            return [id];
        }

        return [];
    }

    private static (string Id, string? FriendlyName)? ExtractStoreMatch(
        string[] segments,
        HashSet<string> ignoredSlugs)
    {
        var idIndex = -1;
        for (var i = segments.Length - 1; i >= 0; i--)
        {
            var candidate = segments[i].ToLowerInvariant();
            if (IsValidChromiumExtensionId(candidate))
            {
                idIndex = i;
                break;
            }
        }

        if (idIndex < 0)
        {
            return null;
        }

        var id = segments[idIndex].ToLowerInvariant();
        string? friendlyName = null;

        if (idIndex > 0)
        {
            var prevRaw = segments[idIndex - 1];
            string unescaped;
            try
            {
                unescaped = Uri.UnescapeDataString(prevRaw);
            }
            catch (UriFormatException)
            {
                unescaped = prevRaw;
            }

            if (!string.IsNullOrWhiteSpace(unescaped) && !ignoredSlugs.Contains(unescaped))
            {
                var spaced = unescaped.Replace('-', ' ').Trim();
                if (!string.IsNullOrEmpty(spaced))
                {
                    friendlyName = CultureInfo.InvariantCulture.TextInfo.ToTitleCase(spaced.ToLowerInvariant());
                }
            }
        }

        return (id, friendlyName);
    }
}
