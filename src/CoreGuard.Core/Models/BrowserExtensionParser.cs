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
    public const string CoreVetoChromeExtensionId = "iaklhmkmdacfefcfnndhpjegcanbjnag";
    public const string CoreVetoEdgeExtensionId = "ojggippnioiklpoieenpbgkndnnmobel";
    public const string CoreVetoFirefoxExtensionId = "coreveto@blockerlab.com";
    public const string CoreVetoFirefoxInstallUrl = "https://addons.mozilla.org/firefox/downloads/latest/coreveto/latest.xpi";
    public const string UBlockOriginLiteChromeExtensionId = "ddkjiahejlhfcafbddmgiahcphecmpfh";
    public const string UBlockOriginLiteEdgeExtensionId = "cimighlppcgcoapaliogpjjdehbnofhn";
    public const string AdGuardChromeExtensionId = "bgnkhhnnamicmpeenaelnjfhikgbkllg";
    public const string AdGuardEdgeExtensionId = "pdffkfellgipmhklpdmokmckkkfcopbh";

    private static readonly Dictionary<string, string> BuiltInPresets = new(StringComparer.OrdinalIgnoreCase)
    {
        ["coreveto"] = "CoreVeto",
        ["coreveto companion"] = "CoreVeto",
        ["ublock origin"] = "uBlock Origin",
        ["ublock origin lite"] = "uBlock Origin Lite",
        ["plucky lite"] = "Plucky Lite",
        ["plucky"] = "Plucky Lite",
        ["adguard adblocker"] = "AdGuard AdBlocker",
        ["adguard"] = "AdGuard AdBlocker",
        ["blocksite"] = "BlockSite",
        ["blocksi"] = "Blocksi AI Web Filter",
        ["blocksi ai web filter"] = "Blocksi AI Web Filter"
    };

    private static readonly Dictionary<string, IReadOnlyList<string>> BuiltInChromiumExtensionIds =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["coreveto"] = [CoreVetoChromeExtensionId, CoreVetoEdgeExtensionId],
            ["coreveto companion"] = [CoreVetoChromeExtensionId, CoreVetoEdgeExtensionId],
            ["ublock origin"] = ["cjpalhdlnbpafiamejdnhcphjbkeiagm", "odfafepnkmbhccpbejgmiehpchacaeak"],
            ["ublock origin lite"] = [UBlockOriginLiteChromeExtensionId, UBlockOriginLiteEdgeExtensionId],
            ["plucky lite"] = ["mbiehjpcjnckjbpegnahbjgeddpmeigj"],
            ["adguard adblocker"] = [AdGuardChromeExtensionId, AdGuardEdgeExtensionId],
            ["blocksite"] = ["eiimnmioipafcokbfikbljfdeojpcgbh"],
            ["blocksi ai web filter"] = ["celjchjgliegnlalhjegfcaacphgdkij"]
        };

    private static readonly Dictionary<string, string> ChromiumIdToCanonicalPreset =
        new(StringComparer.OrdinalIgnoreCase)
        {
            [CoreVetoChromeExtensionId] = "CoreVeto",
            [CoreVetoEdgeExtensionId] = "CoreVeto",
            ["cjpalhdlnbpafiamejdnhcphjbkeiagm"] = "uBlock Origin",
            ["odfafepnkmbhccpbejgmiehpchacaeak"] = "uBlock Origin",
            [UBlockOriginLiteChromeExtensionId] = "uBlock Origin Lite",
            [UBlockOriginLiteEdgeExtensionId] = "uBlock Origin Lite",
            ["ddkjannfhhnihujecfhbmklehcfjeoed"] = "uBlock Origin Lite",
            ["mbiehjpcjnckjbpegnahbjgeddpmeigj"] = "Plucky Lite",
            [AdGuardChromeExtensionId] = "AdGuard AdBlocker",
            [AdGuardEdgeExtensionId] = "AdGuard AdBlocker",
            ["pdffkfellgipmehijdggdmepdgocfagm"] = "AdGuard AdBlocker",
            ["eiimnmioipafcokbfikbljfdeojpcgbh"] = "BlockSite",
            ["celjchjgliegnlalhjegfcaacphgdkij"] = "Blocksi AI Web Filter"
        };

    private static ParsedBrowserExtension? TryPromotePresetById(string chromiumId)
    {
        if (ChromiumIdToCanonicalPreset.TryGetValue(chromiumId, out var canonicalPreset))
        {
            return new ParsedBrowserExtension(
                NormalizedRule: canonicalPreset,
                ExtensionId: null,
                UpdateUrl: null,
                Store: ExtensionStoreKind.BuiltInPreset,
                FriendlyName: canonicalPreset);
        }

        return null;
    }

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
            if (IsValidChromiumExtensionId(left) &&
                Uri.TryCreate(right, UriKind.Absolute, out var updateUri) &&
                string.Equals(updateUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                if (TryPromotePresetById(left) is { } promotedPair)
                {
                    return promotedPair;
                }

                var rightHost = updateUri.Host.ToLowerInvariant();
                var store = rightHost is "edge.microsoft.com" or "microsoftedge.microsoft.com"
                    ? ExtensionStoreKind.EdgeAddons
                    : rightHost is "clients2.google.com"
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
            var scheme = uri.Scheme.ToLowerInvariant();
            var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);

            if (scheme is "extension" or "chrome-extension" && IsValidChromiumExtensionId(host))
            {
                if (TryPromotePresetById(host) is { } promotedExt)
                {
                    return promotedExt;
                }

                var isEdgePlucky = string.Equals(host, "mbiehjpcjnckjbpegnahbjgeddpmeigj", StringComparison.Ordinal);
                var updateUrl = isEdgePlucky ? EdgeUpdateUrl : ChromeUpdateUrl;
                var store = isEdgePlucky ? ExtensionStoreKind.EdgeAddons : ExtensionStoreKind.ChromeWebStore;
                return new ParsedBrowserExtension(
                    NormalizedRule: $"{host};{updateUrl}",
                    ExtensionId: host,
                    UpdateUrl: updateUrl,
                    Store: store,
                    FriendlyName: isEdgePlucky ? "Plucky Lite" : null);
            }
            else if (host is "chromewebstore.google.com" or "chrome.google.com")
            {
                var match = ExtractStoreMatch(segments, ChromeIgnoredSlugs);
                if (match is not null)
                {
                    if (TryPromotePresetById(match.Value.Id) is { } promotedChrome)
                    {
                        return promotedChrome;
                    }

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
                    if (TryPromotePresetById(match.Value.Id) is { } promotedEdge)
                    {
                        return promotedEdge;
                    }

                    return new ParsedBrowserExtension(
                        NormalizedRule: $"{match.Value.Id};{EdgeUpdateUrl}",
                        ExtensionId: match.Value.Id,
                        UpdateUrl: EdgeUpdateUrl,
                        Store: ExtensionStoreKind.EdgeAddons,
                        FriendlyName: match.Value.FriendlyName);
                }
            }
            else if (host is "addons.mozilla.org")
            {
                var addonIdx = Array.FindIndex(segments, s => string.Equals(s, "addon", StringComparison.OrdinalIgnoreCase));
                if (addonIdx >= 0 && addonIdx + 1 < segments.Length)
                {
                    var slug = segments[addonIdx + 1].Trim().ToLowerInvariant();
                    if (!string.IsNullOrWhiteSpace(slug))
                    {
                        var xpiUrl = $"https://addons.mozilla.org/firefox/downloads/latest/{slug}/latest.xpi";
                        var friendly = CultureInfo.InvariantCulture.TextInfo.ToTitleCase(slug.Replace('-', ' '));
                        return new ParsedBrowserExtension(
                            NormalizedRule: $"firefox:{slug};{xpiUrl}",
                            ExtensionId: slug,
                            UpdateUrl: xpiUrl,
                            Store: ExtensionStoreKind.FirefoxAddons,
                            FriendlyName: friendly);
                    }
                }
            }
        }

        if (trimmed.StartsWith("firefox:", StringComparison.OrdinalIgnoreCase))
        {
            var body = trimmed["firefox:".Length..];
            var semi = body.IndexOf(';');
            var slug = semi > 0 ? body[..semi].Trim() : body.Trim();
            var url = semi > 0 ? body[(semi + 1)..].Trim() : $"https://addons.mozilla.org/firefox/downloads/latest/{slug}/latest.xpi";
            if (!string.IsNullOrEmpty(slug) &&
                Uri.TryCreate(url, UriKind.Absolute, out var fxUri) &&
                string.Equals(fxUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                return new ParsedBrowserExtension(
                    NormalizedRule: $"firefox:{slug};{url}",
                    ExtensionId: slug,
                    UpdateUrl: url,
                    Store: ExtensionStoreKind.FirefoxAddons,
                    FriendlyName: CultureInfo.InvariantCulture.TextInfo.ToTitleCase(slug.Replace('-', ' ')));
            }
        }

        var lower = trimmed.ToLowerInvariant();
        if (IsValidChromiumExtensionId(lower))
        {
            if (TryPromotePresetById(lower) is { } promotedBare)
            {
                return promotedBare;
            }

            return new ParsedBrowserExtension(
                NormalizedRule: lower,
                ExtensionId: lower,
                UpdateUrl: null,
                Store: ExtensionStoreKind.Custom,
                FriendlyName: null);
        }

        if ((trimmed.Contains('@') || (trimmed.StartsWith('{') && trimmed.EndsWith('}') && trimmed.Length >= 8)) &&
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

    public static string DescribeTargetBrowsers(ParsedBrowserExtension parsed) => parsed.Store switch
    {
        ExtensionStoreKind.ChromeWebStore => "Chrome / Brave / Edge (Chromium store policy)",
        ExtensionStoreKind.EdgeAddons => "Microsoft Edge (Edge Add-ons)",
        ExtensionStoreKind.FirefoxAddons => "Firefox only",
        ExtensionStoreKind.BuiltInPreset => parsed.FriendlyName switch
        {
            "CoreVeto" or "uBlock Origin" or "uBlock Origin Lite" or "AdGuard AdBlocker" => "Chrome / Edge / Brave / Firefox",
            "Plucky Lite" => "Microsoft Edge (Edge Add-ons)",
            _ => "Chrome / Edge / Brave"
        },
        _ => "Chromium (Chrome / Edge / Brave) or Custom"
    };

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
