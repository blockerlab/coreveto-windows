using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using CoreGuard.Core.Models;

namespace CoreGuard.App.Services;

public sealed record ResolvedExtensionInfo(
    string NormalizedRule,
    string DisplayName,
    string StoreLabel,
    string TargetBrowsers,
    bool ResolvedOnline);

/// <summary>
/// Resolves friendly browser extension names and Firefox Gecko IDs/download URLs from
/// Chrome Web Store, Edge Add-ons, and addons.mozilla.org with offline fallback.
/// </summary>
public static partial class BrowserExtensionLookupService
{
    private static readonly HttpClient Http = new(new SocketsHttpHandler
    {
        AutomaticDecompression = DecompressionMethods.All,
        PooledConnectionLifetime = TimeSpan.FromMinutes(2)
    })
    {
        Timeout = TimeSpan.FromSeconds(6)
    };

    static BrowserExtensionLookupService()
    {
        Http.DefaultRequestHeaders.UserAgent.ParseAdd("CoreGuard-Windows/1.0");
    }

    public static async Task<ResolvedExtensionInfo?> ResolveAsync(string rawInput, CancellationToken cancellationToken = default)
    {
        var parsed = BrowserExtensionParser.Parse(rawInput);
        if (parsed is null)
        {
            return null;
        }

        var targets = BrowserExtensionParser.DescribeTargetBrowsers(parsed);

        if (parsed.Store == ExtensionStoreKind.BuiltInPreset)
        {
            return new ResolvedExtensionInfo(
                NormalizedRule: parsed.NormalizedRule,
                DisplayName: parsed.FriendlyName ?? parsed.NormalizedRule,
                StoreLabel: "Built-in Preset",
                TargetBrowsers: targets,
                ResolvedOnline: false);
        }

        if (parsed.Store == ExtensionStoreKind.FirefoxAddons && !string.IsNullOrWhiteSpace(parsed.ExtensionId))
        {
            var firefoxResult = await TryResolveFirefoxAsync(parsed, targets, cancellationToken).ConfigureAwait(false);
            if (firefoxResult is not null)
            {
                return firefoxResult;
            }

            return new ResolvedExtensionInfo(
                NormalizedRule: parsed.NormalizedRule,
                DisplayName: parsed.FriendlyName ?? parsed.ExtensionId,
                StoreLabel: "Firefox Add-ons",
                TargetBrowsers: targets,
                ResolvedOnline: false);
        }

        if (!string.IsNullOrWhiteSpace(parsed.ExtensionId) &&
            BrowserExtensionParser.IsValidChromiumExtensionId(parsed.ExtensionId))
        {
            var chromiumResult = await TryResolveChromiumAsync(parsed, cancellationToken).ConfigureAwait(false);
            if (chromiumResult is not null)
            {
                return chromiumResult;
            }
        }

        return new ResolvedExtensionInfo(
            NormalizedRule: parsed.NormalizedRule,
            DisplayName: parsed.FriendlyName ?? parsed.ExtensionId ?? parsed.NormalizedRule,
            StoreLabel: DescribeStoreLabel(parsed.Store),
            TargetBrowsers: targets,
            ResolvedOnline: false);
    }

    public static (string DisplayLabel, string TargetBrowsers) FormatDisplayLabel(string normalizedRule, string? cachedName = null)
    {
        var parsed = BrowserExtensionParser.Parse(normalizedRule);
        if (parsed is null)
        {
            return (normalizedRule, "Custom");
        }

        var name = !string.IsNullOrWhiteSpace(cachedName)
            ? cachedName
            : !string.IsNullOrWhiteSpace(parsed.FriendlyName)
                ? parsed.FriendlyName
                : parsed.ExtensionId ?? parsed.NormalizedRule;
        var targets = BrowserExtensionParser.DescribeTargetBrowsers(parsed);
        var label = string.Equals(name, parsed.NormalizedRule, StringComparison.OrdinalIgnoreCase)
            ? name
            : $"{name} ({parsed.ExtensionId ?? parsed.NormalizedRule})";
        return (label, targets);
    }

    private static async Task<ResolvedExtensionInfo?> TryResolveFirefoxAsync(
        ParsedBrowserExtension parsed,
        string targets,
        CancellationToken cancellationToken)
    {
        try
        {
            var slugOrId = parsed.ExtensionId!;
            var apiUrl = $"https://addons.mozilla.org/api/v5/addons/addon/{Uri.EscapeDataString(slugOrId)}/";
            using var resp = await Http.GetAsync(apiUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode || resp.Content.Headers.ContentLength is > 1_048_576)
            {
                return null;
            }

            var jsonBytes = await ReadBoundedBytesAsync(resp.Content, 1_048_576, cancellationToken).ConfigureAwait(false);
            if (jsonBytes is null)
            {
                return null;
            }

            using var doc = JsonDocument.Parse(jsonBytes);
            var root = doc.RootElement;

            var guid = root.TryGetProperty("guid", out var guidEl) ? guidEl.GetString() : null;
            var resolvedId = !string.IsNullOrWhiteSpace(guid) ? guid.Trim() : slugOrId;

            string? name = null;
            if (root.TryGetProperty("name", out var nameEl))
            {
                if (nameEl.ValueKind == JsonValueKind.String)
                {
                    name = nameEl.GetString();
                }
                else if (nameEl.ValueKind == JsonValueKind.Object)
                {
                    if (nameEl.TryGetProperty("en-US", out var enUs) && enUs.ValueKind == JsonValueKind.String)
                    {
                        name = enUs.GetString();
                    }
                    else
                    {
                        foreach (var prop in nameEl.EnumerateObject())
                        {
                            if (prop.Value.ValueKind == JsonValueKind.String &&
                                !string.IsNullOrWhiteSpace(prop.Value.GetString()))
                            {
                                name = prop.Value.GetString();
                                break;
                            }
                        }
                    }
                }
            }

            string? xpiUrl = null;
            if (root.TryGetProperty("current_version", out var curVerEl) &&
                curVerEl.ValueKind == JsonValueKind.Object &&
                curVerEl.TryGetProperty("file", out var fileEl) &&
                fileEl.ValueKind == JsonValueKind.Object &&
                fileEl.TryGetProperty("url", out var urlEl))
            {
                xpiUrl = urlEl.GetString();
            }

            var candidateXpi = xpiUrl?.Trim();
            var validHttpsXpi = !string.IsNullOrWhiteSpace(candidateXpi) &&
                                Uri.TryCreate(candidateXpi, UriKind.Absolute, out var xpiUri) &&
                                string.Equals(xpiUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);

            var finalUrl = validHttpsXpi
                ? candidateXpi!
                : (!string.IsNullOrWhiteSpace(parsed.UpdateUrl)
                    ? parsed.UpdateUrl
                    : $"https://addons.mozilla.org/firefox/downloads/latest/{Uri.EscapeDataString(slugOrId)}/latest.xpi");

            return new ResolvedExtensionInfo(
                NormalizedRule: $"firefox:{resolvedId};{finalUrl}",
                DisplayName: !string.IsNullOrWhiteSpace(name) ? name.Trim() : (parsed.FriendlyName ?? resolvedId),
                StoreLabel: "Firefox Add-ons",
                TargetBrowsers: targets,
                ResolvedOnline: true);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<ResolvedExtensionInfo?> TryResolveChromiumAsync(
        ParsedBrowserExtension parsed,
        CancellationToken cancellationToken)
    {
        var id = parsed.ExtensionId!;
        var isEdgeFirst = parsed.Store == ExtensionStoreKind.EdgeAddons;
        var primaryUrl = isEdgeFirst
            ? $"https://microsoftedge.microsoft.com/addons/detail/{id}"
            : $"https://chromewebstore.google.com/detail/{id}";

        var title = await TryFetchPageTitleAsync(primaryUrl, cancellationToken).ConfigureAwait(false);
        var cleanName = CleanStoreTitle(title, isEdgeFirst);

        if (cleanName is null && parsed.Store == ExtensionStoreKind.Custom)
        {
            var edgeUrl = $"https://microsoftedge.microsoft.com/addons/detail/{id}";
            var edgeTitle = await TryFetchPageTitleAsync(edgeUrl, cancellationToken).ConfigureAwait(false);
            cleanName = CleanStoreTitle(edgeTitle, isEdge: true);
            if (cleanName is not null)
            {
                var normalizedEdge = $"{id};{BrowserExtensionParser.EdgeUpdateUrl}";
                return new ResolvedExtensionInfo(
                    NormalizedRule: normalizedEdge,
                    DisplayName: cleanName,
                    StoreLabel: "Edge Add-ons",
                    TargetBrowsers: "Microsoft Edge only",
                    ResolvedOnline: true);
            }
        }

        if (cleanName is null)
        {
            return null;
        }

        var normalized = parsed.Store == ExtensionStoreKind.Custom
            ? $"{id};{BrowserExtensionParser.ChromeUpdateUrl}"
            : parsed.NormalizedRule;
        var reparsed = BrowserExtensionParser.Parse(normalized) ?? parsed;
        return new ResolvedExtensionInfo(
            NormalizedRule: normalized,
            DisplayName: cleanName,
            StoreLabel: DescribeStoreLabel(reparsed.Store),
            TargetBrowsers: BrowserExtensionParser.DescribeTargetBrowsers(reparsed),
            ResolvedOnline: true);
    }

    private static async Task<string?> TryFetchPageTitleAsync(string url, CancellationToken cancellationToken)
    {
        try
        {
            using var resp = await Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode || resp.Content.Headers.ContentLength is > 1_048_576)
            {
                return null;
            }

            var bytes = await ReadBoundedBytesAsync(resp.Content, 1_048_576, cancellationToken).ConfigureAwait(false);
            if (bytes is null)
            {
                return null;
            }

            var html = System.Text.Encoding.UTF8.GetString(bytes);
            var match = HtmlTitleRegex().Match(html);
            if (!match.Success)
            {
                return null;
            }

            return WebUtility.HtmlDecode(match.Groups[1].Value).Trim();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<byte[]?> ReadBoundedBytesAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream(capacity: 4096);
        var buf = new byte[8192];
        int n;
        while ((n = await stream.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
        {
            if (ms.Length + n > maxBytes)
            {
                return null;
            }

            ms.Write(buf, 0, n);
        }

        return ms.ToArray();
    }

    private static string? CleanStoreTitle(string? title, bool isEdge)
    {
        if (string.IsNullOrWhiteSpace(title))
        {
            return null;
        }

        var cleaned = title.Trim();
        string[] suffixes = isEdge
            ? [" - Microsoft Edge Addons", " - Microsoft Edge Add-ons"]
            : [" - Chrome Web Store"];
        foreach (var suffix in suffixes)
        {
            if (cleaned.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                cleaned = cleaned[..^suffix.Length].Trim();
            }
        }

        if (string.IsNullOrWhiteSpace(cleaned) ||
            string.Equals(cleaned, "Chrome Web Store", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(cleaned, "Microsoft Edge Addons", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(cleaned, "Microsoft Edge Add-ons", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return cleaned;
    }

    private static string DescribeStoreLabel(ExtensionStoreKind store) => store switch
    {
        ExtensionStoreKind.ChromeWebStore => "Chrome Web Store",
        ExtensionStoreKind.EdgeAddons => "Edge Add-ons",
        ExtensionStoreKind.FirefoxAddons => "Firefox Add-ons",
        ExtensionStoreKind.BuiltInPreset => "Built-in Preset",
        _ => "Custom Store Rule"
    };

    [GeneratedRegex(@"<title[^>]*>(.*?)</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex HtmlTitleRegex();
}
