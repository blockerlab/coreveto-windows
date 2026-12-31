using System.Text.Json;
using System.Text.Json.Serialization;
using CoreGuard.Core.Engine;

namespace CoreGuard.Core.Models;

/// <summary>
/// Category pack flags inside a cross-platform <c>coreveto-web-rules</c> v1 JSON document.
/// </summary>
public sealed record PortableWebRulesCategoryPacks(
    bool Adult = false,
    bool Proxies = false,
    bool AiNsfw = false,
    bool AnonViewers = false,
    bool SocialMedia = false,
    bool VideoStreaming = false,
    bool GamingAndChat = false);

/// <summary>
/// Canonical cross-platform web-rules document shared by CoreVeto macOS, CoreVeto Windows, and CoreDPC Android.
/// </summary>
public sealed record PortableWebRulesPayload
{
    public const string FormatIdentifier = "coreveto-web-rules";
    public const int CurrentSchemaVersion = 1;

    public string Format { get; init; } = FormatIdentifier;
    public int SchemaVersion { get; init; } = CurrentSchemaVersion;
    public string ExportedAt { get; init; } = string.Empty;
    public string SourcePlatform { get; init; } = "windows";
    public IReadOnlyList<string> BlockedSites { get; init; } = [];
    public IReadOnlyList<string> AllowedSites { get; init; } = [];
    public IReadOnlyList<string> BlockedKeywords { get; init; } = [];
    public IReadOnlyList<string> IgnoredKeywords { get; init; } = [];
    public bool ContextBrainEnabled { get; init; } = true;
    public IReadOnlyList<string> BrainStrictTopics { get; init; } = [];
    public IReadOnlyList<string> BrainAllowedContextNotes { get; init; } = [];
    public bool AllowlistExemptsKeywords { get; init; } = true;
    public bool SafeSearch { get; init; }
    public string YoutubeMode { get; init; } = "unrestricted";
    public string DnsPreset { get; init; } = "none";
    public string? CustomDohUrl { get; init; }
    public PortableWebRulesCategoryPacks CategoryPacks { get; init; } = new();

    public static bool IsPortableWebRulesJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.ValueKind == JsonValueKind.Object &&
                   doc.RootElement.TryGetProperty("format", out var fmt) &&
                   fmt.ValueKind == JsonValueKind.String &&
                   string.Equals(fmt.GetString(), FormatIdentifier, StringComparison.Ordinal);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    public static bool TryDeserialize(
        string? json,
        out PortableWebRulesPayload? payload,
        out string error)
    {
        payload = null;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(json))
        {
            error = "Portable Web Rules JSON is empty.";
            return false;
        }

        try
        {
            var decoded = JsonSerializer.Deserialize<PortableWebRulesPayload>(json, PolicyEngineJson.Options);
            if (decoded is null)
            {
                error = "Portable Web Rules JSON could not be parsed.";
                return false;
            }

            if (!string.Equals(decoded.Format, FormatIdentifier, StringComparison.Ordinal))
            {
                error = $"Expected format '{FormatIdentifier}', got '{decoded.Format}'.";
                return false;
            }

            if (decoded.SchemaVersion != CurrentSchemaVersion)
            {
                error = $"Unsupported Portable Web Rules schemaVersion {decoded.SchemaVersion} (expected {CurrentSchemaVersion}).";
                return false;
            }

            if (string.Equals(decoded.DnsPreset, "custom_doh", StringComparison.OrdinalIgnoreCase))
            {
                var raw = decoded.CustomDohUrl?.Trim() ?? string.Empty;
                if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri) ||
                    !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
                    string.IsNullOrWhiteSpace(uri.Host))
                {
                    error = $"customDohUrl must be a valid https:// URL when dnsPreset is 'custom_doh' (got '{raw}').";
                    return false;
                }
            }

            payload = decoded;
            return true;
        }
        catch (JsonException ex)
        {
            error = $"Invalid Portable Web Rules JSON: {ex.Message}";
            return false;
        }
    }

    public string Serialize() =>
        JsonSerializer.Serialize(this, PolicyEngineJson.Options);

    public static PortableWebRulesPayload Export(PolicyConfiguration config, DateTimeOffset now)
    {
        string dnsPreset;
        string? customDohUrl = null;
        if (!config.Dns.Enabled)
        {
            dnsPreset = "none";
        }
        else
        {
            dnsPreset = config.Dns.Provider.Kind switch
            {
                DnsProviderKind.CleanBrowsingFamily => "cleanbrowsing_family",
                DnsProviderKind.CleanBrowsingAdult => "cleanbrowsing_adult",
                DnsProviderKind.CloudflareFamily => "cloudflare_family",
                DnsProviderKind.AdGuardFamily => "adguard_family",
                DnsProviderKind.ControlDFamily => "controld_family",
                DnsProviderKind.Quad9 => "quad9",
                DnsProviderKind.CustomDoH => "custom_doh",
                _ => "cleanbrowsing_family"
            };
            if (config.Dns.Provider.Kind == DnsProviderKind.CustomDoH)
            {
                customDohUrl = config.Dns.Provider.ServerUrl;
            }
        }

        var ytMode = config.BrowserHardening.YouTubeMode switch
        {
            YouTubeRestrictionMode.Strict => "strict",
            YouTubeRestrictionMode.Moderate => "moderate",
            _ => "unrestricted"
        };

        var packs = config.WebFilter.EnabledCategoryPacks;
        var remote = config.RemoteLists;

        return new PortableWebRulesPayload
        {
            Format = FormatIdentifier,
            SchemaVersion = CurrentSchemaVersion,
            ExportedAt = now.ToUniversalTime().ToString("O"),
            SourcePlatform = "windows",
            BlockedSites = CanonicalList(config.WebFilter.BlockedDomains),
            AllowedSites = CanonicalList(config.WebFilter.AllowedWebPatterns),
            BlockedKeywords = CanonicalList(config.WebFilter.BlockedKeywords),
            IgnoredKeywords = CanonicalList(config.WebFilter.IgnoredKeywords),
            ContextBrainEnabled = config.WebFilter.ContextBrainEnabled,
            BrainStrictTopics = CanonicalList(config.WebFilter.BrainStrictTopics),
            BrainAllowedContextNotes = CanonicalList(config.WebFilter.BrainAllowedContextNotes),
            AllowlistExemptsKeywords = config.WebFilter.AllowlistExemptsKeywords,
            SafeSearch = config.WebFilter.SafeSearchEnforced,
            YoutubeMode = ytMode,
            DnsPreset = dnsPreset,
            CustomDohUrl = customDohUrl,
            CategoryPacks = new PortableWebRulesCategoryPacks(
                Adult: remote.Enabled ? remote.SyncAdultFeeds : packs.Contains(BlocklistCategoryPack.AdultAndMixed),
                Proxies: remote.Enabled ? remote.SyncProxyFeeds : packs.Contains(BlocklistCategoryPack.VpnAndProxies),
                AiNsfw: remote.Enabled ? remote.SyncAiNsfwFeeds : packs.Contains(BlocklistCategoryPack.UnmoderatedAiTools),
                AnonViewers: remote.Enabled && remote.SyncAnonViewerFeeds,
                SocialMedia: packs.Contains(BlocklistCategoryPack.SocialMedia),
                VideoStreaming: packs.Contains(BlocklistCategoryPack.VideoStreaming),
                GamingAndChat: packs.Contains(BlocklistCategoryPack.GamingAndChat))
        };
    }

    /// <summary>
    /// Overlays only universal web, DNS, and category-pack rules onto <paramref name="current"/>,
    /// preserving all Windows-specific app locks, WFP, shields, and accountability settings.
    /// </summary>
    public PolicyConfiguration ApplyOnto(PolicyConfiguration current)
    {
        var packs = CategoryPacks ?? new PortableWebRulesCategoryPacks();
        var nextPacks = new HashSet<BlocklistCategoryPack>();
        if (packs.Adult) nextPacks.Add(BlocklistCategoryPack.AdultAndMixed);
        if (packs.Proxies) nextPacks.Add(BlocklistCategoryPack.VpnAndProxies);
        if (packs.AiNsfw) nextPacks.Add(BlocklistCategoryPack.UnmoderatedAiTools);
        if (packs.SocialMedia) nextPacks.Add(BlocklistCategoryPack.SocialMedia);
        if (packs.VideoStreaming) nextPacks.Add(BlocklistCategoryPack.VideoStreaming);
        if (packs.GamingAndChat) nextPacks.Add(BlocklistCategoryPack.GamingAndChat);

        var nextRemote = current.RemoteLists with
        {
            SyncAdultFeeds = packs.Adult,
            SyncProxyFeeds = packs.Proxies,
            SyncAiNsfwFeeds = packs.AiNsfw,
            SyncAnonViewerFeeds = packs.AnonViewers,
            Enabled = current.RemoteLists.Enabled || packs.Adult || packs.Proxies || packs.AiNsfw || packs.AnonViewers
        };

        var nextYt = (YoutubeMode ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "strict" => YouTubeRestrictionMode.Strict,
            "moderate" => YouTubeRestrictionMode.Moderate,
            _ => YouTubeRestrictionMode.Unrestricted
        };

        var nextDns = current.Dns;
        switch ((DnsPreset ?? string.Empty).Trim().ToLowerInvariant())
        {
            case "cleanbrowsing_family":
                nextDns = nextDns with { Enabled = true, Provider = DnsProvider.CleanBrowsingFamily };
                break;
            case "cleanbrowsing_adult":
                nextDns = nextDns with { Enabled = true, Provider = DnsProvider.CleanBrowsingAdult };
                break;
            case "cloudflare_family":
                nextDns = nextDns with { Enabled = true, Provider = DnsProvider.CloudflareFamily };
                break;
            case "adguard_family":
                nextDns = nextDns with { Enabled = true, Provider = DnsProvider.AdGuardFamily };
                break;
            case "controld_family":
                nextDns = nextDns with { Enabled = true, Provider = DnsProvider.ControlDFamily };
                break;
            case "quad9":
                nextDns = nextDns with { Enabled = true, Provider = DnsProvider.Quad9 };
                break;
            case "custom_doh":
                if (!string.IsNullOrWhiteSpace(CustomDohUrl) &&
                    Uri.TryCreate(CustomDohUrl.Trim(), UriKind.Absolute, out var customUri) &&
                    string.Equals(customUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                {
                    nextDns = nextDns with
                    {
                        Enabled = true,
                        Provider = DnsProvider.Custom(customUri.Host, customUri.AbsoluteUri, [])
                    };
                }
                break;
            case "none":
                nextDns = nextDns with { Enabled = false };
                break;
        }

        var nextWeb = current.WebFilter with
        {
            BlockedDomains = new HashSet<string>(CanonicalList(BlockedSites), StringComparer.OrdinalIgnoreCase),
            AllowedWebPatterns = new HashSet<string>(CanonicalList(AllowedSites), StringComparer.OrdinalIgnoreCase),
            BlockedKeywords = new HashSet<string>(CanonicalList(BlockedKeywords), StringComparer.OrdinalIgnoreCase),
            IgnoredKeywords = new HashSet<string>(CanonicalList(IgnoredKeywords), StringComparer.OrdinalIgnoreCase),
            ContextBrainEnabled = ContextBrainEnabled,
            BrainStrictTopics = new HashSet<string>(CanonicalList(BrainStrictTopics), StringComparer.OrdinalIgnoreCase),
            BrainAllowedContextNotes = new HashSet<string>(CanonicalList(BrainAllowedContextNotes), StringComparer.OrdinalIgnoreCase),
            AllowlistExemptsKeywords = AllowlistExemptsKeywords,
            SafeSearchEnforced = SafeSearch,
            EnabledCategoryPacks = nextPacks
        };

        return current with
        {
            Dns = nextDns,
            WebFilter = nextWeb,
            RemoteLists = nextRemote,
            BrowserHardening = current.BrowserHardening with { YouTubeMode = nextYt }
        };
    }

    private static List<string> CanonicalList(IEnumerable<string>? items)
    {
        if (items is null)
        {
            return [];
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<string>();
        foreach (var raw in items)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var trimmed = raw.Trim();
            if (seen.Add(trimmed))
            {
                result.Add(trimmed);
            }
        }

        result.Sort(StringComparer.OrdinalIgnoreCase);
        return result;
    }
}
