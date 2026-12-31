using System.Text.Json.Serialization;

namespace CoreGuard.Core.Models;

/// <summary>
/// 1-click distraction-removal presets synced with CoreVeto macOS and the CoreVeto MV3 companion extension.
/// Shorts / Reels / Watch presets also emit zero-extension Chromium URLBlocklist and Firefox WebsiteFilter rules.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum DistractionRemovalPreset
{
    YoutubeShorts,
    YoutubeHomeFeed,
    YoutubeSidebarAndEndScreens,
    YoutubeComments,
    InstagramReelsAndExplore,
    FacebookFeedAndReels,
    RedditHomeFeed,
    XTwitterHomeFeed,
    LinkedInFeed
}

public static class DistractionRemovalPresetExtensions
{
    public static IReadOnlyList<DistractionRemovalPreset> All { get; } =
    [
        DistractionRemovalPreset.YoutubeShorts,
        DistractionRemovalPreset.YoutubeHomeFeed,
        DistractionRemovalPreset.YoutubeSidebarAndEndScreens,
        DistractionRemovalPreset.YoutubeComments,
        DistractionRemovalPreset.InstagramReelsAndExplore,
        DistractionRemovalPreset.FacebookFeedAndReels,
        DistractionRemovalPreset.RedditHomeFeed,
        DistractionRemovalPreset.XTwitterHomeFeed,
        DistractionRemovalPreset.LinkedInFeed
    ];

    public static string ToWireId(this DistractionRemovalPreset preset) => preset switch
    {
        DistractionRemovalPreset.YoutubeShorts => "youtubeShorts",
        DistractionRemovalPreset.YoutubeHomeFeed => "youtubeHomeFeed",
        DistractionRemovalPreset.YoutubeSidebarAndEndScreens => "youtubeSidebarAndEndScreens",
        DistractionRemovalPreset.YoutubeComments => "youtubeComments",
        DistractionRemovalPreset.InstagramReelsAndExplore => "instagramReelsAndExplore",
        DistractionRemovalPreset.FacebookFeedAndReels => "facebookFeedAndReels",
        DistractionRemovalPreset.RedditHomeFeed => "redditHomeFeed",
        DistractionRemovalPreset.XTwitterHomeFeed => "xTwitterHomeFeed",
        DistractionRemovalPreset.LinkedInFeed => "linkedInFeed",
        _ => throw new ArgumentOutOfRangeException(nameof(preset), preset, "Unknown distraction removal preset.")
    };

    public static string DisplayName(this DistractionRemovalPreset preset) => preset switch
    {
        DistractionRemovalPreset.YoutubeShorts => "YouTube Shorts",
        DistractionRemovalPreset.YoutubeHomeFeed => "YouTube Home Feed",
        DistractionRemovalPreset.YoutubeSidebarAndEndScreens => "YouTube Sidebar, End Screens & Autoplay",
        DistractionRemovalPreset.YoutubeComments => "YouTube Comments",
        DistractionRemovalPreset.InstagramReelsAndExplore => "Instagram Reels & Explore",
        DistractionRemovalPreset.FacebookFeedAndReels => "Facebook Feed, Watch & Reels",
        DistractionRemovalPreset.RedditHomeFeed => "Reddit Home & Popular Feeds",
        DistractionRemovalPreset.XTwitterHomeFeed => "X (Twitter) Timeline & Explore",
        DistractionRemovalPreset.LinkedInFeed => "LinkedIn News Feed",
        _ => preset.ToString()
    };

    public static string Summary(this DistractionRemovalPreset preset) => preset switch
    {
        DistractionRemovalPreset.YoutubeShorts => "Blocks /shorts (zero-extension URL rule + companion hiding).",
        DistractionRemovalPreset.YoutubeHomeFeed => "Hides Home feed while keeping Search & Subscriptions (CoreVeto extension).",
        DistractionRemovalPreset.YoutubeSidebarAndEndScreens => "Hides Up Next sidebar, end cards & autoplay (CoreVeto extension).",
        DistractionRemovalPreset.YoutubeComments => "Hides comment threads below videos (CoreVeto extension).",
        DistractionRemovalPreset.InstagramReelsAndExplore => "Blocks /reels & /explore while keeping DMs (zero-extension + companion).",
        DistractionRemovalPreset.FacebookFeedAndReels => "Blocks /reel, /reels & /watch while keeping Messenger & Search (zero-extension + companion).",
        DistractionRemovalPreset.RedditHomeFeed => "Hides Home & Popular feeds while keeping Search & DMs (CoreVeto extension).",
        DistractionRemovalPreset.XTwitterHomeFeed => "Hides Timeline & Explore while keeping Search & DMs (CoreVeto extension).",
        DistractionRemovalPreset.LinkedInFeed => "Hides News Feed while keeping Jobs, Search & Messaging (CoreVeto extension).",
        _ => string.Empty
    };

    public static IReadOnlyList<string> ZeroExtensionUrlBlockPatterns(this DistractionRemovalPreset preset) => preset switch
    {
        DistractionRemovalPreset.YoutubeShorts => ["youtube.com/shorts", "m.youtube.com/shorts"],
        DistractionRemovalPreset.InstagramReelsAndExplore => ["instagram.com/reels", "instagram.com/explore"],
        DistractionRemovalPreset.FacebookFeedAndReels => ["facebook.com/reel", "facebook.com/reels", "facebook.com/watch"],
        _ => []
    };

    public static bool RequiresCompanionExtension(this DistractionRemovalPreset preset) =>
        preset.ZeroExtensionUrlBlockPatterns().Count == 0;
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum BrowserBlockPageStyle
{
    Standard,
    Simple,
    Blank
}

public static class BrowserBlockPageStyleExtensions
{
    public static string ToWireId(this BrowserBlockPageStyle style) => style switch
    {
        BrowserBlockPageStyle.Standard => "standard",
        BrowserBlockPageStyle.Simple => "simple",
        BrowserBlockPageStyle.Blank => "blank",
        _ => "standard"
    };
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum BrowserMediaRuleAction
{
    BlockMedia,
    BlockImagesOnly,
    BlockVideoAndAudio,
    AllowMedia,
    BlotSelectors
}

public static class BrowserMediaRuleActionExtensions
{
    public static string ToWireId(this BrowserMediaRuleAction action) => action switch
    {
        BrowserMediaRuleAction.BlockMedia => "blockMedia",
        BrowserMediaRuleAction.BlockImagesOnly => "blockImagesOnly",
        BrowserMediaRuleAction.BlockVideoAndAudio => "blockVideoAndAudio",
        BrowserMediaRuleAction.AllowMedia => "allowMedia",
        BrowserMediaRuleAction.BlotSelectors => "blotSelectors",
        _ => "blockMedia"
    };

    public static bool IsBlocking(this BrowserMediaRuleAction action) =>
        action != BrowserMediaRuleAction.AllowMedia;
}

public sealed record BrowserMediaRule
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public string HostPattern { get; init; } = "*";
    public BrowserMediaRuleAction Action { get; init; } = BrowserMediaRuleAction.BlockMedia;
    public List<string> CssSelectors { get; init; } = [];
    public DateTimeOffset? ExpiresAtUtc { get; init; }

    public bool IsActive(DateTimeOffset now) =>
        ExpiresAtUtc is null || ExpiresAtUtc > now;

    public BrowserMediaRule Normalized()
    {
        var host = (HostPattern ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(host))
        {
            host = "*";
        }

        var selectors = (CssSelectors ?? [])
            .Select(s => (s ?? string.Empty).Trim())
            .Where(s => s.Length is > 0 and <= 512)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        return this with
        {
            Id = Id == Guid.Empty ? Guid.NewGuid() : Id,
            HostPattern = host,
            CssSelectors = selectors
        };
    }

    public bool Equals(BrowserMediaRule? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return Id == other.Id &&
               string.Equals(HostPattern, other.HostPattern, StringComparison.OrdinalIgnoreCase) &&
               Action == other.Action &&
               CssSelectors.SequenceEqual(other.CssSelectors, StringComparer.Ordinal) &&
               ExpiresAtUtc == other.ExpiresAtUtc;
    }

    public override int GetHashCode() =>
        HashCode.Combine(Id, HostPattern.ToLowerInvariant(), Action, ExpiresAtUtc);
}

public sealed record BrowserExtensionTamperAlert(
    string Id,
    string BrowserKind,
    string BrowserDisplayName,
    string ProfileName,
    string ExtensionId,
    string ExtensionDisplayName,
    string Detail,
    DateTimeOffset DetectedAtUtc,
    DateTimeOffset WillCloseAtUtc);
