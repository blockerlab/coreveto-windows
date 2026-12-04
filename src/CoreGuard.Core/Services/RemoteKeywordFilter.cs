namespace CoreGuard.Core.Services;

/// <summary>
/// Filters out noisy, overly short, or ambiguous brand/slang terms from remote community
/// keyword feeds (e.g. "la perla", "bikini bottom", "mofo") without modifying user-added custom keywords.
/// </summary>
public static class RemoteKeywordFilter
{
    public static readonly HashSet<string> NoisyRemoteKeywordExclusions = new(StringComparer.OrdinalIgnoreCase)
    {
        "mofo",
        "bikini bottom",
        "bikini",
        "la perla",
        "laperla",
        "perla",
    };

    public static bool ShouldExcludeRemoteKeyword(string? keyword)
    {
        if (string.IsNullOrWhiteSpace(keyword))
        {
            return true;
        }

        var trimmed = keyword.Trim();
        if (trimmed.Length < 3 || !trimmed.Any(char.IsLetterOrDigit))
        {
            return true;
        }

        return NoisyRemoteKeywordExclusions.Contains(trimmed);
    }
}
