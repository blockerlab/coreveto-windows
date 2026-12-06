using CoreGuard.Core.Engine;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class KeywordMatcherTests
{
    [Fact]
    public void ExactMatch_RespectsWordBoundaries_AndAvoidsSubstringFalsePositives()
    {
        var matcher = new CompiledKeywordMatcher(["bet", "casino"]);

        Assert.Null(matcher.FindMatch(["alphabetical order", "better living"]));
        Assert.Equal("bet", matcher.FindMatch(["place a bet now"]));
        Assert.Equal("casino", matcher.FindMatch(["https://example.com/online-casino/play"]));
    }

    [Fact]
    public void CamelCaseTokens_MatchInsideIdentifiers()
    {
        var matcher = new CompiledKeywordMatcher(["gamble"]);

        Assert.Equal("gamble", matcher.FindMatch(["SuperGambleApp"]));
        Assert.Equal("gamble", matcher.FindMatch(["myGambleTracker"]));
    }

    [Fact]
    public void UrlDecoding_DecodesPlusAndPercentEncoding()
    {
        var matcher = new CompiledKeywordMatcher(["adult video"]);

        Assert.Equal("adult video", matcher.FindMatch(["https://example.com/search?q=adult+video"]));
        Assert.Equal("adult video", matcher.FindMatch(["https://example.com/search?q=adult%20video"]));
    }

    [Fact]
    public void IgnoredKeywords_ScrubFalsePositivesBeforeMatching()
    {
        var matcher = new CompiledKeywordMatcher(
            blockedKeywords: ["slot"],
            ignoredKeywords: ["time slot", "expansion slot"]);

        Assert.Null(matcher.FindMatch(["Book a time slot on the calendar"]));
        Assert.Equal("slot", matcher.FindMatch(["Play free slot machine"]));
    }

    [Fact]
    public void AllowlistExemption_BypassesKeywordMatching_WhenEnabled()
    {
        var exemptMatcher = new CompiledKeywordMatcher(
            blockedKeywords: ["gambling"],
            allowedWebPatterns: ["https://en.wikipedia.org/wiki/"],
            allowlistExemptsKeywords: true);

        Assert.Null(exemptMatcher.FindMatch(["https://en.wikipedia.org/wiki/Gambling"]));

        var strictMatcher = new CompiledKeywordMatcher(
            blockedKeywords: ["gambling"],
            allowedWebPatterns: ["https://en.wikipedia.org/wiki/"],
            allowlistExemptsKeywords: false);

        Assert.Equal("gambling", strictMatcher.FindMatch(["https://en.wikipedia.org/wiki/Gambling"]));
    }

    [Fact]
    public void FuzzyFallback_MatchesOrderedReversedPhrases_WithGapAndSingleTypo()
    {
        var matcher = new CompiledKeywordMatcher(["explicit stream"]);

        // Gap of 1 word + 1 typo ("straem" transposition of "stream"), while "explicit" is exact.
        Assert.Equal("explicit stream", matcher.FindMatch(["watch explicit live straem"]));

        // Reversed 2-word phrase (maxLen >= 6, totalChars >= 10)
        Assert.Equal("explicit stream", matcher.FindMatch(["stream explicit"]));
    }

    [Fact]
    public void FuzzyFallback_MatchesSingleAdjacentTransposition_OnLongWords()
    {
        var matcher = new CompiledKeywordMatcher(["roulette"]);

        // Adjacent swap of u/l -> "roluette" (length 8 >= 7, same first char)
        Assert.Equal("roulette", matcher.FindMatch(["play roluette tonight"]));

        // Unrelated word should not match
        Assert.Null(matcher.FindMatch(["play chess tonight"]));
    }

    [Fact]
    public void AllowlistExemption_DoesNotTriggerViaQuerySubstring_AndOverlappingCamelCaseMatches()
    {
        var matcher = new CompiledKeywordMatcher(
            blockedKeywords: ["adult"],
            allowedWebPatterns: ["wikipedia.org"],
            allowlistExemptsKeywords: true);

        Assert.Equal("adult", matcher.FindMatch(["https://blocked.com/?q=wikipedia.org+adult"]));
        Assert.Null(matcher.FindMatch(["https://en.wikipedia.org/wiki/Adult_education"]));

        var camelMatcher = new CompiledKeywordMatcher(["aba"]);
        Assert.Equal("aba", camelMatcher.FindMatch(["abAba"]));

        var scrubBoundary = new CompiledKeywordMatcher(
            blockedKeywords: ["bet"],
            ignoredKeywords: ["alphabet"]);
        Assert.Equal("bet", scrubBoundary.FindMatch(["alphabet soup bet"]));
    }

    [Fact]
    public void FuzzyFallback_BlocksSingleEditFalsePositives_LikeFreeVideosAndFreeNodes_WhileCatchingTranspositions()
    {
        var matcher = new CompiledKeywordMatcher(["xvideos free", "free nudes", "bang video", "porn videos", "live cams"]);

        Assert.Null(matcher.FindMatch(["Google Videos - Watch Free Videos Online - Microsoft Edge"]));
        Assert.Null(matcher.FindMatch(["free videos - Google Search - Microsoft Edge"]));
        Assert.Null(matcher.FindMatch(["How to watch videos for free on Google Sites"]));
        Assert.Null(matcher.FindMatch(["Kubernetes free nodes allocation guide - Microsoft Edge"]));
        Assert.Null(matcher.FindMatch(["Band video tutorial on YouTube - Microsoft Edge"]));
        Assert.Null(matcher.FindMatch(["Bank video verification login - Microsoft Edge"]));
        Assert.Null(matcher.FindMatch(["Port videos shipping logistics - Microsoft Edge"]));
        Assert.Null(matcher.FindMatch(["Live cars auction today - Microsoft Edge"]));
        Assert.Null(matcher.FindMatch(["Live cats shelter stream - Microsoft Edge"]));

        Assert.Equal("xvideos free", matcher.FindMatch(["xvideos free - Microsoft Edge"]));
        Assert.Equal("xvideos free", matcher.FindMatch(["free xvideos"]));
        Assert.Equal("xvideos free", matcher.FindMatch(["watch xvdieos free"]));
    }

    [Fact]
    public void PlusDecoding_AppliesToUrlsAndQueries_WithoutManglingPlainTitles()
    {
        var matcher = new CompiledKeywordMatcher(
            blockedKeywords: ["c", "adult video"],
            ignoredKeywords: ["c++"]);

        Assert.Null(matcher.FindMatch(["Learn C++ programming guide"]));
        Assert.Equal("adult video", matcher.FindMatch(["?q=adult+video"]));
    }
}
