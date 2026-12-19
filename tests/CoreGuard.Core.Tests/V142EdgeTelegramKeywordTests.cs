using CoreGuard.Core.Engine;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class V142EdgeTelegramKeywordTests
{
    [Fact]
    public void SanitizeExtractedText_StripsObjectReplacementAndZeroWidth_AndCountsAlphaNumeric()
    {
        var raw = "\uFFFC\uFFFC\u200B  Eva\u00A0\u00A0Elfie\uFFFC\t\tchat\r\n\uFFFC";
        var clean = BrowserWebContentSampler.SanitizeExtractedText(raw);
        Assert.Equal("Eva Elfie chat", clean);
        Assert.Equal(12, BrowserWebContentSampler.CountAlphaNumericChars(clean));

        // Pure Chromium placeholder noise has zero alphanumeric chars and must never fool text gates.
        var pureNoise = new string('\uFFFC', 120) + "   \n...:::---";
        Assert.Equal(0, BrowserWebContentSampler.CountAlphaNumericChars(pureNoise));
    }

    [Fact]
    public void SampleVisibleText_And_CombineHeadAndTail_SanitizeObjectReplacementNoise()
    {
        var noisy = new string('\uFFFC', 40) + "  Mia\uFFFCKhalifa  " + new string('\uFFFC', 40);
        Assert.Equal("Mia Khalifa", BrowserWebContentSampler.SampleVisibleText(noisy));
        Assert.Equal("Mia Khalifa\nHello world", BrowserWebContentSampler.CombineHeadAndTail("Hello\uFFFCworld", "Mia\uFFFCKhalifa"));
    }

    [Fact]
    public void CompiledKeywordMatcher_MatchesObjectReplacement_Newlines_AndTelegramHandles()
    {
        var matcher = new CompiledKeywordMatcher(
            blockedKeywords: ["mia khalifa", "lana rhoades", "eva elfie", "eva kay", "riley reid"],
            ignoredKeywords: ["eva elfie safe review"]);

        // Chromium \uFFFC separating words (avatar / emoji between first & last name)
        Assert.Equal("mia khalifa", matcher.FindMatch(["Telegram Web\nMia\uFFFCKhalifa online"]));
        Assert.Equal("eva elfie", matcher.FindMatch(["\uFFFCEva\uFFFC Elfie\uFFFC"]));

        // Multi-line splits across separate UIA text nodes (even for short 2-word names like "Eva Elfie")
        Assert.Equal("eva elfie", matcher.FindMatch(["Eva\nElfie\n12:41"]));
        Assert.Equal("lana rhoades", matcher.FindMatch(["Lana\r\nRhoades"]));

        // Telegram handles, URLs, and hashtags (joined >= 9 alphanumeric chars)
        Assert.Equal("mia khalifa", matcher.FindMatch(["Channel @miakhalifa"]));
        Assert.Equal("lana rhoades", matcher.FindMatch(["Join t.me/lanarhoades now"]));
        Assert.Equal("riley reid", matcher.FindMatch(["#rileyreid"]));

        // Short joined phrases (< 9 chars) do NOT trigger joined-handle matching
        Assert.Null(matcher.FindMatch(["@evakay"]));
        // Exact spaced match for short phrases still works
        Assert.Equal("eva kay", matcher.FindMatch(["Eva Kay"]));

        // Ignored phrases still take precedence
        Assert.Null(matcher.FindMatch(["eva elfie safe review"]));
    }
}
