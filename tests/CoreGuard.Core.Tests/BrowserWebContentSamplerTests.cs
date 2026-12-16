using CoreGuard.Core.Engine;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class BrowserWebContentSamplerTests
{
    [Fact]
    public void SampleVisibleText_PreservesShortTextAndSamplesHeadMiddleTailForLargeDocs()
    {
        Assert.Equal("hello", BrowserWebContentSampler.SampleVisibleText("  hello  ", maxChars: 100));
        Assert.Equal(string.Empty, BrowserWebContentSampler.SampleVisibleText("   ", maxChars: 100));

        var head = new string('H', 15_000);
        const string middle = "MIDDLE_CHAT_PANE_MARKER";
        var filler = new string('M', 15_000);
        const string tail = "TAIL_NEWEST_MESSAGE_MARKER";
        var combined = BrowserWebContentSampler.SampleVisibleText(head + middle + filler + tail, maxChars: 12_000);

        Assert.True(combined.Length <= 12_000);
        Assert.Contains(tail, combined, StringComparison.Ordinal);
        Assert.Contains(middle, combined, StringComparison.Ordinal);
        Assert.Contains(new string('H', 200), combined, StringComparison.Ordinal);
    }

    [Fact]
    public void CombineHeadAndTail_DeduplicatesShortDocsAndPrioritizesTailOnLongDocs()
    {
        Assert.Equal("short chat", BrowserWebContentSampler.CombineHeadAndTail("short chat", "short chat", 1_000));
        Assert.Equal("entire doc", BrowserWebContentSampler.CombineHeadAndTail("entire doc", "entire", 1_000));

        var head = new string('A', 600);
        var tail = "NEWEST_" + new string('Z', 600);
        var merged = BrowserWebContentSampler.CombineHeadAndTail(head, tail, maxChars: 800);

        Assert.True(merged.Length <= 800);
        Assert.Contains("ZZZZ", merged, StringComparison.Ordinal);
        Assert.Contains("AAAA", merged, StringComparison.Ordinal);
    }

    [Fact]
    public void SelectBalancedChildIndices_PrioritizesNewestTailChildrenFirst()
    {
        var indices = BrowserWebContentSampler.SelectBalancedChildIndices(count: 120, maxTotal: 80, tailBias: 50);

        Assert.Equal(80, indices.Count);
        Assert.Equal(119, indices[0]);
        Assert.Contains(70, indices);
        Assert.Contains(0, indices);
        Assert.DoesNotContain(45, indices);
    }

    [Fact]
    public void TelegramWebVisiblePageText_WithEmbeddedAllowlistedLink_StillBlocksBlockedKeyword()
    {
        var matcher = new CompiledKeywordMatcher(
            blockedKeywords: ["blocked phrase"],
            ignoredKeywords: [],
            allowedWebPatterns: ["youtube.com"],
            allowlistExemptsKeywords: true);

        var pageText = BrowserWebContentSampler.SampleVisibleText(
            "Telegram Web\nAlice shared https://youtube.com/watch?v=dQw4w9WgXcQ\nBob: blocked phrase here");

        var hit = matcher.FindMatch(
            texts: ["Telegram Web - Microsoft Edge", "https://web.telegram.org/a/", pageText],
            browserAddressBarUrl: "https://web.telegram.org/a/",
            restrictAllowlistToBrowserUrl: true);

        Assert.Equal("blocked phrase", hit);

        var fp1 = BrowserWebContentSampler.ComputeFingerprint("https://web.telegram.org/a/", pageText);
        var fp2 = BrowserWebContentSampler.ComputeFingerprint("https://web.telegram.org/a/", pageText);
        var fp3 = BrowserWebContentSampler.ComputeFingerprint("https://web.telegram.org/k/", pageText);
        Assert.Equal(fp1, fp2);
        Assert.NotEqual(fp1, fp3);
    }
}
