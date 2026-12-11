using CoreGuard.Core.Engine;
using CoreGuard.Core.Security;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class Phase1Batch3RegressionTests
{
    [Fact]
    public void CompiledKeywordMatcher_RestrictsAllowlistExemptionToRealBrowserUrl()
    {
        var matcher = new CompiledKeywordMatcher(
            blockedKeywords: ["gambling"],
            ignoredKeywords: [],
            allowedWebPatterns: ["https://en.wikipedia.org/"],
            allowlistExemptsKeywords: true);

        // Typing an allowlisted URL inside a focused text field must NOT exempt a blocked keyword in the page title or URL.
        var focusedSpoofHit = matcher.FindMatch(
            ["Gambling Guide", "https://blocked-site.example/play", "https://en.wikipedia.org/wiki/Main_Page"],
            browserAddressBarUrl: "https://blocked-site.example/play",
            restrictAllowlistToBrowserUrl: true);
        Assert.Equal("gambling", focusedSpoofHit);

        // Non-browser app (null browserAddressBarUrl) with allowlisted text in document must NOT bypass keyword blocker.
        var nonBrowserHit = matcher.FindMatch(
            ["Gambling Notes.docx", "https://en.wikipedia.org/wiki/Gambling"],
            browserAddressBarUrl: null,
            restrictAllowlistToBrowserUrl: true);
        Assert.Equal("gambling", nonBrowserHit);

        // Real allowlisted browser address bar URL DOES exempt cleanly.
        var realAllowlisted = matcher.FindMatch(
            ["Gambling - Wikipedia", "https://en.wikipedia.org/wiki/Gambling"],
            browserAddressBarUrl: "https://en.wikipedia.org/wiki/Gambling",
            restrictAllowlistToBrowserUrl: true);
        Assert.Null(realAllowlisted);
    }

    [Fact]
    public void SettingsGuardRules_RecognizesMmcAsSettingsHostProcess()
    {
        Assert.True(SettingsGuardRules.IsSettingsHostProcess("mmc"));
        Assert.True(SettingsGuardRules.IsSettingsHostProcess("mmc.exe"));
    }
}
