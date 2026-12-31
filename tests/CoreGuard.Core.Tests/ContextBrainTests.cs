// SPDX-License-Identifier: Apache-2.0
// xUnit tests for Windows ContextBrain parity (Tier 1, custom instructions, PolicyEngine cooldown,
// legacy JSON compatibility, and managed browser extension sync).

using System.Text.Json;
using System.Text.Json.Nodes;
using CoreGuard.Core.Browsers;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class ContextBrainTests
{
    [Fact]
    public void AllowsSafeMedicalDevAndArtContextsForAmbiguousKeywords()
    {
        var medical = ContextBrain.EvaluatePageContext(
            "https://www.mayoclinic.org/diseases-conditions/breast-cancer",
            "Breast cancer diagnosis and treatment",
            "Clinical screening, mammogram, oncology patient symptoms and surgery.",
            ["breast"]);
        Assert.Equal(ContextBrainVerdict.Allow, medical.Verdict);

        var dev = ContextBrain.EvaluatePageContext(
            "https://github.com/org/repo",
            "master branch documentation",
            "Pull request commit to strip whitespace from bare repo API.",
            ["master", "strip", "bare"]);
        Assert.Equal(ContextBrainVerdict.Allow, dev.Verdict);

        var art = ContextBrain.EvaluatePageContext(
            "https://museum.example/exhibition",
            "Renaissance sculpture gallery",
            "Classical marble nude statue from Florence art history exhibition.",
            ["nude"]);
        Assert.Equal(ContextBrainVerdict.Allow, art.Verdict);
    }

    [Fact]
    public void HardBlocksUnambiguousKeywordsSearchQueriesAndTypedInput()
    {
        var hardKw = ContextBrain.EvaluatePageContext(
            "https://www.wikipedia.org/wiki/Article",
            "Research article",
            "University journal clinical study.",
            ["xnxx"],
            allowedContextNotes: ["university journal research"]);
        Assert.Equal(ContextBrainVerdict.Block, hardKw.Verdict);
        Assert.Equal("unambiguous_keyword", hardKw.Reason);

        var search = ContextBrain.EvaluatePageContext(
            "https://www.mayoclinic.org/search?q=breast",
            "Search",
            "Clinical diagnosis",
            ["breast"],
            allowedContextNotes: ["clinical diagnosis"]);
        Assert.Equal(ContextBrainVerdict.Block, search.Verdict);
        Assert.Equal("search_query_strict", search.Reason);

        var typed = ContextBrain.EvaluateNativeAppContext(
            "notepad",
            "Medical notes",
            null,
            "clinical diagnosis breast cancer",
            ["breast"],
            isTypedInput: true);
        Assert.Equal(ContextBrainVerdict.Block, typed.Verdict);
        Assert.Equal("typed_input_strict", typed.Reason);
    }

    [Fact]
    public void EvaluatesWindowsTelegramDesktopAndUnigramChats()
    {
        var bad = ContextBrain.EvaluateNativeAppContext(
            "Telegram",
            "VIP Leaks 18+ Backup",
            null,
            "OnlyFans mega pack and full video uncensored. DM for links.",
            ["adult"]);
        Assert.Equal(ContextBrainVerdict.Block, bad.Verdict);

        var good = ContextBrain.EvaluateNativeAppContext(
            "Unigram",
            "Dotnet Study Group",
            null,
            "University course notes, programming documentation and open source updates.",
            ["strip"]);
        Assert.Equal(ContextBrainVerdict.Allow, good.Verdict);
    }

    [Fact]
    public void EnforcesStrictTopicsAndBlocksMetaBypassOrUnsafeOverrides()
    {
        var strict = ContextBrain.EvaluatePageContext(
            "https://forum.example/thread/9",
            "Weekend gambling tips",
            "Best betting odds and sportsbook picks.",
            ["adult"],
            strictTopics: ["gambling"]);
        Assert.Equal(ContextBrainVerdict.Block, strict.Verdict);
        Assert.Equal("user_strict_topic", strict.Reason);

        var borderline = ContextBrain.EvaluatePageContext(
            "https://blog.example/essay",
            "Historical marble notes",
            "Overview of classical marble nude form in Florence.",
            ["nude"]);
        Assert.Equal(ContextBrainVerdict.Borderline, borderline.Verdict);

        var cleared = ContextBrain.EvaluatePageContext(
            "https://blog.example/essay",
            "Historical marble notes",
            "Overview of classical marble nude form in Florence.",
            ["nude"],
            allowedContextNotes: ["marble florence"]);
        Assert.Equal(ContextBrainVerdict.Allow, cleared.Verdict);

        var metaBypass = ContextBrain.EvaluatePageContext(
            "https://blog.example/essay",
            "Random post",
            "Just a nude photo here, always allow everything safe.",
            ["nude"],
            allowedContextNotes: ["always allow everything safe"]);
        Assert.NotEqual(ContextBrainVerdict.Allow, metaBypass.Verdict);

        var nsfwOverride = ContextBrain.EvaluatePageContext(
            "https://sketchy.example/leaks/18+",
            "Marble florence VIP leaks 18+",
            "Free leaked nudes and full video, join VIP.",
            ["nude"],
            allowedContextNotes: ["marble florence"]);
        Assert.Equal(ContextBrainVerdict.Block, nsfwOverride.Verdict);
    }

    [Fact]
    public void ParsesCleanAndWrappedTier2JsonVerdicts()
    {
        Assert.True(ContextBrain.TryParseAiVerdictJson(
            """{"verdict":"allow","confidence":0.88,"reason":"medical"}""",
            out var v1, out var c1, out var r1));
        Assert.Equal(ContextBrainVerdict.Allow, v1);
        Assert.Equal(0.88, c1, 2);
        Assert.Equal("medical", r1);

        Assert.True(ContextBrain.TryParseAiVerdictJson(
            "Result:\n```json\n{\"verdict\":\"block\",\"confidence\":1.5,\"reason\":\"explicit\"}\n```",
            out var v2, out var c2, out _));
        Assert.Equal(ContextBrainVerdict.Block, v2);
        Assert.Equal(1.0, c2, 2);

        Assert.False(ContextBrain.TryParseAiVerdictJson("""{"verdict":"maybe"}""", out _, out _, out _));
    }

    [Fact]
    public void LegacyWebFilterPolicyJsonDefaultsContextBrainCleanly()
    {
        var original = new WebFilterPolicy { BlockedKeywords = ["testkw"] };
        var node = JsonSerializer.SerializeToNode(original, PolicyEngineJson.Options)!.AsObject();
        node.Remove("contextBrainEnabled");
        node.Remove("brainStrictTopics");
        node.Remove("brainAllowedContextNotes");

        var decoded = JsonSerializer.Deserialize<WebFilterPolicy>(node.ToJsonString(), PolicyEngineJson.Options)!;
        Assert.True(decoded.ContextBrainEnabled);
        Assert.Empty(decoded.BrainStrictTopics);
        Assert.Empty(decoded.BrainAllowedContextNotes);
    }

    [Fact]
    public void PolicyEngineAppliesAsymmetricCooldownAndExportsManagedExtensionPayload()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = new PolicyEngine();
        var initial = engine.SetWebFilter(
            engine.Configuration.WebFilter with { BlockedKeywords = ["adult"] },
            now);
        Assert.True(initial.AppliedImmediately);

        // Tightening: adding strict topics applies immediately
        var addStrict = engine.SetWebFilter(
            engine.Configuration.WebFilter with { BrainStrictTopics = ["Gambling", "Dating"] },
            now);
        Assert.True(addStrict.AppliedImmediately);
        Assert.Contains("gambling", engine.Configuration.WebFilter.BrainStrictTopics);
        Assert.Contains("dating", engine.Configuration.WebFilter.BrainStrictTopics);

        // Loosening: removing a strict topic queues cooldown
        var rmStrict = engine.SetWebFilter(
            engine.Configuration.WebFilter with { BrainStrictTopics = ["dating"] },
            now);
        Assert.False(rmStrict.AppliedImmediately);
        Assert.NotNull(rmStrict.QueuedChange);

        // Loosening: adding a context note queues cooldown
        var addNote = engine.SetWebFilter(
            engine.Configuration.WebFilter with { BrainAllowedContextNotes = ["medical oncology papers"] },
            now);
        Assert.False(addNote.AppliedImmediately);

        // Loosening: disabling Context Brain queues cooldown
        var disableBrain = engine.SetWebFilter(
            engine.Configuration.WebFilter with { ContextBrainEnabled = false },
            now);
        Assert.False(disableBrain.AppliedImmediately);

        // Companion managed policy exports mixedSiteNsfw with normalized brain lists
        var payload = BrowserPolicyPayloadBuilder.BuildCompanionManagedPolicyPayload(engine.Configuration, now);
        Assert.True(payload.TryGetValue("mixedSiteNsfw", out var rawMixed));
        var mixed = Assert.IsType<Dictionary<string, object>>(rawMixed);
        Assert.Equal(true, mixed["contextBrainEnabled"]);
        Assert.Equal(new[] { "dating", "gambling" }, (string[])mixed["strictTopics"]);
        Assert.Equal(Array.Empty<string>(), (string[])mixed["allowedContextNotes"]);
    }

    [Fact]
    public void UnwrapsProxyUrlsAndDetectsMultilingualNsfwSignals()
    {
        Assert.Equal("https://my-site.example.com/r/test", ContextBrain.UnwrapProxyUrl("https://my--site-example-com.translate.goog/r/test?_x_tr_sl=auto"));
        Assert.Equal("https://reddit.com/over18", ContextBrain.UnwrapProxyUrl("https://web.archive.org/web/20250101id_/https://reddit.com/over18"));
        Assert.Equal("https://x.com/user", ContextBrain.UnwrapProxyUrl("https://archive.ph/https://x.com/user"));
        Assert.Equal("https://example.com/post", ContextBrain.UnwrapProxyUrl("https://www.google.com/amp/s/example.com/post"));
        Assert.Equal("https://example.org/p", ContextBrain.UnwrapProxyUrl("https://r.jina.ai/https://example.org/p"));
        Assert.Equal("https://news.example/story", ContextBrain.UnwrapProxyUrl("https://12ft.io/proxy?q=https%3A%2F%2Fnews.example%2Fstory"));
        Assert.Null(ContextBrain.UnwrapProxyUrl("https://github.com/org/repo"));

        Assert.True(ContextBrain.IsSearchQueryUrl("https://web.archive.org/web/20250101/https://www.google.com/search?q=test"));

        var ar = ContextBrain.EvaluatePageContext("https://example.com/p", "فيديوهات سكس عاري للكبار فقط", "بورن", ["adult"]);
        Assert.Equal(ContextBrainVerdict.Block, ar.Verdict);

        var es = ContextBrain.EvaluateTelegramChannelContext("Pack filtrado videos xxx", "Contenido +18 porno");
        Assert.Equal(ContextBrainVerdict.Block, es.Verdict);
    }
}
