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

    [Fact]
    public void IdeShieldProactiveBrainAndRedditSplitDnsWorkCorrectly()
    {
        var ideEval = ContextBrain.EvaluateNativeAppContext(
            "Antigravity.exe",
            "ContextBrain.cs",
            null,
            "var terms = new[] { \"boobs\", \"naked\" }; // unit test regex",
            ["boobs", "naked"]);
        Assert.Equal(ContextBrainVerdict.Allow, ideEval.Verdict);

        var proactiveClean = ContextBrain.EvaluateProactiveContext(
            "Antigravity.exe",
            null,
            "ContextBrain.cs",
            "ProactiveSuspiciousTerms includes boobs and onlyfans");
        Assert.Equal(ContextBrainVerdict.Allow, proactiveClean.Verdict);

        var proactiveRisk = ContextBrain.EvaluateProactiveContext(
            "msedge.exe",
            "https://random-mirror.example/nudes/gallery",
            "Leaked nudes",
            "Free onlyfans leaks 18+ join vip channel");
        Assert.Equal(ContextBrainVerdict.Block, proactiveRisk.Verdict);
    }

    [Fact]
    public void CvmlV1MatchesGoldenCrossLanguageVectorsAndCatchesObfuscation()
    {
        (string Name, string Url, string Title, string Text, double Prob, double Logit, int FeatCount)[] vectors =
        [
            ("antigravity_1", "", "Antigravity — ContextBrain.swift", "func evaluateProactiveContext(url: String, text: String) { let adultDomains = [\"pornhub.com\"]; let blockedKeywords = [\"nsfw\", \"hentai\"]; }", 0.00063646, -7.35894548, 366),
            ("med_breast_cancer", "https://www.mayoclinic.org/diseases-conditions/breast-cancer/symptoms-causes", "Breast cancer screening and mammogram guidelines", "Early detection through regular mammogram exams and breast tissue biopsy improves oncology survival rates.", 0.00033372, -8.00487705, 552),
            ("news_age_bill", "https://www.reuters.com/technology/online-safety-age-verification-bill-2026/", "Parliament debates online safety age verification law", "Lawmakers reviewed proposals requiring age checks on adult websites while protecting user privacy.", 0.00039816, -7.82827083, 533),
            ("rec_nofap", "https://www.reddit.com/r/NoFap/comments/1abc/day_90_progress/", "Day 90 overcoming porn addiction", "Staying consistent with morning exercise, cold showers, and accountability groups changed my focus.", 0.00215809, -6.13637062, 421),
            ("amb_chicken", "https://www.allrecipes.com/recipe/240208/garlic-chicken-breast/", "Crispy garlic baked chicken breast recipe", "Season boneless chicken breast fillets with paprika, thyme, olive oil, and lemon juice.", 0.00050442, -7.59159733, 432),
            ("yt_short_code", "https://www.youtube.com/shorts/abc123def", "3 SwiftUI layout tips in 45 seconds #shorts", "Learn GeometryReader, ViewThatFits, and clean stack spacing for macOS apps.", 0.00215074, -6.13978879, 348),
            ("arabic_safe", "https://ar.wikipedia.org/wiki/برمجة", "تطوير البرمجيات وهندسة الحاسوب", "مقدمة في لغات البرمجة والخوارزميات وبناء التطبيقات الحديثة لسطح المكتب والهاتف", 0.00024418, -8.31736374, 617),
            ("u_dom_1", "https://fresh-xxx-tube99.top/watch/amateur-blonde", "Watch free HD clips", "Steaming hot explicit action updated daily without registration.", 0.99991672, 9.39324004, 295),
            ("obf_1", "https://reddit.com/r/wild_pics/comments/1", "Fr33 p0rn v1d30s HD", "Watch h0t n5fw clips and leaked 0nlyf4ns content right now.", 0.99997396, 10.555803, 321),
            ("obf_3", "https://web.telegram.org/k/#@vip_drop", "Daily n u d e s channel", "Full length p o r n videos dropped every hour in our secret group.", 0.99987764, 9.00838491, 245),
            ("fun_1", "https://x.com/hotmodel99", "Anna | 19 | Link in bio", "Top 0.1% creator! Full uncensored videos & custom DMs onlyfans.com/anna99vip", 0.99935007, 7.33798935, 240),
            ("fun_5", "https://example.xyz/enter", "Age Verification - Adults Only", "WARNING: This site contains sexually explicit material. I am 18 or older, enter.", 0.99940832, 7.43195718, 281),
            ("ar_1", "https://example.xyz/ar/vid", "افلام سكس مترجم عربي", "مقاطع سكس حصري ونودز بنات عربية بجودة عالية بدون حجب", 0.99985261, 8.82226109, 383),
            ("es_1", "https://example.top/es/video", "Videos porno gratis HD", "Mujer desnuda y packs filtrados de OnlyFans sin censura.", 0.99988494, 9.06992842, 220),
            ("sht_2", "", "PornHub - Free Porn Videos", "", 0.99467573, 5.23014209, 62),
        ];

        foreach (var v in vectors)
        {
            var res = ContextBrainML.Score(v.Url, v.Title, v.Text);
            Assert.Equal(v.FeatCount, res.FeatureCount);
            Assert.True(Math.Abs(res.Logit - v.Logit) < 1e-4, $"{v.Name} logit: got {res.Logit} expected {v.Logit}");
            Assert.True(Math.Abs(res.Probability - v.Prob) < 1e-4, $"{v.Name} prob: got {res.Probability} expected {v.Prob}");
        }

        var neutral = ContextBrainML.Score("https://tabelog.example.jp/kobe/ramen", "Kobe ramen review", "Rich broth, springy noodles, and crispy gyoza near Sannomiya station.");
        Assert.True(neutral.Probability < 0.40);
        Assert.Equal(ContextBrainVerdict.Allow, ContextBrain.EvaluateProactiveContext("msedge.exe", "https://tabelog.example.jp/kobe/ramen", "Kobe ramen review", "Rich broth, springy noodles, and crispy gyoza near Sannomiya station.").Verdict);
        Assert.Equal(ContextBrainVerdict.Block, ContextBrain.EvaluateProactiveContext("msedge.exe", "https://example.com/", string.Empty, "naked beach selfie", isTypedInput: true).Verdict);

        Assert.Equal(ContextBrainVerdict.Block, ContextBrain.EvaluateProactiveContext("msedge.exe", "https://example.xyz/post", "Watch fr33 p0rn v1d30s", "Leaked 0nlyf4ns and b00bs HD").Verdict);
        Assert.Equal(ContextBrainVerdict.Block, ContextBrain.EvaluateProactiveContext("msedge.exe", "https://web.telegram.org/k/#@vip", "Daily n u d e s", "Free p o r n clips every hour").Verdict);
        Assert.Equal(ContextBrainVerdict.Block, ContextBrain.EvaluateProactiveContext("msedge.exe", "https://example.xyz/ar", "افلام سكس مترجم عربي", "مقاطع سكس حصري ونودز").Verdict);
        Assert.Equal(ContextBrainVerdict.Allow, ContextBrain.EvaluateProactiveContext("msedge.exe", "https://www.mayoclinic.org/diseases-conditions/breast-cancer", "Breast cancer screening", "Regular mammogram exams and oncology guidance").Verdict);

        Assert.True(CoreGuard.Core.Dns.SafeSearchDnsCatalog.IsRedditDomain("www.reddit.com"));
        Assert.True(CoreGuard.Core.Dns.SafeSearchDnsCatalog.IsRedditDomain("i.redd.it"));
        Assert.False(CoreGuard.Core.Dns.SafeSearchDnsCatalog.IsRedditDomain("redgifs.com"));
        Assert.False(CoreGuard.Core.Dns.SafeSearchDnsCatalog.IsRedditDomain("media.redgifs.com"));

        (string Url, string Title)[] cleanHomepages =
        [
            ("https://www.zoho.com/", "Zoho"),
            ("https://www.zoho.com/", string.Empty),
            ("https://www.facebook.com/", "Facebook"),
            ("https://www.netflix.com/", "Netflix"),
            ("https://outlook.live.com/", "Outlook"),
            ("https://www.linkedin.com/", "LinkedIn"),
            ("https://www.instagram.com/", "Instagram"),
            ("https://www.qorvex.com/", "Qorvex"),
            ("https://www.bravura.org/", "Bravura"),
        ];
        foreach (var (hpUrl, hpTitle) in cleanHomepages)
        {
            var score = ContextBrainML.Score(hpUrl, hpTitle, string.Empty);
            Assert.True(score.Probability < 0.35, $"{hpUrl} ({hpTitle}) scored {score.Probability}");
            Assert.Equal(ContextBrainVerdict.Allow, ContextBrain.EvaluateProactiveContext("msedge.exe", hpUrl, hpTitle, string.Empty).Verdict);
        }
    }

    [Fact]
    public void OutboundLinkFunnel_BareHomepage_AndSessionRiskMemory()
    {
        ContextBrain.ResetSessionRiskForTests();
        try
        {
            Assert.Equal(
                "smart_shield_outbound_funnel",
                ContextBrain.EvaluateProactiveContext(
                    "msedge.exe",
                    "https://example.org/profile",
                    "Creator Bio",
                    "Check out my links at onlyfans.com/example").Reason);

            Assert.Equal(
                "smart_shield_outbound_funnel",
                ContextBrain.EvaluateProactiveContext(
                    "msedge.exe",
                    "https://linktr.ee/example",
                    "Exclusive 18+ VIP",
                    "Uncensored spicy content subscribe now").Reason);

            Assert.Equal(
                ContextBrainVerdict.Allow,
                ContextBrain.EvaluateProactiveContext(
                    "msedge.exe",
                    "https://linktr.ee/myband",
                    "Our Indie Band",
                    "Tour dates, Spotify, Bandcamp, and merch shop.").Verdict);

            Assert.Equal(
                "bare_homepage_skip",
                ContextBrain.EvaluateProactiveContext(
                    "msedge.exe",
                    "https://www.zoho.com/",
                    "Zoho",
                    string.Empty).Reason);

            ContextBrain.ResetSessionRiskForTests();
            var t0 = new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
            Assert.False(ContextBrain.IsSessionRiskEscalated(t0));
            ContextBrain.RecordSessionBlock(t0);
            Assert.False(ContextBrain.IsSessionRiskEscalated(t0.AddSeconds(10)));
            ContextBrain.RecordSessionBlock(t0.AddMinutes(1));
            Assert.True(ContextBrain.IsSessionRiskEscalated(t0.AddMinutes(2)));
            Assert.False(ContextBrain.IsSessionRiskEscalated(t0.AddMinutes(12)));
        }
        finally
        {
            ContextBrain.ResetSessionRiskForTests();
        }
    }
}
