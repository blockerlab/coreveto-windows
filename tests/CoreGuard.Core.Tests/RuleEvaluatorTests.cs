using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class RuleEvaluatorTests
{
    private static readonly DateTimeOffset Noon = new(2026, 11, 26, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void SubPathException_SparesApexFromHosts_AllowsSubpath_BlocksOtherSubpathsInBrowser()
    {
        var config = new PolicyConfiguration
        {
            WebFilter = new WebFilterPolicy
            {
                HostsProtectionEnabled = true,
                BlockedDomains = new HashSet<string>(["reddit.com"], StringComparer.OrdinalIgnoreCase),
                AllowedWebPatterns = new HashSet<string>(["reddit.com/r/dotnet"], StringComparer.OrdinalIgnoreCase)
            },
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true
            }
        };

        // reddit.com must be spared from hosts so browser URLAllowlist can permit /r/dotnet.
        Assert.DoesNotContain("reddit.com", config.WebFilter.EffectiveHostBlockedDomains());

        var allowed = RuleEvaluator.EvaluateUrl("https://reddit.com/r/dotnet/comments/123", config, Noon);
        Assert.False(allowed.IsBlocked);

        var blocked = RuleEvaluator.EvaluateUrl("https://reddit.com/r/all", config, Noon);
        Assert.True(blocked.IsBlocked);
    }

    [Fact]
    public void SafeSearchBypassParameters_AreBlockedAcrossMajorSearchEngines()
    {
        var config = new PolicyConfiguration
        {
            WebFilter = new WebFilterPolicy { SafeSearchEnforced = true },
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                LockSafeSearchUrlParameters = true
            }
        };

        Assert.True(RuleEvaluator.EvaluateUrl("https://www.google.com/search?q=cats&safe=off", config, Noon).IsBlocked);
        Assert.True(RuleEvaluator.EvaluateUrl("https://www.bing.com/search?q=cats&adlt=off", config, Noon).IsBlocked);
        Assert.True(RuleEvaluator.EvaluateUrl("https://duckduckgo.com/?q=cats&kp=-2", config, Noon).IsBlocked);
        Assert.True(RuleEvaluator.EvaluateUrl("https://search.brave.com/search?q=cats&safesearch=off", config, Noon).IsBlocked);
        Assert.False(RuleEvaluator.EvaluateUrl("https://www.google.com/search?q=cats&safe=active", config, Noon).IsBlocked);
    }

    [Fact]
    public void InstallerDownloads_BlockWindowsAndMacInstallers()
    {
        var config = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                BlockInstallerDownloads = true
            }
        };

        Assert.True(RuleEvaluator.EvaluateUrl("https://example.com/files/browser-setup.exe?ver=1", config, Noon).IsBlocked);
        Assert.True(RuleEvaluator.EvaluateUrl("https://example.com/files/app.msi", config, Noon).IsBlocked);
        Assert.True(RuleEvaluator.EvaluateUrl("https://example.com/files/package.msix", config, Noon).IsBlocked);
        Assert.False(RuleEvaluator.EvaluateUrl("https://example.com/docs/guide.pdf", config, Noon).IsBlocked);
    }

    [Fact]
    public void ScheduleInternetBlackout_BlocksDuringOvernightWindow()
    {
        var config = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                DailySchedule = new DailyScheduleWindow
                {
                    Enabled = true,
                    StartHour = 22,
                    StartMinute = 0,
                    EndHour = 6,
                    EndMinute = 30,
                    ActiveWeekdays = [5], // Thursday (2026-11-26 is Thursday)
                    EnforcesInternetBlackout = true
                }
            }
        };

        // Thursday 23:00 -> active
        var thursNight = new DateTimeOffset(2026, 11, 26, 23, 0, 0, TimeSpan.Zero);
        Assert.True(RuleEvaluator.EvaluateUrl("https://example.com", config, thursNight).IsBlocked);

        // Friday 03:00 -> active via overnight wrap from Thursday
        var friEarly = new DateTimeOffset(2026, 11, 27, 3, 0, 0, TimeSpan.Zero);
        Assert.True(RuleEvaluator.EvaluateUrl("https://example.com", config, friEarly).IsBlocked);

        // Friday 07:00 -> ended
        var friMorning = new DateTimeOffset(2026, 11, 27, 7, 0, 0, TimeSpan.Zero);
        Assert.False(RuleEvaluator.EvaluateUrl("https://example.com", config, friMorning).IsBlocked);
    }

    [Fact]
    public void AllowlistOnlyFirewallMode_PermitsSubdomainsOfAllowedDomains_BlocksOthers()
    {
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy
            {
                FirewallMode = FirewallMode.AllowlistOnly,
                AllowedDomains = new HashSet<string>(["microsoft.com"], StringComparer.OrdinalIgnoreCase)
            }
        };

        Assert.False(RuleEvaluator.EvaluateUrl("https://learn.microsoft.com/en-us/dotnet/", config, Noon).IsBlocked);
        Assert.True(RuleEvaluator.EvaluateUrl("https://example.org", config, Noon).IsBlocked);
    }

    [Fact]
    public void BrowserBlocklist_UsesDomainAndPathBoundary_NotRawSubstringContainment()
    {
        var config = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy { ManagedBrowsersEnabled = true },
            WebFilter = new WebFilterPolicy
            {
                BlockedDomains = new HashSet<string>(["x.com", "t.co", "reddit.com/r/nsfw"], StringComparer.OrdinalIgnoreCase)
            }
        };

        Assert.False(RuleEvaluator.EvaluateUrl("https://netflix.com", config, Noon).IsBlocked);
        Assert.False(RuleEvaluator.EvaluateUrl("https://www.reddit.com", config, Noon).IsBlocked);
        Assert.True(RuleEvaluator.EvaluateUrl("https://x.com/home", config, Noon).IsBlocked);
        Assert.True(RuleEvaluator.EvaluateUrl("https://www.x.com", config, Noon).IsBlocked);
        Assert.True(RuleEvaluator.EvaluateUrl("https://www.reddit.com/r/nsfw/top", config, Noon).IsBlocked);
        Assert.False(RuleEvaluator.EvaluateUrl("https://www.reddit.com/r/dotnet", config, Noon).IsBlocked);
    }
}
