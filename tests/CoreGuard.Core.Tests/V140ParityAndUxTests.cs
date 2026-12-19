using System.Net;
using System.Text.Json;
using CoreGuard.Core.Browsers;
using CoreGuard.Core.Dns;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using CoreGuard.Core.Network;
using CoreGuard.Core.Processes;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class V140ParityAndUxTests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData("a1b2c3", "a1b2c3")]
    [InlineData("A1B2C3", "a1b2c3")]
    [InlineData("  https://dns.nextdns.io/DeAdBe  ", "deadbe")]
    [InlineData("https://dns.nextdns.io/0123ab/", "0123ab")]
    [InlineData("https://dns.nextdns.io/ff00aa/device-name", "ff00aa")]
    [InlineData("dns.nextdns.io/12ab34/", "12ab34")]
    public void NextDnsProfileId_NormalizesValidInputs(string raw, string expected)
    {
        var normalized = DnsProvider.NormalizeNextDnsProfileId(raw);
        Assert.Equal(expected, normalized);

        var provider = DnsProvider.CreateNextDns(raw);
        Assert.NotNull(provider);
        Assert.Equal(DnsProviderKind.CustomDoH, provider!.Kind);
        Assert.Equal($"https://dns.nextdns.io/{expected}", provider.ServerUrl);
        Assert.Equal(expected, DnsProvider.ExtractNextDnsProfileId(provider));
        Assert.Equal(DnsProvider.NextDnsServerAddresses, provider.ServerAddresses);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("zzzzzz")]
    [InlineData("https://example.com/a1b2c3")]
    [InlineData("http://dns.nextdns.io/a1b2c3")]
    public void NextDnsProfileId_RejectsInvalidInputs(string? raw)
    {
        Assert.Null(DnsProvider.NormalizeNextDnsProfileId(raw));
    }

    [Fact]
    public void WfpFilterPlan_PermitsAllFourNextDnsIpsAndNeverBlocksThemAsDohBypass()
    {
        var nextDns = DnsProvider.CreateNextDns("a1b2c3");
        Assert.NotNull(nextDns);
        var dnsPolicy = new DnsPolicy
        {
            Enabled = true,
            WfpPortBlockEnabled = true,
            BlockQuicAndDohBypassIps = true,
            FirewallMode = FirewallMode.StrictAntiBypass,
            Provider = nextDns!
        };

        var bypassFeed = new[]
        {
            "45.90.28.0",
            "45.90.30.0",
            "2a07:a8c0::",
            "2a07:a8c1::",
            "8.8.8.8"
        };

        var plan = WfpFilterPlanBuilder.Build(dnsPolicy, bypassFeed, captivePortalGraceActive: false);

        Assert.True(plan.EnforcementActive);
        foreach (var rawIp in DnsProvider.NextDnsServerAddresses)
        {
            var ip = IPAddress.Parse(rawIp);
            Assert.Contains(ip, plan.PermittedUpstreamDnsIps);
            Assert.DoesNotContain(ip, plan.BlockedDohIpv4);
            Assert.DoesNotContain(ip, plan.BlockedDohIpv6);
        }

        Assert.Contains(IPAddress.Parse("8.8.8.8"), plan.BlockedDohIpv4);
    }

    [Fact]
    public void SafeSearchYouTubeSplitDns_MapsForcedUpstreamProvidersCorrectly()
    {
        Assert.True(SafeSearchDnsCatalog.ForcesUpstreamYouTubeRestriction(DnsProvider.AdGuardFamily));
        Assert.True(SafeSearchDnsCatalog.ForcesUpstreamYouTubeRestriction(DnsProvider.CleanBrowsingFamily));
        Assert.True(SafeSearchDnsCatalog.ForcesUpstreamYouTubeRestriction(DnsProvider.ControlDFamily));
        Assert.False(SafeSearchDnsCatalog.ForcesUpstreamYouTubeRestriction(DnsProvider.CloudflareFamily));
        Assert.False(SafeSearchDnsCatalog.ForcesUpstreamYouTubeRestriction(DnsProvider.Quad9));

        var adGuardOverride = SafeSearchDnsCatalog.GetUnrestrictedYouTubeUpstreamOverride(DnsProvider.AdGuardFamily);
        Assert.NotNull(adGuardOverride);
        Assert.Equal(DnsProvider.CloudflareFamily.ServerUrl, adGuardOverride!.Value.ServerUrl);
        Assert.Equal(DnsProvider.CloudflareFamily.ServerAddresses, adGuardOverride.Value.ServerAddresses);

        var cbOverride = SafeSearchDnsCatalog.GetUnrestrictedYouTubeUpstreamOverride(DnsProvider.CleanBrowsingFamily);
        Assert.NotNull(cbOverride);
        Assert.Equal(DnsProvider.CleanBrowsingAdult.ServerUrl, cbOverride!.Value.ServerUrl);

        var cdOverride = SafeSearchDnsCatalog.GetUnrestrictedYouTubeUpstreamOverride(DnsProvider.ControlDFamily);
        Assert.NotNull(cdOverride);
        Assert.Equal("https://freedns.controld.com/p2", cdOverride!.Value.ServerUrl);

        Assert.Null(SafeSearchDnsCatalog.GetUnrestrictedYouTubeUpstreamOverride(DnsProvider.CloudflareFamily));
        Assert.Null(SafeSearchDnsCatalog.GetUnrestrictedYouTubeUpstreamOverride(DnsProvider.Quad9));
    }

    [Fact]
    public void WfpFilterPlan_AdGuardFamilyYouTubeSplitDns_PermitsCloudflareFamilyUpstreams()
    {
        var dnsPolicy = new DnsPolicy
        {
            Enabled = true,
            WfpPortBlockEnabled = true,
            BlockQuicAndDohBypassIps = true,
            FirewallMode = FirewallMode.StrictAntiBypass,
            Provider = DnsProvider.AdGuardFamily
        };

        var bypassFeed = new[] { "1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003", "8.8.4.4" };

        var plan = WfpFilterPlanBuilder.Build(
            dnsPolicy,
            bypassFeed,
            captivePortalGraceActive: false,
            scheduleBlackoutActive: false,
            allowlistResolvedIps: null,
            youTubeUnrestrictedSplitDns: true);

        foreach (var rawIp in DnsProvider.CloudflareFamily.ServerAddresses)
        {
            var ip = IPAddress.Parse(rawIp);
            Assert.Contains(ip, plan.PermittedUpstreamDnsIps);
            Assert.DoesNotContain(ip, plan.BlockedDohIpv4);
            Assert.DoesNotContain(ip, plan.BlockedDohIpv6);
        }

        Assert.Contains(IPAddress.Parse("8.8.4.4"), plan.BlockedDohIpv4);
    }

    [Theory]
    [InlineData(FirewallMode.StrictAntiBypass, false, false)]
    [InlineData(FirewallMode.AllowlistOnly, false, true)]
    [InlineData(FirewallMode.InternetBlackout, false, true)]
    [InlineData(FirewallMode.StrictAntiBypass, true, true)]
    public void AllowQuicCompatibilityOptOut_WfpNeverWeakensLockdownsOrBlackouts(
        FirewallMode mode,
        bool scheduleBlackout,
        bool expectQuicBlocked)
    {
        var dnsPolicy = new DnsPolicy
        {
            Enabled = true,
            WfpPortBlockEnabled = true,
            BlockQuicAndDohBypassIps = true,
            AllowQuicCompatibilityOptOut = true,
            FirewallMode = mode
        };

        var plan = WfpFilterPlanBuilder.Build(
            dnsPolicy,
            [],
            captivePortalGraceActive: false,
            scheduleBlackoutActive: scheduleBlackout);

        Assert.Equal(expectQuicBlocked, plan.BlockQuicUdp443);
    }

    [Theory]
    [InlineData(FirewallMode.StrictAntiBypass, false)]
    [InlineData(FirewallMode.AllowlistOnly, true)]
    [InlineData(FirewallMode.InternetBlackout, true)]
    public void AllowQuicCompatibilityOptOut_BrowserPoliciesAndLaunchFlagsHonorLockdowns(
        FirewallMode mode,
        bool expectQuicLocked)
    {
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy
            {
                Enabled = true,
                WfpPortBlockEnabled = true,
                BlockQuicAndDohBypassIps = true,
                AllowQuicCompatibilityOptOut = true,
                FirewallMode = mode
            },
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true
            }
        };

        var chromium = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Chrome);
        Assert.Equal(expectQuicLocked, chromium.DwordPolicies.TryGetValue("QuicAllowed", out var quicVal) && quicVal == 0);
        Assert.True(chromium.DwordPolicies.TryGetValue("EncryptedClientHelloEnabled", out var echVal) && echVal == 0);
        Assert.Equal("off", chromium.StringPolicies["DnsOverHttpsMode"]);

        var firefoxJson = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(config);
        Assert.Equal(expectQuicLocked, firefoxJson.Contains("\"network.http.http3.enable\"", StringComparison.Ordinal));
        Assert.Contains("\"network.dns.echconfig.enabled\"", firefoxJson, StringComparison.Ordinal);

        var quicProc = new ProcessInspectionInfo(
            ProcessId: 4242,
            ProcessName: "chrome.exe",
            ExecutablePath: @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            CommandLine: "\"chrome.exe\" --enable-quic --origin-to-force-quic-on=example.com:443");
        var quicDecision = BrowserLaunchFlagGuard.Evaluate(quicProc, config);
        Assert.Equal(expectQuicLocked, quicDecision is not null);

        var dohProc = new ProcessInspectionInfo(
            ProcessId: 4243,
            ProcessName: "chrome.exe",
            ExecutablePath: @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            CommandLine: "\"chrome.exe\" --enable-features=DnsOverHttps,EncryptedClientHello");
        Assert.NotNull(BrowserLaunchFlagGuard.Evaluate(dohProc, config));

        var dohTemplateProc = new ProcessInspectionInfo(
            ProcessId: 4244,
            ProcessName: "chrome.exe",
            ExecutablePath: @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            CommandLine: "\"chrome.exe\" --dns-over-https-templates=https://1.1.1.1/dns-query");
        Assert.NotNull(BrowserLaunchFlagGuard.Evaluate(dohTemplateProc, config));
    }

    [Fact]
    public void SetDnsProtectionBundle_TightensQuicOptOut_PreservesLockdown_AndQueuesSingleCriticalDisable()
    {
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings
            {
                StandardDelay = TimeSpan.FromMinutes(15),
                CriticalMinimumDelay = TimeSpan.FromMinutes(60),
                PermitDirectTightening = true
            },
            Configuration = new PolicyConfiguration
            {
                Dns = new DnsPolicy
                {
                    Enabled = true,
                    WfpPortBlockEnabled = true,
                    BlockQuicAndDohBypassIps = true,
                    AllowQuicCompatibilityOptOut = true,
                    FirewallMode = FirewallMode.AllowlistOnly
                }
            }
        };

        var tighten = engine.SetDnsProtectionBundle(true, BaseTime);
        Assert.True(tighten.AppliedImmediately);
        Assert.False(engine.Configuration.Dns.AllowQuicCompatibilityOptOut);
        Assert.Equal(FirewallMode.AllowlistOnly, engine.Configuration.Dns.FirewallMode);
        Assert.True(engine.Configuration.Dns.IsFullAntiBypassActive);

        var disable = engine.SetDnsProtectionBundle(false, BaseTime);
        Assert.False(disable.AppliedImmediately);
        var pending = Assert.Single(engine.PendingChanges, p => p.DeduplicationKey == "dns.bundle");
        Assert.Equal(PolicyChangeSeverity.Critical, pending.Severity);

        var confirm = engine.ConfirmPendingChange(pending.Id, BaseTime + TimeSpan.FromMinutes(61));
        Assert.True(confirm.Succeeded);
        Assert.False(engine.Configuration.Dns.Enabled);
        Assert.False(engine.Configuration.Dns.WfpPortBlockEnabled);
        Assert.False(engine.Configuration.Dns.BlockQuicAndDohBypassIps);
        Assert.False(engine.Configuration.Dns.IsEmergencyLockdownActive);
        Assert.Equal(FirewallMode.Standard, engine.Configuration.Dns.FirewallMode);
    }

    [Fact]
    public void LockBrowserProxyDirect_DecodesLegacyFalse_AutoManages_QueuesDisable_AndEmitsDirectProxy()
    {
        var legacy = JsonSerializer.Deserialize<BrowserHardeningPolicy>("{\"managedBrowsersEnabled\":true}", PolicyEngineJson.Options);
        Assert.NotNull(legacy);
        Assert.False(legacy!.LockBrowserProxyDirect);

        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings
            {
                StandardDelay = TimeSpan.FromMinutes(15),
                CriticalMinimumDelay = TimeSpan.FromMinutes(30),
                PermitDirectTightening = true
            }
        };

        var enableRes = engine.SetBrowserHardening(new BrowserHardeningPolicy { LockBrowserProxyDirect = true }, BaseTime);
        Assert.True(enableRes.AppliedImmediately);
        Assert.True(engine.Configuration.BrowserHardening.ManagedBrowsersEnabled);
        Assert.True(engine.Configuration.BrowserHardening.LockBrowserProxyDirect);

        var chromium = BrowserPolicyPayloadBuilder.BuildChromiumPlan(engine.Configuration, ManagedBrowserKind.Chrome);
        Assert.Equal("direct", chromium.StringPolicies["ProxyMode"]);

        var firefoxJson = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(engine.Configuration);
        Assert.Contains("\"Mode\": \"none\"", firefoxJson, StringComparison.Ordinal);

        var disableRes = engine.SetBrowserHardening(
            engine.Configuration.BrowserHardening with { LockBrowserProxyDirect = false },
            BaseTime);
        Assert.False(disableRes.AppliedImmediately);
        Assert.Contains(engine.PendingChanges, p => p.DeduplicationKey == "browser.hardening" && p.Severity == PolicyChangeSeverity.Critical);

        var backup = new CoreGuardBackupPayload
        {
            ExportedAt = BaseTime,
            Cooldown = engine.Cooldown,
            Configuration = engine.Configuration with
            {
                BrowserHardening = engine.Configuration.BrowserHardening with { LockBrowserProxyDirect = false }
            }
        };
        var importRes = engine.ImportBackup(backup, BaseTime);
        Assert.True(engine.Configuration.BrowserHardening.LockBrowserProxyDirect);
        Assert.True(importRes.QueuedCount > 0);
    }

    [Fact]
    public void SetUnifiedCooldownDelay_AppliesTighteningImmediately_QueuesLoweringWithCorrectTier_AndHonorsCommitmentLock()
    {
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings
            {
                StandardDelay = TimeSpan.FromMinutes(10),
                CriticalMinimumDelay = TimeSpan.FromMinutes(10),
                PermitDirectTightening = true
            }
        };

        // Unrestricted: lowering applies immediately.
        var freeLower = engine.SetUnifiedCooldownDelay(TimeSpan.FromMinutes(5), BaseTime);
        Assert.True(freeLower.AppliedImmediately);
        Assert.Equal(TimeSpan.FromMinutes(5), engine.Cooldown.StandardDelay);
        Assert.Equal(TimeSpan.FromMinutes(5), engine.Cooldown.CriticalMinimumDelay);

        // Activate a restriction and a split floor (30m standard / 60m critical).
        engine.SetDnsProtectionBundle(true, BaseTime);
        engine.Cooldown = new CooldownSettings
        {
            StandardDelay = TimeSpan.FromMinutes(30),
            CriticalMinimumDelay = TimeSpan.FromMinutes(60),
            PermitDirectTightening = true
        };

        // Raising >= both applies immediately.
        var raise = engine.SetUnifiedCooldownDelay(TimeSpan.FromMinutes(90), BaseTime);
        Assert.True(raise.AppliedImmediately);
        Assert.Equal(TimeSpan.FromMinutes(90), engine.Cooldown.StandardDelay);
        Assert.Equal(TimeSpan.FromMinutes(90), engine.Cooldown.CriticalMinimumDelay);

        // Lowering below Critical queues Critical and sets both delays on confirmation.
        var lower = engine.SetUnifiedCooldownDelay(TimeSpan.FromMinutes(20), BaseTime);
        Assert.False(lower.AppliedImmediately);
        var pending = Assert.Single(engine.PendingChanges, p => p.DeduplicationKey == "cooldown.unifiedDelay");
        Assert.Equal(PolicyChangeSeverity.Critical, pending.Severity);

        var confirm = engine.ConfirmPendingChange(pending.Id, BaseTime + TimeSpan.FromMinutes(91));
        Assert.True(confirm.Succeeded);
        Assert.Equal(TimeSpan.FromMinutes(20), engine.Cooldown.StandardDelay);
        Assert.Equal(TimeSpan.FromMinutes(20), engine.Cooldown.CriticalMinimumDelay);

        // Lowering only StandardDelay (when Critical < Standard) queues Standard tier.
        engine.Cooldown = new CooldownSettings
        {
            StandardDelay = TimeSpan.FromMinutes(60),
            CriticalMinimumDelay = TimeSpan.FromMinutes(15),
            PermitDirectTightening = true
        };
        var lowerStdOnly = engine.SetUnifiedCooldownDelay(TimeSpan.FromMinutes(30), BaseTime + TimeSpan.FromHours(2));
        Assert.False(lowerStdOnly.AppliedImmediately);
        var stdPending = Assert.Single(engine.PendingChanges, p => p.DeduplicationKey == "cooldown.unifiedDelay");
        Assert.Equal(PolicyChangeSeverity.Standard, stdPending.Severity);

        // Sub-minute clamping works cleanly without silently rounding down to 0.
        var subMin = engine.SetUnifiedCooldownDelay(TimeSpan.FromSeconds(30), BaseTime + TimeSpan.FromHours(2));
        Assert.False(subMin.AppliedImmediately);
        var subMinPending = Assert.Single(engine.PendingChanges, p => p.DeduplicationKey == "cooldown.unifiedDelay");
        Assert.True(engine.ConfirmPendingChange(subMinPending.Id, BaseTime + TimeSpan.FromHours(4)).Succeeded);
        Assert.Equal(TimeSpan.FromSeconds(30), engine.Cooldown.StandardDelay);
        Assert.Equal(TimeSpan.FromSeconds(30), engine.Cooldown.CriticalMinimumDelay);

        // Upper clamp to 48 hours.
        var clampedHigh = engine.SetUnifiedCooldownDelay(TimeSpan.FromHours(100), BaseTime + TimeSpan.FromHours(5));
        Assert.True(clampedHigh.AppliedImmediately);
        Assert.Equal(TimeSpan.FromHours(48), engine.Cooldown.StandardDelay);
        Assert.Equal(TimeSpan.FromHours(48), engine.Cooldown.CriticalMinimumDelay);

        // Commitment lock blocks early confirmation.
        var lockUntil = BaseTime + TimeSpan.FromDays(3);
        engine.Configuration = engine.Configuration with
        {
            AppBlocker = engine.Configuration.AppBlocker with { LockedUntil = lockUntil }
        };
        var lockedLower = engine.SetUnifiedCooldownDelay(TimeSpan.FromMinutes(10), BaseTime + TimeSpan.FromHours(6));
        Assert.False(lockedLower.AppliedImmediately);
        var lockedPending = Assert.Single(engine.PendingChanges, p => p.DeduplicationKey == "cooldown.unifiedDelay");
        Assert.True(lockedPending.ReadyAt >= lockUntil);
        Assert.False(engine.ConfirmPendingChange(lockedPending.Id, BaseTime + TimeSpan.FromDays(2) + TimeSpan.FromHours(7)).Succeeded);
    }

    [Fact]
    public void NativeChatUiaHelpers_AndPendingChangeKeyClassifiers_WorkAsExpected()
    {
        // Text & ListItem always readable; Edit/ComboBox/Document gated by includeTextInputValues.
        Assert.True(BrowserWebContentSampler.ShouldCollectNodeValueForControlType(50020, false));
        Assert.True(BrowserWebContentSampler.ShouldCollectNodeValueForControlType(50007, false));
        Assert.False(BrowserWebContentSampler.ShouldCollectNodeValueForControlType(50004, false));
        Assert.False(BrowserWebContentSampler.ShouldCollectNodeValueForControlType(50003, false));
        Assert.False(BrowserWebContentSampler.ShouldCollectNodeValueForControlType(50030, false));
        Assert.True(BrowserWebContentSampler.ShouldCollectNodeValueForControlType(50004, true));
        Assert.True(BrowserWebContentSampler.ShouldCollectNodeValueForControlType(50030, true));

        // UI chrome controls skipped during native chat walks.
        Assert.True(BrowserWebContentSampler.IsSkippableNativeChromeControlType(50009));
        Assert.True(BrowserWebContentSampler.IsSkippableNativeChromeControlType(50010));
        Assert.True(BrowserWebContentSampler.IsSkippableNativeChromeControlType(50014));
        Assert.True(BrowserWebContentSampler.IsSkippableNativeChromeControlType(50022));
        Assert.True(BrowserWebContentSampler.IsSkippableNativeChromeControlType(50037));
        Assert.False(BrowserWebContentSampler.IsSkippableNativeChromeControlType(50020));
        Assert.False(BrowserWebContentSampler.IsSkippableNativeChromeControlType(50007));

        // PendingChange section key classifiers.
        Assert.True(PendingChange.IsDnsOrFirewallKey("dns.bundle"));
        Assert.True(PendingChange.IsDnsOrFirewallKey("backup.dns.provider"));
        Assert.False(PendingChange.IsDnsOrFirewallKey("browser.hardening"));

        Assert.True(PendingChange.IsBrowserHardeningKey("browser.hardening"));
        Assert.True(PendingChange.IsBrowserHardeningKey("backup.browser.hardening"));
        Assert.False(PendingChange.IsBrowserHardeningKey("dns.options"));

        Assert.True(PendingChange.IsWebFilterKey("web.domains"));
        Assert.True(PendingChange.IsWebFilterKey("webFilter.keywords"));
        Assert.True(PendingChange.IsWebFilterKey("remoteLists.sync"));
        Assert.True(PendingChange.IsWebFilterKey("backup.webFilter"));
        Assert.True(PendingChange.IsWebFilterKey("backup.remoteLists"));
        Assert.False(PendingChange.IsWebFilterKey("cooldown.unifiedDelay"));
    }
}
