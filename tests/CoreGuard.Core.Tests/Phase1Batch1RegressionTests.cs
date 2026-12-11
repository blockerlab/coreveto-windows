using System.Net;
using CoreGuard.Core.Dns;
using CoreGuard.Core.Models;
using CoreGuard.Core.Network;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class Phase1Batch1RegressionTests
{
    [Fact]
    public void DnsFilterEngine_EvaluateCnameTarget_AllowsCdnCnamesInAllowlistOnly_BlocksBlockedAndBlackout()
    {
        var engine = new DnsFilterEngine();
        var allowlistConfig = new PolicyConfiguration
        {
            Dns = new DnsPolicy
            {
                Enabled = true,
                FirewallMode = FirewallMode.AllowlistOnly,
                AllowedDomains = ["en.wikipedia.org"]
            },
            WebFilter = new WebFilterPolicy
            {
                BlockedDomains = ["tracker-cname.example"]
            }
        };

        engine.UpdateSnapshot(allowlistConfig);

        // Explicitly allowlisted primary host forwards.
        Assert.Equal(DnsDecisionKind.ForwardUpstream, engine.Evaluate("en.wikipedia.org").Kind);

        // AllowlistOnly CNAME chasing must allow CDN targets not explicitly listed in AllowedDomains.
        Assert.Equal(DnsDecisionKind.ForwardUpstream, engine.EvaluateCnameTarget("dyna.wikimedia.org").Kind);
        Assert.Equal(DnsDecisionKind.ForwardUpstream, engine.EvaluateCnameTarget("d1234.cloudfront.net").Kind);

        // Explicit blocklist CNAMEs are still sinkholed.
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.EvaluateCnameTarget("edge.tracker-cname.example").Kind);

        // InternetBlackout still sinkholes CNAME targets.
        var blackoutConfig = new PolicyConfiguration
        {
            Dns = new DnsPolicy
            {
                Enabled = true,
                FirewallMode = FirewallMode.InternetBlackout,
                AllowedDomains = ["en.wikipedia.org"]
            },
            WebFilter = new WebFilterPolicy
            {
                BlockedDomains = ["tracker-cname.example"]
            }
        };
        engine.UpdateSnapshot(blackoutConfig);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.EvaluateCnameTarget("dyna.wikimedia.org").Kind);
    }

    [Fact]
    public void DnsFilterEngine_StripsHttpsSvcbInAllowlistOnlyAndStrictMode_StillSinkholesBlockedDomains()
    {
        var engine = new DnsFilterEngine();
        var allowlistConfig = new PolicyConfiguration
        {
            Dns = new DnsPolicy
            {
                Enabled = true,
                FirewallMode = FirewallMode.AllowlistOnly,
                AllowedDomains = ["example.com"]
            },
            WebFilter = new WebFilterPolicy
            {
                BlockedDomains = ["bad.example.com"]
            }
        };

        engine.UpdateSnapshot(allowlistConfig);

        // Previously AllowlistOnly exited early and leaked HTTPS/SVCB records for allowed domains.
        Assert.Equal(DnsDecisionKind.ReturnNodata, engine.Evaluate("example.com", DnsRecordType.HTTPS).Kind);
        Assert.Equal(DnsDecisionKind.ReturnNodata, engine.Evaluate("example.com", DnsRecordType.SVCB).Kind);
        Assert.Equal(DnsDecisionKind.ForwardUpstream, engine.Evaluate("example.com", DnsRecordType.A).Kind);

        // StrictAntiBypass / BlockQuicAndDohBypassIps also strips HTTPS/SVCB on non-blocked hosts while keeping blocked domains sinkholed.
        var strictConfig = new PolicyConfiguration
        {
            Dns = new DnsPolicy
            {
                Enabled = true,
                FirewallMode = FirewallMode.Standard,
                BlockQuicAndDohBypassIps = true
            },
            WebFilter = new WebFilterPolicy
            {
                BlockedDomains = ["bad.example.com"]
            }
        };
        engine.UpdateSnapshot(strictConfig);

        Assert.Equal(DnsDecisionKind.ReturnNodata, engine.Evaluate("allowed-site.org", DnsRecordType.HTTPS).Kind);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("bad.example.com", DnsRecordType.HTTPS).Kind);
    }

    [Fact]
    public void DnsFilterEngine_BlocksExpandedDohDomains_AndDoesNotSelfBlockUnpinnedCustomDoh()
    {
        var engine = new DnsFilterEngine();
        var customProvider = DnsProvider.Custom("My Custom DoH", "https://doh.mycustomresolver.example/dns-query", []);
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy
            {
                Enabled = true,
                FirewallMode = FirewallMode.AllowlistOnly,
                Provider = customProvider,
                AllowedDomains = ["example.org"]
            }
        };

        engine.UpdateSnapshot(config);

        // Expanded third-party & Private Relay DoH hostnames are sinkholed when DNS Lock is enabled.
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("mask.icloud.com").Kind);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("doh.dns.apple.com").Kind);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("dns.controld.com").Kind);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("dns11.quad9.net").Kind);

        // CustomDoH without static ServerAddresses must NOT self-block in AllowlistOnly mode.
        Assert.Equal(DnsDecisionKind.ForwardUpstream, engine.Evaluate("doh.mycustomresolver.example").Kind);
    }

    [Fact]
    public void WfpFilterPlanBuilder_ParsesCidrs_RejectsZeroPrefixAndLoopback_AndNeverSelfBlocksUpstream()
    {
        Assert.False(WfpFilterPlanBuilder.TryParseIpOrCidr("0.0.0.0/0", out _, out _, out _));
        Assert.False(WfpFilterPlanBuilder.TryParseIpOrCidr("::/0", out _, out _, out _));
        Assert.False(WfpFilterPlanBuilder.TryParseIpOrCidr("127.0.0.0/8", out _, out _, out _));
        Assert.False(WfpFilterPlanBuilder.TryParseIpOrCidr("127.0.0.5", out _, out _, out _));
        Assert.True(WfpFilterPlanBuilder.TryParseIpOrCidr("198.51.100.42/24", out _, out var prefix, out var norm));
        Assert.Equal(24, prefix);
        Assert.Equal("198.51.100.0/24", norm);

        var dnsPolicy = new DnsPolicy
        {
            Enabled = true,
            FirewallMode = FirewallMode.StrictAntiBypass,
            Provider = DnsProvider.Custom("Pinned Custom", "https://doh.example/dns-query", ["198.51.100.10"])
        };

        // Upstream 198.51.100.10 lies inside 198.51.100.0/24, so that CIDR must be skipped; 203.0.113.0/24 should remain blocked.
        var plan = WfpFilterPlanBuilder.Build(
            dnsPolicy,
            ["198.51.100.0/24", "203.0.113.45/24", "2001:db8:abcd::/48", "0.0.0.0/0", "127.0.0.1"],
            captivePortalGraceActive: false);

        Assert.DoesNotContain("198.51.100.0/24", plan.BlockedDohCidrsV4 ?? []);
        Assert.Contains("203.0.113.0/24", plan.BlockedDohCidrsV4 ?? []);
        Assert.Contains("2001:db8:abcd::/48", plan.BlockedDohCidrsV6 ?? []);
        Assert.Contains(IPAddress.Parse("2606:1a40::1"), plan.BlockedDohIpv6);
    }
}
