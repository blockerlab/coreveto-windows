using System.Buffers.Binary;
using System.Net;
using CoreGuard.Core.Dns;
using CoreGuard.Core.Models;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class DnsAndSafeSearchTests
{
    [Fact]
    public void DnsWireCodec_RoundTripsQuery_AndSynthesizesSinkholeResponses()
    {
        var rawQuery = DnsWireCodec.BuildQueryPacket("ads.example.com", DnsRecordType.A, transactionId: 0xBEEF);
        Assert.True(DnsWireCodec.TryParseQuery(rawQuery, out var query));
        Assert.NotNull(query);
        Assert.Equal((ushort)0xBEEF, query!.TransactionId);
        Assert.Equal("ads.example.com", query.Question.Name);
        Assert.Equal(DnsRecordType.A, query.Question.Type);

        var sinkholeA = DnsWireCodec.BuildBlockedResponse(query);
        Assert.Equal((ushort)0xBEEF, BinaryPrimitives.ReadUInt16BigEndian(sinkholeA.AsSpan(0, 2)));
        Assert.Equal([IPAddress.Any], DnsWireCodec.ExtractResponseAddresses(sinkholeA));

        var rawV6 = DnsWireCodec.BuildQueryPacket("ads.example.com", DnsRecordType.AAAA, transactionId: 0x1234);
        Assert.True(DnsWireCodec.TryParseQuery(rawV6, out var queryV6));
        var sinkholeV6 = DnsWireCodec.BuildBlockedResponse(queryV6!);
        Assert.Equal([IPAddress.IPv6Any], DnsWireCodec.ExtractResponseAddresses(sinkholeV6));

        var nx = DnsWireCodec.BuildBlockedResponse(query, useNxDomain: true);
        var flags = BinaryPrimitives.ReadUInt16BigEndian(nx.AsSpan(2, 2));
        Assert.Equal((ushort)DnsResponseCode.NxDomain, (ushort)(flags & 0x000F));
    }

    [Fact]
    public void DnsWireCodec_SynthesizesSafeSearchCnameWithResolvedAddresses()
    {
        var rawQuery = DnsWireCodec.BuildQueryPacket("www.google.com", DnsRecordType.A, transactionId: 0x4242);
        Assert.True(DnsWireCodec.TryParseQuery(rawQuery, out var query));

        var safeVip = IPAddress.Parse("216.239.38.120");
        var resp = DnsWireCodec.BuildCnameAndAddressResponse(
            query!,
            SafeSearchDnsCatalog.GoogleSafeSearchTarget,
            [safeVip]);

        Assert.Equal((ushort)0x4242, BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(0, 2)));
        Assert.Equal((ushort)2, BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(6, 2))); // CNAME + A
        Assert.Equal([safeVip], DnsWireCodec.ExtractResponseAddresses(resp));
    }

    [Fact]
    public void SafeSearchDnsCatalog_ResolvesMajorSearchEngines_AndYouTubeModes()
    {
        Assert.Equal(
            SafeSearchDnsCatalog.GoogleSafeSearchTarget,
            SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget("www.google.com", enforceSafeSearch: true, YouTubeRestrictionMode.Unrestricted));
        Assert.Equal(
            SafeSearchDnsCatalog.BingSafeSearchTarget,
            SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget("bing.com", enforceSafeSearch: true, YouTubeRestrictionMode.Unrestricted));
        Assert.Equal(
            SafeSearchDnsCatalog.DuckDuckGoSafeSearchTarget,
            SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget("duckduckgo.com", enforceSafeSearch: true, YouTubeRestrictionMode.Unrestricted));
        Assert.Equal(
            SafeSearchDnsCatalog.YouTubeModerateTarget,
            SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget("www.youtube.com", enforceSafeSearch: false, YouTubeRestrictionMode.Moderate));
        Assert.Equal(
            SafeSearchDnsCatalog.YouTubeStrictTarget,
            SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget("m.youtube.com", enforceSafeSearch: false, YouTubeRestrictionMode.Strict));
        Assert.Null(
            SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget("example.org", enforceSafeSearch: true, YouTubeRestrictionMode.Strict));
    }

    [Fact]
    public void DnsFilterEngine_EnforcesSuffixBlocks_AllowlistPrecedence_AndCaptivePortalGrace()
    {
        var engine = new DnsFilterEngine();
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy
            {
                Enabled = true,
                FirewallMode = FirewallMode.StrictAntiBypass,
                EnforceSafeSearchAtDns = true,
                AllowedDomains = new HashSet<string>(["safe.badsite.com"], StringComparer.OrdinalIgnoreCase)
            },
            WebFilter = new WebFilterPolicy
            {
                BlockedDomains = new HashSet<string>(["badsite.com", "reddit.com"], StringComparer.OrdinalIgnoreCase),
                AllowedWebPatterns = new HashSet<string>(["reddit.com/r/dotnet"], StringComparer.OrdinalIgnoreCase)
            },
            BrowserHardening = new BrowserHardeningPolicy
            {
                YouTubeMode = YouTubeRestrictionMode.Strict
            }
        };

        var remote = new HashSet<string>(["remote-proxy.net"], StringComparer.OrdinalIgnoreCase);
        engine.UpdateSnapshot(config, remote, captivePortalGraceActive: false);

        // Subdomain suffix match blocked
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("sub.badsite.com").Kind);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("edge.remote-proxy.net").Kind);

        // Explicit DNS allowlist overrides parent block
        Assert.Equal(DnsDecisionKind.ForwardUpstream, engine.Evaluate("safe.badsite.com").Kind);

        // Sub-path Website Exception spares reddit.com from DNS sinkhole so browser URLAllowlist handles it
        Assert.Equal(DnsDecisionKind.ForwardUpstream, engine.Evaluate("reddit.com").Kind);

        // SafeSearch and YouTube CNAME rewrite
        var googleDecision = engine.Evaluate("www.google.com");
        Assert.Equal(DnsDecisionKind.RewriteSafeSearchCname, googleDecision.Kind);
        Assert.Equal(SafeSearchDnsCatalog.GoogleSafeSearchTarget, googleDecision.SafeSearchTarget);

        var ytDecision = engine.Evaluate("www.youtube.com");
        Assert.Equal(DnsDecisionKind.RewriteSafeSearchCname, ytDecision.Kind);
        Assert.Equal(SafeSearchDnsCatalog.YouTubeStrictTarget, ytDecision.SafeSearchTarget);

        // Internet blackout blocks everything EXCEPT NCSI when captive portal grace is active
        var blackoutConfig = config with { Dns = config.Dns with { FirewallMode = FirewallMode.InternetBlackout } };
        engine.UpdateSnapshot(blackoutConfig, remote, captivePortalGraceActive: false);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("www.msftconnecttest.com").Kind);

        engine.UpdateSnapshot(blackoutConfig, remote, captivePortalGraceActive: true);
        Assert.Equal(DnsDecisionKind.ForwardUpstream, engine.Evaluate("www.msftconnecttest.com").Kind);
    }

    [Fact]
    public void SubdomainException_DoesNotUnblockParentOrSiblingSubdomains()
    {
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            WebFilter = new WebFilterPolicy
            {
                BlockedDomains = new HashSet<string>(["badsite.com"], StringComparer.OrdinalIgnoreCase),
                AllowedWebPatterns = new HashSet<string>(["safe.badsite.com"], StringComparer.OrdinalIgnoreCase)
            }
        };

        Assert.Contains("badsite.com", config.WebFilter.EffectiveHostBlockedDomains());

        var engine = new DnsFilterEngine();
        engine.UpdateSnapshot(config);

        Assert.Equal(DnsDecisionKind.ForwardUpstream, engine.Evaluate("safe.badsite.com").Kind);
        Assert.Equal(DnsDecisionKind.ForwardUpstream, engine.Evaluate("sub.safe.badsite.com").Kind);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("badsite.com").Kind);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("evil.badsite.com").Kind);
    }

    [Fact]
    public void SafeSearchCatalog_CoversCountryTLDs_Images_BingCn_YouTube_AndHttpsNodata()
    {
        Assert.Equal(
            SafeSearchDnsCatalog.GoogleSafeSearchTarget,
            SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget("www.google.ch", enforceSafeSearch: true, YouTubeRestrictionMode.Unrestricted));
        Assert.Equal(
            SafeSearchDnsCatalog.GoogleSafeSearchTarget,
            SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget("images.google.co.uk", enforceSafeSearch: true, YouTubeRestrictionMode.Unrestricted));
        Assert.Equal(
            SafeSearchDnsCatalog.BingSafeSearchTarget,
            SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget("cn.bing.com", enforceSafeSearch: true, YouTubeRestrictionMode.Unrestricted));
        Assert.Equal(
            SafeSearchDnsCatalog.YouTubeStrictTarget,
            SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget("music.youtube.com", enforceSafeSearch: false, YouTubeRestrictionMode.Strict));
        Assert.Equal(
            SafeSearchDnsCatalog.YouTubeModerateTarget,
            SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget("youtube.com", enforceSafeSearch: false, YouTubeRestrictionMode.Moderate));

        var engine = new DnsFilterEngine();
        engine.UpdateSnapshot(new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true, EnforceSafeSearchAtDns = true }
        });

        Assert.Equal(DnsDecisionKind.ReturnNodata, engine.Evaluate("www.google.ch", DnsRecordType.HTTPS).Kind);
        Assert.Equal(DnsDecisionKind.ReturnNodata, engine.Evaluate("images.google.co.uk", DnsRecordType.SVCB).Kind);
        Assert.Equal(DnsDecisionKind.RewriteSafeSearchCname, engine.Evaluate("www.google.ch", DnsRecordType.A).Kind);

        var qBytes = DnsWireCodec.BuildQueryPacket("example.com", DnsRecordType.A, 0x1111);
        Assert.True(DnsWireCodec.TryParseQuery(qBytes, out var query));
        var bigResp = new byte[600];
        Array.Copy(qBytes, bigResp, Math.Min(qBytes.Length, bigResp.Length));
        var trunc = DnsWireCodec.BuildTruncatedResponse(query!, bigResp);
        Assert.True((trunc[2] & 0x02) != 0);
        Assert.Equal((ushort)0, BinaryPrimitives.ReadUInt16BigEndian(trunc.AsSpan(6, 2)));
        Assert.Equal(query!.Question.QuestionEndOffset, trunc.Length);
    }
}
