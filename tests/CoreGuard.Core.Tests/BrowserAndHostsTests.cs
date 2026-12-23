using System.Text.Json;
using CoreGuard.Core;
using CoreGuard.Core.Browsers;
using CoreGuard.Core.Hosts;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class BrowserAndHostsTests
{
    [Fact]
    public void ChromiumPolicyBuilder_Enforces1000EntryCap_AndPrioritizesEscapeRoutes()
    {
        var hugeDomains = Enumerable.Range(1, 1500)
            .Select(i => $"blocked-{i:D4}.example.com")
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            WebFilter = new WebFilterPolicy
            {
                BlockedDomains = hugeDomains,
                SafeSearchEnforced = true
            },
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                DisableIncognito = true,
                BlockInternalBrowserEscapeRoutes = true,
                LockSafeSearchUrlParameters = true,
                BlockInstallerDownloads = true,
                YouTubeMode = YouTubeRestrictionMode.Strict,
                ForcedExtensions = new HashSet<string>(["uBlock Origin", "https://evil.example/local.crx"], StringComparer.OrdinalIgnoreCase)
            }
        };

        var chromePlan = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Chrome);
        Assert.Equal(CoreGuardConstants.ChromiumMaxUrlBlocklistEntries, chromePlan.UrlBlocklist.Count);
        Assert.Contains("chrome://extensions", chromePlan.UrlBlocklist);
        Assert.Contains("*://*.google.com/*safe=off*", chromePlan.UrlBlocklist);
        Assert.Contains("*://*/*.exe*", chromePlan.UrlBlocklist);

        Assert.Equal(1, chromePlan.DwordPolicies["IncognitoModeAvailability"]);
        Assert.Equal(2, chromePlan.DwordPolicies["ForceYouTubeRestrict"]);
        Assert.Equal("off", chromePlan.StringPolicies["DnsOverHttpsMode"]);

        // Chrome automatically maps MV2 "uBlock Origin" -> MV3 uBlock Origin Lite, and ignores off-store URLs!
        Assert.Single(chromePlan.ExtensionInstallForcelist);
        Assert.StartsWith("ddkjiahejlhfcafbddmgiahcphecmpfh;", chromePlan.ExtensionInstallForcelist[0], StringComparison.Ordinal);

        var edgePlan = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Edge);
        Assert.Equal(1, edgePlan.DwordPolicies["InPrivateModeAvailability"]);
        Assert.Equal(2, edgePlan.DwordPolicies["ForceBingSafeSearch"]);
    }

    [Fact]
    public void FirefoxPolicyBuilder_GeneratesValidPoliciesJson_WithDnsDohDisabledAndWebsiteFilter()
    {
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            WebFilter = new WebFilterPolicy
            {
                BlockedDomains = new HashSet<string>(["reddit.com"], StringComparer.OrdinalIgnoreCase),
                AllowedWebPatterns = new HashSet<string>(["reddit.com/r/dotnet"], StringComparer.OrdinalIgnoreCase)
            },
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                DisableIncognito = true,
                BlockInternalBrowserEscapeRoutes = true,
                ForcedExtensions = new HashSet<string>(["uBlock Origin"], StringComparer.OrdinalIgnoreCase)
            }
        };

        var json = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(config);
        using var doc = JsonDocument.Parse(json);
        var policies = doc.RootElement.GetProperty("policies");

        Assert.True(policies.GetProperty("DisablePrivateBrowsing").GetBoolean());
        Assert.True(policies.GetProperty("BlockAboutConfig").GetBoolean());
        Assert.False(policies.GetProperty("DNSOverHTTPS").GetProperty("Enabled").GetBoolean());
        Assert.True(policies.GetProperty("DNSOverHTTPS").GetProperty("Locked").GetBoolean());
        Assert.True(policies.GetProperty("ExtensionSettings").TryGetProperty("uBlock0@raymondhill.net", out _));

        var blockArray = policies.GetProperty("WebsiteFilter").GetProperty("Block").EnumerateArray().Select(e => e.GetString()).ToList();
        Assert.Contains("*://*.reddit.com/*", blockArray);
    }

    [Fact]
    public void CoreVetoPreset_ForceInstallsOnChromeEdgeBraveAndFirefox()
    {
        var config = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                ForcedExtensions = new HashSet<string>(["CoreVeto"], StringComparer.OrdinalIgnoreCase)
            }
        };

        var chrome = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Chrome);
        Assert.Contains($"{BrowserExtensionParser.CoreVetoChromeExtensionId};{BrowserExtensionParser.ChromeUpdateUrl}", chrome.ExtensionInstallForcelist);
        Assert.Contains(BrowserExtensionParser.CoreVetoChromeExtensionId, chrome.ExtensionSettingsJson!);

        var brave = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Brave);
        Assert.Contains($"{BrowserExtensionParser.CoreVetoChromeExtensionId};{BrowserExtensionParser.ChromeUpdateUrl}", brave.ExtensionInstallForcelist);

        var edge = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Edge);
        Assert.Contains($"{BrowserExtensionParser.CoreVetoEdgeExtensionId};{BrowserExtensionParser.EdgeUpdateUrl}", edge.ExtensionInstallForcelist);
        Assert.Contains(BrowserExtensionParser.CoreVetoEdgeExtensionId, edge.ExtensionSettingsJson!);

        var ffJson = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(config);
        using var doc = JsonDocument.Parse(ffJson);
        var ffCoreVeto = doc.RootElement.GetProperty("policies").GetProperty("ExtensionSettings").GetProperty(BrowserExtensionParser.CoreVetoFirefoxExtensionId);
        Assert.Equal("force_installed", ffCoreVeto.GetProperty("installation_mode").GetString());
        Assert.Equal(BrowserExtensionParser.CoreVetoFirefoxInstallUrl, ffCoreVeto.GetProperty("install_url").GetString());

        var allowConfig = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                AllowedExtensions = new HashSet<string>(["CoreVeto"], StringComparer.OrdinalIgnoreCase)
            }
        };
        var allowFfJson = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(allowConfig);
        using var allowDoc = JsonDocument.Parse(allowFfJson);
        var allowCoreVeto = allowDoc.RootElement.GetProperty("policies").GetProperty("ExtensionSettings").GetProperty(BrowserExtensionParser.CoreVetoFirefoxExtensionId);
        Assert.Equal("allowed", allowCoreVeto.GetProperty("installation_mode").GetString());
    }

    [Fact]
    public void HostsFileFormatter_PreservesUserLines_WritesDualStack_AndStripsCleanlyWhenDisabled()
    {
        var initial = "# Existing user comment\n127.0.0.1 my-local-dev.test\n";
        var merged = HostsFileFormatter.MergeHostsContent(
            initial,
            ["example.com", "www.already.com", "localhost", "*.wildcard.com", "reddit.com/r/test"],
            enabled: true);

        Assert.Contains("127.0.0.1 my-local-dev.test", merged);
        Assert.Contains("0.0.0.0 example.com", merged);
        Assert.Contains(":: example.com", merged);
        Assert.Contains("0.0.0.0 www.example.com", merged);
        Assert.Contains(":: www.example.com", merged);
        Assert.DoesNotContain("www.www.already.com", merged);
        Assert.DoesNotContain("localhost", merged);
        Assert.DoesNotContain("wildcard", merged);

        var stripped = HostsFileFormatter.MergeHostsContent(merged, ["example.com"], enabled: false);
        Assert.Contains("127.0.0.1 my-local-dev.test", stripped);
        Assert.DoesNotContain(HostsFileFormatter.BeginMarker, stripped);
        Assert.DoesNotContain("example.com", stripped);
    }

    [Fact]
    public async Task IpcFraming_RoundTripsSequentialFramesOverStream()
    {
        using var ms = new MemoryStream();
        var req1 = new IpcRequest(Guid.NewGuid(), IpcCommandType.GetStatus);
        var req2 = new IpcRequest(Guid.NewGuid(), IpcCommandType.AgentHeartbeat, "{}");

        await IpcFraming.WriteFrameAsync(ms, req1, CancellationToken.None);
        await IpcFraming.WriteFrameAsync(ms, req2, CancellationToken.None);

        ms.Position = 0;
        var read1 = await IpcFraming.ReadFrameAsync<IpcRequest>(ms, CancellationToken.None);
        var read2 = await IpcFraming.ReadFrameAsync<IpcRequest>(ms, CancellationToken.None);
        var eof = await IpcFraming.ReadFrameAsync<IpcRequest>(ms, CancellationToken.None);

        Assert.Equal(req1.RequestId, read1!.RequestId);
        Assert.Equal(IpcCommandType.GetStatus, read1.Command);
        Assert.Equal(req2.RequestId, read2!.RequestId);
        Assert.Equal(IpcCommandType.AgentHeartbeat, read2.Command);
        Assert.Null(eof);
    }

    [Fact]
    public void HostsFileFormatter_ZeroWriteAntiBypass_DetectsUserBypassAndProtectsMicrosoftDomains()
    {
        var cleanHosts = "# Normal comment\n127.0.0.1 localhost\n";
        Assert.Empty(HostsFileFormatter.FindBypassedHostnames(cleanHosts, h => h == "blocked.example"));

        var sinkholeOnly = "0.0.0.0 blocked.example\n:: blocked.example\n";
        Assert.Empty(HostsFileFormatter.FindBypassedHostnames(sinkholeOnly, h => h == "blocked.example"));

        var bypassHosts = "127.0.0.1 localhost\n104.18.2.3 blocked.example # bypass\n";
        var bypassed = HostsFileFormatter.FindBypassedHostnames(bypassHosts, h => h == "blocked.example");
        Assert.Equal(["blocked.example"], bypassed.ToArray());

        var merged = HostsFileFormatter.MergeHostsContent(
            string.Empty,
            ["microsoft.com", "update.microsoft.com", "windowsupdate.com", "msftconnecttest.com", "blocked.example"],
            enabled: true);
        Assert.DoesNotContain("microsoft.com", merged);
        Assert.DoesNotContain("windowsupdate.com", merged);
        Assert.DoesNotContain("msftconnecttest.com", merged);
        Assert.Contains("0.0.0.0 blocked.example", merged);
    }
}
