using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class PortableWebRulesAndFallbackTests
{
    private const string GoldenJson = """
        {
          "format": "coreveto-web-rules",
          "schemaVersion": 1,
          "exportedAt": "2026-12-26T22:00:00Z",
          "sourcePlatform": "macos",
          "blockedSites": ["example.com", "reddit.com/r/shorts"],
          "allowedSites": ["reddit.com/r/dotnet", "wikipedia.org"],
          "blockedKeywords": ["badword"],
          "ignoredKeywords": ["harmlessword"],
          "allowlistExemptsKeywords": true,
          "safeSearch": true,
          "youtubeMode": "moderate",
          "dnsPreset": "cloudflare_family",
          "customDohUrl": null,
          "categoryPacks": {
            "adult": true,
            "proxies": true,
            "aiNsfw": false,
            "anonViewers": true,
            "socialMedia": true,
            "videoStreaming": false,
            "gamingAndChat": false
          }
        }
        """;

    [Fact]
    public void GitHubFallbackValidator_AndParser_ValidateOfficialHostsAndRejectForeign()
    {
        Assert.True(UpdatePackageValidator.TryValidateGitHubAssetUrl(
            "https://api.github.com/repos/blockerlab/coreveto-windows/releases/latest", out _));
        Assert.True(UpdatePackageValidator.TryValidateGitHubAssetUrl(
            "https://github.com/blockerlab/coreveto-windows/releases/download/v1.8.0/ReleaseSignature.json", out _));
        Assert.True(UpdatePackageValidator.TryValidateGitHubAssetUrl(
            "https://objects.githubusercontent.com/github-production-release-asset/12345", out _));
        Assert.True(UpdatePackageValidator.TryValidateOfficialAssetUrl(
            "https://gitlab.com/blockerlab/coreguard-windows/-/releases/permalink/latest/downloads/ReleaseSignature.json", out _));

        Assert.False(UpdatePackageValidator.TryValidateGitHubAssetUrl(
            "http://github.com/blockerlab/coreveto-windows/releases/latest", out _));
        Assert.False(UpdatePackageValidator.TryValidateGitHubAssetUrl(
            "https://github.com/evil/fork/releases/latest", out _));
        Assert.False(UpdatePackageValidator.TryValidateGitHubAssetUrl(
            "https://api.github.com:8443/repos/blockerlab/coreveto-windows/releases/latest", out _));

        const string ghReleaseJson = """
            {
              "tag_name": "v1.8.0",
              "published_at": "2026-12-26T22:00:00Z",
              "html_url": "https://github.com/blockerlab/coreveto-windows/releases/tag/v1.8.0",
              "assets": [
                {
                  "name": "ReleaseSignature.json",
                  "browser_download_url": "https://github.com/blockerlab/coreveto-windows/releases/download/v1.8.0/ReleaseSignature.json"
                },
                {
                  "name": "CoreGuard-Windows-win-x64-1.8.0.zip",
                  "browser_download_url": "https://github.com/blockerlab/coreveto-windows/releases/download/v1.8.0/CoreGuard-Windows-win-x64-1.8.0.zip"
                }
              ]
            }
            """;

        var ok = UpdatePackageValidator.TryParseGitHubLatestReleaseAssets(ghReleaseJson, "win-x64", out var sel, out var err);
        Assert.True(ok, err);
        Assert.NotNull(sel);
        Assert.Equal("1.8.0", sel!.Version);
        Assert.Contains("ReleaseSignature.json", sel.SignatureUrl);
        Assert.Contains("CoreGuard-Windows-win-x64-1.8.0.zip", sel.PackageZipUrl);

        var fallbackUri = RemoteBlocklistCatalog.AllFeeds[0].ResolveFallbackUri();
        Assert.NotNull(fallbackUri);
        Assert.Equal("raw.githubusercontent.com", fallbackUri!.Host);
        Assert.StartsWith("/blockerlab/coredpc/main/lists/", fallbackUri.AbsolutePath);
        Assert.Null(RemoteBlocklistCatalog.AllFeeds[0].ResolveFallbackUri("https://custom.example/lists"));
    }

    [Fact]
    public void PortableWebRules_GoldenDecodeApplyAndRoundTrip_PreservesNonWebFields()
    {
        Assert.True(PortableWebRulesPayload.IsPortableWebRulesJson(GoldenJson));
        Assert.True(PortableWebRulesPayload.TryDeserialize(GoldenJson, out var decoded, out var err), err);
        Assert.NotNull(decoded);

        var baseConfig = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                AlwaysBlockedAppIdentifiers = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "badapp.exe" }
            },
            Accountability = new AccountabilitySettings { CommitmentNote = "Keep my reminder" }
        };

        var merged = decoded!.ApplyOnto(baseConfig);
        Assert.Contains("badapp.exe", merged.AppBlocker.AlwaysBlockedAppIdentifiers);
        Assert.Equal("Keep my reminder", merged.Accountability.CommitmentNote);
        Assert.Contains("example.com", merged.WebFilter.BlockedDomains);
        Assert.Contains("reddit.com/r/shorts", merged.WebFilter.BlockedDomains);
        Assert.Contains("reddit.com/r/dotnet", merged.WebFilter.AllowedWebPatterns);
        Assert.Contains("badword", merged.WebFilter.BlockedKeywords);
        Assert.Contains("harmlessword", merged.WebFilter.IgnoredKeywords);
        Assert.True(merged.WebFilter.SafeSearchEnforced);
        Assert.Equal(YouTubeRestrictionMode.Moderate, merged.BrowserHardening.YouTubeMode);
        Assert.True(merged.Dns.Enabled);
        Assert.Equal(DnsProviderKind.CloudflareFamily, merged.Dns.Provider.Kind);
        Assert.Contains(BlocklistCategoryPack.SocialMedia, merged.WebFilter.EnabledCategoryPacks);
        Assert.True(merged.RemoteLists.Enabled);
        Assert.True(merged.RemoteLists.SyncAdultFeeds);
        Assert.False(merged.RemoteLists.SyncAiNsfwFeeds);

        // Round-trip serialization
        var exported = PortableWebRulesPayload.Export(merged, DateTimeOffset.UtcNow);
        var json = exported.Serialize();
        Assert.True(PortableWebRulesPayload.TryDeserialize(json, out var roundTripped, out var rtErr), rtErr);
        Assert.Equal("windows", roundTripped!.SourcePlatform);
        Assert.Equal("cloudflare_family", roundTripped.DnsPreset);
        Assert.Equal("moderate", roundTripped.YoutubeMode);
        Assert.Contains("example.com", roundTripped.BlockedSites);
    }

    [Fact]
    public void PortableWebRules_RejectsInvalidFormatSchemaAndHttpCustomDoH()
    {
        Assert.False(PortableWebRulesPayload.IsPortableWebRulesJson("""{"format":"other","schemaVersion":1}"""));
        Assert.False(PortableWebRulesPayload.TryDeserialize("""{"format":"other","schemaVersion":1}""", out _, out _));
        Assert.False(PortableWebRulesPayload.TryDeserialize("""{"format":"coreveto-web-rules","schemaVersion":2}""", out _, out _));
        Assert.False(PortableWebRulesPayload.TryDeserialize(
            """{"format":"coreveto-web-rules","schemaVersion":1,"dnsPreset":"custom_doh","customDohUrl":"http://insecure.example/dns-query"}""",
            out _, out _));
    }
}
