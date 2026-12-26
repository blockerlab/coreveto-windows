using System.Security.Cryptography;
using System.Text.Json;
using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class CatalogAndSecurityTests
{
    [Fact]
    public void DnsProvider_ValidatesCustomDoHRequirements()
    {
        Assert.Equal(7, DnsProvider.BuiltInPresets.Count);
        Assert.True(DnsProvider.CleanBrowsingFamily.TryValidate(out _));

        var invalidHttp = DnsProvider.Custom("Bad", "http://insecure.example/dns-query", ["1.2.3.4"]);
        Assert.False(invalidHttp.TryValidate(out _));

        var invalidNoIps = DnsProvider.Custom("Bad", "https://dns.example/dns-query", []);
        Assert.False(invalidNoIps.TryValidate(out _));

        var valid = DnsProvider.Custom("NextDNS", "https://dns.nextdns.io/abc123", ["45.90.28.0"]);
        Assert.True(valid.TryValidate(out _));
    }

    [Fact]
    public void SearchEngineCatalog_EnforcesAlternativeAndStrictAllowlistModes()
    {
        Assert.Equal(53, SearchEngineCatalog.AlternativeSearchDomains.Count);
        Assert.Empty(SearchEngineCatalog.BlockedSearchDomains(
            SearchEngineEnforcementMode.Unrestricted, SearchEngineCatalog.DefaultApprovedEngineIds));

        var altOnly = SearchEngineCatalog.BlockedSearchDomains(
            SearchEngineEnforcementMode.BlockAlternativeEngines, SearchEngineCatalog.DefaultApprovedEngineIds);
        Assert.Contains("yandex.com", altOnly);
        Assert.DoesNotContain("ecosia.org", altOnly);

        var strict = SearchEngineCatalog.BlockedSearchDomains(
            SearchEngineEnforcementMode.StrictAllowlist, SearchEngineCatalog.DefaultApprovedEngineIds);
        Assert.Contains("yandex.com", strict);
        Assert.Contains("ecosia.org", strict);
        Assert.DoesNotContain("google.com", strict);
    }

    [Fact]
    public void BrowserExtensionParser_ParsesPresetsStoreUrlsAndFirefoxIds()
    {
        var preset = BrowserExtensionParser.Parse("ublock origin lite");
        Assert.NotNull(preset);
        Assert.Equal(ExtensionStoreKind.BuiltInPreset, preset!.Store);
        Assert.Contains("ddkjiahejlhfcafbddmgiahcphecmpfh", BrowserExtensionParser.KnownExtensionIds("uBlock Origin Lite"));

        var chromeUrl = BrowserExtensionParser.Parse(
            "https://chromewebstore.google.com/detail/ublock-origin-lite/ddkjiahejlhfcafbddmgiahcphecmpfh");
        Assert.NotNull(chromeUrl);
        Assert.Equal(ExtensionStoreKind.BuiltInPreset, chromeUrl!.Store);
        Assert.Equal("uBlock Origin Lite", chromeUrl.NormalizedRule);
        Assert.Equal("uBlock Origin Lite", chromeUrl.FriendlyName);

        var customChromeUrl = BrowserExtensionParser.Parse(
            "https://chromewebstore.google.com/detail/focus-helper/abcdefghijklmnopabcdefghijklmnop");
        Assert.NotNull(customChromeUrl);
        Assert.Equal(ExtensionStoreKind.ChromeWebStore, customChromeUrl!.Store);
        Assert.Equal($"abcdefghijklmnopabcdefghijklmnop;{BrowserExtensionParser.ChromeUpdateUrl}", customChromeUrl.NormalizedRule);
        Assert.Equal("Focus Helper", customChromeUrl.FriendlyName);

        var edgeUrl = BrowserExtensionParser.Parse(
            "https://microsoftedge.microsoft.com/addons/detail/ublock-origin/odfafepnkmbhccpbejgmiehpchacaeak");
        Assert.NotNull(edgeUrl);
        Assert.Equal(ExtensionStoreKind.BuiltInPreset, edgeUrl!.Store);
        Assert.Equal("uBlock Origin", edgeUrl.NormalizedRule);

        var firefox = BrowserExtensionParser.Parse("uBlock0@raymondhill.net");
        Assert.NotNull(firefox);
        Assert.Equal(ExtensionStoreKind.FirefoxAddons, firefox!.Store);

        var coreVeto = BrowserExtensionParser.Parse("coreveto");
        Assert.NotNull(coreVeto);
        Assert.Equal(ExtensionStoreKind.BuiltInPreset, coreVeto!.Store);
        Assert.Equal("CoreVeto", coreVeto.NormalizedRule);
        Assert.Equal("Chrome / Edge / Brave / Firefox", BrowserExtensionParser.DescribeTargetBrowsers(coreVeto));
        var coreVetoIds = BrowserExtensionParser.KnownExtensionIds("CoreVeto");
        Assert.Contains(BrowserExtensionParser.CoreVetoChromeExtensionId, coreVetoIds);
        Assert.Contains(BrowserExtensionParser.CoreVetoEdgeExtensionId, coreVetoIds);
    }

    [Fact]
    public void ProfileRecoveryCardCrypto_EncryptsDecryptsAndRejectsWrongPassphrase()
    {
        var payload = new ProfileRecoveryCardPayload(
            CreatedAt: new DateTimeOffset(2026, 11, 26, 12, 0, 0, TimeSpan.Zero),
            DnsRemovalPasscode: "CG-AAAA-BBBB-CCCC-DDDD",
            BrowserRemovalPasscode: "CG-1111-2222-3333-4444",
            EmergencyAdminRecoveryCode: "CG-ADMIN-9999");

        // Use MinIterations (10_000) in unit test for speed while verifying exact KDF + AES-256-GCM flow.
        var card = ProfileRecoveryCardCrypto.Encrypt(payload, "Strong-Recovery-Passphrase!", iterations: 10_000);
        var decrypted = ProfileRecoveryCardCrypto.Decrypt(card, "  Strong-Recovery-Passphrase!  ");

        Assert.Equal(payload.DnsRemovalPasscode, decrypted.DnsRemovalPasscode);
        Assert.Equal(payload.BrowserRemovalPasscode, decrypted.BrowserRemovalPasscode);
        Assert.Equal(payload.EmergencyAdminRecoveryCode, decrypted.EmergencyAdminRecoveryCode);

        var ex = Assert.Throws<ProfileRecoveryCardException>(() =>
            ProfileRecoveryCardCrypto.Decrypt(card, "Wrong-Passphrase"));
        Assert.Equal(ProfileRecoveryCardErrorKind.DecryptionFailed, ex.Kind);
    }

    [Fact]
    public void ReleaseSignatureVerifier_VerifiesEd25519Envelope_AndRejectsTamperingOrDowngrades()
    {
        var privBytes = RandomNumberGenerator.GetBytes(32);
        var pubBytes = new Ed25519PrivateKeyParameters(privBytes, 0).GeneratePublicKey().GetEncoded();
        var pubBase64 = Convert.ToBase64String(pubBytes);

        var manifest = new ReleaseManifest(
            Version: "1.2.0",
            BuildNumber: 24,
            AppBinarySha256: new string('a', 64),
            ServiceBinarySha256: new string('b', 64),
            AgentBinarySha256: new string('c', 64),
            PublishedAtIso8601: "2026-11-26T12:00:00Z",
            GitlabProject: ReleaseSignatureVerifier.OfficialGitlabProject);

        var envelope = ReleaseSignatureVerifier.SignManifestForTesting(manifest, privBytes, "test-key-v1");
        var envelopeJson = JsonSerializer.SerializeToUtf8Bytes(envelope, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        });

        // Valid upgrade 1.1.0 -> 1.2.0 succeeds.
        var verified = ReleaseSignatureVerifier.VerifyEnvelopeBytes(envelopeJson, pubBase64, currentInstalledVersion: "1.1.0");
        Assert.Equal("1.2.0", verified.Version);

        // Downgrade 1.3.0 -> 1.2.0 is rejected.
        var downgradeEx = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseSignatureVerifier.VerifyEnvelopeBytes(envelopeJson, pubBase64, currentInstalledVersion: "1.3.0"));
        Assert.Equal(ReleaseVerificationErrorKind.DowngradeRejected, downgradeEx.Kind);

        // Tampered signature is rejected.
        var badSig = Convert.FromBase64String(envelope.SignatureBase64);
        badSig[0] ^= 0xFF;
        var tamperedEnvelope = envelope with { SignatureBase64 = Convert.ToBase64String(badSig) };
        var tamperedJson = JsonSerializer.SerializeToUtf8Bytes(tamperedEnvelope, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        });
        var sigEx = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseSignatureVerifier.VerifyEnvelopeBytes(tamperedJson, pubBase64));
        Assert.Equal(ReleaseVerificationErrorKind.InvalidSignature, sigEx.Kind);
    }

    [Fact]
    public void SemanticVersion_ParsesPrefixesTwoOrThreeParts_AndComparesMonotonically()
    {
        Assert.True(SemanticVersion.TryParse("v1.2.3-beta.1+meta", out var v123Beta));
        Assert.Equal(new SemanticVersion(1, 2, 3, "beta.1"), v123Beta);
        Assert.True(SemanticVersion.TryParse("1.2.3", out var v123Stable));
        Assert.True(v123Stable > v123Beta);

        Assert.True(SemanticVersion.TryParse("1.2", out var v120));
        Assert.Equal(new SemanticVersion(1, 2, 0), v120);

        Assert.True(v123Beta > v120);
        Assert.False(SemanticVersion.TryParse("not-a-version", out _));
    }
}
