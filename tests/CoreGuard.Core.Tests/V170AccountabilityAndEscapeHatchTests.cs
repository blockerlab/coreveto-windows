using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Core.Security;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class V170AccountabilityAndEscapeHatchTests
{
    [Fact]
    public void CustodianCrypto_RoundTrip_And_RejectsInvalidTokens()
    {
        var (pubB64, jwkJson, fp) = CustodianCrypto.GenerateKeyPair();
        Assert.True(CustodianCrypto.ValidatePublicKeyBase64(pubB64, out var x963));
        Assert.Equal(65, x963.Length);
        Assert.Equal(0x04, x963[0]);
        Assert.Equal(8, fp.Length);
        Assert.Equal(fp, CustodianCrypto.ComputeFingerprintHex(x963));

        var now = new DateTimeOffset(2026, 12, 25, 12, 0, 0, TimeSpan.Zero);
        var changeId = Guid.NewGuid();
        var challenge = CustodianCrypto.BuildChallenge(changeId, pubB64, now, validForMinutes: 30);
        Assert.StartsWith($"CV1:{fp}:{changeId.ToString("D").ToUpperInvariant()}:", challenge);

        var token = CustodianCrypto.SignChallenge(challenge, jwkJson);
        Assert.StartsWith("CVTOK1.", token);

        Assert.True(CustodianCrypto.VerifyUnlockToken(token, changeId, pubB64, now, out var err), err);
        Assert.False(CustodianCrypto.VerifyUnlockToken(token, Guid.NewGuid(), pubB64, now, out _));
        Assert.False(CustodianCrypto.VerifyUnlockToken(token, changeId, pubB64, now.AddHours(2), out _));

        var html = CustodianCrypto.GenerateOfflineCustodianHtml(jwkJson, "Partner", fp);
        Assert.Contains("crypto.subtle.sign", html);
        Assert.DoesNotContain("http://", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("https://", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void WitnessWebhookValidator_EnforcesHttpsAndSanitizesControlChars()
    {
        Assert.True(WitnessWebhookValidator.ValidateHttpsUrl("  https://ntfy.sh/test-topic  ", out var normalized, out _));
        Assert.Equal("https://ntfy.sh/test-topic", normalized);

        Assert.False(WitnessWebhookValidator.ValidateHttpsUrl("http://ntfy.sh/test-topic", out _, out _));
        Assert.False(WitnessWebhookValidator.ValidateHttpsUrl("https://ntfy.sh/bad\ntopic", out _, out _));
        Assert.False(WitnessWebhookValidator.ValidateHttpsUrl("", out _, out _));
        Assert.False(WitnessWebhookValidator.ValidateHttpsUrl("https://example.com/" + new string('a', 520), out _, out _));
    }

    [Fact]
    public void PolicyEngine_AccountabilityCooldown_And_CustodianOverride_Work()
    {
        var now = new DateTimeOffset(2026, 12, 25, 12, 0, 0, TimeSpan.Zero);
        var (pubB64, jwkJson, _) = CustodianCrypto.GenerateKeyPair();
        var engine = PolicyEngine.CreateRecommendedInitialState();

        // Tightening (enrolling Custodian + Witness + reflection pause) applies immediately.
        var enroll = new AccountabilitySettings
        {
            CustodianPublicKeyBase64 = pubB64,
            CustodianLabel = "Partner",
            WitnessWebhookUrl = "https://ntfy.sh/coreveto-test",
            CommitmentNote = "Stay focused on real work.",
            CooldownReflectionSeconds = 45 // 5s step slider keeps 45
        };
        var enrollRes = engine.SetAccountabilitySettings(enroll, now);
        Assert.True(enrollRes.AppliedImmediately);
        Assert.Equal(45, engine.Configuration.Accountability.CooldownReflectionSeconds);
        Assert.True(engine.Configuration.Accountability.CooldownReflectionCriticalOnly);
        Assert.True(engine.Configuration.Accountability.ShouldRequireUnlockPause(PolicyChangeSeverity.Critical));
        Assert.False(engine.Configuration.Accountability.ShouldRequireUnlockPause(PolicyChangeSeverity.Standard));

        // Loosening (removing Custodian) queues as Critical cooldown.
        var removeRes = engine.SetAccountabilitySettings(enroll with { CustodianPublicKeyBase64 = null }, now);
        Assert.False(removeRes.AppliedImmediately);
        Assert.NotNull(removeRes.QueuedChange);
        Assert.Equal(PolicyChangeSeverity.Critical, removeRes.QueuedChange!.Severity);

        // Recording a local reflection note appends to AuditLog.
        engine.RecordLocalReflectionNote(removeRes.QueuedChange.Id, "Wait and breathe.", now);
        Assert.Contains(engine.AuditLog, a => a.Kind == AuditActionKind.ReflectionNoteRecorded);

        // Bad tokens trigger 5-attempt lockout.
        for (var i = 0; i < 4; i++)
        {
            Assert.False(engine.OverridePendingChangeWithCustodianToken(removeRes.QueuedChange.Id, "bad-token", now).Succeeded);
        }
        var locked = engine.OverridePendingChangeWithCustodianToken(removeRes.QueuedChange.Id, "bad-token", now);
        Assert.False(locked.Succeeded);
        Assert.NotNull(engine.PasscodeLockoutUntil);

        // After lockout expires, valid P-256 CVTOK1 unlocks and applies immediately.
        var afterLock = now.AddMinutes(16);
        var challenge = CustodianCrypto.BuildChallenge(removeRes.QueuedChange.Id, pubB64, afterLock, 30);
        var token = CustodianCrypto.SignChallenge(challenge, jwkJson);
        var ok = engine.OverridePendingChangeWithCustodianToken(removeRes.QueuedChange.Id, token, afterLock);
        Assert.True(ok.Succeeded, ok.Message);
        Assert.False(engine.Configuration.Accountability.HasCustodian);
    }

    [Theory]
    [InlineData("ssh.exe -D 1080 user@example.com", true)]
    [InlineData("ssh.exe -L 8080:localhost:80 user@example.com", true)]
    [InlineData("ssh.exe -R 9000:localhost:22 user@example.com", true)]
    [InlineData("ssh.exe -w 0:0 user@example.com", true)]
    [InlineData("ssh.exe -o DynamicForward=1080 user@example.com", true)]
    [InlineData("ssh.exe -o LocalForward 8080:localhost:80 user@example.com", true)]
    [InlineData("ssh.exe user@example.com", false)]
    [InlineData("ssh.exe -J bastion.example.com user@internal.example", false)]
    [InlineData("ssh.exe -W target.example:443 user@bastion.example", false)]
    [InlineData("ssh.exe -l L_user -p 2222 user@example.com", false)]
    public void HasSshTunnelFlag_IsSurgicalAndSparesNormalSsh(string cmd, bool expectedBlocked)
    {
        Assert.Equal(expectedBlocked, ScriptAndLolBinInspector.HasSshTunnelFlag(cmd));
    }

    [Fact]
    public void ProcessPolicyEvaluator_SparesDocker_EnforcesRemoteDesktopAndSshTunnelShields()
    {
        var baseConfig = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            Shields = new ShieldProtectionPolicy
            {
                ServiceDaclHardeningEnabled = true,
                BlockVirtualizationAndWslWhenLocked = true,
                BlockRemoteDesktopWhenLocked = true,
                BlockSshTunnelsWhenLocked = true
            }
        };

        var docker = new ProcessInspectionInfo(
            1001,
            "Docker Desktop.exe",
            @"C:\Program Files\Docker\Docker\Docker Desktop.exe",
            AuthenticodeValid: true);
        Assert.False(ProcessPolicyEvaluator.Evaluate(docker, baseConfig, DateTimeOffset.UtcNow).ShouldTerminate);

        var anydesk = new ProcessInspectionInfo(
            1002,
            "AnyDesk.exe",
            @"C:\Program Files (x86)\AnyDesk\AnyDesk.exe",
            AuthenticodeValid: true);
        var rdpDecision = ProcessPolicyEvaluator.Evaluate(anydesk, baseConfig, DateTimeOffset.UtcNow);
        Assert.True(rdpDecision.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier2ShieldRemoteDesktop, rdpDecision.MatchedRule);

        var autossh = new ProcessInspectionInfo(
            1003,
            "autossh.exe",
            @"C:\Tools\autossh.exe",
            AuthenticodeValid: true);
        var tunnelDecision = ProcessPolicyEvaluator.Evaluate(autossh, baseConfig, DateTimeOffset.UtcNow);
        Assert.True(tunnelDecision.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier2ShieldSshTunnel, tunnelDecision.MatchedRule);

        // When disabled, Remote Desktop and SSH tunnel tools are spared.
        var offConfig = baseConfig with
        {
            Shields = baseConfig.Shields with { BlockRemoteDesktopWhenLocked = false, BlockSshTunnelsWhenLocked = false }
        };
        Assert.False(ProcessPolicyEvaluator.Evaluate(anydesk, offConfig, DateTimeOffset.UtcNow).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(autossh, offConfig, DateTimeOffset.UtcNow).ShouldTerminate);
    }

    [Fact]
    public void Accountability_NtfyHelpers_SliderNormalization_ScopeTightening_AndDiscordSlackPayload()
    {
        Assert.Equal(0, AccountabilitySettings.NormalizeReflectionSeconds(-5));
        Assert.Equal(45, AccountabilitySettings.NormalizeReflectionSeconds(47));
        Assert.Equal(50, AccountabilitySettings.NormalizeReflectionSeconds(48));
        Assert.Equal(60, AccountabilitySettings.NormalizeReflectionSeconds(90));

        var ntfyUrl = WitnessWebhookValidator.GeneratePrivateNtfyUrl();
        Assert.StartsWith("https://ntfy.sh/coreveto-", ntfyUrl);
        var topic = WitnessWebhookValidator.ExtractNtfyTopic(ntfyUrl);
        Assert.NotNull(topic);
        Assert.StartsWith("coreveto-", topic);
        Assert.Equal("my-topic", WitnessWebhookValidator.ExtractNtfyTopic("https://ntfy.example.com/my-topic/"));
        Assert.Null(WitnessWebhookValidator.ExtractNtfyTopic("http://ntfy.sh/insecure"));
        Assert.Null(WitnessWebhookValidator.ExtractNtfyTopic("https://ntfy.sh/"));
        Assert.Null(WitnessWebhookValidator.ExtractNtfyTopic("https://ntfy.sh/a/b"));
        Assert.Null(WitnessWebhookValidator.ExtractNtfyTopic("https://example.com/hook"));

        var json = WitnessWebhookValidator.BuildJsonWebhookPayload("Tamper Attempt", "Policy modified", DateTimeOffset.UtcNow);
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        Assert.Equal(doc.RootElement.GetProperty("content").GetString(), doc.RootElement.GetProperty("text").GetString());
        Assert.Contains("CoreVeto Windows", doc.RootElement.GetProperty("content").GetString());

        var now = new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);
        var engine = PolicyEngine.CreateRecommendedInitialState();
        var tightenAll = new AccountabilitySettings
        {
            CooldownReflectionSeconds = 20,
            CooldownReflectionCriticalOnly = false
        };
        Assert.True(engine.SetAccountabilitySettings(tightenAll, now).AppliedImmediately);
        Assert.True(engine.Configuration.Accountability.ShouldRequireUnlockPause(PolicyChangeSeverity.Standard));

        // Narrowing from All Unlocks to Critical Only while active is a Critical loosening.
        var narrow = tightenAll with { CooldownReflectionCriticalOnly = true };
        var narrowRes = engine.SetAccountabilitySettings(narrow, now);
        Assert.False(narrowRes.AppliedImmediately);
        Assert.Equal(PolicyChangeSeverity.Critical, narrowRes.QueuedChange!.Severity);
    }

    [Fact]
    public void BrowserExtensionParser_ReversePromotesKnownIdsAcrossChromeAndEdge()
    {
        var uboLiteEdge = BrowserExtensionParser.Parse($"https://microsoftedge.microsoft.com/addons/detail/ublock-origin-lite/{BrowserExtensionParser.UBlockOriginLiteEdgeExtensionId}");
        Assert.NotNull(uboLiteEdge);
        Assert.Equal(ExtensionStoreKind.BuiltInPreset, uboLiteEdge!.Store);
        Assert.Equal("uBlock Origin Lite", uboLiteEdge.NormalizedRule);

        var legacyAdguard = BrowserExtensionParser.Parse("pdffkfellgipmehijdggdmepdgocfagm");
        Assert.NotNull(legacyAdguard);
        Assert.Equal(ExtensionStoreKind.BuiltInPreset, legacyAdguard!.Store);
        Assert.Equal("AdGuard AdBlocker", legacyAdguard.NormalizedRule);

        var blocksite = BrowserExtensionParser.Parse("eiimnmioipafcokbfikbljfdeojpcgbh;https://edge.microsoft.com/extensionwebstorebase/v1/crx");
        Assert.NotNull(blocksite);
        Assert.Equal(ExtensionStoreKind.BuiltInPreset, blocksite!.Store);
        Assert.Equal("BlockSite", blocksite.NormalizedRule);
    }

    [Fact]
    public void SmartQuarantineScope_Asymmetry_AndWebDownloaderTargeting()
    {
        var now = new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromMinutes(30) }
        };
        engine.SetAppProtectionMode(AppProtectionMode.SmartProtection, now);
        Assert.Equal(SmartQuarantineScope.AllNewApps, engine.Configuration.AppBlocker.SmartQuarantineScope);

        // Loosening AllNewApps -> WebAndDownloaderApps while active queues Standard cooldown
        var loosen = engine.SetSmartQuarantineScope(SmartQuarantineScope.WebAndDownloaderApps, now);
        Assert.False(loosen.AppliedImmediately);
        Assert.Equal(PolicyChangeSeverity.Standard, loosen.QueuedChange!.Severity);

        // Confirm after cooldown
        var confirmed = engine.ConfirmPendingChange(loosen.QueuedChange.Id, now.AddMinutes(16));
        Assert.True(confirmed.Succeeded);
        Assert.Equal(SmartQuarantineScope.WebAndDownloaderApps, engine.Configuration.AppBlocker.SmartQuarantineScope);

        // Tightening WebAndDownloaderApps -> AllNewApps is immediate
        var tighten = engine.SetSmartQuarantineScope(SmartQuarantineScope.AllNewApps, now.AddMinutes(17));
        Assert.True(tighten.AppliedImmediately);

        // Evaluate WebAndDownloaderApps scope
        var scopedConfig = engine.Configuration with
        {
            AppBlocker = engine.Configuration.AppBlocker with
            {
                ProtectionMode = AppProtectionMode.SmartProtection,
                SmartQuarantineScope = SmartQuarantineScope.WebAndDownloaderApps,
                UnknownSignedAppBehavior = UnknownSignedAppHandling.BlockCompletely
            }
        };

        var ordinaryCalc = new ProcessInspectionInfo(2001, "HarmlessCalc.exe", @"C:\Apps\HarmlessCalc.exe", AuthenticodeValid: true, MotwZoneId: 3);
        Assert.False(ProcessPolicyEvaluator.Evaluate(ordinaryCalc, scopedConfig, now).ShouldTerminate);

        var electronApp = new ProcessInspectionInfo(2002, "RandomChat.exe", @"C:\Apps\RandomChat.exe", AuthenticodeValid: true, HasEmbeddedBrowserEngine: true, MotwZoneId: 3);
        var electronDec = ProcessPolicyEvaluator.Evaluate(electronApp, scopedConfig, now);
        Assert.True(electronDec.ShouldTerminate);
        Assert.Contains("New-App Guard · Web Engine (WebView2 / Electron)", electronDec.Reason);

        var ytDlp = new ProcessInspectionInfo(2003, "yt-dlp.exe", @"C:\Tools\yt-dlp.exe", AuthenticodeValid: true, MotwZoneId: 3);
        var ytDec = ProcessPolicyEvaluator.Evaluate(ytDlp, scopedConfig, now);
        Assert.True(ytDec.ShouldTerminate);
        Assert.Contains("New-App Guard · Media Downloader / P2P", ytDec.Reason);

        var unsignedYtDlp = ytDlp with { AuthenticodeValid = false };
        Assert.True(ProcessPolicyEvaluator.Evaluate(unsignedYtDlp, scopedConfig, now).ShouldTerminate);

        var pyYtDlp = new ProcessInspectionInfo(2004, "python.exe", @"C:\Python\python.exe", CommandLine: "python.exe -m yt_dlp https://example.com/v", AuthenticodeValid: true, MotwZoneId: 3);
        var pyDec = ProcessPolicyEvaluator.Evaluate(pyYtDlp, scopedConfig, now);
        Assert.True(pyDec.ShouldTerminate);
        Assert.Contains("New-App Guard · CLI Downloader", pyDec.Reason);

        var qbit = new ProcessInspectionInfo(2005, "qbittorrent.exe", @"C:\Apps\qbittorrent.exe", AuthenticodeValid: true, MotwZoneId: 3);
        var qbitDec = ProcessPolicyEvaluator.Evaluate(qbit, scopedConfig, now);
        Assert.True(qbitDec.ShouldTerminate);
        Assert.Contains("New-App Guard · Media Downloader / P2P", qbitDec.Reason);

        // Under AllNewApps, ordinaryCalc IS quarantined
        var allNewConfig = scopedConfig with
        {
            AppBlocker = scopedConfig.AppBlocker with { SmartQuarantineScope = SmartQuarantineScope.AllNewApps }
        };
        Assert.True(ProcessPolicyEvaluator.Evaluate(ordinaryCalc, allNewConfig, now).ShouldTerminate);
    }
}
