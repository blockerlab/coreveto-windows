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
            CooldownReflectionSeconds = 45 // normalizes to 30
        };
        var enrollRes = engine.SetAccountabilitySettings(enroll, now);
        Assert.True(enrollRes.AppliedImmediately);
        Assert.Equal(30, engine.Configuration.Accountability.CooldownReflectionSeconds);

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
}
