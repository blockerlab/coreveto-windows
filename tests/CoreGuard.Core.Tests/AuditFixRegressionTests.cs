using CoreGuard.Core.Browsers;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Core.Network;
using CoreGuard.Core.Processes;
using CoreGuard.Core.Security;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class AuditFixRegressionTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 26, 20, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task IpcFraming_BufferedReader_PreservesBackToBackFramesOnSeekableStream()
    {
        using var ms = new MemoryStream();
        var req1 = new IpcRequest(Guid.NewGuid(), IpcCommandType.GetStatus);
        var req2 = new IpcRequest(Guid.NewGuid(), IpcCommandType.SetDnsEnabled, "true");

        await IpcFraming.WriteFrameAsync(ms, req1, CancellationToken.None);
        await IpcFraming.WriteFrameAsync(ms, req2, CancellationToken.None);

        ms.Position = 0;
        var decoded1 = await IpcFraming.ReadFrameAsync<IpcRequest>(ms, CancellationToken.None);
        var decoded2 = await IpcFraming.ReadFrameAsync<IpcRequest>(ms, CancellationToken.None);
        var decoded3 = await IpcFraming.ReadFrameAsync<IpcRequest>(ms, CancellationToken.None);

        Assert.NotNull(decoded1);
        Assert.NotNull(decoded2);
        Assert.Null(decoded3);
        Assert.Equal(req1.RequestId, decoded1.RequestId);
        Assert.Equal(IpcCommandType.GetStatus, decoded1.Command);
        Assert.Equal(req2.RequestId, decoded2.RequestId);
        Assert.Equal(IpcCommandType.SetDnsEnabled, decoded2.Command);
        Assert.Equal("true", decoded2.PayloadJson);
    }

    [Fact]
    public void PolicyEngine_SetBrowserHardening_TightensImmediatelyAndQueuesLoosening()
    {
        var engine = new PolicyEngine();
        var tighten = engine.SetBrowserHardening(new BrowserHardeningPolicy
        {
            ManagedBrowsersEnabled = true,
            DisableIncognito = true,
            YouTubeMode = YouTubeRestrictionMode.Strict
        }, T0);

        Assert.True(tighten.AppliedImmediately);
        Assert.True(engine.Configuration.BrowserHardening.ManagedBrowsersEnabled);
        Assert.True(engine.Configuration.BrowserHardening.DisableIncognito);
        Assert.Equal(YouTubeRestrictionMode.Strict, engine.Configuration.BrowserHardening.YouTubeMode);

        var loosen = engine.SetBrowserHardening(new BrowserHardeningPolicy
        {
            ManagedBrowsersEnabled = true,
            DisableIncognito = false,
            YouTubeMode = YouTubeRestrictionMode.Unrestricted
        }, T0.AddMinutes(1));

        Assert.False(loosen.AppliedImmediately);
        var pending = Assert.Single(engine.PendingChanges);
        Assert.True(engine.Configuration.BrowserHardening.DisableIncognito);

        var confirm = engine.ConfirmPendingChange(pending.Id, pending.ReadyAt.AddSeconds(1));
        Assert.True(confirm.Succeeded);
        Assert.False(engine.Configuration.BrowserHardening.DisableIncognito);
    }

    [Fact]
    public void PolicyEngine_SetWebFilter_And_SetAppBlocker_And_SetShieldsCore_RoundTrip()
    {
        var engine = new PolicyEngine();

        var wfRes = engine.SetWebFilter(new WebFilterPolicy
        {
            SafeSearchEnforced = true,
            HostsProtectionEnabled = true,
            BlockedDomains = new HashSet<string>(["example.com"], StringComparer.OrdinalIgnoreCase),
            BlockedKeywords = new HashSet<string>(["spoiler"], StringComparer.OrdinalIgnoreCase)
        }, T0);
        Assert.True(wfRes.AppliedImmediately);
        Assert.Contains("example.com", engine.Configuration.WebFilter.BlockedDomains);

        var appRes = engine.SetAppBlocker(new AppBlockerUpdateDto(
            NewAppGuard: NewAppGuardMode.LockCompletely,
            AlwaysBlockedAppIdentifiers: ["discord"],
            BlockedAppIdentifiers: ["steam"],
            ApprovedAppIdentifiers: ["code"],
            FocusModeEnabled: true), T0);
        Assert.True(appRes.AppliedImmediately);
        Assert.Equal(NewAppGuardMode.LockCompletely, engine.Configuration.AppBlocker.NewAppGuard);
        Assert.Contains("discord", engine.Configuration.AppBlocker.AlwaysBlockedAppIdentifiers);

        var shieldRes = engine.SetShieldsCore(new ShieldsCoreUpdateDto(
            ServiceDaclHardeningEnabled: true,
            SafeModeRegistrationEnabled: true,
            SystemTimeAndAuthProtectionEnabled: true,
            BlockShellsAndAdminToolsWhenLocked: true,
            LockEnforcementFilesImmutable: true,
            BlockVpnAndProxyAppsWhenLocked: true,
            ProtectSensitiveSettingsPanesWhenLocked: true,
            BlockedSettingsItems: ["date & time", "proxy"]), T0);
        Assert.True(shieldRes.AppliedImmediately);
        Assert.True(engine.Configuration.Shields.ServiceDaclHardeningEnabled);
        Assert.True(engine.Configuration.Shields.ProtectSensitiveSettingsPanesWhenLocked);
    }

    [Fact]
    public void PolicyEngine_SetDnsOptions_And_ProviderBeforeEnable_AppliesImmediately()
    {
        var engine = new PolicyEngine();

        var provRes = engine.SetDnsProvider(DnsProvider.CloudflareFamily, T0);
        Assert.True(provRes.AppliedImmediately);

        var optRes = engine.SetDnsOptions(
            disableSmhnr: true,
            captivePortalBypassAllowed: false,
            autoBindInterfaceDns: true,
            enforceSafeSearchAtDns: true,
            remoteListsEnabled: true,
            now: T0,
            blockQuicAndDohBypassIps: true);
        Assert.True(optRes.AppliedImmediately);
        Assert.True(engine.Configuration.RemoteLists.Enabled);
        Assert.True(engine.Configuration.Dns.BlockQuicAndDohBypassIps);

        var enRes = engine.SetDnsEnabled(true, T0);
        Assert.True(enRes.AppliedImmediately);
        Assert.Equal(DnsProviderKind.CloudflareFamily, engine.Configuration.Dns.Provider.Kind);
    }

    [Fact]
    public void AppLockerPolicyBuilder_HonorsBlockShellsDirectlyWithoutHiddenShieldFlag()
    {
        var config = new PolicyConfiguration
        {
            Shields = new ShieldProtectionPolicy
            {
                BlockShellsAndAdminToolsWhenLocked = false,
                AppLocker = new AppLockerOptions
                {
                    Mode = AppLockerEnforcementMode.Enforce,
                    BlockShellsAndAdminTools = true
                }
            }
        };

        var xml = AppLockerPolicyBuilder.BuildXml(config);
        Assert.Contains("powershell.exe", xml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("cmd.exe", xml, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void PolicyEngine_BlocksPasscodeBackdoorWhileLocked_AndRateLimitsBruteForce()
    {
        var engine = new PolicyEngine();
        Assert.True(engine.SetDnsEnabled(true, T0).AppliedImmediately);

        // Restrictions are active and no passcode exists yet -> setting one MUST queue cooldown!
        var backdoor = engine.SetPasscode("backdoor123", null, T0);
        Assert.False(backdoor.AppliedImmediately);
        Assert.Null(engine.PasscodeDigest);

        // Fresh engine: configure passcode before locking, then test 5-strike brute-force lockout
        var lockedEngine = new PolicyEngine();
        Assert.True(lockedEngine.SetPasscode("real-secret", null, T0).AppliedImmediately);
        Assert.True(lockedEngine.SetDnsEnabled(true, T0).AppliedImmediately);
        var disableRes = lockedEngine.SetDnsEnabled(false, T0.AddMinutes(1));
        Assert.False(disableRes.AppliedImmediately);
        var pending = Assert.Single(lockedEngine.PendingChanges);

        for (var i = 0; i < 5; i++)
        {
            var bad = lockedEngine.OverridePendingChangeWithPasscode(pending.Id, "wrong", T0.AddMinutes(2));
            Assert.False(bad.Succeeded);
        }

        // 6th attempt even with CORRECT passcode is rejected during 15-minute lockout
        var lockedOut = lockedEngine.OverridePendingChangeWithPasscode(pending.Id, "real-secret", T0.AddMinutes(3));
        Assert.False(lockedOut.Succeeded);
        Assert.Contains("Too many failed passcode attempts", lockedOut.Message, StringComparison.OrdinalIgnoreCase);

        // After 15 minutes lockout expires, correct passcode succeeds
        var ok = lockedEngine.OverridePendingChangeWithPasscode(pending.Id, "real-secret", T0.AddMinutes(18));
        Assert.True(ok.Succeeded);
    }

    [Fact]
    public void ProcessPolicyEvaluator_DefeatsSpoofedExplorerName_TorFirefoxDisguise_AndWindowsTempQuarantine()
    {
        var config = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                BlockUnmanagedBrowsers = true,
                AllowedManagedBrowsers = [ManagedBrowserKind.Firefox, ManagedBrowserKind.Chrome]
            },
            AppBlocker = new AppBlockerPolicy
            {
                AlwaysBlockedAppIdentifiers = new HashSet<string>(["tor"], StringComparer.OrdinalIgnoreCase),
                NewAppGuard = NewAppGuardMode.LockCompletely
            }
        };

        // 1. Blocked app renamed to explorer.exe inside Downloads MUST be blocked (NOT protected!)
        var spoofedExplorer = new ProcessInspectionInfo(
            ProcessId: 4001,
            ProcessName: "explorer",
            ExecutablePath: @"C:\Users\you\Downloads\explorer.exe",
            FileDescription: "Windows Explorer",
            OriginalFileName: "tor.exe");
        Assert.True(ProcessPolicyEvaluator.Evaluate(spoofedExplorer, config, T0).ShouldTerminate);

        // 2. Genuine Windows explorer.exe in C:\Windows\ MUST stay protected
        var realExplorer = new ProcessInspectionInfo(
            ProcessId: 4002,
            ProcessName: "explorer",
            ExecutablePath: @"C:\Windows\explorer.exe",
            FileDescription: "Windows Explorer");
        Assert.False(ProcessPolicyEvaluator.Evaluate(realExplorer, config, T0).ShouldTerminate);

        // 3. Tor Browser disguised as firefox.exe MUST be blocked even when Firefox is allowed!
        var torAsFirefox = new ProcessInspectionInfo(
            ProcessId: 4003,
            ProcessName: "firefox",
            ExecutablePath: @"C:\Users\you\Desktop\Tor Browser\Browser\firefox.exe",
            OriginalFileName: "firefox.exe",
            ProductName: "Tor Browser");
        Assert.True(ProcessPolicyEvaluator.Evaluate(torAsFirefox, config, T0).ShouldTerminate);

        // 4. Unapproved app inside world-writable C:\Windows\Temp\ MUST NOT bypass Smart Quarantine!
        var tempBypass = new ProcessInspectionInfo(
            ProcessId: 4004,
            ProcessName: "roguegame",
            ExecutablePath: @"C:\Windows\Temp\roguegame.exe");
        Assert.True(ProcessPolicyEvaluator.Evaluate(tempBypass, config, T0).ShouldTerminate);
    }

    [Fact]
    public void PolicyEngine_SetWebFilter_QueuesLooseningOnIgnoredKeywordsMixedServicesAndSearchMode()
    {
        var engine = new PolicyEngine();
        var tighten = engine.SetWebFilter(new WebFilterPolicy
        {
            BlockedKeywords = new HashSet<string>(["gambling"], StringComparer.OrdinalIgnoreCase),
            SearchEngineMode = SearchEngineEnforcementMode.StrictAllowlist,
            KeywordScope = KeywordBlockingScope.BrowsersAndWindowContent,
            MixedServiceBlocks = [new MixedServiceBlock(MixedService.Discord, MixedServiceScope.AppAndWeb)]
        }, T0);
        Assert.True(tighten.AppliedImmediately);

        // Adding an IgnoredKeyword MUST queue cooldown!
        var ignoreRes = engine.SetWebFilter(engine.Configuration.WebFilter with
        {
            IgnoredKeywords = new HashSet<string>(["gambling"], StringComparer.OrdinalIgnoreCase)
        }, T0.AddMinutes(1));
        Assert.False(ignoreRes.AppliedImmediately);

        // Downgrading MixedServiceScope from AppAndWeb to WebOnly MUST queue cooldown!
        var mixedRes = engine.SetWebFilter(engine.Configuration.WebFilter with
        {
            MixedServiceBlocks = [new MixedServiceBlock(MixedService.Discord, MixedServiceScope.WebOnly)]
        }, T0.AddMinutes(1));
        Assert.False(mixedRes.AppliedImmediately);
    }

    [Fact]
    public void PolicyEngine_SetDailySchedule_And_UnprotectFolder_EnforceCooldownAsymmetry()
    {
        var engine = new PolicyEngine();
        var sched = new DailyScheduleWindow
        {
            Enabled = true,
            StartHour = 22,
            StartMinute = 0,
            EndHour = 7,
            EndMinute = 0,
            EnforcesInternetBlackout = true
        };

        Assert.True(engine.SetDailySchedule(sched, T0).AppliedImmediately);
        Assert.False(engine.SetDailySchedule(sched with { Enabled = false }, T0.AddMinutes(1)).AppliedImmediately);

        Assert.True(engine.ProtectFolder(@"C:\Users\Public\Vault", "Vault", FolderProtectionMode.StrictImmutableVault, T0).AppliedImmediately);
        var unprotect = engine.UnprotectFolder(@"C:\Users\Public\Vault", T0.AddMinutes(1));
        Assert.False(unprotect.AppliedImmediately);
        var pending = engine.PendingChanges.Single(p => p.DeduplicationKey.StartsWith("resource.folder.remove."));
        Assert.True(engine.ConfirmPendingChange(pending.Id, pending.ReadyAt.AddSeconds(1)).Succeeded);
        Assert.Empty(engine.Configuration.ResourceProtection.ProtectedFolders);
    }

    [Fact]
    public void BrowserPolicyBuilder_DisablesExternalDohWhenDnsEnabled_AndWfpBlackoutBlocksQuic()
    {
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true, FirewallMode = FirewallMode.Standard },
            BrowserHardening = new BrowserHardeningPolicy { ManagedBrowsersEnabled = false }
        };

        var chromePlan = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Chrome);
        Assert.Equal("off", chromePlan.StringPolicies["DnsOverHttpsMode"]);

        var blackoutPlan = WfpFilterPlanBuilder.Build(config.Dns, [], captivePortalGraceActive: false, scheduleBlackoutActive: true);
        Assert.True(blackoutPlan.BlockAllOutboundWeb);
        Assert.True(blackoutPlan.BlockQuicUdp443);
        Assert.True(blackoutPlan.BlockExternalDnsPorts);

        Assert.True(AdminDemotionPlanner.IsEligibleUserAdminSid("S-1-12-1-1234567890-1234567890-1234567890-1234567890"));
        Assert.False(AdminDemotionPlanner.IsEligibleUserAdminSid("S-1-5-21-100-200-300-500"));
    }

    [Fact]
    public void AppLockerPolicyBuilder_OmitsProgramFilesX86OnNative32BitWindows()
    {
        var baseCfg = new PolicyConfiguration();
        var config = baseCfg with
        {
            Shields = baseCfg.Shields with
            {
                AppLocker = new AppLockerOptions { Mode = AppLockerEnforcementMode.Enforce }
            }
        };

        var xml64 = AppLockerPolicyBuilder.BuildXml(config, includeProgramFilesX86: true);
        Assert.Contains(@"%PROGRAMFILES%\*", xml64, StringComparison.Ordinal);
        Assert.Contains(@"%PROGRAMFILES(X86)%\*", xml64, StringComparison.Ordinal);

        var xml32 = AppLockerPolicyBuilder.BuildXml(config, includeProgramFilesX86: false);
        Assert.Contains(@"%PROGRAMFILES%\*", xml32, StringComparison.Ordinal);
        Assert.DoesNotContain(@"%PROGRAMFILES(X86)%\*", xml32, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IpcFrameReader_ReadsBackToBackFramesOnNonSeekableStream_AndDetectsTruncatedEof()
    {
        using var backing = new MemoryStream();
        var req1 = new IpcRequest(Guid.NewGuid(), IpcCommandType.GetStatus);
        var req2 = new IpcRequest(Guid.NewGuid(), IpcCommandType.SetDnsEnabled, "true");
        await IpcFraming.WriteFrameAsync(backing, req1, CancellationToken.None);
        await IpcFraming.WriteFrameAsync(backing, req2, CancellationToken.None);
        backing.Position = 0;

        using var nonSeekable = new NonSeekableReadStream(backing);
        var reader = new IpcFrameReader(nonSeekable);
        var decoded1 = await reader.ReadFrameAsync<IpcRequest>(CancellationToken.None);
        var decoded2 = await reader.ReadFrameAsync<IpcRequest>(CancellationToken.None);
        var decoded3 = await reader.ReadFrameAsync<IpcRequest>(CancellationToken.None);

        Assert.Equal(req1.RequestId, decoded1!.RequestId);
        Assert.Equal(req2.RequestId, decoded2!.RequestId);
        Assert.Null(decoded3);

        // Truncated EOF without newline must throw EndOfStreamException
        using var truncated = new NonSeekableReadStream(new MemoryStream("{\"command\":\"getStatus\""u8.ToArray()));
        var truncReader = new IpcFrameReader(truncated);
        await Assert.ThrowsAsync<EndOfStreamException>(() => truncReader.ReadFrameAsync<IpcRequest>(CancellationToken.None));
    }

    [Fact]
    public void DefendClockTamper_AccumulatesSubThresholdSteps_AndFlags45mCrossRebootForwardJump()
    {
        var engine = new PolicyEngine();
        engine.DefendClockTamper(new SystemBootClockReading("boot-1", 1_000, T0));
        var sub = engine.SubmitChange("dns:disable", "Disable DNS", ChangeDirection.Loosening, PolicyChangeSeverity.Standard, "{}", T0);
        var originalReadyAt = sub.QueuedChange!.ReadyAt;

        var wall = T0;
        long tick = 1_000;
        for (var i = 0; i < 10; i++)
        {
            wall = wall.AddSeconds(101);
            tick += 1_000;
            engine.DefendClockTamper(new SystemBootClockReading("boot-1", tick, wall));
        }

        Assert.True(engine.PendingChanges[0].ReadyAt - originalReadyAt >= TimeSpan.FromSeconds(900));

        // Cross-reboot +45m jump must require online verification and NOT advance HighestObservedUtc to the forged time.
        var beforeCrossRebootHighWater = engine.ClockAnchor!.HighestObservedUtc;
        var forgedTime = beforeCrossRebootHighWater.AddMinutes(45);
        var crossEval = engine.DefendClockTamper(new SystemBootClockReading("boot-2", 500, forgedTime));
        Assert.True(crossEval.RequiresOnlineVerification);
        Assert.Equal(beforeCrossRebootHighWater, engine.ClockAnchor!.HighestObservedUtc);
    }

    [Fact]
    public void PasscodeDigest_SupportsV2Pbkdf2AndLegacyV1_AndPersistsLockoutAcrossRoundTrip()
    {
        var v2 = PasscodeDigest.Create("My-Strong-Secret");
        Assert.Equal(2, v2.Version);
        Assert.Equal(210_000, v2.Iterations);
        Assert.True(v2.Verify("My-Strong-Secret"));
        Assert.False(v2.Verify("Wrong"));

        // Legacy v1 single SHA-256 verification
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var passBytes = System.Text.Encoding.UTF8.GetBytes("LegacyPass123");
        var combined = new byte[salt.Length + passBytes.Length];
        Buffer.BlockCopy(salt, 0, combined, 0, salt.Length);
        Buffer.BlockCopy(passBytes, 0, combined, salt.Length, passBytes.Length);
        var v1 = new PasscodeDigest(
            Convert.ToBase64String(salt),
            Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(combined)));
        Assert.Equal(1, v1.Version);
        Assert.True(v1.Verify("LegacyPass123"));

        var engine = new PolicyEngine();
        engine.SetPasscode("My-Strong-Secret", null, T0);
        engine.SetDnsEnabled(true, T0);
        var q = engine.SetDnsEnabled(false, T0.AddMinutes(1)).QueuedChange!;
        for (var i = 0; i < 5; i++)
        {
            Assert.False(engine.OverridePendingChangeWithPasscode(q.Id, "bad", T0.AddMinutes(2)).Succeeded);
        }

        var json = PolicyEngineJson.SerializeState(engine);
        var restored = PolicyEngineJson.DeserializeState(json);
        Assert.NotNull(restored.PasscodeLockoutUntil);
        var blockedAfterRestart = restored.OverridePendingChangeWithPasscode(q.Id, "My-Strong-Secret", T0.AddMinutes(5));
        Assert.False(blockedAfterRestart.Succeeded);
        Assert.Contains("Too many failed", blockedAfterRestart.Message);

        var backupJson = PolicyEngineJson.SerializeBackup(engine.ExportBackup(T0));
        Assert.DoesNotContain("passcodeLockoutUntil", backupJson, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void QueuePending_ReplacesUpdatedPayloadWithoutShorteningCooldown_AndDeserializeNormalizesNulls()
    {
        var engine = new PolicyEngine();
        var s1 = engine.SubmitChange("web.test", "First", ChangeDirection.Loosening, PolicyChangeSeverity.Standard, "{\"v\":1}", T0);
        var s2 = engine.SubmitChange("web.test", "Same", ChangeDirection.Loosening, PolicyChangeSeverity.Standard, "{\"v\":1}", T0.AddMinutes(2));
        Assert.Equal(s1.QueuedChange!.ReadyAt, s2.QueuedChange!.ReadyAt);

        var s3 = engine.SubmitChange("web.test", "Updated", ChangeDirection.Loosening, PolicyChangeSeverity.Standard, "{\"v\":2}", T0.AddMinutes(5));
        Assert.Single(engine.PendingChanges);
        Assert.Equal("{\"v\":2}", engine.PendingChanges[0].PayloadJson);
        Assert.Equal(T0.AddMinutes(20), engine.PendingChanges[0].ReadyAt);
        Assert.Contains("not shortened", s3.Message);

        var sparseEngine = PolicyEngineJson.DeserializeState("{\"pendingChanges\":null,\"auditLog\":null,\"configuration\":null}");
        Assert.True(sparseEngine.SetDnsEnabled(true, T0).AppliedImmediately);
    }

    [Fact]
    public void BrowserPolicyBuilder_RoutesViaLocalDnsEvenWhenForceBrowserDohSet_AndKeywordMatcherStripsZeroWidth()
    {
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true, FirewallMode = FirewallMode.StrictAntiBypass },
            BrowserHardening = new BrowserHardeningPolicy { ManagedBrowsersEnabled = true, ForceBrowserDoH = true }
        };

        var chromePlan = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Chrome);
        Assert.Equal("off", chromePlan.StringPolicies["DnsOverHttpsMode"]);

        var firefoxJson = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(config);
        Assert.Contains("\"Enabled\": false", firefoxJson, StringComparison.OrdinalIgnoreCase);

        Assert.Equal("badword", CoreGuard.Core.Engine.CompiledKeywordMatcher.FindMatch(["b\u200Badw\u00ADord"], ["badword"]));
    }

    [Fact]
    public void ReleaseSignatureVerifier_RejectsForeignProject_AndPreservesZipHashes()
    {
        var key = new byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(key);
        var pub = new Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters(key, 0).GeneratePublicKey().GetEncoded();
        var pubB64 = Convert.ToBase64String(pub);

        var foreignManifest = new CoreGuard.Core.Security.ReleaseManifest(
            Version: "1.0.1",
            BuildNumber: 2,
            AppBinarySha256: new string('a', 64),
            ServiceBinarySha256: new string('b', 64),
            AgentBinarySha256: new string('c', 64),
            PublishedAtIso8601: "2026-12-02T23:00:00Z",
            GitlabProject: "evil/fork");
        var foreignEnv = CoreGuard.Core.Security.ReleaseSignatureVerifier.SignManifestForTesting(foreignManifest, key);
        var foreignBytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(foreignEnv);
        Assert.Throws<CoreGuard.Core.Security.ReleaseVerificationException>(() =>
            CoreGuard.Core.Security.ReleaseSignatureVerifier.VerifyEnvelopeBytes(foreignBytes, pubB64));

        var validManifest = foreignManifest with
        {
            GitlabProject = CoreGuard.Core.Security.ReleaseSignatureVerifier.OfficialGitlabProject,
            ZipSha256ByRuntime = new Dictionary<string, string> { ["win-x64"] = new string('d', 64) }
        };
        var validEnv = CoreGuard.Core.Security.ReleaseSignatureVerifier.SignManifestForTesting(validManifest, key);
        var validBytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(validEnv);
        var verified = CoreGuard.Core.Security.ReleaseSignatureVerifier.VerifyEnvelopeBytes(validBytes, pubB64, "1.0.1");
        Assert.Equal(new string('d', 64), verified.ZipSha256ByRuntime!["win-x64"]);
    }

    private sealed class NonSeekableReadStream(Stream inner) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => inner.ReadAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
