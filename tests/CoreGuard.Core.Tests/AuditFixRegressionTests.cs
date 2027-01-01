using CoreGuard.Core.Browsers;
using CoreGuard.Core.Dns;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Hosts;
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
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromHours(4) }
        };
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
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromHours(4) }
        };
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
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromHours(4) }
        };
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

    [Fact]
    public void PolicyEngine_RejectsOutOfRangeEnums_AndProtectsReservedSystemKeys()
    {
        var engine = new PolicyEngine();
        Assert.Throws<ArgumentOutOfRangeException>(() => engine.SetFirewallMode((FirewallMode)999, T0));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            engine.SetBrowserHardening(new BrowserHardeningPolicy { YouTubeMode = (YouTubeRestrictionMode)999 }, T0));

        // Reserved system pending keys cannot be overwritten or confirmed arbitrarily via generic SubmitChange/CancelPending
        Assert.Throws<ArgumentException>(() =>
            engine.SubmitChange("system.uninstall", "Bypass", ChangeDirection.Loosening, PolicyChangeSeverity.Critical, "{}", T0));

        // Enable a lock so uninstall requires cooldown authorization
        Assert.True(engine.SetDnsEnabled(true, T0).AppliedImmediately);
        var uninstall = engine.RequestUninstall(T0);
        Assert.False(uninstall.AppliedImmediately);
        var q = Assert.Single(engine.PendingChanges);
        Assert.Equal("system.uninstall", q.DeduplicationKey);
    }

    [Fact]
    public void MonotonicClockAnchor_DetectsCrossRebootTamper_AndOnlineConsensusNeverExtendsAllowance()
    {
        var engine = new PolicyEngine();
        Assert.True(engine.SetPasscode("secret-123", null, T0).AppliedImmediately);
        Assert.True(engine.SetDnsEnabled(true, T0).AppliedImmediately);
        var loosen = engine.SetDnsEnabled(false, T0);
        var pending = Assert.Single(engine.PendingChanges);

        // First baseline observation in Boot 1
        var initEval = engine.DefendClockTamper(new SystemBootClockReading("boot-1", 10_000, T0));
        Assert.False(initEval.TamperDetected);

        // Reboot into Boot 2 with clock set backward by 2 hours -> cross-reboot backward jump detected & flagged for online check
        var rebootBack = engine.DefendClockTamper(new SystemBootClockReading("boot-2", 5_000, T0.AddHours(-2)));
        Assert.True(rebootBack.TamperDetected);
        Assert.True(rebootBack.RequiresOnlineVerification);
        Assert.NotNull(engine.ClockAnchor);
        Assert.True(engine.ClockAnchor!.PendingOnlineClockVerification);

        // Even after state serialization/deserialization, PendingOnlineClockVerification stays true
        var json = PolicyEngineJson.SerializeState(engine);
        var reloaded = PolicyEngineJson.DeserializeState(json);
        Assert.True(reloaded.ClockAnchor?.PendingOnlineClockVerification);

        // Forward offline jump ahead of real UTC by 3 hours -> consensus pushes cooldown out instead of letting tampered clock expire it
        var readyBefore = pending.ReadyAt;
        var aheadLocal = T0.AddHours(3);
        var realUtc = T0.AddMinutes(1);
        var neutralized = reloaded.ReconcileOnlineClockConsensus(aheadLocal, realUtc, 20_000, "boot-2");
        Assert.True(neutralized);
        Assert.True(reloaded.PendingChanges[0].ReadyAt > readyBefore);
        Assert.False(reloaded.ClockAnchor!.PendingOnlineClockVerification);

        // Reconciling when local clock is BEHIND real UTC must NOT advance active expiry or ReadyAt prematurely
        var readyAfterNeutralize = reloaded.PendingChanges[0].ReadyAt;
        var behindResult = reloaded.ReconcileOnlineClockConsensus(T0, T0.AddMinutes(20), 30_000, "boot-2");
        Assert.False(behindResult);
        Assert.Equal(readyAfterNeutralize, reloaded.PendingChanges[0].ReadyAt);
    }

    [Fact]
    public void CaptivePortalGraceTracker_EnforcesCooldown_AndInternetBlackoutRemainsBlocked()
    {
        var tracker = new CaptivePortalGraceTracker();
        var s1 = tracker.EvaluateProbe(captivePortalDetected: true, captivePortalBypassAllowed: true, T0);
        Assert.True(s1.GraceActive);

        // Connectivity restored early -> ends grace & starts reprobe cooldown
        var s2 = tracker.EvaluateProbe(captivePortalDetected: false, captivePortalBypassAllowed: true, T0.AddSeconds(30));
        Assert.False(s2.GraceActive);

        // Repeated portal detection inside cooldown must NOT grant immediate bypass
        var s3 = tracker.EvaluateProbe(captivePortalDetected: true, captivePortalBypassAllowed: true, T0.AddMinutes(2));
        Assert.False(s3.GraceActive);

        // Verify grace NEVER bypasses InternetBlackout inside DnsFilterEngine
        var dnsEngine = new DnsFilterEngine();
        dnsEngine.UpdateSnapshot(
            new PolicyConfiguration { Dns = new DnsPolicy { Enabled = true, FirewallMode = FirewallMode.InternetBlackout } },
            remoteDomains: null,
            captivePortalGraceActive: true);
        Assert.Equal(DnsDecisionKind.ForwardUpstream, dnsEngine.Evaluate("www.msftconnecttest.com").Kind);
    }

    [Fact]
    public void DnsWireCodec_HandlesMalformedHeadersPointerLoopsAny_AndExtractsCnameTargets()
    {
        // Too short packet -> false
        Assert.False(DnsWireCodec.TryParseQuery([1, 2, 3, 4], out _));

        // Compression pointer self-loop in QNAME -> false
        var loopPacket = new byte[16];
        loopPacket[5] = 1; // QDCOUNT = 1
        loopPacket[12] = 0xC0;
        loopPacket[13] = 12; // points back to offset 12
        Assert.False(DnsWireCodec.TryParseQuery(loopPacket, out _));

        // Build query for ANY record
        var anyQuery = DnsWireCodec.BuildQueryPacket("example.com", DnsRecordType.ANY, 0x1234);
        Assert.True(DnsWireCodec.TryParseQuery(anyQuery, out var parsedAny));
        Assert.Equal(DnsRecordType.ANY, parsedAny!.Question.Type);

        // ExtractCnameTargets reads CNAME target from synthesized CNAME+A packet
        var cnameResp = DnsWireCodec.BuildCnameAndAddressResponse(
            DnsWireCodec.TryParseQuery(DnsWireCodec.BuildQueryPacket("www.google.com", DnsRecordType.A, 1), out var gq) ? gq! : throw new InvalidOperationException(),
            "forcesafesearch.google.com",
            [System.Net.IPAddress.Parse("216.239.38.120")],
            ttlSeconds: 60);
        var cnames = DnsWireCodec.ExtractCnameTargets(cnameResp);
        Assert.Contains("forcesafesearch.google.com", cnames, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void DnsFilterEngine_BlocksCanaryDohAndHttpsSvcbWhenBlocked()
    {
        var engine = new DnsFilterEngine();
        engine.UpdateSnapshot(
            new PolicyConfiguration
            {
                Dns = new DnsPolicy { Enabled = true, FirewallMode = FirewallMode.Standard },
                WebFilter = new WebFilterPolicy
                {
                    BlockedDomains = new HashSet<string>(["blocked-site.example"], StringComparer.OrdinalIgnoreCase)
                }
            });

        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("use-application-dns.net", DnsRecordType.A).Kind);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("_dns.resolver.arpa", DnsRecordType.SVCB).Kind);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("blocked-site.example", DnsRecordType.HTTPS).Kind);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, engine.Evaluate("blocked-site.example", DnsRecordType.SVCB).Kind);
    }

    [Fact]
    public void HostsFileFormatter_RecoversWhenEndMarkerMissing_AndPreservesUserLines()
    {
        var corruptedHosts = "127.0.0.1 localhost\n# BEGIN COREGUARD HOSTS\n0.0.0.0 stale.example\n10.0.0.5 my-dev-box\n";
        var merged = HostsFileFormatter.MergeHostsContent(corruptedHosts, ["blocked.example"], enabled: true);

        Assert.Contains("127.0.0.1 localhost", merged);
        Assert.DoesNotContain("stale.example", merged);
        Assert.Contains("blocked.example", merged);
        Assert.Contains(HostsFileFormatter.BeginMarker, merged);
        Assert.Contains(HostsFileFormatter.EndMarker, merged);
    }

    [Fact]
    public void BrowserPolicyPayloadBuilder_CoversFirefoxDoH_ImagesAllowed_EdgeVsChrome_AndBraveFlags()
    {
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = false, Provider = DnsProvider.CloudflareFamily },
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                ForceBrowserDoH = true,
                BlockInternalBrowserEscapeRoutes = true,
                TextOnlyNoImagesMode = true,
                ForcedExtensions = ["cjpalhdlnbpafiamejdnhcphjbkeiagm;https://clients2.google.com/service/update2/crx"]
            },
            WebFilter = new WebFilterPolicy
            {
                AllowedWebPatterns = new HashSet<string>(["allowed-site.example"], StringComparer.OrdinalIgnoreCase)
            }
        };

        var chromePlan = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Chrome);
        Assert.Equal("secure", chromePlan.StringPolicies["DnsOverHttpsMode"]);
        Assert.Contains("https://[*.]allowed-site.example", chromePlan.ImagesAllowedForUrls);
        Assert.NotEmpty(chromePlan.ExtensionInstallForcelist);

        var edgePlan = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Edge);
        Assert.Equal(0, edgePlan.DwordPolicies["HubsSidebarEnabled"]);

        var bravePlan = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Brave);
        Assert.Equal(1, bravePlan.DwordPolicies["TorDisabled"]);
        Assert.Equal(1, bravePlan.DwordPolicies["BraveVPNDisabled"]);
        Assert.Equal(0, bravePlan.DwordPolicies["BraveAIChatEnabled"]);

        var firefoxJson = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(config);
        Assert.Contains("cloudflare", firefoxJson, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ProcessPolicyEvaluator_BlocksTempRenamedBrowser_HandlesNullPath_AutoRules_AndSparesInboxApps()
    {
        var config = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                BlockUnmanagedBrowsers = true,
                BlockEmbeddedWebViewApps = true,
                AllowedManagedBrowsers = [ManagedBrowserKind.Edge]
            },
            AppBlocker = new AppBlockerPolicy
            {
                AlwaysBlockedAppIdentifiers = new HashSet<string>(["auto:signer=Evil Inc|name=badtool"], StringComparer.OrdinalIgnoreCase)
            }
        };

        // chrome.exe dropped into user %TEMP% bypasses path exemption and is blocked when Chrome is not allowed
        var tempChrome = new ProcessInspectionInfo(5001, "chrome", @"C:\Users\you\AppData\Local\Temp\chrome.exe");
        Assert.True(ProcessPolicyEvaluator.Evaluate(tempChrome, config, T0).ShouldTerminate);

        // Null executable path does not throw
        var noPath = new ProcessInspectionInfo(5002, "svchost", null);
        _ = ProcessPolicyEvaluator.Evaluate(noPath, config, T0);

        // auto: rule matches signer + metadata
        var evilMatch = new ProcessInspectionInfo(5003, "renamed", @"C:\Tools\renamed.exe", AuthenticodeValid: true, AuthenticodeSigner: "Evil Inc");
        Assert.True(ProcessPolicyEvaluator.Evaluate(evilMatch, config, T0).ShouldTerminate);

        // Inbox WindowsApps Widgets/Copilot signed by Microsoft are spared by EmbeddedWebView check
        var copilot = new ProcessInspectionInfo(
            5004,
            "Copilot",
            @"C:\Program Files\WindowsApps\Microsoft.Copilot_1.0\Copilot.exe",
            AuthenticodeValid: true,
            AuthenticodeSigner: "Microsoft Corporation",
            HasWebView2Engine: true);
        Assert.False(ProcessPolicyEvaluator.Evaluate(copilot, config, T0).ShouldTerminate);
    }

    [Fact]
    public void SettingsGuardRules_SafeFolders_CatalogBaselines_SemVer_RecoveryCrypto_AndAppLocker_WorkCorrectly()
    {
        // SettingsGuardRules: lock_off, trap_close/trapclose, unscoped host, large string safety
        var parsedLockOff = SettingsGuardRules.ParseRule("lock_off@SystemSettings:location");
        Assert.NotNull(parsedLockOff);
        Assert.Equal(SettingsControlLockMode.LockOff, parsedLockOff!.Mode);

        var parsedTrap1 = SettingsGuardRules.ParseRule("trap_close@control:uninstall");
        var parsedTrap2 = SettingsGuardRules.ParseRule("trapclose@control:uninstall");
        Assert.Equal(SettingsControlLockMode.TrapClose, parsedTrap1?.Mode);
        Assert.Equal(SettingsControlLockMode.TrapClose, parsedTrap2?.Mode);

        // Oversized input does not cause StackOverflow or exception in NormalizeCompact (uses ArrayPool >512 chars)
        var bigText = new string('x', 50_000);
        Assert.Equal(50_000, SettingsGuardRules.NormalizeCompact(bigText).Length);

        // Safe folder validator rejects system/user root & CoreGuard install/data dirs, accepts valid vault
        Assert.False(ResourceProtectionPolicy.IsSafeProtectableFolderPath(@"C:\Windows\System32"));
        Assert.False(ResourceProtectionPolicy.IsSafeProtectableFolderPath(@"C:\ProgramData\CoreGuard"));
        Assert.False(ResourceProtectionPolicy.IsSafeProtectableFolderPath(@"C:\Users\you"));
        Assert.True(ResourceProtectionPolicy.IsSafeProtectableFolderPath(@"C:\Users\Public\ProtectedVault"));

        // Preserved catalog counts
        Assert.Equal(14, RemoteBlocklistCatalog.AllFeeds.Count);
        Assert.Equal(53, SearchEngineCatalog.AlternativeSearchDomains.Count);

        // SemanticVersion pre-release anti-downgrade ordering
        Assert.True(SemanticVersion.TryParse("1.0.1-rc.1", out var rc1));
        Assert.True(SemanticVersion.TryParse("1.0.1", out var ga));
        Assert.True(rc1 < ga);

        // ProfileRecoveryCardCrypto PBKDF2 v2 round-trip + wrong passphrase rejection
        var card = ProfileRecoveryCardCrypto.Encrypt(
            new ProfileRecoveryCardPayload(T0, "dns-pass", "browser-pass"),
            "Strong-Passphrase-99");
        Assert.Equal(ProfileRecoveryCardCrypto.CurrentSchemaVersion, card.SchemaVersion);
        var dec = ProfileRecoveryCardCrypto.Decrypt(card, "Strong-Passphrase-99");
        Assert.Equal("dns-pass", dec.DnsRemovalPasscode);
        Assert.Throws<ProfileRecoveryCardException>(() => ProfileRecoveryCardCrypto.Decrypt(card, "Wrong-Passphrase"));

        // AppLockerPolicyBuilder expands auto: rules (X.500 DN Publisher rule + Path fallback) & blocks Desktop/Documents scripts
        var alXml = AppLockerPolicyBuilder.BuildXml(new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                AlwaysBlockedAppIdentifiers = new HashSet<string>(
                [
                    "auto:signer=O=Discord Inc., C=US|path=C:\\Users\\you\\AppData\\Local\\Discord\\app.exe",
                    "auto:signer=FallbackOnly|path=C:\\Tools\\fallback-app.exe"
                ], StringComparer.OrdinalIgnoreCase)
            },
            Shields = new ShieldProtectionPolicy
            {
                BlockShellsAndAdminToolsWhenLocked = true,
                AppLocker = new AppLockerOptions
                {
                    Mode = AppLockerEnforcementMode.Enforce,
                    BlockAlwaysBlockedApps = true,
                    BlockShellsAndAdminTools = true
                }
            }
        });
        Assert.Contains("O=Discord Inc., C=US", alXml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"C:\Tools\fallback-app.exe", alXml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"Desktop\*", alXml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"Documents\*", alXml, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void RecommendedInitialState_AfterJsonRoundTrip_AllowsImmediateFirstPasscode_AndStillBlocksPasscodeAfterTightening()
    {
        var fresh = PolicyEngine.CreateRecommendedInitialState();
        var freshJson = PolicyEngineJson.SerializeState(fresh);
        var restoredFresh = PolicyEngineJson.DeserializeState(freshJson);

        Assert.Equal(fresh.Configuration, restoredFresh.Configuration);

        var immediatePass = restoredFresh.SetPasscode("first-pass-123", null, T0);
        Assert.True(immediatePass.AppliedImmediately);
        Assert.Empty(restoredFresh.PendingChanges);
        Assert.NotNull(restoredFresh.PasscodeDigest);

        // Once the user tightens additional restrictions beyond the initial baseline without setting a passcode first,
        // adding a passcode afterward MUST still require cooldown to prevent backdoor overrides.
        var tightened = PolicyEngineJson.DeserializeState(freshJson);
        Assert.True(tightened.SetDnsEnabled(true, T0).AppliedImmediately);
        var queuedPass = tightened.SetPasscode("late-pass-123", null, T0.AddMinutes(1));
        Assert.False(queuedPass.AppliedImmediately);
        Assert.Single(tightened.PendingChanges);
        Assert.Null(tightened.PasscodeDigest);
    }

    [Fact]
    public void ProcessPolicyEvaluator_SparesSignedMicrosoftOneDrive_WhileBlockingUnsignedImpostorUnderOneDriveFolder()
    {
        var config = new PolicyConfiguration
        {
            WebFilter = new WebFilterPolicy { AutoTrustSafeWindowsApps = true },
            BrowserHardening = new BrowserHardeningPolicy { BlockEmbeddedWebViewApps = true }
        };

        var signedOneDrive = new ProcessInspectionInfo(
            6001,
            "OneDrive.Sync.Service",
            @"C:\Users\you\AppData\Local\Microsoft\OneDrive\25.209\OneDrive.Sync.Service.exe",
            AuthenticodeValid: true,
            AuthenticodeSigner: "Microsoft Corporation",
            HasWebView2Engine: true);
        Assert.False(ProcessPolicyEvaluator.Evaluate(signedOneDrive, config, T0).ShouldTerminate);

        var unsignedImpostor = new ProcessInspectionInfo(
            6002,
            "OneDrive",
            @"C:\Users\you\AppData\Local\Microsoft\OneDrive\25.209\OneDrive.exe",
            AuthenticodeValid: false,
            HasWebView2Engine: true);
        Assert.True(ProcessPolicyEvaluator.Evaluate(unsignedImpostor, config, T0).ShouldTerminate);
    }

    [Fact]
    public void ReleaseSignatureVerifier_PreservesInstallerSha256ByRuntime_AcrossSignAndVerify()
    {
        var key = new byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(key);
        var pub = new Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters(key, 0).GeneratePublicKey().GetEncoded();
        var pubB64 = Convert.ToBase64String(pub);

        var manifest = new CoreGuard.Core.Security.ReleaseManifest(
            Version: "1.0.3",
            BuildNumber: 27,
            AppBinarySha256: new string('a', 64),
            ServiceBinarySha256: new string('b', 64),
            AgentBinarySha256: new string('c', 64),
            PublishedAtIso8601: "2026-12-04T10:00:00Z",
            GitlabProject: CoreGuard.Core.Security.ReleaseSignatureVerifier.OfficialGitlabProject,
            InstallerSha256: new string('d', 64),
            ZipSha256ByRuntime: new Dictionary<string, string>
            {
                ["win-x64"] = new string('e', 64),
                ["win-arm64"] = new string('f', 64),
                ["win-x86"] = new string('0', 64)
            },
            KeyId: CoreGuard.Core.CoreGuardConstants.ReleaseSigningKeyId,
            InstallerSha256ByRuntime: new Dictionary<string, string>
            {
                ["win-x64"] = new string('d', 64),
                ["win-arm64"] = new string('1', 64),
                ["win-x86"] = new string('2', 64)
            });

        var envelope = CoreGuard.Core.Security.ReleaseSignatureVerifier.SignManifestForTesting(manifest, key);
        var envelopeBytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(envelope);
        var verified = CoreGuard.Core.Security.ReleaseSignatureVerifier.VerifyEnvelopeBytes(envelopeBytes, pubB64, "1.0.2");

        Assert.Equal("1.0.3", verified.Version);
        Assert.Equal(new string('d', 64), verified.InstallerSha256);
        Assert.NotNull(verified.InstallerSha256ByRuntime);
        Assert.Equal(new string('d', 64), verified.InstallerSha256ByRuntime!["win-x64"]);
        Assert.Equal(new string('1', 64), verified.InstallerSha256ByRuntime!["win-arm64"]);
        Assert.Equal(new string('2', 64), verified.InstallerSha256ByRuntime!["win-x86"]);
    }

    [Fact]
    public void UpdatePackageValidator_EnforcesStrictUpgrade_GitLabUrls_ZipSlip_AndBinaryHashes()
    {
        var key = new byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(key);
        var pub = new Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters(key, 0).GeneratePublicKey().GetEncoded();
        var pubB64 = Convert.ToBase64String(pub);

        // 1. VerifyUpgradeEnvelopeBytes enforces strictly newer version (rejects same and downgrade).
        var m103 = new CoreGuard.Core.Security.ReleaseManifest(
            Version: "1.0.3",
            BuildNumber: 28,
            AppBinarySha256: new string('a', 64),
            ServiceBinarySha256: new string('b', 64),
            AgentBinarySha256: new string('c', 64),
            PublishedAtIso8601: "2026-12-04T09:39:37Z",
            GitlabProject: CoreGuard.Core.Security.ReleaseSignatureVerifier.OfficialGitlabProject);
        var env103 = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(
            CoreGuard.Core.Security.ReleaseSignatureVerifier.SignManifestForTesting(m103, key));

        Assert.Equal("1.0.3", CoreGuard.Core.Security.ReleaseSignatureVerifier.VerifyUpgradeEnvelopeBytes(env103, "1.0.2", pubB64).Version);
        var sameEx = Assert.Throws<CoreGuard.Core.Security.ReleaseVerificationException>(() =>
            CoreGuard.Core.Security.ReleaseSignatureVerifier.VerifyUpgradeEnvelopeBytes(env103, "1.0.3", pubB64));
        Assert.Equal(CoreGuard.Core.Security.ReleaseVerificationErrorKind.DowngradeRejected, sameEx.Kind);
        var downEx = Assert.Throws<CoreGuard.Core.Security.ReleaseVerificationException>(() =>
            CoreGuard.Core.Security.ReleaseSignatureVerifier.VerifyUpgradeEnvelopeBytes(env103, "1.0.4", pubB64));
        Assert.Equal(CoreGuard.Core.Security.ReleaseVerificationErrorKind.DowngradeRejected, downEx.Kind);

        // 2. GitLab URL & release asset parser checks.
        Assert.True(CoreGuard.Core.Security.UpdatePackageValidator.TryValidateGitLabAssetUrl(
            "https://gitlab.com/blockerlab/coreguard-windows/-/releases/v1.0.3/downloads/ReleaseSignature.json", out _));
        Assert.True(CoreGuard.Core.Security.UpdatePackageValidator.TryValidateGitLabAssetUrl(
            "https://gitlab.com/api/v4/projects/89501258/packages/generic/coreguard-windows/1.0.3/CoreGuard-Windows-win-arm64-1.0.3.zip", out _));
        Assert.False(CoreGuard.Core.Security.UpdatePackageValidator.TryValidateGitLabAssetUrl(
            "http://gitlab.com/blockerlab/coreguard-windows/-/releases/v1.0.3/downloads/ReleaseSignature.json", out _));
        Assert.False(CoreGuard.Core.Security.UpdatePackageValidator.TryValidateGitLabAssetUrl(
            "https://evil.example/blockerlab/coreguard-windows/evil.zip", out _));
        Assert.False(CoreGuard.Core.Security.UpdatePackageValidator.TryValidateGitLabAssetUrl(
            "https://gitlab.com/otheruser/evil-repo/-/releases/v1.0.3/downloads/evil.zip", out _));

        const string releaseJson = """
            {
              "tag_name": "v1.0.3",
              "released_at": "2026-12-04T09:41:16.970Z",
              "_links": { "self": "https://gitlab.com/blockerlab/coreguard-windows/-/releases/v1.0.3" },
              "assets": {
                "links": [
                  { "name": "ReleaseSignature.json", "direct_asset_url": "https://gitlab.com/blockerlab/coreguard-windows/-/releases/v1.0.3/downloads/ReleaseSignature.json" },
                  { "name": "CoreGuard-Windows-win-arm64-1.0.3.zip", "direct_asset_url": "https://gitlab.com/blockerlab/coreguard-windows/-/releases/v1.0.3/downloads/CoreGuard-Windows-win-arm64-1.0.3.zip" }
                ]
              }
            }
            """;
        Assert.True(CoreGuard.Core.Security.UpdatePackageValidator.TryParseGitLabLatestReleaseAssets(
            releaseJson, "win-arm64", out var parsedSelection, out var parseErr));
        Assert.Null(parseErr);
        Assert.Equal("1.0.3", parsedSelection!.Version);

        // 3. ExtractVerifiedZipSafely checks SHA-256, ZipSlip, unexpected roots, BinariesByRuntime, and valid extraction.
        var tempRoot = Path.Combine(Path.GetTempPath(), "cg-upd-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            static string ShaHex(byte[] bytes) => Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(bytes));
            static string WriteZip(string path, params (string EntryName, byte[] Data)[] entries)
            {
                using (var archive = System.IO.Compression.ZipFile.Open(path, System.IO.Compression.ZipArchiveMode.Create))
                {
                    foreach (var (name, data) in entries)
                    {
                        var e = archive.CreateEntry(name);
                        using var s = e.Open();
                        s.Write(data, 0, data.Length);
                    }
                }
                return CoreGuard.Core.Security.ReleaseSignatureVerifier.ComputeFileSha256Hex(path);
            }

            var appBytes = System.Text.Encoding.UTF8.GetBytes("APP_BIN");
            var svcBytes = System.Text.Encoding.UTF8.GetBytes("SVC_BIN");
            var agtBytes = System.Text.Encoding.UTF8.GetBytes("AGT_BIN");

            var validZipPath = Path.Combine(tempRoot, "valid.zip");
            var validZipHash = WriteZip(validZipPath,
                ("Service/CoreGuard.Service.exe", svcBytes),
                ("Agent/CoreGuard.Agent.exe", agtBytes),
                ("App/CoreGuard.App.exe", appBytes),
                ("LICENSE", System.Text.Encoding.UTF8.GetBytes("Apache-2.0")),
                ("Install-CoreGuard.cmd", System.Text.Encoding.UTF8.GetBytes("@echo off")),
                ("install-local-vm.ps1", System.Text.Encoding.UTF8.GetBytes("# helper")));

            var validManifest = m103 with
            {
                ZipSha256ByRuntime = new Dictionary<string, string> { ["win-arm64"] = validZipHash },
                BinariesByRuntime = new Dictionary<string, CoreGuard.Core.Security.RuntimeBinaryDigests>
                {
                    ["win-arm64"] = new(ShaHex(appBytes), ShaHex(svcBytes), ShaHex(agtBytes))
                }
            };

            var extractOkDir = Path.Combine(tempRoot, "out-ok");
            CoreGuard.Core.Security.UpdatePackageValidator.ExtractVerifiedZipSafely(validZipPath, extractOkDir, validManifest, "win-arm64");
            Assert.True(File.Exists(Path.Combine(extractOkDir, "Service", "CoreGuard.Service.exe")));
            Assert.True(File.Exists(Path.Combine(extractOkDir, "App", "CoreGuard.App.exe")));
            Assert.False(File.Exists(Path.Combine(extractOkDir, "Install-CoreGuard.cmd")));
            Assert.False(File.Exists(Path.Combine(extractOkDir, "install-local-vm.ps1")));

            // Reject mismatched ZIP hash
            var badZipManifest = validManifest with
            {
                ZipSha256ByRuntime = new Dictionary<string, string> { ["win-arm64"] = new string('9', 64) }
            };
            Assert.Throws<CoreGuard.Core.Security.ReleaseVerificationException>(() =>
                CoreGuard.Core.Security.UpdatePackageValidator.ExtractVerifiedZipSafely(validZipPath, Path.Combine(tempRoot, "out-badsha"), badZipManifest, "win-arm64"));

            // Reject ZipSlip traversal even if ZIP SHA matches manifest
            var zipSlipPath = Path.Combine(tempRoot, "slip.zip");
            var slipHash = WriteZip(zipSlipPath,
                ("Service/CoreGuard.Service.exe", svcBytes),
                ("Agent/CoreGuard.Agent.exe", agtBytes),
                ("App/CoreGuard.App.exe", appBytes),
                ("App/../../evil.dll", appBytes));
            var slipManifest = validManifest with { ZipSha256ByRuntime = new Dictionary<string, string> { ["win-arm64"] = slipHash } };
            Assert.Throws<CoreGuard.Core.Security.ReleaseVerificationException>(() =>
                CoreGuard.Core.Security.UpdatePackageValidator.ExtractVerifiedZipSafely(zipSlipPath, Path.Combine(tempRoot, "out-slip"), slipManifest, "win-arm64"));

            // Reject unexpected root executable
            var extraRootPath = Path.Combine(tempRoot, "extra.zip");
            var extraHash = WriteZip(extraRootPath,
                ("Service/CoreGuard.Service.exe", svcBytes),
                ("Agent/CoreGuard.Agent.exe", agtBytes),
                ("App/CoreGuard.App.exe", appBytes),
                ("Install-Evil.exe", appBytes));
            var extraManifest = validManifest with { ZipSha256ByRuntime = new Dictionary<string, string> { ["win-arm64"] = extraHash } };
            Assert.Throws<CoreGuard.Core.Security.ReleaseVerificationException>(() =>
                CoreGuard.Core.Security.UpdatePackageValidator.ExtractVerifiedZipSafely(extraRootPath, Path.Combine(tempRoot, "out-extra"), extraManifest, "win-arm64"));

            // Allow optional forward-compatible dotnet-runtime/ root
            var sharedRtPath = Path.Combine(tempRoot, "shared-rt.zip");
            var rtBytes = "fake-rt"u8.ToArray();
            var sharedRtHash = WriteZip(sharedRtPath,
                ("Service/CoreGuard.Service.exe", svcBytes),
                ("Agent/CoreGuard.Agent.exe", agtBytes),
                ("App/CoreGuard.App.exe", appBytes),
                ("dotnet-runtime/hostfxr.dll", rtBytes));
            var sharedRtManifest = validManifest with { ZipSha256ByRuntime = new Dictionary<string, string> { ["win-arm64"] = sharedRtHash } };
            var sharedRtOut = Path.Combine(tempRoot, "out-shared-rt");
            CoreGuard.Core.Security.UpdatePackageValidator.ExtractVerifiedZipSafely(sharedRtPath, sharedRtOut, sharedRtManifest, "win-arm64");
            Assert.True(File.Exists(Path.Combine(sharedRtOut, "dotnet-runtime", "hostfxr.dll")));

            // Reject mismatched per-runtime binary digest inside valid ZIP
            var badBinManifest = validManifest with
            {
                BinariesByRuntime = new Dictionary<string, CoreGuard.Core.Security.RuntimeBinaryDigests>
                {
                    ["win-arm64"] = new(new string('f', 64), ShaHex(svcBytes), ShaHex(agtBytes))
                }
            };
            Assert.Throws<CoreGuard.Core.Security.ReleaseVerificationException>(() =>
                CoreGuard.Core.Security.UpdatePackageValidator.ExtractVerifiedZipSafely(validZipPath, Path.Combine(tempRoot, "out-badbin"), badBinManifest, "win-arm64"));
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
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
