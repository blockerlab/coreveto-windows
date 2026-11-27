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
}
