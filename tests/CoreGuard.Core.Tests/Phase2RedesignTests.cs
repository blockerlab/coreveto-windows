using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class Phase2RedesignTests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 12, 12, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void SignatureStatus4State_TamperedAlwaysBlocks_IndeterminateNeverKills_UnsignedFollowsRiskTiers()
    {
        var tier1Config = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                UnsignedGuardMode = GuardEnforcementMode.Enforce,
                UnsignedScope = UnsignedEnforcementScope.HighRiskAndMotwOnly,
                BlockUnsignedOrTamperedApps = true,
                AppTrustRules =
                [
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.InstallFolder,
                        Value = @"C:\Program Files\TrustedApp",
                        DisplayName = "TrustedApp",
                        ApprovedAtUtc = BaseTime
                    },
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.PublisherGlobal,
                        Value = "Contoso Ltd",
                        DisplayName = "Contoso Ltd",
                        ApprovedAtUtc = BaseTime
                    }
                ],
                DailyAllowance = new DailyAllowanceConfig
                {
                    Enabled = true,
                    DailyBudgetMinutes = 30,
                    EligibleAppIdentifiers = new HashSet<string>(["TrustedApp"], StringComparer.OrdinalIgnoreCase)
                },
                ActiveAllowanceLease = new TemporaryAllowanceLease
                {
                    DayKey = TemporaryAllowanceLease.ComputeDayKey(BaseTime),
                    SecondsUsedToday = 0,
                    ActiveUntil = BaseTime.AddMinutes(15)
                }
            }
        };

        // 1. Tampered ALWAYS blocks everywhere — overrides Program Files, folder trust, publisher trust, Daily Allowance, and Circuit Breaker!
        var tamperedInTrustedFolder = new ProcessInspectionInfo(
            101,
            "TrustedApp",
            @"C:\Program Files\TrustedApp\TrustedApp.exe",
            AuthenticodeSigner: "CN=Contoso Ltd",
            SignatureStatus: SignatureVerificationStatus.Tampered,
            DriveKind: ProcessDriveKind.FixedOsVolume);
        var tamperedDecision = ProcessPolicyEvaluator.Evaluate(
            tamperedInTrustedFolder, tier1Config, BaseTime, remoteUnmanagedBrowserTokens: null, tier6DemotedToAudit: true);
        Assert.True(tamperedDecision.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier4TamperedSignature, tamperedDecision.MatchedRule);
        Assert.Equal("Tampered Signature", tamperedDecision.RuleBadge);
        Assert.False(tamperedDecision.IsReversibleViaAllow);

        // 2. IndeterminateIoError NEVER kills even in Downloads with MOTW ZoneId=3 or AllNonSystemPaths!
        var tier3Config = tier1Config with
        {
            AppBlocker = tier1Config.AppBlocker with { UnsignedScope = UnsignedEnforcementScope.AllNonSystemPaths }
        };
        var ioLockedProc = new ProcessInspectionInfo(
            102,
            "lockedtool",
            @"C:\Users\Alice\Downloads\lockedtool.exe",
            SignatureStatus: SignatureVerificationStatus.IndeterminateIoError,
            MotwZoneId: 3,
            DriveKind: ProcessDriveKind.Removable);
        Assert.False(ProcessPolicyEvaluator.Evaluate(ioLockedProc, tier1Config, BaseTime).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(ioLockedProc, tier3Config, BaseTime).ShouldTerminate);

        // 3. Tier 1 Unsigned scope: blocks Downloads, Desktop, Temp, %LOCALAPPDATA%\Temp, %PUBLIC%, USB, UNC, and MOTW ZoneId>=3.
        var tier1BlockedCases = new[]
        {
            new ProcessInspectionInfo(201, "dl", @"C:\Users\Alice\Downloads\dl.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, DriveKind: ProcessDriveKind.FixedOsVolume),
            new ProcessInspectionInfo(202, "desk", @"C:\Users\Alice\Desktop\desk.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, DriveKind: ProcessDriveKind.FixedOsVolume),
            new ProcessInspectionInfo(203, "tmp1", @"C:\Temp\tmp1.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, DriveKind: ProcessDriveKind.FixedOsVolume),
            new ProcessInspectionInfo(204, "tmp2", @"C:\Users\Alice\AppData\Local\Temp\tmp2.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, DriveKind: ProcessDriveKind.FixedOsVolume),
            new ProcessInspectionInfo(205, "pub", @"C:\Users\Public\pub.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, DriveKind: ProcessDriveKind.FixedOsVolume),
            new ProcessInspectionInfo(206, "usb", @"E:\Tools\usb.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, DriveKind: ProcessDriveKind.Removable),
            new ProcessInspectionInfo(207, "unc", @"\\fileserver\share\unc.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, DriveKind: ProcessDriveKind.Remote),
            new ProcessInspectionInfo(208, "motw", @"C:\Dev\motw.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, MotwZoneId: 3, MotwHostUrl: "https://example.invalid/motw.exe", DriveKind: ProcessDriveKind.FixedOsVolume)
        };
        foreach (var proc in tier1BlockedCases)
        {
            var dec = ProcessPolicyEvaluator.Evaluate(proc, tier1Config, BaseTime);
            Assert.True(dec.ShouldTerminate, $"Expected Tier 1 to block {proc.ExecutablePath}");
            Assert.Equal(ProcessRuleId.Tier6UnsignedInScope, dec.MatchedRule);
            Assert.True(dec.ShouldRecordInInbox);
            Assert.True(dec.IsReversibleViaAllow);
        }

        // 4. Tier 1 Unsigned spares fixed OS-volume Program Files, Program Files (x86), WindowsApps, DriverStore, and non-MOTW LocalAppData\Programs.
        var tier1SparedCases = new[]
        {
            new ProcessInspectionInfo(301, "indie", @"C:\Program Files\IndieApp\indie.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, DriveKind: ProcessDriveKind.FixedOsVolume),
            new ProcessInspectionInfo(302, "indie86", @"C:\Program Files (x86)\IndieApp\indie86.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, DriveKind: ProcessDriveKind.FixedOsVolume),
            new ProcessInspectionInfo(303, "storeapp", @"C:\Program Files\WindowsApps\Vendor.App_1.0.0.0_arm64__abc1234567890\storeapp.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, DriveKind: ProcessDriveKind.FixedOsVolume),
            new ProcessInspectionInfo(304, "drv", @"C:\Windows\System32\DriverStore\FileRepository\gpu.inf_arm64_1234\helper.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, DriveKind: ProcessDriveKind.FixedOsVolume),
            new ProcessInspectionInfo(305, "devtool", @"C:\Users\Alice\AppData\Local\Programs\MyCli\devtool.exe", SignatureStatus: SignatureVerificationStatus.Unsigned, DriveKind: ProcessDriveKind.FixedOsVolume)
        };
        foreach (var proc in tier1SparedCases)
        {
            Assert.False(ProcessPolicyEvaluator.Evaluate(proc, tier1Config, BaseTime).ShouldTerminate, $"Expected Tier 1 to spare {proc.ExecutablePath}");
        }

        // 5. Tier 2 blocks AppData\Local\Programs unsigned binary, while STILL sparing fixed OS-volume Program Files!
        var tier2Config = tier1Config with
        {
            AppBlocker = tier1Config.AppBlocker with { UnsignedScope = UnsignedEnforcementScope.HighRiskMotwAndUserAppData }
        };
        Assert.True(ProcessPolicyEvaluator.Evaluate(tier1SparedCases[4], tier2Config, BaseTime).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(tier1SparedCases[0], tier2Config, BaseTime).ShouldTerminate);

        // 6. Tier 3 blocks unsigned binary even in Program Files unless explicitly trusted.
        Assert.True(ProcessPolicyEvaluator.Evaluate(tier1SparedCases[0], tier3Config, BaseTime).ShouldTerminate);
    }

    [Fact]
    public void GuardEnforcementMode_AuditLearningLogsWithoutKilling_AndLegacyV106StateMigratesCleanly()
    {
        var learningConfig = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                UnsignedGuardMode = GuardEnforcementMode.AuditLearning,
                UnsignedScope = UnsignedEnforcementScope.HighRiskAndMotwOnly,
                BlockUnsignedOrTamperedApps = true,
                NewAppGuard = NewAppGuardMode.DelayBeforeLaunch,
                NewAppGuardEnforcementMode = GuardEnforcementMode.AuditLearning
            }
        };

        var unsignedDl = new ProcessInspectionInfo(
            401, "portable", @"C:\Users\Alice\Downloads\portable.exe",
            SignatureStatus: SignatureVerificationStatus.Unsigned,
            MotwZoneId: 3,
            DriveKind: ProcessDriveKind.FixedOsVolume);
        var dlDecision = ProcessPolicyEvaluator.Evaluate(unsignedDl, learningConfig, BaseTime);
        Assert.False(dlDecision.ShouldTerminate);
        Assert.True(dlDecision.IsDryRunAudit);
        Assert.True(dlDecision.ShouldRecordInInbox);
        Assert.Equal("Would Block · Learning", dlDecision.RuleBadge);
        Assert.Equal(ProcessRuleId.Tier6UnsignedInScope, dlDecision.MatchedRule);

        var signedNewApp = new ProcessInspectionInfo(
            402, "Notion", @"C:\Users\Alice\AppData\Local\Programs\Notion\Notion.exe",
            ProductName: "Notion",
            AuthenticodeSigner: "CN=Notion Labs, Inc.",
            SignatureStatus: SignatureVerificationStatus.Valid,
            DriveKind: ProcessDriveKind.FixedOsVolume);
        var newAppDecision = ProcessPolicyEvaluator.Evaluate(signedNewApp, learningConfig, BaseTime);
        Assert.False(newAppDecision.ShouldTerminate);
        Assert.True(newAppDecision.IsDryRunAudit);
        Assert.True(newAppDecision.ShouldRecordInInbox);
        Assert.Equal(ProcessRuleId.Tier6NewAppQuarantine, newAppDecision.MatchedRule);

        // Backward-compatible migration of legacy v1.0.6 state.json (no Phase 2 fields present):
        const string legacyV106Json = """
        {
          "configuration": {
            "appBlocker": {
              "focusModeEnabled": true,
              "alwaysBlockedAppIdentifiers": ["steam.exe"],
              "blockedAppIdentifiers": ["discord.exe"],
              "newAppGuard": "delayBeforeLaunch",
              "blockUnsignedOrTamperedApps": true,
              "approvedAppIdentifiers": ["code", "path:C:\\Program Files\\Git\\git.exe"],
              "pendingNewAppApprovals": [
                {
                  "token": "oldpending",
                  "displayName": "Old Pending App",
                  "executablePath": "C:\\Tools\\oldpending.exe",
                  "firstSeenUtc": "2026-12-10T10:00:00Z",
                  "readyAtUtc": "2026-12-10T10:15:00Z"
                }
              ]
            }
          }
        }
        """;

        var migrated = PolicyEngineJson.DeserializeState(legacyV106Json);
        Assert.Equal(GuardEnforcementMode.Enforce, migrated.Configuration.AppBlocker.UnsignedGuardMode);
        Assert.Equal(UnsignedEnforcementScope.HighRiskAndMotwOnly, migrated.Configuration.AppBlocker.UnsignedScope);
        Assert.Equal(GuardEnforcementMode.Enforce, migrated.Configuration.AppBlocker.NewAppGuardEnforcementMode);
        Assert.True(migrated.Configuration.AppBlocker.BlockUnsignedOrTamperedApps);
        Assert.Contains("code", migrated.Configuration.AppBlocker.ApprovedAppIdentifiers);
        Assert.Contains("steam.exe", migrated.Configuration.AppBlocker.AlwaysBlockedAppIdentifiers);
        Assert.Single(migrated.Configuration.AppBlocker.PendingNewAppApprovals);
        Assert.NotNull(migrated.Configuration.AppBlocker.AppTrustRules);
        Assert.NotNull(migrated.Configuration.AppBlocker.BlockedAndQuarantinedApps);
        Assert.NotNull(migrated.BootCircuitBreaker);
    }

    [Fact]
    public void PolicyEngine_BaselineSeedingOnEnableNeverFalseLoosens_AndWeakeningRequiresCriticalCooldown()
    {
        var engine = new PolicyEngine();

        // First enable BlockUnsigned (Enforce) + BlockEmbeddedWebViewApps (active!)
        Assert.True(engine.SetBrowserHardening(
            engine.Configuration.BrowserHardening with { BlockEmbeddedWebViewApps = true },
            BaseTime).AppliedImmediately);
        Assert.True(engine.SetAppBlocker(
            new AppBlockerUpdateDto(
                NewAppGuard: NewAppGuardMode.Off,
                AlwaysBlockedAppIdentifiers: [],
                BlockedAppIdentifiers: [],
                ApprovedAppIdentifiers: [],
                FocusModeEnabled: false,
                BlockUnsignedOrTamperedApps: true,
                UnsignedGuardMode: GuardEnforcementMode.Enforce,
                UnsignedScope: UnsignedEnforcementScope.AllNonSystemPaths),
            BaseTime).AppliedImmediately);

        // Now enable Smart Quarantine (NewAppGuard) + seed baseline rules via ApplyBaselineTrustRules.
        // MUST apply immediately (NEVER misclassified as loosening!) AND must NOT weaken existing BlockUnsigned/WebView!
        var baselineRes = engine.ApplyBaselineTrustRules(
            new ApplyBaselineTrustRulesDto(
                Rules:
                [
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.InstallFolder,
                        Value = @"C:\Program Files\MyIde",
                        DisplayName = "MyIde",
                        ApprovedAtUtc = BaseTime,
                        OverridesUnsigned = true,
                        OverridesHeuristicAndWebView = true
                    },
                    // Unsafe shared folder in baseline MUST be dropped automatically!
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.InstallFolder,
                        Value = @"C:\Users\Alice\Downloads",
                        DisplayName = "Downloads",
                        ApprovedAtUtc = BaseTime
                    }
                ],
                TargetNewAppMode: GuardEnforcementMode.AuditLearning,
                TargetNewAppGuard: NewAppGuardMode.DelayBeforeLaunch),
            BaseTime.AddMinutes(1));

        Assert.True(baselineRes.AppliedImmediately);
        Assert.Equal(GuardEnforcementMode.AuditLearning, engine.Configuration.AppBlocker.NewAppGuardEnforcementMode);
        var seededRule = Assert.Single(engine.Configuration.AppBlocker.AppTrustRules);
        Assert.Equal("MyIde", seededRule.DisplayName);
        Assert.False(seededRule.OverridesUnsigned);
        Assert.False(seededRule.OverridesHeuristicAndWebView);

        // Switching NewAppGuard from AuditLearning -> Enforce is tightening -> immediate!
        var switchToEnforce = engine.SetAppBlocker(
            new AppBlockerUpdateDto(
                NewAppGuard: NewAppGuardMode.DelayBeforeLaunch,
                AlwaysBlockedAppIdentifiers: [],
                BlockedAppIdentifiers: [],
                ApprovedAppIdentifiers: [],
                FocusModeEnabled: false,
                BlockUnsignedOrTamperedApps: true,
                UnsignedGuardMode: GuardEnforcementMode.Enforce,
                UnsignedScope: UnsignedEnforcementScope.AllNonSystemPaths,
                NewAppGuardEnforcementMode: GuardEnforcementMode.Enforce),
            BaseTime.AddMinutes(2));
        Assert.True(switchToEnforce.AppliedImmediately);

        // Weakening UnsignedScope (Tier 3 -> Tier 1) MUST queue behind Critical 15m cooldown!
        var weakenScope = engine.SetAppBlocker(
            new AppBlockerUpdateDto(
                NewAppGuard: NewAppGuardMode.DelayBeforeLaunch,
                AlwaysBlockedAppIdentifiers: [],
                BlockedAppIdentifiers: [],
                ApprovedAppIdentifiers: [],
                FocusModeEnabled: false,
                BlockUnsignedOrTamperedApps: true,
                UnsignedGuardMode: GuardEnforcementMode.Enforce,
                UnsignedScope: UnsignedEnforcementScope.HighRiskAndMotwOnly,
                NewAppGuardEnforcementMode: GuardEnforcementMode.Enforce),
            BaseTime.AddMinutes(3));
        Assert.False(weakenScope.AppliedImmediately);
        Assert.Equal(PolicyChangeSeverity.Critical, weakenScope.QueuedChange!.Severity);
        Assert.True(weakenScope.QueuedChange.ReadyAt >= BaseTime.AddMinutes(18));

        // Weakening NewAppGuardEnforcementMode (Enforce -> AuditLearning) MUST queue behind Critical 15m cooldown!
        var weakenNewAppMode = engine.SetAppBlocker(
            new AppBlockerUpdateDto(
                NewAppGuard: NewAppGuardMode.DelayBeforeLaunch,
                AlwaysBlockedAppIdentifiers: [],
                BlockedAppIdentifiers: [],
                ApprovedAppIdentifiers: [],
                FocusModeEnabled: false,
                BlockUnsignedOrTamperedApps: true,
                UnsignedGuardMode: GuardEnforcementMode.Enforce,
                UnsignedScope: UnsignedEnforcementScope.AllNonSystemPaths,
                NewAppGuardEnforcementMode: GuardEnforcementMode.AuditLearning),
            BaseTime.AddMinutes(4));
        Assert.False(weakenNewAppMode.AppliedImmediately);
        Assert.Equal(PolicyChangeSeverity.Critical, weakenNewAppMode.QueuedChange!.Severity);
    }

    [Fact]
    public void AppGroupKey_DeterministicPrecedence_AndSharedFolderHardInvariant()
    {
        // 1. msix: takes highest precedence
        var msixProc = new ProcessInspectionInfo(
            1, "Slack", @"C:\Program Files\WindowsApps\91750D7E.Slack_4.40.0.0_x64__8wekyb3d8bbwe\Slack.exe",
            PackageFamilyName: "91750D7E.Slack_8wekyb3d8bbwe",
            AuthenticodeSigner: "CN=Slack Technologies, LLC",
            ProductName: "Slack",
            SignatureStatus: SignatureVerificationStatus.Valid,
            Sha256Hash: "aaaa");
        Assert.Equal("msix:91750D7E.Slack_8wekyb3d8bbwe", AppGroupKeyBuilder.ComputeGroupKey(msixProc));

        // 2. folder: dedicated 1-2 segment app root under Program Files / LocalAppData\Programs
        var singleRoot = new ProcessInspectionInfo(2, "Discord", @"C:\Program Files\Discord\app-1.0.9163\Discord.exe");
        Assert.Equal(@"folder:C:\Program Files\Discord", AppGroupKeyBuilder.ComputeGroupKey(singleRoot));

        var vendorTwoSegment = new ProcessInspectionInfo(3, "rider64", @"C:\Program Files\JetBrains\Rider\bin\rider64.exe");
        Assert.Equal(@"folder:C:\Program Files\JetBrains\Rider", AppGroupKeyBuilder.ComputeGroupKey(vendorTwoSegment));

        var localPrograms = new ProcessInspectionInfo(4, "Code", @"C:\Users\Alice\AppData\Local\Programs\Microsoft VS Code\Code.exe");
        Assert.Equal(@"folder:C:\Users\Alice\AppData\Local\Programs\Microsoft VS Code", AppGroupKeyBuilder.ComputeGroupKey(localPrograms));

        // 3. pubprod: signed binary outside dedicated install folders
        var pubProd = new ProcessInspectionInfo(
            5, "MyPortable", @"C:\Users\Alice\Downloads\MyPortable.exe",
            AuthenticodeSigner: "CN=\"Acme Software, Inc.\", O=Acme",
            ProductName: "Acme Utility",
            SignatureStatus: SignatureVerificationStatus.Valid,
            Sha256Hash: "bbbb");
        Assert.Equal("pubprod:Acme Software, Inc.|Acme Utility", AppGroupKeyBuilder.ComputeGroupKey(pubProd));

        // 4. binary:<sha256> for unsigned binary in shared dump folder
        var unsignedBin = new ProcessInspectionInfo(
            6, "dropper", @"C:\Users\Alice\Downloads\dropper.exe",
            SignatureStatus: SignatureVerificationStatus.Unsigned,
            Sha256Hash: "DEADBEEF0123");
        Assert.Equal("binary:deadbeef0123", AppGroupKeyBuilder.ComputeGroupKey(unsignedBin));

        // 5. Hard invariant: shared dump folders NEVER eligible for folder: grouping or InstallFolder trust!
        var forbiddenPaths = new[]
        {
            @"C:\Users\Alice\Downloads\tool.exe",
            @"C:\Users\Alice\Desktop\tool.exe",
            @"C:\Users\Alice\AppData\Local\Temp\tool.exe",
            @"C:\Temp\tool.exe",
            @"C:\Users\Alice\tool.exe",
            @"C:\Users\Public\tool.exe",
            @"C:\Windows\tool.exe",
            @"C:\Windows\System32\tool.exe",
            @"C:\Program Files\Common Files\Vendor\tool.exe",
            @"C:\Program Files (x86)\Common Files\Vendor\tool.exe",
            @"C:\tool.exe",
            @"\\fileserver\share\tool.exe"
        };
        foreach (var path in forbiddenPaths)
        {
            Assert.Null(AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(path));
            var dir = Path.GetDirectoryName(path.Replace('\\', Path.DirectorySeparatorChar))?.Replace(Path.DirectorySeparatorChar, '\\');
            Assert.False(AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(dir), $"Folder must be forbidden: {dir}");
        }

        // Defense-in-depth: hand-crafted InstallFolder rule pointing to Downloads MUST NOT match at Tier 5!
        var badRule = new AppTrustRule
        {
            Scope = AppTrustScope.InstallFolder,
            Value = @"C:\Users\Alice\Downloads",
            DisplayName = "Bad Downloads Rule"
        };
        Assert.False(ProcessPolicyEvaluator.MatchesAppTrustRule(unsignedBin, badRule));
    }

    [Fact]
    public void OsSafetyWall_DecoupledFromAutoTrustSafeWindowsApps_DefenderWritableExclusionsAndOemHelpers()
    {
        // AutoTrustSafeWindowsApps is explicitly FALSE (it now applies strictly to Keyword Scanner, NOT OS-Safety Wall!)
        var maxStrictConfig = new PolicyConfiguration
        {
            WebFilter = new WebFilterPolicy { AutoTrustSafeWindowsApps = false },
            BrowserHardening = new BrowserHardeningPolicy
            {
                BlockUnmanagedBrowsers = true,
                AutoDetectHeuristicBrowsers = true,
                BlockEmbeddedWebViewApps = true
            },
            AppBlocker = new AppBlockerPolicy
            {
                UnsignedGuardMode = GuardEnforcementMode.Enforce,
                UnsignedScope = UnsignedEnforcementScope.AllNonSystemPaths,
                BlockUnsignedOrTamperedApps = true,
                NewAppGuard = NewAppGuardMode.LockCompletely,
                NewAppGuardEnforcementMode = GuardEnforcementMode.Enforce
            },
            Shields = new ShieldProtectionPolicy
            {
                ServiceDaclHardeningEnabled = true,
                BlockVirtualizationAndWslWhenLocked = true
            }
        };

        // 1. Real Windows Defender in %ProgramData%\Microsoft\Windows Defender\Platform\<ver>\ with valid Microsoft signature -> SPARED!
        var validDefender = new ProcessInspectionInfo(
            501, "MsMpEng", @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26010.5-0\MsMpEng.exe",
            AuthenticodeSigner: "CN=Microsoft Windows Publisher",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.False(ProcessPolicyEvaluator.Evaluate(validDefender, maxStrictConfig, BaseTime).ShouldTerminate);

        var validDefenderCurrent = new ProcessInspectionInfo(
            502, "NisSrv", @"C:\ProgramData\Microsoft\Windows Defender\Platform\CurrentVersion\NisSrv.exe",
            AuthenticodeSigner: "CN=Microsoft Corporation",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.False(ProcessPolicyEvaluator.Evaluate(validDefenderCurrent, maxStrictConfig, BaseTime).ShouldTerminate);

        // Tampered or unsigned impostor inside Defender Platform path -> BLOCKED!
        var tamperedDefender = validDefender with { SignatureStatus = SignatureVerificationStatus.Tampered };
        Assert.True(ProcessPolicyEvaluator.Evaluate(tamperedDefender, maxStrictConfig, BaseTime).ShouldTerminate);

        // 2. Critical inbox / accessibility / ARM64 / IME / Ink / Office Click-to-Run binaries -> ALL SPARED even with AutoTrustSafeWindowsApps=false!
        var criticalSpared = new[]
        {
            new ProcessInspectionInfo(510, "TabTip", @"C:\Program Files\Common Files\microsoft shared\ink\TabTip.exe", SignatureStatus: SignatureVerificationStatus.Valid, AuthenticodeSigner: "CN=Microsoft Windows"),
            new ProcessInspectionInfo(511, "OfficeClickToRun", @"C:\Program Files\Common Files\Microsoft Shared\ClickToRun\OfficeClickToRun.exe", SignatureStatus: SignatureVerificationStatus.Valid, AuthenticodeSigner: "CN=Microsoft Corporation"),
            new ProcessInspectionInfo(512, "lsaiso", @"C:\Windows\System32\lsaiso.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(513, "wudfhost", @"C:\Windows\System32\WUDFHost.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(514, "dashost", @"C:\Windows\System32\dasHost.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(515, "wlanext", @"C:\Windows\System32\wlanext.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(516, "SearchIndexer", @"C:\Windows\System32\SearchIndexer.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(517, "WmiPrvSE", @"C:\Windows\System32\wbem\WmiPrvSE.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(518, "TrustedInstaller", @"C:\Windows\servicing\TrustedInstaller.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(519, "TiWorker", @"C:\Windows\WinSxS\arm64_tiworker\TiWorker.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(520, "MoUsoCoreWorker", @"C:\Windows\System32\MoUsoCoreWorker.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(521, "PickerHost", @"C:\Windows\System32\PickerHost.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(522, "CompPkgSrv", @"C:\Windows\System32\CompPkgSrv.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(523, "rdpinput", @"C:\Windows\System32\rdpinput.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(524, "Narrator", @"C:\Windows\System32\Narrator.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(525, "osk", @"C:\Windows\System32\osk.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(526, "Magnify", @"C:\Windows\System32\Magnify.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(527, "xtacache", @"C:\Windows\System32\xtacache.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(528, "ChsIME", @"C:\Windows\System32\InputMethod\CHS\ChsIME.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(529, "ChxReadingStringIME", @"C:\Windows\System32\InputMethod\SHARED\ChxReadingStringIME.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(530, "imjpuex", @"C:\Windows\System32\IME\IMEJP\imjpuex.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            // Store publisher hashes _p2npbhjsxmrez & _kzf8qxf38zg5c
            new ProcessInspectionInfo(531, "AppInstaller", @"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.24_arm64__p2npbhjsxmrez\AppInstaller.exe", SignatureStatus: SignatureVerificationStatus.Valid, HasWebView2Engine: true),
            new ProcessInspectionInfo(532, "SkypeOrInbox", @"C:\Program Files\WindowsApps\Microsoft.Teams_24.1_arm64__kzf8qxf38zg5c\Teams.exe", SignatureStatus: SignatureVerificationStatus.Valid, HasWebView2Engine: true),
            // Signed OEM GPU / Audio / Touchpad / ARM64 Qualcomm / VM guest helpers
            new ProcessInspectionInfo(533, "NVDisplay.Container", @"C:\Program Files\NVIDIA Corporation\Display.NvContainer\NVDisplay.Container.exe", AuthenticodeSigner: "CN=NVIDIA Corporation", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(534, "qcadreno", @"C:\Windows\System32\DriverStore\FileRepository\qcdx8380.inf_arm64_1\qcadreno.exe", AuthenticodeSigner: "CN=Qualcomm Technologies, Inc.", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(535, "RtkAudUService64", @"C:\Program Files\Realtek\Audio\HDA\RtkAudUService64.exe", AuthenticodeSigner: "CN=Realtek Semiconductor Corp.", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(536, "SynTPEnh", @"C:\Program Files\Synaptics\SynTP\SynTPEnh.exe", AuthenticodeSigner: "CN=Synaptics Incorporated", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(537, "prl_cc", @"C:\Program Files\Parallels\Parallels Tools\prl_cc.exe", AuthenticodeSigner: "CN=Parallels International GmbH", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(538, "vmtoolsd", @"C:\Program Files\VMware\VMware Tools\vmtoolsd.exe", AuthenticodeSigner: "CN=VMware, Inc.", SignatureStatus: SignatureVerificationStatus.Valid)
        };
        foreach (var proc in criticalSpared)
        {
            var dec = ProcessPolicyEvaluator.Evaluate(proc, maxStrictConfig, BaseTime);
            Assert.False(dec.ShouldTerminate, $"Expected OS/OEM/VM safety wall to spare {proc.ProcessName} ({proc.ExecutablePath}); got {dec.Reason}");
        }

        // VMware Workstation hypervisor itself MUST still be blocked by Tier 2 VM shield!
        var vmwareHost = new ProcessInspectionInfo(539, "vmware", @"C:\Program Files\VMware\VMware Workstation\vmware.exe", AuthenticodeSigner: "CN=VMware, Inc.", SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.True(ProcessPolicyEvaluator.Evaluate(vmwareHost, maxStrictConfig, BaseTime).ShouldTerminate);

        // 3. Writable %SystemRoot% exclusions are NEVER exempt as OS-core!
        var writableDropPaths = new[]
        {
            @"C:\Windows\SysWOW64\Tasks\drop.exe",
            @"C:\Windows\System32\Com\dmp\drop.exe",
            @"C:\Windows\System32\FxsTmp\drop.exe",
            @"C:\Windows\System32\spool\PRINTERS\drop.exe",
            @"C:\Windows\System32\Microsoft\Crypto\RSA\MachineKeys\drop.exe"
        };
        foreach (var path in writableDropPaths)
        {
            Assert.False(ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(path));
            var dropProc = new ProcessInspectionInfo(550, "drop", path, SignatureStatus: SignatureVerificationStatus.Unsigned);
            Assert.True(ProcessPolicyEvaluator.Evaluate(dropProc, maxStrictConfig, BaseTime).ShouldTerminate, $"Writable %SystemRoot% path must be blocked: {path}");
        }
    }

    [Fact]
    public void UnifiedTier0To6_SingleAppTrustRuleEliminatesShadowing_AndTier3OverridesTier5WithWarning()
    {
        var config = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                BlockUnmanagedBrowsers = true,
                AutoDetectHeuristicBrowsers = true,
                BlockEmbeddedWebViewApps = true
            },
            AppBlocker = new AppBlockerPolicy
            {
                UnsignedGuardMode = GuardEnforcementMode.Enforce,
                UnsignedScope = UnsignedEnforcementScope.AllNonSystemPaths,
                BlockUnsignedOrTamperedApps = true,
                NewAppGuard = NewAppGuardMode.LockCompletely,
                NewAppGuardEnforcementMode = GuardEnforcementMode.Enforce,
                AlwaysBlockedAppIdentifiers = new HashSet<string>(["BlockedElectron"], StringComparer.OrdinalIgnoreCase),
                AppTrustRules =
                [
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.InstallFolder,
                        Value = @"C:\Program Files\MyElectronApp",
                        DisplayName = "MyElectronApp",
                        ApprovedAtUtc = BaseTime,
                        OverridesHeuristicAndWebView = true,
                        OverridesUnsigned = true
                    },
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.ExactBinaryHash,
                        Value = "feedface1234",
                        DisplayName = "BlockedElectron",
                        ApprovedAtUtc = BaseTime
                    }
                ]
            },
            Shields = new ShieldProtectionPolicy
            {
                ServiceDaclHardeningEnabled = true,
                BlockShellsAndAdminToolsWhenLocked = true
            }
        };

        // Single Tier 5 folder rule clears ALL FOUR Tier 6 guards at once (Heuristic Browser, WebView, Unsigned, NewAppGuard)!
        var electronApp = new ProcessInspectionInfo(
            601, "MyElectronApp", @"C:\Program Files\MyElectronApp\MyElectronApp.exe",
            SignatureStatus: SignatureVerificationStatus.Unsigned,
            HasEmbeddedBrowserEngine: true,
            HasWebView2Engine: true);
        var allowDecision = ProcessPolicyEvaluator.Evaluate(electronApp, config, BaseTime);
        Assert.False(allowDecision.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier5UnifiedTrustAllowlist, allowDecision.MatchedRule);

        // Tier 3 AlwaysBlocked STILL wins over Tier 5 AppTrustRule, AND DetectTier3ShadowingWarning alerts the UI!
        var shadowedApp = new ProcessInspectionInfo(
            602, "BlockedElectron", @"C:\Apps\BlockedElectron.exe",
            Sha256Hash: "feedface1234",
            SignatureStatus: SignatureVerificationStatus.Valid);
        var tier3Decision = ProcessPolicyEvaluator.Evaluate(shadowedApp, config, BaseTime);
        Assert.True(tier3Decision.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier3ExplicitAlwaysBlocked, tier3Decision.MatchedRule);
        Assert.False(tier3Decision.IsReversibleViaAllow);
        Assert.Equal("AppBlocker", tier3Decision.DeepLinkSection);
        Assert.NotNull(ProcessPolicyEvaluator.DetectTier3ShadowingWarning(shadowedApp, config, BaseTime));

        // Tier 2 Shield produces structured non-allowable Inbox entry with Shields deep-link.
        var shellProc = new ProcessInspectionInfo(603, "cmd", @"C:\Windows\System32\cmd.exe", SignatureStatus: SignatureVerificationStatus.Valid);
        var shieldDecision = ProcessPolicyEvaluator.Evaluate(shellProc, config, BaseTime);
        Assert.True(shieldDecision.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier2ShieldShellOrAdmin, shieldDecision.MatchedRule);
        Assert.True(shieldDecision.ShouldRecordInInbox);
        Assert.False(shieldDecision.IsReversibleViaAllow);
        Assert.Equal("Shields", shieldDecision.DeepLinkSection);
    }

    [Fact]
    public void BootHealthCircuitBreaker_DemotesOnlyTier6_NeverWeakensCoreTiers_AndTracksCrashLoopPerBoot()
    {
        var config = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                BlockUnmanagedBrowsers = true,
                AutoDetectHeuristicBrowsers = true,
                BlockEmbeddedWebViewApps = true
            },
            AppBlocker = new AppBlockerPolicy
            {
                UnsignedGuardMode = GuardEnforcementMode.Enforce,
                UnsignedScope = UnsignedEnforcementScope.HighRiskAndMotwOnly,
                BlockUnsignedOrTamperedApps = true,
                NewAppGuard = NewAppGuardMode.DelayBeforeLaunch,
                NewAppGuardEnforcementMode = GuardEnforcementMode.Enforce,
                AlwaysBlockedAppIdentifiers = new HashSet<string>(["steam"], StringComparer.OrdinalIgnoreCase)
            },
            Shields = new ShieldProtectionPolicy
            {
                ServiceDaclHardeningEnabled = true,
                BlockShellsAndAdminToolsWhenLocked = true,
                BlockVpnAndProxyAppsWhenLocked = true
            }
        };

        // When Circuit Breaker or 90s Boot Grace is active (tier6DemotedToAudit = true):
        // All 4 Tier 6 guards demote to dry-run AuditLearning (ZERO kills!)
        var tier6Procs = new[]
        {
            new ProcessInspectionInfo(701, "heur", @"C:\Apps\heur.exe", SignatureStatus: SignatureVerificationStatus.Valid, HasEmbeddedBrowserEngine: true),
            new ProcessInspectionInfo(702, "wv", @"C:\Apps\wv.exe", SignatureStatus: SignatureVerificationStatus.Valid, HasWebView2Engine: true),
            new ProcessInspectionInfo(703, "uns", @"C:\Users\Alice\Downloads\uns.exe", SignatureStatus: SignatureVerificationStatus.Unsigned),
            new ProcessInspectionInfo(704, "newapp", @"C:\Program Files\NewApp\newapp.exe", SignatureStatus: SignatureVerificationStatus.Valid)
        };
        foreach (var p in tier6Procs)
        {
            var dec = ProcessPolicyEvaluator.Evaluate(p, config, BaseTime, remoteUnmanagedBrowserTokens: null, tier6DemotedToAudit: true);
            Assert.False(dec.ShouldTerminate, $"Tier 6 must be demoted to AuditLearning for {p.ProcessName}");
            Assert.True(dec.IsDryRunAudit);
            Assert.True(dec.ShouldRecordInInbox);
        }

        // Core Tier 2 (Shields), Tier 3 (Explicit Blocks & Unmanaged Browsers), and Tier 4 (Tampered) MUST remain 100% ENFORCED!
        var coreEnforcedProcs = new[]
        {
            new ProcessInspectionInfo(710, "cmd", @"C:\Windows\System32\cmd.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(711, "nordvpn", @"C:\Program Files\NordVPN\nordvpn.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(712, "steam", @"C:\Program Files (x86)\Steam\steam.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(713, "opera", @"C:\Users\Alice\AppData\Local\Programs\Opera\opera.exe", SignatureStatus: SignatureVerificationStatus.Valid),
            new ProcessInspectionInfo(714, "tamp", @"C:\Program Files\AnyApp\tamp.exe", SignatureStatus: SignatureVerificationStatus.Tampered)
        };
        foreach (var p in coreEnforcedProcs)
        {
            var dec = ProcessPolicyEvaluator.Evaluate(p, config, BaseTime, remoteUnmanagedBrowserTokens: null, tier6DemotedToAudit: true);
            Assert.True(dec.ShouldTerminate, $"Core tier must NEVER be weakened by circuit breaker for {p.ProcessName}");
        }

        // Per-BootSessionId service crash-loop detector trips at >= 3 restarts within 120s of OS boot.
        var engine = new PolicyEngine();
        Assert.False(engine.RecordServiceBootStart("boot-A", BaseTime, uptimeMs: 15_000));
        Assert.False(engine.BootCircuitBreaker.IsTripped);
        Assert.False(engine.RecordServiceBootStart("boot-A", BaseTime.AddSeconds(25), uptimeMs: 40_000));
        Assert.False(engine.BootCircuitBreaker.IsTripped);
        Assert.True(engine.RecordServiceBootStart("boot-A", BaseTime.AddSeconds(50), uptimeMs: 65_000));
        Assert.True(engine.BootCircuitBreaker.IsTripped);

        // Persisted across state.json roundtrip and re-armed cleanly by user.
        var roundTrip = PolicyEngineJson.DeserializeState(PolicyEngineJson.SerializeState(engine));
        Assert.True(roundTrip.BootCircuitBreaker.IsTripped);
        Assert.True(roundTrip.RearmBootCircuitBreaker(BaseTime.AddMinutes(5)));
        Assert.False(roundTrip.BootCircuitBreaker.IsTripped);
        Assert.Equal(0, roundTrip.BootCircuitBreaker.ServiceCrashCountInBootWindow);
    }

    [Fact]
    public void UnifiedInbox_Deduplication_HelperAggregation_Cooldown_TentativeClockShift_AndMegaPublisherGate()
    {
        var engine = new PolicyEngine();
        Assert.True(engine.SetAppBlocker(
            new AppBlockerUpdateDto(
                NewAppGuard: NewAppGuardMode.DelayBeforeLaunch,
                AlwaysBlockedAppIdentifiers: [],
                BlockedAppIdentifiers: [],
                ApprovedAppIdentifiers: [],
                FocusModeEnabled: false,
                BlockUnsignedOrTamperedApps: true,
                UnsignedGuardMode: GuardEnforcementMode.Enforce,
                UnsignedScope: UnsignedEnforcementScope.HighRiskAndMotwOnly,
                NewAppGuardEnforcementMode: GuardEnforcementMode.Enforce),
            BaseTime).AppliedImmediately);

        // 1. Deduplication + Helper path aggregation + Smart Quarantine 15m default cooldown when StandardDelay == 0.
        var firstHit = new BlockedOrQuarantinedAppEntry
        {
            GroupKey = @"folder:C:\Program Files\AcmeStudio",
            DisplayName = "Acme Studio",
            MatchedRule = ProcessRuleId.Tier6NewAppQuarantine,
            RuleBadge = "New App",
            RuleExplanation = "Blocked by Smart Quarantine",
            WasDryRunAudit = false,
            IsReversibleViaAllow = true,
            SampleExecutablePath = @"C:\Program Files\AcmeStudio\AcmeStudio.exe",
            SignerCn = "Microsoft Corporation",
            ProductName = "Acme Studio",
            SignatureStatus = SignatureVerificationStatus.Valid,
            Sha256Hash = "abcd1234",
            CanTrustInstallFolder = true,
            InstallFolderRoot = @"C:\Program Files\AcmeStudio",
            RequiresMegaPublisherWarning = true
        };
        Assert.True(engine.RecordBlockedOrQuarantinedApp(firstHit, BaseTime));

        var helperHit = firstHit with
        {
            SampleExecutablePath = @"C:\Program Files\AcmeStudio\AcmeHelper.exe"
        };
        Assert.True(engine.RecordBlockedOrQuarantinedApp(helperHit, BaseTime.AddMinutes(2)));

        var stored = Assert.Single(engine.Configuration.AppBlocker.BlockedAndQuarantinedApps);
        Assert.Equal(2, stored.HitCount);
        Assert.Contains(@"C:\Program Files\AcmeStudio\AcmeHelper.exe", stored.HelperExecutablePaths);
        // ReadyToAllowAtUtc must stay >= BaseTime + 15m (default QuarantineDelay when StandardDelay == 0)
        Assert.True(stored.ReadyToAllowAtUtc >= BaseTime.AddMinutes(15));

        // Early approval fails before 15m cooldown elapses.
        Assert.False(engine.ApproveInboxApp(stored.GroupKey, AppTrustScope.InstallFolder, BaseTime.AddMinutes(5)).Succeeded);

        // Forward clock tamper shifts ReadyToAllowAtUtc + tracks TentativeForwardShift, and benign VM sleep rolls it back!
        var preShiftReady = stored.ReadyToAllowAtUtc;
        engine.DefendClockTamper(new SystemBootClockReading("boot-inbox", 1_000, BaseTime.AddMinutes(2)));
        var skewEval = engine.DefendClockTamper(new SystemBootClockReading("boot-inbox", 2_000, BaseTime.AddMinutes(12)));
        Assert.True(skewEval.RequiresOnlineVerification);
        var shifted = Assert.Single(engine.Configuration.AppBlocker.BlockedAndQuarantinedApps);
        Assert.True(shifted.ReadyToAllowAtUtc > preShiftReady);
        Assert.True(shifted.TentativeForwardShift > TimeSpan.Zero);

        Assert.False(engine.ReconcileOnlineClockConsensus(BaseTime.AddMinutes(12), BaseTime.AddMinutes(12), 3_000, "boot-inbox"));
        var restored = Assert.Single(engine.Configuration.AppBlocker.BlockedAndQuarantinedApps);
        Assert.Equal(preShiftReady, restored.ReadyToAllowAtUtc);
        Assert.Equal(TimeSpan.Zero, restored.TentativeForwardShift);

        // After cooldown elapses: mega-publisher global trust is blocked without explicit confirmation!
        var afterCooldown = preShiftReady.AddMinutes(1);
        var megaDenied = engine.ApproveInboxApp(stored.GroupKey, AppTrustScope.PublisherGlobal, afterCooldown, confirmedMegaPublisher: false);
        Assert.False(megaDenied.Succeeded);
        Assert.Contains("Explicit confirmation", megaDenied.Message);

        // Succeeds when confirmedMegaPublisher == true (or via InstallFolder)!
        var folderApproved = engine.ApproveInboxApp(stored.GroupKey, AppTrustScope.InstallFolder, afterCooldown);
        Assert.True(folderApproved.Succeeded);
        Assert.Empty(engine.Configuration.AppBlocker.BlockedAndQuarantinedApps);
        var rule = Assert.Single(engine.Configuration.AppBlocker.AppTrustRules);
        Assert.Equal(AppTrustScope.InstallFolder, rule.Scope);

        // Revoking a trust rule applies immediately.
        Assert.True(engine.RemoveAppTrustRule(rule.Id, afterCooldown.AddMinutes(1)));
        Assert.Empty(engine.Configuration.AppBlocker.AppTrustRules);

        // 2. Tampered entry in Inbox can NEVER be approved; Downloads entry can NEVER use InstallFolder.
        var tamperedEntry = new BlockedOrQuarantinedAppEntry
        {
            GroupKey = "binary:bad0001",
            DisplayName = "BadBin",
            MatchedRule = ProcessRuleId.Tier4TamperedSignature,
            RuleBadge = "Tampered Signature",
            RuleExplanation = "Tampered",
            WasDryRunAudit = false,
            IsReversibleViaAllow = false,
            SampleExecutablePath = @"C:\Users\Alice\Downloads\bad.exe",
            SignatureStatus = SignatureVerificationStatus.Tampered,
            Sha256Hash = "bad0001"
        };
        Assert.True(engine.RecordBlockedOrQuarantinedApp(tamperedEntry, afterCooldown));
        Assert.False(engine.ApproveInboxApp("binary:bad0001", AppTrustScope.ExactBinaryHash, afterCooldown.AddHours(1)).Succeeded);

        var downloadsEntry = new BlockedOrQuarantinedAppEntry
        {
            GroupKey = "binary:dl0001",
            DisplayName = "DlTool",
            MatchedRule = ProcessRuleId.Tier6UnsignedInScope,
            RuleBadge = "Unsigned in Downloads",
            RuleExplanation = "Unsigned",
            WasDryRunAudit = false,
            IsReversibleViaAllow = true,
            SampleExecutablePath = @"C:\Users\Alice\Downloads\dltool.exe",
            SignatureStatus = SignatureVerificationStatus.Unsigned,
            Sha256Hash = "dl0001"
        };
        Assert.True(engine.RecordBlockedOrQuarantinedApp(downloadsEntry, afterCooldown));
        var storedDl = engine.Configuration.AppBlocker.BlockedAndQuarantinedApps.Single(e => e.GroupKey == "binary:dl0001");
        Assert.False(storedDl.CanTrustInstallFolder);
        Assert.False(engine.ApproveInboxApp("binary:dl0001", AppTrustScope.InstallFolder, afterCooldown.AddHours(1)).Succeeded);
        Assert.True(engine.ApproveInboxApp("binary:dl0001", AppTrustScope.ExactBinaryHash, afterCooldown.AddHours(1)).Succeeded);
    }
}
