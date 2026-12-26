using System.Text.Json;
using System.Xml.Linq;
using CoreGuard.Core.Browsers;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Core.Security;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class Phase1Batch2RegressionTests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 12, 11, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void ProcessPolicyEvaluator_DefeatsSubstBypass_MegaPublisherAutoBlast_AndSharedFolderWildcard()
    {
        var config = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                AlwaysBlockedAppIdentifiers = new HashSet<string>(
                [
                    "auto:signer=Microsoft Corporation|product=Microsoft Solitaire|sha256=dead0001|path=C:\\Games\\Solitaire\\sol.exe|name=sol"
                ], StringComparer.OrdinalIgnoreCase),
                ApprovedAppIdentifiers = new HashSet<string>(
                [
                    "auto:signer=Google LLC|product=Google Earth|sha256=cafe0002|path=C:\\Program Files\\Google\\Google Earth\\earth.exe|name=earth"
                ], StringComparer.OrdinalIgnoreCase),
                BlockUnsignedOrTamperedApps = true,
                NewAppGuard = NewAppGuardMode.LockCompletely
            }
        };

        // P0-4: subst Z: spoofed as Z:\Windows\explorer.exe is NOT exempt on Step 0 (blocked by BlockUnsigned / NewAppGuard).
        var substExplorer = new ProcessInspectionInfo(
            100,
            "explorer",
            @"Z:\Windows\explorer.exe",
            AuthenticodeValid: false);
        Assert.True(ProcessPolicyEvaluator.Evaluate(substExplorer, config, BaseTime).ShouldTerminate);

        // P0-3: Mega-publisher auto: block on Microsoft Solitaire must NOT kill an unrelated signed Microsoft app (VS Code).
        var vsCode = new ProcessInspectionInfo(
            101,
            "Code",
            @"C:\Users\you\AppData\Local\Programs\Microsoft VS Code\Code.exe",
            ProductName: "Visual Studio Code",
            AuthenticodeValid: true,
            AuthenticodeSigner: "CN=Microsoft Corporation",
            Sha256Hash: "other9999");
        // VS Code is not matched by AlwaysBlocked Solitaire auto rule (only blocked by NewAppGuard, not 24/7 App Blocker).
        var vsDecision = ProcessPolicyEvaluator.Evaluate(vsCode, config, BaseTime);
        Assert.DoesNotContain("24/7 App Blocker", vsDecision.Reason ?? string.Empty);

        // P0-3: Mega-publisher auto: approve on Google Earth must NOT approve an arbitrary Google app.
        var googleOther = new ProcessInspectionInfo(
            102,
            "OtherGoogleTool",
            @"C:\Tools\OtherGoogleTool.exe",
            ProductName: "Other Google Tool",
            AuthenticodeValid: true,
            AuthenticodeSigner: "CN=Google LLC",
            Sha256Hash: "other1111");
        Assert.True(ProcessPolicyEvaluator.Evaluate(googleOther, config, BaseTime).ShouldTerminate);

        // Shared directory guard & exact path matching.
        Assert.True(ProcessPolicyEvaluator.IsSharedOrBroadDirectory(@"C:\Users\Alice\Downloads"));
        Assert.True(ProcessPolicyEvaluator.IsSharedOrBroadDirectory(@"C:\Windows\System32"));
        Assert.False(ProcessPolicyEvaluator.IsSharedOrBroadDirectory(@"C:\Program Files\JetBrains\Rider"));

        var exactPathCfg = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                AlwaysBlockedAppIdentifiers = new HashSet<string>([@"path:C:\Tools\good.exe"], StringComparer.OrdinalIgnoreCase)
            }
        };
        Assert.True(ProcessPolicyEvaluator.Evaluate(new(103, "good", @"C:\Tools\good.exe"), exactPathCfg, BaseTime).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(new(104, "good.exe.other", @"C:\Tools\good.exe.other.exe"), exactPathCfg, BaseTime).ShouldTerminate);
    }

    [Fact]
    public void ProcessPolicyEvaluator_SparesEdgeWebView2InSingleBrowserMode_ScopingAllowance_AndCliTamper()
    {
        var singleBrowserCfg = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                AllowedManagedBrowsers = [ManagedBrowserKind.Chrome] // Edge unchecked!
            },
            WebFilter = new WebFilterPolicy { AutoTrustSafeWindowsApps = true },
            AppBlocker = new AppBlockerPolicy
            {
                BlockUnsignedOrTamperedApps = true,
                DailyAllowance = new DailyAllowanceConfig
                {
                    Enabled = true,
                    DailyBudgetMinutes = 30,
                    EligibleAppIdentifiers = new HashSet<string>(["Discord"], StringComparer.OrdinalIgnoreCase)
                },
                ActiveAllowanceLease = new TemporaryAllowanceLease
                {
                    DayKey = TemporaryAllowanceLease.ComputeDayKey(BaseTime),
                    SecondsUsedToday = 0,
                    ActiveUntil = BaseTime.AddMinutes(15)
                }
            },
            Shields = new ShieldProtectionPolicy
            {
                BlockShellsAndAdminToolsWhenLocked = true,
                ServiceDaclHardeningEnabled = true,
                OsTamperLocks = new OsTamperLockOptions
                {
                    CustomBlockedProcessTokens = new HashSet<string>(["sha256:badcafebabe1234"], StringComparer.OrdinalIgnoreCase)
                }
            }
        };

        // msedgewebview2 reporting ProductName="Microsoft Edge" MUST be spared in Single-Browser Mode when signed under Program Files.
        var webView = new ProcessInspectionInfo(
            200,
            "msedgewebview2",
            @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0.0.0\msedgewebview2.exe",
            ProductName: "Microsoft Edge",
            AuthenticodeValid: true,
            HasWebView2Engine: true);
        Assert.False(ProcessPolicyEvaluator.Evaluate(webView, singleBrowserCfg, BaseTime).ShouldTerminate);

        // Daily Allowance MUST NOT bypass BlockUnsignedOrTamperedApps if binary is unsigned/spoofed.
        var unsignedSpoofDiscord = new ProcessInspectionInfo(
            201,
            "Discord",
            @"C:\Users\Alice\Downloads\Discord.exe",
            AuthenticodeValid: false);
        Assert.True(ProcessPolicyEvaluator.Evaluate(unsignedSpoofDiscord, singleBrowserCfg, BaseTime).ShouldTerminate);

        // CustomBlockedProcessTokens supports typed sha256: rules.
        var typedShell = new ProcessInspectionInfo(
            202,
            "customtool",
            @"C:\Tools\customtool.exe",
            Sha256Hash: "badcafebabe1234");
        Assert.True(ProcessPolicyEvaluator.Evaluate(typedShell, singleBrowserCfg, BaseTime).ShouldTerminate);

        // IDE/git mentioning "coreguard" + "config" in args must NOT be killed by CLI tamper scanner.
        var ideProc = new ProcessInspectionInfo(
            203,
            "devenv",
            @"C:\Program Files\Microsoft Visual Studio\devenv.exe",
            CommandLine: "\"C:\\Program Files\\Microsoft Visual Studio\\devenv.exe\" --config coreguard");
        Assert.False(ProcessPolicyEvaluator.Evaluate(ideProc, singleBrowserCfg, BaseTime).ShouldTerminate);
    }

    [Fact]
    public void AppLockerPolicyBuilder_OmitsBroadLauncherAndSharedFolderDeny_AndRemovesAdminWildcardWhenQuarantined()
    {
        var xml = AppLockerPolicyBuilder.BuildXml(new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy { BlockUnmanagedBrowsers = true },
            AppBlocker = new AppBlockerPolicy
            {
                AlwaysBlockedAppIdentifiers = new HashSet<string>(
                    ["auto:path=C:\\Users\\Alice\\Downloads\\*"],
                    StringComparer.OrdinalIgnoreCase)
            },
            Shields = new ShieldProtectionPolicy
            {
                AppLocker = new AppLockerOptions
                {
                    Mode = AppLockerEnforcementMode.Enforce,
                    BlockUnmanagedBrowsers = true,
                    BlockAlwaysBlockedApps = true,
                    QuarantineUserDirectories = true
                }
            }
        });

        Assert.DoesNotContain(@"*\launcher.exe", xml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(@"C:\Users\Alice\Downloads\*", xml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("coreguard-allow-builtin-admins", xml, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void PolicyEngine_EnforcesCriticalOnHighImpactAppGuards_QuarantineDefault_ImportBackupRemoteLists_AndCumulativeClockDrift()
    {
        // With an explicit 15m unified delay, disabling BlockUnsigned/NewAppGuard/AlwaysBlocked and RecordPendingNewApp wait 15m.
        var engine = new PolicyEngine();
        engine.SetCooldownSettings(TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(15), true, BaseTime);
        Assert.True(engine.SetAppBlocker(
            new AppBlockerUpdateDto(
                NewAppGuardMode.DelayBeforeLaunch,
                ["steam.exe"],
                ["discord.exe"],
                [],
                FocusModeEnabled: true,
                BlockUnsignedOrTamperedApps: true),
            BaseTime).AppliedImmediately);

        // Smart Quarantine entry uses 15m default cooldown even when StandardDelay=0.
        Assert.True(engine.RecordPendingNewApp("unknowngame", "Unknown Game", @"C:\Games\unknowngame.exe", BaseTime));
        Assert.False(engine.ApprovePendingNewApp("unknowngame", BaseTime.AddMinutes(5)).Succeeded);
        Assert.True(engine.ApprovePendingNewApp("unknowngame", BaseTime.AddMinutes(16)).Succeeded);

        // Disabling BlockUnsignedOrTamperedApps queues Behind Critical 15m delay.
        var disableUnsigned = engine.SetAppBlocker(
            new AppBlockerUpdateDto(
                NewAppGuardMode.DelayBeforeLaunch,
                ["steam.exe"],
                ["discord.exe"],
                [],
                FocusModeEnabled: true,
                BlockUnsignedOrTamperedApps: false),
            BaseTime.AddMinutes(20));
        Assert.False(disableUnsigned.AppliedImmediately);
        Assert.True(engine.PendingChanges.Single(p => p.DeduplicationKey == "appBlocker.rules").ReadyAt >= BaseTime.AddMinutes(35));

        // Same-boot forward skew shifts PendingNewAppApprovals AND tracks TentativeForwardShift cleanly so benign VM sleep rolls back.
        Assert.True(engine.RecordPendingNewApp("sleeptest", "Sleep Test", @"C:\Games\sleeptest.exe", BaseTime.AddMinutes(21)));
        var originalReady = engine.Configuration.AppBlocker.PendingNewAppApprovals.Single(a => a.Token == "sleeptest").ReadyAtUtc;
        engine.DefendClockTamper(new SystemBootClockReading("boot-1", 1_000, BaseTime.AddMinutes(21)));
        var eval = engine.DefendClockTamper(new SystemBootClockReading("boot-1", 2_000, BaseTime.AddMinutes(31)));
        Assert.True(eval.RequiresOnlineVerification);
        var shiftedEntry = engine.Configuration.AppBlocker.PendingNewAppApprovals.Single(a => a.Token == "sleeptest");
        Assert.True(shiftedEntry.ReadyAtUtc > originalReady);
        Assert.True(shiftedEntry.TentativeForwardShift > TimeSpan.Zero);

        // Online clock agrees with wall time -> tentative shift rolls back cleanly!
        Assert.False(engine.ReconcileOnlineClockConsensus(BaseTime.AddMinutes(31), BaseTime.AddMinutes(31), 3_000, "boot-1"));
        var restoredEntry = engine.Configuration.AppBlocker.PendingNewAppApprovals.Single(a => a.Token == "sleeptest");
        Assert.Equal(originalReady, restoredEntry.ReadyAtUtc);
        Assert.Equal(TimeSpan.Zero, restoredEntry.TentativeForwardShift);

        // Cumulative cross-reboot +4m jumps exceed 5m threshold -> PendingOnlineClockVerification triggers!
        var driftEngine = new PolicyEngine();
        var tDrift = BaseTime.AddHours(2);
        driftEngine.DefendClockTamper(new SystemBootClockReading("boot-2", 500, tDrift));
        var reboot1 = driftEngine.DefendClockTamper(new SystemBootClockReading("boot-3", 500, tDrift.AddMinutes(4)));
        Assert.False(reboot1.RequiresOnlineVerification);
        var reboot2 = driftEngine.DefendClockTamper(new SystemBootClockReading("boot-4", 500, tDrift.AddMinutes(8)));
        Assert.True(reboot2.RequiresOnlineVerification);

        // ImportBackup must NOT silently overwrite RemoteLists loosenings without Critical cooldown.
        var incomingBackup = engine.ExportBackup(tDrift);
        incomingBackup = incomingBackup with
        {
            Configuration = incomingBackup.Configuration with
            {
                RemoteLists = incomingBackup.Configuration.RemoteLists with
                {
                    SyncAdultFeeds = false
                }
            }
        };
        var importRes = engine.ImportBackup(incomingBackup, tDrift.AddMinutes(1));
        Assert.True(importRes.QueuedCount >= 1);
        Assert.True(engine.Configuration.RemoteLists.SyncAdultFeeds);
    }

    [Fact]
    public void BrowserPolicyPayloadBuilder_EmitsExtensionAllowlist_QuicOff_SafeModeLock_AndUnconditionalDoh()
    {
        var bareId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        var offStore = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;https://evil.example/ext.crx";

        var cfg = new PolicyConfiguration
        {
            Dns = new DnsPolicy
            {
                Enabled = false,
                BlockQuicAndDohBypassIps = true,
                Provider = DnsProvider.CleanBrowsingFamily
            },
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                ForceBrowserDoH = true,
                BlockUnapprovedExtensions = true,
                BlockInternalBrowserEscapeRoutes = true,
                BlockInstallerDownloads = true,
                ForcedExtensions = new HashSet<string>(["uBlock Origin", bareId, offStore], StringComparer.OrdinalIgnoreCase),
                AllowedExtensions = new HashSet<string>(["AdGuard AdBlocker", "{d10d0bf8-f5b5-c8b4-a8b2-2b987e210c8a}"], StringComparer.OrdinalIgnoreCase)
            }
        };

        var chrome = BrowserPolicyPayloadBuilder.BuildChromiumPlan(cfg, ManagedBrowserKind.Chrome);
        Assert.Equal("secure", chrome.StringPolicies["DnsOverHttpsMode"]);
        Assert.Equal(0, chrome.DwordPolicies["QuicAllowed"]);
        Assert.Equal(0, chrome.DwordPolicies["EncryptedClientHelloEnabled"]);
        Assert.Equal(0, chrome.DwordPolicies["RemoteDebuggingAllowed"]);
        Assert.Equal(1, chrome.DwordPolicies["ExtensionDeveloperModeSettings"]);
        Assert.Equal(1, chrome.DwordPolicies["BlockExternalExtensions"]);
        Assert.Equal(1, chrome.DwordPolicies["DownloadRestrictions"]);
        Assert.Contains("chrome://dino", chrome.UrlBlocklist);
        Assert.Contains($"{bareId};{BrowserExtensionParser.ChromeUpdateUrl}", chrome.ExtensionInstallForcelist);
        Assert.DoesNotContain(chrome.ExtensionInstallForcelist, x => x.Contains("evil.example", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("bgnkhhnnamicmpeenaelnjfhikgbkllg", chrome.ExtensionInstallAllowlist ?? []);
        Assert.Contains("\"installation_mode\":\"allowed\"", chrome.ExtensionSettingsJson!);

        var fxJson = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(cfg);
        using var doc = JsonDocument.Parse(fxJson);
        var policies = doc.RootElement.GetProperty("policies");
        Assert.False(policies.GetProperty("DNSOverHTTPS").GetProperty("Fallback").GetBoolean());
        Assert.True(policies.GetProperty("DisableSafeMode").GetBoolean());
        Assert.True(policies.GetProperty("DisableProfileRefresh").GetBoolean());
        Assert.True(policies.GetProperty("DisableProfileImport").GetBoolean());
        Assert.Equal("allowed", policies.GetProperty("ExtensionSettings").GetProperty("{d10d0bf8-f5b5-c8b4-a8b2-2b987e210c8a}").GetProperty("installation_mode").GetString());

        // ForceBrowserDoH honored even when ManagedBrowsersEnabled == false.
        var unmanagedCfg = cfg with
        {
            BrowserHardening = cfg.BrowserHardening with { ManagedBrowsersEnabled = false }
        };
        var unmanagedChrome = BrowserPolicyPayloadBuilder.BuildChromiumPlan(unmanagedCfg, ManagedBrowserKind.Chrome);
        Assert.Equal("secure", unmanagedChrome.StringPolicies["DnsOverHttpsMode"]);
        Assert.Equal(0, unmanagedChrome.DwordPolicies["QuicAllowed"]);
    }
}
