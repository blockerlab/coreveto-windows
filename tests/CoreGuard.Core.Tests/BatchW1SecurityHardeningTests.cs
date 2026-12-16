using System.Text.Json;
using CoreGuard.Core.Browsers;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class BatchW1SecurityHardeningTests
{
    [Fact]
    public void ProtectApp_RejectsUnsafeOrBlockedTargets_WithoutModifyingBlocklists()
    {
        var now = new DateTimeOffset(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);
        var engine = new PolicyEngine
        {
            Configuration = new PolicyConfiguration
            {
                AppBlocker = new AppBlockerPolicy
                {
                    AlwaysBlockedAppIdentifiers = new HashSet<string>(["chrome", "discord"], StringComparer.OrdinalIgnoreCase),
                    BlockedAppIdentifiers = new HashSet<string>(["steam"], StringComparer.OrdinalIgnoreCase)
                },
                BrowserHardening = new BrowserHardeningPolicy
                {
                    BlockedBrowserNames = new HashSet<string>(["tor"], StringComparer.OrdinalIgnoreCase)
                }
            }
        };

        Assert.Throws<ArgumentException>(() =>
            engine.ProtectApp(@"C:\Users\alice\Downloads\Tool.exe", "Tool", immutable: true, null, now));
        Assert.Throws<ArgumentException>(() =>
            engine.ProtectApp(@"C:\Program Files\App\..\Temp\Tool.exe", "Tool", immutable: true, null, now));
        Assert.Throws<ArgumentException>(() =>
            engine.ProtectApp(@"C:\Program Files\Tool", "Tool", immutable: true, null, now));
        Assert.Throws<ArgumentException>(() =>
            engine.ProtectApp(@"1:\Program Files\Tool.exe", "Tool", immutable: true, null, now));
        Assert.Throws<ArgumentException>(() =>
            engine.ProtectApp(@"C:\Windows\System32\cmd.exe", "cmd", immutable: true, null, now));

        Assert.Throws<InvalidOperationException>(() =>
            engine.ProtectApp(@"C:\Program Files\Google\Chrome\Application\chrome.exe", "Google Chrome", immutable: true, null, now));
        Assert.Throws<InvalidOperationException>(() =>
            engine.ProtectApp(@"C:\Games\Steam\steam.exe", "Steam", immutable: true, null, now));
        Assert.Throws<InvalidOperationException>(() =>
            engine.ProtectApp(@"C:\Tools\Tor\tor.exe", "Tor Browser", immutable: true, null, now));

        Assert.Empty(engine.Configuration.ResourceProtection.ProtectedApps);
        Assert.Contains("chrome", engine.Configuration.AppBlocker.AlwaysBlockedAppIdentifiers);
        Assert.Contains("steam", engine.Configuration.AppBlocker.BlockedAppIdentifiers);
        Assert.Contains("tor", engine.Configuration.BrowserHardening.BlockedBrowserNames);

        var ok = engine.ProtectApp(@"C:\Program Files\SafeTool\SafeTool.exe", "SafeTool", immutable: true, null, now);
        Assert.True(ok.AppliedImmediately);
        Assert.Single(engine.Configuration.ResourceProtection.ProtectedApps);
    }

    [Fact]
    public void CustomDelays_AreClamped_AcrossDeserialization_ImportBackup_AndTempAdminRequests()
    {
        var now = new DateTimeOffset(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);
        var absurdDelay = TimeSpan.FromDays(365);

        var rawEngine = new PolicyEngine
        {
            Configuration = new PolicyConfiguration
            {
                Shields = new ShieldProtectionPolicy
                {
                    DemoteAdminWhileLocked = true,
                    AdminPrivilegeCustomDelay = absurdDelay,
                    SettingsRuleCustomDelays = new Dictionary<string, TimeSpan>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["settings.accounts"] = TimeSpan.FromDays(99),
                        ["settings.negative"] = TimeSpan.FromMinutes(-10)
                    }
                }
            }
        };
        var serialized = PolicyEngineJson.SerializeState(rawEngine);
        var deserializedEngine = PolicyEngineJson.DeserializeState(serialized);

        Assert.Equal(CooldownSettings.MaximumDelay, deserializedEngine.Configuration.Shields.AdminPrivilegeCustomDelay);
        Assert.Equal(CooldownSettings.MaximumDelay, deserializedEngine.Configuration.Shields.SettingsRuleCustomDelays["settings.accounts"]);
        Assert.Equal(CooldownSettings.MinimumDelay, deserializedEngine.Configuration.Shields.SettingsRuleCustomDelays["settings.negative"]);

        var adminReq = deserializedEngine.RequestTemporaryAdminWindow(30, now);
        Assert.NotNull(adminReq.QueuedChange);
        Assert.Equal(CooldownSettings.MaximumDelay, adminReq.QueuedChange!.ReadyAt - adminReq.QueuedChange.RequestedAt);

        // ImportBackup clamps imported custom delays too and respects PermitDirectTightening == false.
        var restrictedEngine = new PolicyEngine
        {
            Cooldown = new CooldownSettings
            {
                StandardDelay = TimeSpan.FromMinutes(15),
                CriticalMinimumDelay = TimeSpan.FromMinutes(60),
                PermitDirectTightening = false
            },
            Configuration = PolicyEngine.CreateRecommendedInitialState().Configuration
        };

        var backup = new CoreGuardBackupPayload
        {
            ExportedAt = now,
            Cooldown = restrictedEngine.Cooldown,
            Configuration = new PolicyConfiguration
            {
                Dns = new DnsPolicy { Enabled = true, WfpPortBlockEnabled = true },
                RemoteLists = new RemoteBlocklistsPolicy { SyncAdultFeeds = true },
                WebFilter = new WebFilterPolicy
                {
                    BlockedDomains = new HashSet<string>(["bad-imported.example"], StringComparer.OrdinalIgnoreCase)
                },
                Shields = new ShieldProtectionPolicy
                {
                    AdminPrivilegeCustomDelay = TimeSpan.FromDays(500),
                    SettingsRuleCustomDelays = new Dictionary<string, TimeSpan>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["settings.time"] = TimeSpan.FromDays(200)
                    }
                }
            }
        };

        var importRes = restrictedEngine.ImportBackup(backup, now);
        Assert.True(importRes.QueuedCount > 0);
        // Custom delays were not directly increased when PermitDirectTightening == false, and queued payload stays clamped.
        Assert.Null(restrictedEngine.Configuration.Shields.AdminPrivilegeCustomDelay);
        Assert.Contains(restrictedEngine.PendingChanges, c => c.DeduplicationKey == "backup.shields.customDelays");
    }

    [Fact]
    public void ImportBackup_PreservesAppTrustRulesBeforeLockCompletely_AndSyncsProtectionMode()
    {
        var now = new DateTimeOffset(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);
        var engine = new PolicyEngine();

        var rule = new AppTrustRule
        {
            Scope = AppTrustScope.InstallFolder,
            Value = @"C:\Program Files\MyEditor",
            DisplayName = "MyEditor",
            ApprovedAtUtc = now
        };

        var backup = new CoreGuardBackupPayload
        {
            ExportedAt = now,
            Cooldown = engine.Cooldown,
            Configuration = new PolicyConfiguration
            {
                AppBlocker = new AppBlockerPolicy
                {
                    NewAppGuard = NewAppGuardMode.LockCompletely,
                    ProtectionMode = AppProtectionMode.StrictLockdown,
                    AppTrustRules = [rule]
                }
            }
        };

        var res = engine.ImportBackup(backup, now);
        Assert.True(res.AppliedCount >= 2);
        Assert.Equal(NewAppGuardMode.LockCompletely, engine.Configuration.AppBlocker.NewAppGuard);
        Assert.Contains(engine.Configuration.AppBlocker.AppTrustRules, r => r.Value == @"C:\Program Files\MyEditor");
        Assert.Equal(AppProtectionMode.StrictLockdown, engine.Configuration.AppBlocker.ProtectionMode);
    }

    [Fact]
    public void ProcessPolicyEvaluator_And_BrowserLaunchFlagGuard_BlockUnsignedOrTamperedSpoofs()
    {
        var now = new DateTimeOffset(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            BrowserHardening = new BrowserHardeningPolicy { ManagedBrowsersEnabled = true },
            AppBlocker = new AppBlockerPolicy
            {
                NewAppGuard = NewAppGuardMode.LockCompletely,
                BlockUnsignedOrTamperedApps = true
            }
        };

        // Unsigned or foreign-signed binary inside VMware Tools folder must NOT receive commercial VM exemption.
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(401, "vmtoolsd", @"C:\Program Files\VMware\VMware Tools\vmtoolsd.exe", SignatureStatus: SignatureVerificationStatus.Unsigned),
            config, now).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(402, "vmtoolsd", @"C:\Program Files\VMware\VMware Tools\vmtoolsd.exe", AuthenticodeValid: true, AuthenticodeSigner: "CN=Evil Corp", SignatureStatus: SignatureVerificationStatus.Valid),
            config, now).ShouldTerminate);

        // Authentic VMware-signed vmtoolsd.exe IS exempted.
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(403, "vmtoolsd", @"C:\Program Files\VMware\VMware Tools\vmtoolsd.exe", AuthenticodeValid: true, AuthenticodeSigner: "CN=VMware, Inc.", SignatureStatus: SignatureVerificationStatus.Valid),
            config, now).ShouldTerminate);

        // Tampered SPICE tool is rejected.
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(404, "vdagent", @"C:\Program Files\SPICE Guest Tools\vdagent.exe", SignatureStatus: SignatureVerificationStatus.Tampered),
            config, now).ShouldTerminate);

        // BrowserLaunchFlagGuard refuses child exemption when helper is Unsigned or Tampered.
        var tamperedRenderer = new ProcessInspectionInfo(
            405,
            "chrome",
            @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            SignatureStatus: SignatureVerificationStatus.Unsigned,
            CommandLine: "\"chrome.exe\" --type=renderer --remote-debugging-port=9222",
            ParentProcessId: 100,
            ParentExecutablePath: @"C:\Program Files\Google\Chrome\Application\chrome.exe");
        var flagHit = BrowserLaunchFlagGuard.Evaluate(tamperedRenderer, config);
        Assert.NotNull(flagHit);
        Assert.True(flagHit!.ShouldTerminate);
    }

    [Fact]
    public void BrowserPolicyPayloadBuilder_EmitsHardenedFirefoxPreferences_AndWebsiteFilterRules()
    {
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true, BlockQuicAndDohBypassIps = true },
            WebFilter = new WebFilterPolicy
            {
                SafeSearchEnforced = true,
                BlockedKeywords = new HashSet<string>(["badkeyword"], StringComparer.OrdinalIgnoreCase),
                BlockedDomains = new HashSet<string>(["example-blocked.org"], StringComparer.OrdinalIgnoreCase)
            },
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                DisableHistoryDeletion = true,
                DisableGuestAndProfileCreation = true,
                TextOnlyNoImagesMode = true,
                BlockInternalBrowserEscapeRoutes = true,
                LockSafeSearchUrlParameters = true,
                BlockInstallerDownloads = true
            }
        };

        var json = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(config);
        using var doc = JsonDocument.Parse(json);
        var policies = doc.RootElement.GetProperty("policies");

        Assert.False(policies.GetProperty("DNSOverHTTPS").GetProperty("Fallback").GetBoolean());
        Assert.True(policies.GetProperty("BlockAboutSupport").GetBoolean());
        Assert.True(policies.GetProperty("DisableFirefoxAccounts").GetBoolean());
        Assert.False(policies.GetProperty("SanitizeOnShutdown").GetBoolean());

        var prefs = policies.GetProperty("Preferences");
        Assert.False(prefs.GetProperty("network.http.http3.enable").GetProperty("Value").GetBoolean());
        Assert.False(prefs.GetProperty("network.dns.echconfig.enabled").GetProperty("Value").GetBoolean());
        Assert.False(prefs.GetProperty("network.dns.http3_echconfig.enabled").GetProperty("Value").GetBoolean());
        Assert.True(prefs.GetProperty("places.history.enabled").GetProperty("Value").GetBoolean());
        Assert.False(prefs.GetProperty("privacy.sanitize.sanitizeOnShutdown").GetProperty("Value").GetBoolean());
        Assert.Equal(2, prefs.GetProperty("permissions.default.image").GetProperty("Value").GetInt32());

        var blockArray = policies.GetProperty("WebsiteFilter").GetProperty("Block").EnumerateArray().Select(e => e.GetString()).ToList();
        Assert.Contains("*://*/*.exe*", blockArray);
        Assert.Contains("*://*/*badkeyword*", blockArray);
        Assert.Contains(blockArray, p => p != null && p.Contains("safesearch=off", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(blockArray, p => p != null && p.StartsWith("about:", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void WebFilterPolicy_IsTrustedScannerProcess_RequiresCryptographicTrustWhenFlagsProvided()
    {
        var wf = new WebFilterPolicy
        {
            AutoTrustSafeWindowsApps = true,
            TrustedScannerAppIdentifiers = new HashSet<string>(["obsidian", "chrome"], StringComparer.OrdinalIgnoreCase)
        };

        // Browsers are never scanner-exempted even if explicitly listed in TrustedScannerAppIdentifiers or under Windows.
        Assert.False(WebFilterPolicy.IsTrustedScannerProcess(
            "chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe", wf,
            hasValidSignature: true, isMicrosoftSigned: false, isCanonicalNonReparsePath: true));
        Assert.False(WebFilterPolicy.IsTrustedScannerProcess(
            "msedge", @"C:\Windows\SystemApps\msedge.exe", wf,
            hasValidSignature: true, isMicrosoftSigned: true, isCanonicalNonReparsePath: true));

        // Unsigned or non-canonical/reparse spoofs fail closed when runtime verification flags are supplied.
        Assert.False(WebFilterPolicy.IsTrustedScannerProcess(
            "notepad", @"C:\Windows\System32\notepad.exe", wf,
            hasValidSignature: false, isMicrosoftSigned: false, isCanonicalNonReparsePath: true));
        Assert.False(WebFilterPolicy.IsTrustedScannerProcess(
            "obsidian", @"C:\Users\alice\AppData\Local\Obsidian\Obsidian.exe", wf,
            hasValidSignature: false, isMicrosoftSigned: false, isCanonicalNonReparsePath: true));
        Assert.False(WebFilterPolicy.IsTrustedScannerProcess(
            "obsidian", @"C:\Users\alice\AppData\Local\Obsidian\Obsidian.exe", wf,
            hasValidSignature: true, isMicrosoftSigned: false, isCanonicalNonReparsePath: false));

        // Path traversal fails closed even without flags.
        Assert.False(WebFilterPolicy.IsTrustedScannerProcess(
            "notepad", @"C:\Windows\System32\..\..\Users\alice\notepad.exe", wf));

        // Cryptographically verified Microsoft-signed System32 and signed Obsidian pass cleanly.
        Assert.True(WebFilterPolicy.IsTrustedScannerProcess(
            "notepad", @"C:\Windows\System32\notepad.exe", wf,
            hasValidSignature: true, isMicrosoftSigned: true, isCanonicalNonReparsePath: true));
        Assert.True(WebFilterPolicy.IsTrustedScannerProcess(
            "obsidian", @"C:\Users\alice\AppData\Local\Obsidian\Obsidian.exe", wf,
            hasValidSignature: true, isMicrosoftSigned: false, isCanonicalNonReparsePath: true));
    }
}
