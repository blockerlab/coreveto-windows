using System.Net;
using CoreGuard.Core.Browsers;
using CoreGuard.Core.Dns;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Hosts;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Core.Network;
using CoreGuard.Core.Processes;
using CoreGuard.Core.Security;
using CoreGuard.Core.Services;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class SecurityAndDnsUpgradesTests
{
    [Fact]
    public void DnsOverrideValidator_And_DnsFilterEngine_EnforceCustomCnameStaticIpAndPrecedence()
    {
        Assert.False(DnsOverrideValidator.TryNormalize(
            new CustomDnsOverrideRule { DomainPattern = "youtube.com", Kind = DnsOverrideKind.Cname, Target = "youtube.com" },
            out _, out _));

        Assert.False(DnsOverrideValidator.TryNormalize(
            new CustomDnsOverrideRule { DomainPattern = "youtube.com", Kind = DnsOverrideKind.StaticIp, Target = "0.0.0.0" },
            out _, out _));

        Assert.True(DnsOverrideValidator.TryNormalize(
            new CustomDnsOverrideRule
            {
                DomainPattern = "*.YOUTUBE.com.",
                Kind = DnsOverrideKind.Cname,
                Target = " restrictmoderate.youtube.com. "
            },
            out var ytRule, out _));
        Assert.NotNull(ytRule);
        Assert.Equal("*.youtube.com", ytRule!.DomainPattern);
        Assert.Equal("restrictmoderate.youtube.com", ytRule.Target);

        Assert.True(DnsOverrideValidator.TryNormalize(
            new CustomDnsOverrideRule
            {
                DomainPattern = "custom.example.com",
                Kind = DnsOverrideKind.StaticIp,
                Target = "216.239.38.120; 2001:4860:4802:32::78"
            },
            out var ipRule, out _));
        Assert.NotNull(ipRule);
        Assert.Equal("216.239.38.120, 2001:4860:4802:32::78", ipRule!.Target);

        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy
            {
                Enabled = true,
                CustomOverrides = [ytRule, ipRule]
            },
            BrowserHardening = new BrowserHardeningPolicy
            {
                // Built-in SafeSearch says Strict, but custom override should take precedence.
                YouTubeMode = YouTubeRestrictionMode.Strict
            }
        };

        var engine = new DnsFilterEngine();
        engine.UpdateSnapshot(config);

        var ytDecision = engine.Evaluate("www.youtube.com", DnsRecordType.A);
        Assert.Equal(DnsDecisionKind.RewriteSafeSearchCname, ytDecision.Kind);
        Assert.Equal("restrictmoderate.youtube.com", ytDecision.SafeSearchTarget);

        var ytHttpsDecision = engine.Evaluate("m.youtube.com", DnsRecordType.HTTPS);
        Assert.Equal(DnsDecisionKind.ReturnNodata, ytHttpsDecision.Kind);

        var staticDecision = engine.Evaluate("custom.example.com", DnsRecordType.AAAA);
        Assert.Equal(DnsDecisionKind.RewriteStaticIps, staticDecision.Kind);
        Assert.NotNull(staticDecision.StaticAddresses);
        Assert.Contains(IPAddress.Parse("2001:4860:4802:32::78"), staticDecision.StaticAddresses!);
    }

    [Fact]
    public void PolicyEngine_CustomOverrides_AllowedDomains_AndNetworkBlockedApps_EnforceAsymmetry()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromHours(4) }
        };

        var rule1 = new CustomDnsOverrideRule
        {
            DomainPattern = "youtube.com",
            Kind = DnsOverrideKind.Cname,
            Target = SafeSearchDnsCatalog.YouTubeStrictTarget,
            MirrorToHosts = false
        };
        var rule2 = new CustomDnsOverrideRule
        {
            DomainPattern = "custom.example.com",
            Kind = DnsOverrideKind.StaticIp,
            Target = "216.239.38.120",
            MirrorToHosts = true
        };

        Assert.True(engine.SetDnsCustomOverrides([rule1], t0).AppliedImmediately);
        Assert.True(engine.SetDnsEnabled(true, t0).AppliedImmediately);
        // Adding a new rule while keeping rule1 verbatim applies immediately.
        Assert.True(engine.SetDnsCustomOverrides([rule1, rule2], t0).AppliedImmediately);
        // Modifying or removing an existing rule queues behind Critical cooldown.
        var editRes = engine.SetDnsCustomOverrides([rule1], t0);
        Assert.False(editRes.AppliedImmediately);
        Assert.NotNull(editRes.QueuedChange);

        // Allowed domains: removing is immediate, expanding while DNS active is queued.
        Assert.True(engine.SetDnsAllowedDomains(["wikipedia.org", "github.com"], t0).QueuedChange is not null);
        // Network blocked apps: adding is immediate, removing queues.
        Assert.True(engine.SetNetworkBlockedApps([@"C:\Apps\game.exe"], t0).AppliedImmediately);
        Assert.False(engine.SetNetworkBlockedApps([], t0).AppliedImmediately);
    }

    [Fact]
    public void HostsFileFormatter_MirrorsStaticIpOverrides_AndSkipsSinkholeForOverriddenDomains()
    {
        var existing = "127.0.0.1 localhost\n";
        var overrides = new[]
        {
            new CustomDnsOverrideRule
            {
                DomainPattern = "youtube.com",
                Kind = DnsOverrideKind.StaticIp,
                Target = "216.239.38.120",
                MirrorToHosts = true
            }
        };

        var merged = HostsFileFormatter.MergeHostsContent(
            existing,
            ["youtube.com", "badsite.example"],
            enabled: true,
            staticIpOverrides: overrides);

        Assert.Contains("216.239.38.120 youtube.com", merged);
        Assert.Contains("216.239.38.120 www.youtube.com", merged);
        Assert.DoesNotContain("0.0.0.0 youtube.com", merged);
        Assert.Contains("0.0.0.0 badsite.example", merged);
    }

    [Fact]
    public void WfpFilterPlanBuilder_PopulatesAllowlistIps_AndPerAppBlocks()
    {
        var policy = new DnsPolicy
        {
            Enabled = true,
            FirewallMode = FirewallMode.AllowlistOnly,
            NetworkBlockedAppPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                @"C:\Games\steam.exe"
            }
        };

        var allowIps = new[]
        {
            IPAddress.Parse("127.0.0.1"),
            IPAddress.Parse("1.1.1.1"), // unfiltered DoH IP should be excluded
            IPAddress.Parse("198.51.100.42"),
            IPAddress.Parse("2001:db8::42")
        };

        var plan = WfpFilterPlanBuilder.Build(policy, ["1.1.1.1"], captivePortalGraceActive: false, false, allowIps);

        Assert.True(plan.EnforcementActive);
        Assert.True(plan.AllowlistOnlyWeb);
        Assert.NotNull(plan.AllowlistPermittedIpv4);
        Assert.Contains(IPAddress.Parse("198.51.100.42"), plan.AllowlistPermittedIpv4!);
        Assert.DoesNotContain(IPAddress.Parse("127.0.0.1"), plan.AllowlistPermittedIpv4!);
        Assert.DoesNotContain(IPAddress.Parse("1.1.1.1"), plan.AllowlistPermittedIpv4!);
        Assert.Contains(IPAddress.Parse("2001:db8::42"), plan.AllowlistPermittedIpv6!);
        Assert.Equal([@"C:\Games\steam.exe"], plan.BlockedAppExecutablePaths);
    }

    [Fact]
    public void ProcessPolicyEvaluator_EnforcesAuthenticode_Wsl_StrictCli_WebView_AndEmbeddedBrowsers()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var config = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                LockedUntil = now.AddHours(1),
                BlockUnsignedOrTamperedApps = true,
                ApprovedAppIdentifiers = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "approvedtool" }
            },
            BrowserHardening = new BrowserHardeningPolicy
            {
                BlockUnmanagedBrowsers = true,
                AutoDetectHeuristicBrowsers = true,
                BlockEmbeddedWebViewApps = true
            },
            Shields = new ShieldProtectionPolicy
            {
                BlockShellsAndAdminToolsWhenLocked = true,
                BlockVirtualizationAndWslWhenLocked = true,
                CliSelfProtectionLevel = CliSelfProtectionLevel.Strict
            }
        };

        // Unsigned tampered binary outside C:\Windows\ is killed.
        var tampered = new ProcessInspectionInfo(101, "mytool", @"C:\Users\you\Desktop\mytool.exe", AuthenticodeValid: false);
        var tamperedDecision = ProcessPolicyEvaluator.Evaluate(tampered, config, now);
        Assert.True(tamperedDecision.ShouldTerminate);
        Assert.Equal(BlockedEventKind.TamperAttempt, tamperedDecision.EventKind);

        // Authentic Windows system executable is spared even if Authenticode check returned null/false.
        var notepad = new ProcessInspectionInfo(102, "notepad", @"C:\Windows\System32\notepad.exe", AuthenticodeValid: false);
        Assert.False(ProcessPolicyEvaluator.Evaluate(notepad, config, now).ShouldTerminate);

        // WSL / VM escape hatch killed while locked.
        var wsl = new ProcessInspectionInfo(103, "wsl", @"C:\Windows\System32\wsl.exe", AuthenticodeValid: true);
        Assert.True(ProcessPolicyEvaluator.Evaluate(wsl, config, now).ShouldTerminate);

        // Strict CLI interpreter killed while locked.
        var py = new ProcessInspectionInfo(104, "python", @"C:\Python312\python.exe", AuthenticodeValid: true);
        Assert.True(ProcessPolicyEvaluator.Evaluate(py, config, now).ShouldTerminate);

        // Renamed Chromium fork caught via loaded libcef.dll / chrome_elf.dll module.
        var disguised = new ProcessInspectionInfo(105, "workapp", @"C:\Users\you\workapp.exe", AuthenticodeValid: true, HasEmbeddedBrowserEngine: true);
        Assert.True(ProcessPolicyEvaluator.Evaluate(disguised, config, now).ShouldTerminate);

        // Embedded WebView2 container blocked unless approved.
        var webview = new ProcessInspectionInfo(106, "miniapp", @"C:\Apps\miniapp.exe", AuthenticodeValid: true, HasWebView2Engine: true);
        Assert.True(ProcessPolicyEvaluator.Evaluate(webview, config, now).ShouldTerminate);

        var approved = new ProcessInspectionInfo(107, "approvedtool", @"C:\Apps\approvedtool.exe", AuthenticodeValid: true, HasWebView2Engine: true);
        Assert.False(ProcessPolicyEvaluator.Evaluate(approved, config, now).ShouldTerminate);
    }

    [Fact]
    public void PolicyEngine_DelayBeforeLaunchQueue_And_ProtectAppLifecycle()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromHours(4) }
        };
        Assert.True(engine.SetAppBlocker(
            new AppBlockerUpdateDto(NewAppGuardMode.DelayBeforeLaunch, [], [], [], FocusModeEnabled: false),
            t0).AppliedImmediately);

        var procEval = ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(201, "newgame", @"C:\Games\newgame.exe", AuthenticodeValid: true),
            engine.Configuration,
            t0);
        Assert.True(procEval.ShouldTerminate);
        Assert.True(procEval.ShouldQueuePendingApproval);

        Assert.True(engine.RecordPendingNewApp("newgame", "newgame", @"C:\Games\newgame.exe", t0));
        // Cannot approve before 15m standard cooldown elapses.
        Assert.False(engine.ApprovePendingNewApp("newgame", t0.AddMinutes(5)).Succeeded);

        // Also cannot approve while Commitment Lock is active even after delay elapsed.
        engine.LockFocusSession(t0.AddHours(1), t0.AddMinutes(20));
        Assert.False(engine.ApprovePendingNewApp("newgame", t0.AddMinutes(25)).Succeeded);

        // Succeeds after Commitment Lock expires.
        var okRes = engine.ApprovePendingNewApp("newgame", t0.AddHours(2));
        Assert.True(okRes.Succeeded);
        Assert.Contains("newgame", engine.Configuration.AppBlocker.ApprovedAppIdentifiers);
        Assert.Empty(engine.Configuration.AppBlocker.PendingNewAppApprovals);

        // ProtectApp + GrantAppUpdateWindow + UnprotectApp asymmetry.
        Assert.True(engine.ProtectApp(@"C:\Apps\tool.exe", "Tool", immutable: true, "AABBCCDD", t0).AppliedImmediately);
        var updateRes = engine.GrantAppUpdateWindow(@"C:\Apps\tool.exe", 15, t0.AddHours(2));
        Assert.False(updateRes.AppliedImmediately);
        var unprotectRes = engine.UnprotectApp(@"C:\Apps\tool.exe", t0.AddHours(2));
        Assert.False(unprotectRes.AppliedImmediately);
    }

    [Fact]
    public void WebFilterPolicy_IsTrustedScannerProcess_HonorsSafeWindowsAndExplicitAllowlist()
    {
        var wf = new WebFilterPolicy
        {
            AutoTrustSafeWindowsApps = true,
            TrustedScannerAppIdentifiers = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "keepassxc" }
        };

        Assert.True(WebFilterPolicy.IsTrustedScannerProcess("notepad", @"C:\Windows\System32\notepad.exe", wf));
        Assert.False(WebFilterPolicy.IsTrustedScannerProcess("evil", @"C:\Windows\Temp\evil.exe", wf));
        Assert.False(WebFilterPolicy.IsTrustedScannerProcess("chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe", wf));
        Assert.True(WebFilterPolicy.IsTrustedScannerProcess("KeePassXC", @"C:\Program Files\KeePassXC\KeePassXC.exe", wf));
    }

    [Fact]
    public void SettingsGuardRules_BuildSettingsPageVisibilityValue_KeepsTimePageVisibleForControlRule_AndHidesProxy()
    {
        var configWithTimeToggleRule = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            Shields = new ShieldProtectionPolicy
            {
                SystemTimeAndAuthProtectionEnabled = true,
                ProtectSensitiveSettingsPanesWhenLocked = true,
                BlockedSettingsItems = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "lock_on:set time automatically",
                    "proxy"
                }
            }
        };

        var vis = SettingsGuardRules.BuildSettingsPageVisibilityValue(configWithTimeToggleRule);
        Assert.NotNull(vis);
        Assert.DoesNotContain("dateandtime", vis, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("network-proxy", vis, StringComparison.OrdinalIgnoreCase);

        var configWithPageBlockOnly = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = false },
            Shields = new ShieldProtectionPolicy
            {
                SystemTimeAndAuthProtectionEnabled = true,
                ProtectSensitiveSettingsPanesWhenLocked = false,
                BlockedSettingsItems = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            }
        };

        var timeOnlyVis = SettingsGuardRules.BuildSettingsPageVisibilityValue(configWithPageBlockOnly);
        Assert.NotNull(timeOnlyVis);
        Assert.Contains("dateandtime", timeOnlyVis, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("network-proxy", timeOnlyVis, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SettingsGuardRules_EvaluateUiInteraction_ControlLevelRulesDoNotMatchWindowTitle()
    {
        var shields = new ShieldProtectionPolicy
        {
            ProtectSensitiveSettingsPanesWhenLocked = true,
            BlockedSettingsItems = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "lock_on:time"
            }
        };

        // Unrelated control on the "Date & time" Settings page must NOT be blocked just because WindowTitle contains "time".
        var syncNowButton = new SettingsUiElementInfo(
            ProcessName: "SystemSettings",
            WindowTitle: "Date & time",
            ElementName: "Sync now",
            AutomationId: "SyncButton",
            ControlType: "Button",
            ToggleIsOn: null);
        Assert.False(SettingsGuardRules.EvaluateUiInteraction(syncNowButton, shields, isEnforcementActive: true).BlockInput);

        // Targeted control matching ElementName IS evaluated (blocked if currently ON).
        var setTimeAutoOn = new SettingsUiElementInfo(
            ProcessName: "SystemSettings",
            WindowTitle: "Date & time",
            ElementName: "Set time automatically",
            AutomationId: "AutoTimeToggle",
            ControlType: "ToggleSwitch",
            ToggleIsOn: true);
        Assert.True(SettingsGuardRules.EvaluateUiInteraction(setTimeAutoOn, shields, isEnforcementActive: true).BlockInput);

        // If toggle is currently OFF under lock_on, clicking it BACK ON is allowed!
        var setTimeAutoOff = setTimeAutoOn with { ToggleIsOn = false };
        Assert.False(SettingsGuardRules.EvaluateUiInteraction(setTimeAutoOff, shields, isEnforcementActive: true).BlockInput);
    }

    [Fact]
    public void DnsProvider_CleanBrowsingSecurityAndAdult_UseReachableDohBootstrapIp()
    {
        Assert.Contains("185.228.168.168", DnsProvider.CleanBrowsingSecurity.ServerAddresses);
        Assert.Contains("185.228.168.168", DnsProvider.CleanBrowsingAdult.ServerAddresses);
        Assert.Contains(DnsProvider.CleanBrowsingSecurity, DnsProvider.BuiltInPresets);
        Assert.Equal("https://doh.cleanbrowsing.org/doh/security-filter/", DnsProvider.CleanBrowsingSecurity.ServerUrl);
    }

    [Fact]
    public void ProcessPolicyEvaluator_BlocksUsbBootCreators_AndroidEmulators_HyperV_AndRecoveryTools()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var config = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy { LockedUntil = now.AddHours(1) },
            Shields = new ShieldProtectionPolicy
            {
                BlockVirtualizationAndWslWhenLocked = true,
                BlockUsbBootAndDiskToolsWhenLocked = true,
                ProtectRecoveryAndBootEntryWhenLocked = true
            }
        };

        Assert.True(ProcessPolicyEvaluator.Evaluate(new ProcessInspectionInfo(1, "rufus", @"C:\Tools\rufus.exe"), config, now).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(new ProcessInspectionInfo(2, "ventoy2disk", @"C:\Tools\Ventoy2Disk.exe"), config, now).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(new ProcessInspectionInfo(3, "bluestacks", @"C:\Program Files\BlueStacks\HD-Player.exe"), config, now).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(new ProcessInspectionInfo(4, "virtmgmt", @"C:\Windows\System32\virtmgmt.exe"), config, now).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(new ProcessInspectionInfo(5, "bcdedit", @"C:\Windows\System32\bcdedit.exe"), config, now).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(new ProcessInspectionInfo(6, "reagentc", @"C:\Windows\System32\reagentc.exe"), config, now).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(new ProcessInspectionInfo(7, "msconfig", @"C:\Windows\System32\msconfig.exe"), config, now).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(new ProcessInspectionInfo(8, "rstrui", @"C:\Windows\System32\rstrui.exe"), config, now).ShouldTerminate);
    }

    [Fact]
    public void SettingsGuardRules_HidesRecoveryPage_WhenSafeRecoveryProtectionEnabled()
    {
        var config = new PolicyConfiguration
        {
            Shields = new ShieldProtectionPolicy
            {
                ProtectSensitiveSettingsPanesWhenLocked = false,
                ProtectRecoveryAndBootEntryWhenLocked = true
            }
        };

        var vis = SettingsGuardRules.BuildSettingsPageVisibilityValue(config);
        Assert.NotNull(vis);
        Assert.Contains("recovery", vis, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void PolicyEngine_SetShieldsCore_TightensImmediatelyAndQueuesLoosening_ForHardwareBootAndRecoveryShields()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
        var engine = new PolicyEngine();

        var tighten = engine.SetShieldsCore(new ShieldsCoreUpdateDto(
            ServiceDaclHardeningEnabled: false,
            SafeModeRegistrationEnabled: false,
            SystemTimeAndAuthProtectionEnabled: false,
            BlockShellsAndAdminToolsWhenLocked: false,
            LockEnforcementFilesImmutable: false,
            BlockVpnAndProxyAppsWhenLocked: false,
            ProtectSensitiveSettingsPanesWhenLocked: false,
            BlockedSettingsItems: [],
            BlockVirtualizationAndWslWhenLocked: false,
            CliSelfProtectionLevel: CliSelfProtectionLevel.Balanced,
            BlockUsbBootAndDiskToolsWhenLocked: true,
            BlockRemovableUsbStorageWhenLocked: true,
            ProtectRecoveryAndBootEntryWhenLocked: true), t0);

        Assert.True(tighten.AppliedImmediately);
        Assert.True(engine.Configuration.Shields.BlockUsbBootAndDiskToolsWhenLocked);
        Assert.True(engine.Configuration.Shields.BlockRemovableUsbStorageWhenLocked);
        Assert.True(engine.Configuration.Shields.ProtectRecoveryAndBootEntryWhenLocked);

        var loosen = engine.SetShieldsCore(new ShieldsCoreUpdateDto(
            ServiceDaclHardeningEnabled: false,
            SafeModeRegistrationEnabled: false,
            SystemTimeAndAuthProtectionEnabled: false,
            BlockShellsAndAdminToolsWhenLocked: false,
            LockEnforcementFilesImmutable: false,
            BlockVpnAndProxyAppsWhenLocked: false,
            ProtectSensitiveSettingsPanesWhenLocked: false,
            BlockedSettingsItems: [],
            BlockVirtualizationAndWslWhenLocked: false,
            CliSelfProtectionLevel: CliSelfProtectionLevel.Balanced,
            BlockUsbBootAndDiskToolsWhenLocked: false,
            BlockRemovableUsbStorageWhenLocked: false,
            ProtectRecoveryAndBootEntryWhenLocked: false), t0.AddMinutes(1));

        Assert.False(loosen.AppliedImmediately);
        Assert.NotEmpty(engine.PendingChanges);
    }

    [Fact]
    public void PolicyEngine_CreateRecommendedInitialState_EnablesSafeEssentialsWithoutIntrusiveLockouts()
    {
        var recommended = PolicyEngine.CreateRecommendedInitialState();
        var cfg = recommended.Configuration;

        Assert.True(recommended.Cooldown.PermitDirectTightening);
        Assert.Equal(DnsProviderKind.CleanBrowsingFamily, cfg.Dns.Provider.Kind);
        Assert.True(cfg.RemoteLists.Enabled);
        Assert.True(cfg.RemoteLists.AutoSyncEnabled);
        Assert.True(cfg.WebFilter.SafeSearchEnforced);
        Assert.True(cfg.WebFilter.HostsProtectionEnabled);
        Assert.True(cfg.WebFilter.AutoTrustSafeWindowsApps);
        Assert.True(cfg.Shields.SafeModeRegistrationEnabled);
        Assert.True(cfg.Shields.SystemTimeAndAuthProtectionEnabled);
        Assert.True(cfg.Shields.LockEnforcementFilesImmutable);

        // DNS routing & intrusive lockouts stay off by default until opted in or starter setup is clicked.
        Assert.False(cfg.Dns.Enabled);
        Assert.False(cfg.BrowserHardening.ManagedBrowsersEnabled);
        Assert.False(cfg.Shields.DemoteAdminWhileLocked);
        Assert.False(cfg.Shields.BlockShellsAndAdminToolsWhenLocked);
        Assert.False(cfg.AppBlocker.BlockUnsignedOrTamperedApps);
        Assert.False(cfg.Shields.OsTamperLocks.DisableTaskManager);
        Assert.False(cfg.Shields.OsTamperLocks.DisableRegistryTools);
    }

    [Fact]
    public void SettingsGuardRules_SupportsAppScopedRules_AndDoesNotImplicitlyHideProxyOrVpn()
    {
        var encoded = SettingsGuardRules.EncodeRule(SettingsControlLockMode.Block, "Extensions", null, "discord");
        Assert.Equal("block@discord:extensions", encoded);

        var parsed = SettingsGuardRules.ParseRule(encoded);
        Assert.NotNull(parsed);
        Assert.Equal("discord", parsed!.ProcessName);
        Assert.Equal(SettingsControlLockMode.Block, parsed.Mode);
        Assert.Equal("extensions", parsed.TargetTerm);

        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            Shields = new ShieldProtectionPolicy
            {
                ProtectSensitiveSettingsPanesWhenLocked = true,
                SystemTimeAndAuthProtectionEnabled = false,
                ProtectRecoveryAndBootEntryWhenLocked = false,
                BlockedSettingsItems = [encoded]
            }
        };

        // App-scoped rules must NOT hide Windows Settings pages and Dns.Enabled must NOT implicitly hide Proxy/VPN.
        var vis = SettingsGuardRules.BuildSettingsPageVisibilityValue(config);
        Assert.Null(vis);

        // Matching target process is blocked; other processes are left alone.
        var matchDecision = SettingsGuardRules.EvaluateUiInteraction(
            new SettingsUiElementInfo("Discord", "Discord Settings", "Extensions", null, "Button"),
            config.Shields,
            isEnforcementActive: true);
        Assert.True(matchDecision.BlockInput);

        var otherProcDecision = SettingsGuardRules.EvaluateUiInteraction(
            new SettingsUiElementInfo("chrome", "Extensions", "Extensions", null, "Button"),
            config.Shields,
            isEnforcementActive: true);
        Assert.False(otherProcDecision.BlockInput);
    }

    [Fact]
    public void ProcessPolicyEvaluator_MatchesSha256SignerThumbprintAndPathRules_AcrossRenamedExecutables()
    {
        const string sampleSha = "a3f5c0123456789abcdef0123456789abcdef0123456789abcdef0123456789b";
        const string sampleThumb = "0123456789abcdef0123456789abcdef01234567";

        var config = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                AlwaysBlockedAppIdentifiers =
                [
                    $"sha256:{sampleSha}",
                    "signer:Acme Corp",
                    $"thumbprint:{sampleThumb}",
                    @"path:C:\Games\*\client*.exe"
                ],
                FocusModeEnabled = true,
                BlockedAppIdentifiers = ["signer:Spotify AB"],
                NewAppGuard = NewAppGuardMode.DelayBeforeLaunch,
                ApprovedAppIdentifiers = [@"path:C:\Program Files\MyTool\*"]
            }
        };

        Assert.True(ProcessPolicyEvaluator.NeedsSha256Hashing(config));

        var now = DateTimeOffset.UtcNow;
        var renamedBySha = new ProcessInspectionInfo(10, "calc_copy", @"C:\Temp\calc_copy.exe", Sha256Hash: sampleSha);
        Assert.True(ProcessPolicyEvaluator.Evaluate(renamedBySha, config, now).ShouldTerminate);

        var renamedBySigner = new ProcessInspectionInfo(
            11,
            "totally_innocent_name",
            @"C:\Temp\renamed.exe",
            AuthenticodeValid: true,
            AuthenticodeSigner: "CN=Acme Corp, O=Acme Corp, C=US",
            AuthenticodeThumbprint: "other");
        Assert.True(ProcessPolicyEvaluator.Evaluate(renamedBySigner, config, now).ShouldTerminate);

        var renamedByThumb = new ProcessInspectionInfo(
            12,
            "another_name",
            @"C:\Temp\another.exe",
            AuthenticodeValid: true,
            AuthenticodeSigner: "CN=Different Name",
            AuthenticodeThumbprint: sampleThumb);
        Assert.True(ProcessPolicyEvaluator.Evaluate(renamedByThumb, config, now).ShouldTerminate);

        var matchedByPath = new ProcessInspectionInfo(13, "renamed", @"C:\Games\Launcher\client64.exe");
        Assert.True(ProcessPolicyEvaluator.Evaluate(matchedByPath, config, now).ShouldTerminate);

        var focusMatchedSigner = new ProcessInspectionInfo(
            14,
            "music",
            @"C:\Users\me\music.exe",
            AuthenticodeValid: true,
            AuthenticodeSigner: "CN=Spotify AB");
        Assert.True(ProcessPolicyEvaluator.Evaluate(focusMatchedSigner, config, now).ShouldTerminate);

        var approvedByFolder = new ProcessInspectionInfo(15, "devtool", @"C:\Program Files\MyTool\devtool.exe");
        var approvedEval = ProcessPolicyEvaluator.Evaluate(approvedByFolder, config, now);
        Assert.False(approvedEval.ShouldTerminate);
        Assert.False(approvedEval.ShouldQueuePendingApproval);
    }

    [Fact]
    public void WfpFilterPlanBuilder_And_BrowserExtensionParser_PropagateVpnPortsAndFirefoxAmo()
    {
        var wfpPlan = WfpFilterPlanBuilder.Build(
            new DnsPolicy { Enabled = true, BlockVpnTunnelPorts = true },
            [],
            captivePortalGraceActive: false);
        Assert.True(wfpPlan.BlockVpnTunnelPorts);

        var parsed = BrowserExtensionParser.Parse("https://addons.mozilla.org/en-US/firefox/addon/ublock-origin/");
        Assert.NotNull(parsed);
        Assert.Equal(ExtensionStoreKind.FirefoxAddons, parsed!.Store);
        Assert.Equal("firefox:ublock-origin;https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi", parsed.NormalizedRule);
        Assert.Equal("Firefox only", BrowserExtensionParser.DescribeTargetBrowsers(parsed));

        var fxConfig = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                ForcedExtensions = [parsed.NormalizedRule]
            }
        };
        var fxJson = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(fxConfig);
        Assert.Contains("https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi", fxJson);
        Assert.Contains("Install", fxJson);
    }

    [Fact]
    public void SafeSearchDnsCatalog_RewritesAllYandexDomainsToFamilySearch_AndSearchEngineAllowlistBlocksRegionalYandexDomains()
    {
        foreach (var host in new[] { "yandex.com", "www.yandex.com", "yandex.eu", "yandex.ru", "www.yandex.ru", "yandex.com.tr", "ya.ru" })
        {
            Assert.True(SafeSearchDnsCatalog.IsYandexSearchHost(host));
            Assert.Equal(
                SafeSearchDnsCatalog.YandexSafeSearchTarget,
                SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget(host, enforceSafeSearch: true, YouTubeRestrictionMode.Unrestricted));
        }

        var blockedStrict = SearchEngineCatalog.BlockedSearchDomains(
            SearchEngineEnforcementMode.StrictAllowlist,
            SearchEngineCatalog.DefaultApprovedEngineIds);
        foreach (var expectedBlocked in new[] { "yandex.com", "yandex.ru", "yandex.eu", "ya.ru", "yandex.com.tr", "dzen.ru" })
        {
            Assert.Contains(expectedBlocked, blockedStrict);
        }

        // StrictAllowlist blocks yandex.eu at DNS level before SafeSearch CNAME rewrite.
        var dnsStrict = new DnsFilterEngine();
        dnsStrict.UpdateSnapshot(new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true, EnforceSafeSearchAtDns = true },
            WebFilter = new WebFilterPolicy
            {
                SafeSearchEnforced = true,
                SearchEngineMode = SearchEngineEnforcementMode.StrictAllowlist
            }
        });
        Assert.Equal(DnsDecisionKind.BlockSinkhole, dnsStrict.Evaluate("yandex.eu", DnsRecordType.A).Kind);

        // Unrestricted + SafeSearch rewrites yandex.eu to familysearch.yandex.com.
        var dnsUnrestricted = new DnsFilterEngine();
        dnsUnrestricted.UpdateSnapshot(new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true, EnforceSafeSearchAtDns = true },
            WebFilter = new WebFilterPolicy
            {
                SafeSearchEnforced = true,
                SearchEngineMode = SearchEngineEnforcementMode.Unrestricted
            }
        });
        var yandexDecision = dnsUnrestricted.Evaluate("yandex.eu", DnsRecordType.A);
        Assert.Equal(DnsDecisionKind.RewriteSafeSearchCname, yandexDecision.Kind);
        Assert.Equal("familysearch.yandex.com", yandexDecision.SafeSearchTarget);

        // Keyword matcher catches multi-word remote keywords across URL query strings and browser titles.
        var matcher = new CompiledKeywordMatcher(["lana rhoades"]);
        Assert.Equal("lana rhoades", matcher.FindMatch(["https://www.google.com/search?q=lana+rhoades"]));
        Assert.Equal("lana rhoades", matcher.FindMatch(["lana rhoades - Google Search"]));
    }

    [Fact]
    public void Phase1Security_SpoofRejection_YogaDns_CommandLineTamper_And_SafeShift()
    {
        var t0 = new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

        // 1. \CoreGuard\ folder spoofing must NOT protect fake/unsigned binaries when strict unsigned check is active.
        var strictUnsignedConfig = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy { BlockUnsignedOrTamperedApps = true }
        };
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(10, "CoreGuard.Service", @"C:\Users\you\CoreGuard\CoreGuard.Service.exe", AuthenticodeValid: false),
            strictUnsignedConfig, t0).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(11, "CoreGuard.Service", @"C:\Program Files\CoreGuard\Service\CoreGuard.Service.exe", AuthenticodeValid: true),
            strictUnsignedConfig, t0).ShouldTerminate);

        // 2. YogaDNS is blocked when BlockVpnAndProxyAppsWhenLocked is enabled.
        var cfg = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            Shields = new ShieldProtectionPolicy
            {
                BlockVpnAndProxyAppsWhenLocked = true,
                ProtectRecoveryAndBootEntryWhenLocked = true,
                CliSelfProtectionLevel = CliSelfProtectionLevel.Balanced
            }
        };
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(12, "YogaDNS", @"C:\Program Files\YogaDNS\YogaDNS.exe", AuthenticodeValid: true),
            cfg, t0).ShouldTerminate);

        // 3. Command-line tamper checks catch shutdown /o, sc stop CoreGuardService, bcdedit, and w32tm.
        var lockedConfig = cfg with
        {
            Shields = cfg.Shields with
            {
                ServiceDaclHardeningEnabled = true,
                SystemTimeAndAuthProtectionEnabled = true
            }
        };
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(13, "shutdown", @"C:\Windows\System32\shutdown.exe", AuthenticodeValid: true, CommandLine: "shutdown /r /o /f /t 0"),
            lockedConfig, t0).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(14, "sc", @"C:\Windows\System32\sc.exe", AuthenticodeValid: true, CommandLine: "sc stop CoreGuardService"),
            lockedConfig, t0).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(15, "bcdedit", @"C:\Windows\System32\bcdedit.exe", AuthenticodeValid: true, CommandLine: "bcdedit /set {default} safeboot minimal"),
            lockedConfig, t0).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(16, "w32tm", @"C:\Windows\System32\w32tm.exe", AuthenticodeValid: true, CommandLine: "w32tm /unregister"),
            lockedConfig, t0).ShouldTerminate);

        // 4. DateTimeOffset.MaxValue pending change SafeShift clamps without overflowing.
        var change = new PendingChange
        {
            Id = Guid.NewGuid(),
            DeduplicationKey = "dns.enabled",
            Summary = "Disable DNS",
            Severity = PolicyChangeSeverity.Critical,
            RequestedAt = t0,
            ReadyAt = DateTimeOffset.MaxValue.AddMinutes(-5),
            ExpiresAt = DateTimeOffset.MaxValue,
            PayloadJson = "false"
        };
        var shifted = change.ShiftBy(TimeSpan.FromDays(10));
        Assert.Equal(DateTimeOffset.MaxValue, shifted.ReadyAt);
    }

    [Fact]
    public void Phase1Security_PasscodeLockout_ClockFallbackUrls_AppLocker_And_GitlabPresets()
    {
        var t0 = new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
        var engine = new PolicyEngine();
        Assert.True(engine.SetPasscode("secret123", null, t0).AppliedImmediately);

        for (var i = 0; i < 5; i++)
        {
            Assert.False(engine.ClearPasscode("wrong", t0.AddSeconds(i)).AppliedImmediately);
        }

        // 6th attempt even with correct passcode is locked out for 15m.
        var lockedRes = engine.SetPasscode("newpass456", "secret123", t0.AddMinutes(2));
        Assert.False(lockedRes.AppliedImmediately);
        Assert.Contains("Too many failed passcode attempts", lockedRes.Message, StringComparison.OrdinalIgnoreCase);

        // Online clock probes must use HTTPS endpoints only (never plaintext HTTP) and require >= 2 sample quorum.
        Assert.NotEmpty(OnlineClockVerifier.DefaultTimeProbeUrls);
        Assert.All(OnlineClockVerifier.DefaultTimeProbeUrls, u => Assert.StartsWith("https://", u, StringComparison.OrdinalIgnoreCase));
        Assert.False(OnlineClockVerifier.EvaluateSamples([t0], t0).Verified);

        // Enterprise AppLocker includes Exe + Script + Msi and skips invalid deny hashes.
        var xml = AppLockerPolicyBuilder.BuildXml(
            new PolicyConfiguration
            {
                Shields = new ShieldProtectionPolicy
                {
                    AppLocker = new AppLockerOptions
                    {
                        Mode = AppLockerEnforcementMode.Enforce,
                        BlockUnmanagedBrowsers = true,
                        BlockShellsAndAdminTools = true,
                        CustomDenyPaths = [@"C:\Games\*"],
                        CustomAllowPaths = [@"C:\Tools\Allowed\*"],
                        CustomDenyHashes = [new AppLockerHashRule("not-a-valid-hash", "bad-hash.exe", 4096)]
                    }
                },
                AppBlocker = new AppBlockerPolicy
                {
                    AlwaysBlockedAppIdentifiers = [@"path:C:\Blocked\app.exe", "sha256:short"]
                }
            });
        Assert.Contains("<RuleCollection Type=\"Exe\"", xml);
        Assert.Contains("<RuleCollection Type=\"Script\"", xml);
        Assert.Contains("<RuleCollection Type=\"Msi\"", xml);
        Assert.Contains(@"%WINDIR%\Temp\*", xml);
        Assert.Contains(@"C:\Blocked\app.exe", xml);
        Assert.DoesNotContain("bad-hash.exe", xml);

        // BlockerLab migration & InstallerSha256 + Element Picker preset keys.
        Assert.Equal("blockerlab/coreguard-windows", ReleaseSignatureVerifier.OfficialGitlabProject);
        var manifest = new ReleaseManifest(
            "1.2.3",
            1,
            "abc",
            "def",
            "ghi",
            t0.ToString("O"),
            ReleaseSignatureVerifier.OfficialGitlabProject,
            "inst");
        Assert.Equal("inst", manifest.InstallerSha256);

        var vis = SettingsGuardRules.BuildSettingsPageVisibilityValue(new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            Shields = new ShieldProtectionPolicy
            {
                ProtectSensitiveSettingsPanesWhenLocked = true,
                BlockedSettingsItems = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "proxy", "vpn", "date & time"
                }
            }
        });
        Assert.Contains("network-proxy", vis);
        Assert.Contains("network-vpn", vis);
        Assert.Contains("dateandtime", vis);
    }

    [Fact]
    public void ClockTamperReconciliation_RollsBackVmSleepResume_ConfirmsFakeForwardJump_AndMigratesLegacyRemoteUrl()
    {
        var t0 = new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);

        // 1. VM Suspend/Resume (+8h same-boot jump while GetTickCount64 paused) -> rolled back when online consensus matches wall clock.
        var vmEngine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromHours(4) }
        };
        vmEngine.DefendClockTamper(new SystemBootClockReading("kboot-1", 10_000, t0));
        var sub = vmEngine.SubmitChange("web:domains", "Allow domain", ChangeDirection.Loosening, PolicyChangeSeverity.Standard, "{}", t0);
        var originalReady = sub.QueuedChange!.ReadyAt;
        var originalExpires = sub.QueuedChange!.ExpiresAt;

        var resumedAt = t0.AddHours(8);
        var vmJump = vmEngine.DefendClockTamper(new SystemBootClockReading("kboot-1", 15_000, resumedAt));
        Assert.True(vmJump.TamperDetected);
        Assert.True(vmJump.RequiresOnlineVerification);
        Assert.True(vmEngine.PendingChanges[0].TentativeForwardShift > TimeSpan.FromHours(7.9));
        Assert.True(vmEngine.PendingChanges[0].ReadyAt > originalReady.AddHours(7.9));

        var tamperConfirmed = vmEngine.ReconcileOnlineClockConsensus(resumedAt, resumedAt.AddSeconds(-2), 16_000, "kboot-1");
        Assert.False(tamperConfirmed);
        Assert.Equal(originalReady, vmEngine.PendingChanges[0].ReadyAt);
        Assert.Equal(originalExpires, vmEngine.PendingChanges[0].ExpiresAt);
        Assert.Equal(TimeSpan.Zero, vmEngine.PendingChanges[0].TentativeForwardShift);
        Assert.Equal(0, vmEngine.PruneExpiredPendingChanges(resumedAt));
        Assert.Single(vmEngine.PendingChanges);
        // Pending changes never auto-expire even past 24 hours.
        Assert.Equal(0, vmEngine.PruneExpiredPendingChanges(t0.AddHours(25)));
        Assert.Single(vmEngine.PendingChanges);

        // 2. Real offline forward tamper (+2h ahead of real UTC) -> confirmed & retained until ReconcileAuthorizedClockSync fixes OS clock.
        var cheatEngine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromHours(4) }
        };
        cheatEngine.DefendClockTamper(new SystemBootClockReading("kboot-2", 10_000, t0));
        cheatEngine.SubmitChange("dns:disable", "Disable DNS", ChangeDirection.Loosening, PolicyChangeSeverity.Standard, "{}", t0);
        var forgedWall = t0.AddHours(2);
        Assert.True(cheatEngine.DefendClockTamper(new SystemBootClockReading("kboot-2", 15_000, forgedWall)).RequiresOnlineVerification);
        Assert.True(cheatEngine.ReconcileOnlineClockConsensus(forgedWall, t0.AddSeconds(5), 16_000, "kboot-2"));
        Assert.False(cheatEngine.PendingChanges[0].IsReady(forgedWall));

        // Synchronizing OS clock back down from forgedWall -> real t0.AddSeconds(5) translates ReadyAt to real UTC frame cleanly.
        cheatEngine.ReconcileAuthorizedClockSync(forgedWall, t0.AddSeconds(5), 17_000, "kboot-2");
        var postSyncEval = cheatEngine.DefendClockTamper(new SystemBootClockReading("kboot-2", 18_000, t0.AddSeconds(6)));
        Assert.False(postSyncEval.TamperDetected);
        Assert.Equal(t0.AddMinutes(15), cheatEngine.PendingChanges[0].ReadyAt, TimeSpan.FromSeconds(10));

        // 3. SettingsGuardRules matches Win11 AutomationId without spaces & detects LockOn time rule.
        var shields = new ShieldProtectionPolicy
        {
            ProtectSensitiveSettingsPanesWhenLocked = true,
            BlockedSettingsItems = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "lock_on:set time automatically"
            }
        };
        Assert.True(SettingsGuardRules.HasLockOnTimeRule(shields));
        var toggleDecision = SettingsGuardRules.EvaluateUiInteraction(
            new SettingsUiElementInfo(
                "SystemSettings",
                "Settings",
                "On",
                "SystemSettings_DateAndTime_SetTimeAutomatically_ToggleSwitch",
                null,
                ToggleIsOn: true),
            shields,
            isEnforcementActive: true);
        Assert.True(toggleDecision.BlockInput);

        // 4. PolicyEngineJson migrates legacy gitlab.com/blockerguy/coredpc remote lists BaseUrl -> blockerlab/coredpc.
        var legacyEngine = new PolicyEngine();
        legacyEngine.Configuration = legacyEngine.Configuration with
        {
            RemoteLists = legacyEngine.Configuration.RemoteLists with
            {
                BaseUrl = "https://gitlab.com/blockerguy/coredpc/-/raw/main/lists"
            }
        };
        var legacyJson = PolicyEngineJson.SerializeState(legacyEngine);
        var migrated = PolicyEngineJson.DeserializeState(legacyJson);
        Assert.Equal(CoreGuardConstants.DefaultRemoteListsBaseUrl, migrated.Configuration.RemoteLists.BaseUrl);
    }

    [Fact]
    public void AutoApplyPendingChanges_24HourWindow_And_FolderProtectionHardening()
    {
        var t0 = new DateTimeOffset(2026, 12, 2, 12, 0, 0, TimeSpan.Zero);
        var engine = new PolicyEngine();
        Assert.Equal(TimeSpan.FromHours(24), CooldownSettings.ConfirmationWindow);

        Assert.False(ResourceProtectionPolicy.IsSafeProtectableFolderPath(@"C:\Program Files\CoreGuard"));
        Assert.False(ResourceProtectionPolicy.IsSafeProtectableFolderPath(@"C:\Program Files (x86)\CoreGuard\Sub"));
        Assert.False(ResourceProtectionPolicy.IsSafeProtectableFolderPath(@"C:\ProgramData\CoreGuard"));
        Assert.True(ResourceProtectionPolicy.IsSafeProtectableFolderPath(@"C:\Users\Public\SafeVault"));

        engine.ProtectFolder(@"C:\Users\Public\SafeVault", "SafeVault", FolderProtectionMode.StrictImmutableVault, t0);
        engine.ProtectApp(@"C:\Tools\SampleApp.exe", "SampleApp", immutable: true, pinnedThumbprint: "AABBCCDD", t0);
        engine.SetDemoteAdminWhileLocked(true, t0);
        engine.SetDnsEnabled(true, t0);

        var protectedAppId = engine.Configuration.ResourceProtection.ProtectedApps[0].Id;
        var folderWin = engine.GrantFolderUpdateWindow(@"C:\Users\Public\SafeVault", 15, t0);
        var appWin = engine.GrantAppUpdateWindow(protectedAppId, 15, t0);
        var adminWin = engine.RequestTemporaryAdminWindow(15, t0);
        var manualDnsOff = engine.SetDnsEnabled(false, t0);

        Assert.True(folderWin.QueuedChange!.AutoApplyWhenReady);
        Assert.True(appWin.QueuedChange!.AutoApplyWhenReady);
        Assert.True(adminWin.QueuedChange!.AutoApplyWhenReady);
        Assert.False(manualDnsOff.QueuedChange!.AutoApplyWhenReady);

        // Once cooldown ready time elapses (before 24h expiry), only auto-apply items apply automatically.
        var applied = engine.ApplyReadyAutoPendingChanges(t0.AddHours(5));
        Assert.Equal(3, applied);
        Assert.NotNull(engine.Configuration.ResourceProtection.ProtectedFolders[0].UpdateWindowUntil);
        Assert.NotNull(engine.Configuration.ResourceProtection.ProtectedApps[0].UpdateWindowUntil);
        Assert.NotNull(engine.Configuration.Shields.TemporaryAdminWindowUntil);

        // Manual loosening remains pending across the 24h confirmation window until explicitly confirmed.
        Assert.Single(engine.PendingChanges);
        Assert.Equal(manualDnsOff.QueuedChange.Id, engine.PendingChanges[0].Id);
        Assert.True(engine.Configuration.Dns.Enabled);
        Assert.True(engine.ConfirmPendingChange(manualDnsOff.QueuedChange.Id, t0.AddHours(5)).Succeeded);
        Assert.False(engine.Configuration.Dns.Enabled);
    }

    [Fact]
    public void AutoMultiIdentityTokens_SetTimeZoneTamper_FirefoxGeckoExtension_And_FullBackupImport()
    {
        var t0 = new DateTimeOffset(2026, 12, 2, 12, 0, 0, TimeSpan.Zero);

        // 1. Auto multi-identity token blocks renamed copies and blocks impersonated allowlist renames.
        var blockConfig = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                AlwaysBlockedAppIdentifiers =
                [
                    @"auto:signer=Distraction Corp|sha256=deadbeef1234|path=C:\Program Files\Distract\*|name=distract"
                ],
                ApprovedAppIdentifiers =
                [
                    @"auto:signer=Trusted IDE Inc|sha256=cafebabe5678|path=C:\Program Files\TrustedIDE\*|name=trustedide"
                ]
            },
            BrowserHardening = new BrowserHardeningPolicy { ManagedBrowsersEnabled = true, BlockEmbeddedWebViewApps = true },
            Shields = new ShieldProtectionPolicy { SystemTimeAndAuthProtectionEnabled = true }
        };

        var renamedBlocked = new ProcessInspectionInfo(
            ProcessId: 101,
            ProcessName: "totallynotdistract",
            ExecutablePath: @"C:\Users\Test\Desktop\totallynotdistract.exe",
            AuthenticodeValid: true,
            AuthenticodeSigner: "CN=Distraction Corp",
            Sha256Hash: "deadbeef1234");
        var blockDecision = ProcessPolicyEvaluator.Evaluate(renamedBlocked, blockConfig, t0);
        Assert.True(blockDecision.ShouldTerminate);

        var impersonatedAllowed = new ProcessInspectionInfo(
            ProcessId: 102,
            ProcessName: "trustedide",
            ExecutablePath: @"C:\Temp\FakeIDE\trustedide.exe",
            OriginalFileName: "trustedide.exe",
            AuthenticodeValid: false,
            HasWebView2Engine: true,
            Sha256Hash: "000011112222");
        var allowBypassDecision = ProcessPolicyEvaluator.Evaluate(impersonatedAllowed, blockConfig, t0);
        Assert.True(allowBypassDecision.ShouldTerminate);

        // 2. Set-TimeZone CLI tamper is terminated when clock & timezone protection is active.
        var tzShell = new ProcessInspectionInfo(
            ProcessId: 103,
            ProcessName: "powershell",
            ExecutablePath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            CommandLine: "powershell.exe -Command \"Set-TimeZone -Id 'UTC'\"");
        var tzDecision = ProcessPolicyEvaluator.Evaluate(tzShell, blockConfig, t0);
        Assert.True(tzDecision.ShouldTerminate);

        // 3. Bare Gecko {uuid} parses as FirefoxAddons, and BuildFirefoxPoliciesJson writes force_installed + install_url.
        var parsedGuid = BrowserExtensionParser.Parse("{e7476172-097c-4b77-b56e-f5650945d51c}");
        Assert.NotNull(parsedGuid);
        Assert.Equal(ExtensionStoreKind.FirefoxAddons, parsedGuid!.Store);

        var ffConfig = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                ForcedExtensions =
                [
                    "firefox:{e7476172-097c-4b77-b56e-f5650945d51c};https://addons.mozilla.org/firefox/downloads/file/123/ext.xpi"
                ]
            }
        };
        var ffJson = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(ffConfig);
        Assert.Contains("force_installed", ffJson, StringComparison.Ordinal);
        Assert.Contains("https://addons.mozilla.org/firefox/downloads/file/123/ext.xpi", ffJson, StringComparison.Ordinal);
        Assert.Contains("{e7476172-097c-4b77-b56e-f5650945d51c}", ffJson, StringComparison.Ordinal);

        // 4. Full ImportBackup tightens BrowserHardening, AppBlocker, Shields, and BlockNotificationMode immediately.
        var source = new PolicyEngine();
        source.SetBlockNotificationMode(BlockNotificationMode.Detailed, t0);
        source.SetBrowserHardening(
            new BrowserHardeningPolicy { ManagedBrowsersEnabled = true, DisableIncognito = true },
            t0);
        source.SetAppBlocker(
            new AppBlockerUpdateDto(
                NewAppGuardMode.DelayBeforeLaunch,
                ["discord"],
                ["spotify"],
                ["code"],
                FocusModeEnabled: true,
                BlockUnsignedOrTamperedApps: false),
            t0);
        var backup = source.ExportBackup(t0);

        var target = new PolicyEngine();
        var importRes = target.ImportBackup(backup, t0);
        Assert.True(importRes.AppliedCount >= 3);
        Assert.Equal(BlockNotificationMode.Detailed, target.Configuration.BlockNotificationMode);
        Assert.True(target.Configuration.BrowserHardening.DisableIncognito);
        Assert.True(target.Configuration.AppBlocker.FocusModeEnabled);
        Assert.Contains("discord", target.Configuration.AppBlocker.AlwaysBlockedAppIdentifiers);
    }

    [Fact]
    public void SharedHostDohPathBypass_ScopesActiveUpstreamToServiceOnly_AndSinkholesDohHostnames()
    {
        var strictDns = new DnsPolicy
        {
            Enabled = true,
            Provider = DnsProvider.CleanBrowsingFamily,
            FirewallMode = FirewallMode.StrictAntiBypass
        };

        var plan = WfpFilterPlanBuilder.Build(strictDns, [], captivePortalGraceActive: false);
        Assert.True(plan.ScopeUpstreamDohToServiceOnly);
        Assert.Contains(IPAddress.Parse("185.228.168.168"), plan.PermittedUpstreamDnsIps);
        Assert.DoesNotContain(IPAddress.Parse("185.228.168.168"), plan.BlockedDohIpv4);
        Assert.Contains(IPAddress.Parse("185.228.168.9"), plan.BlockedDohIpv4);
        Assert.Contains(IPAddress.Parse("185.228.168.10"), plan.BlockedDohIpv4);

        var disabledDns = new DnsPolicy
        {
            Enabled = false,
            FirewallMode = FirewallMode.Standard,
            BlockVpnTunnelPorts = true
        };
        var disabledPlan = WfpFilterPlanBuilder.Build(disabledDns, [], captivePortalGraceActive: false);
        Assert.False(disabledPlan.ScopeUpstreamDohToServiceOnly);

        var filter = new DnsFilterEngine();
        filter.UpdateSnapshot(new PolicyConfiguration
        {
            Dns = strictDns
        });

        Assert.Equal(DnsDecisionKind.BlockSinkhole, filter.Evaluate("doh.cleanbrowsing.org").Kind);
        Assert.Equal(DnsDecisionKind.BlockSinkhole, filter.Evaluate("dns.nextdns.io").Kind);
        Assert.Equal(DnsDecisionKind.ForwardUpstream, filter.Evaluate("example.com").Kind);
    }

    [Fact]
    public void ProcessPolicyEvaluator_SparesVerifiedMicrosoftInboxWebViewApps_WhileBlockingSpoofedOrExplicitlyBlockedOnes()
    {
        var now = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
        var config = new PolicyConfiguration
        {
            WebFilter = new WebFilterPolicy { AutoTrustSafeWindowsApps = true },
            BrowserHardening = new BrowserHardeningPolicy { BlockEmbeddedWebViewApps = true }
        };

        // Windows Widgets & Microsoft Copilot under TrustedInstaller-protected WindowsApps are spared.
        var widgets = new ProcessInspectionInfo(
            301,
            "Widgets",
            @"C:\Program Files\WindowsApps\MicrosoftWindows.Client.WebExperience_524.1000.0.0_x64__cw5n1h2txyewy\Dashboard\Widgets.exe",
            AuthenticodeValid: true,
            AuthenticodeSigner: "CN=Microsoft Windows, O=Microsoft Corporation",
            PackageFamilyName: "MicrosoftWindows.Client.WebExperience_cw5n1h2txyewy",
            HasWebView2Engine: true);
        Assert.False(ProcessPolicyEvaluator.Evaluate(widgets, config, now).ShouldTerminate);

        var copilot = new ProcessInspectionInfo(
            302,
            "Copilot",
            @"C:\Program Files\WindowsApps\Microsoft.Copilot_1.0.0.0_arm64__8wekyb3d8bbwe\Copilot.exe",
            AuthenticodeValid: true,
            AuthenticodeSigner: "CN=Microsoft Corporation",
            PackageFamilyName: "Microsoft.Copilot_8wekyb3d8bbwe",
            HasWebView2Engine: true,
            SignatureStatus: SignatureVerificationStatus.Valid);
        Assert.False(ProcessPolicyEvaluator.Evaluate(copilot, config, now).ShouldTerminate);

        // Unsigned binary inside Microsoft WindowsApps package folder MUST be blocked (no blind path exemption).
        var unsignedCopilot = copilot with
        {
            AuthenticodeValid = false,
            AuthenticodeSigner = null,
            SignatureStatus = SignatureVerificationStatus.Unsigned
        };
        Assert.True(ProcessPolicyEvaluator.Evaluate(unsignedCopilot, config, now).ShouldTerminate);

        // Spoofed binary outside WindowsApps with WebView2 is strictly blocked.
        var spoofed = new ProcessInspectionInfo(
            303,
            "Widgets",
            @"C:\Temp\Widgets.exe",
            HasWebView2Engine: true);
        Assert.True(ProcessPolicyEvaluator.Evaluate(spoofed, config, now).ShouldTerminate);

        // Explicit AlwaysBlockedApps still overrides and blocks Widgets if desired.
        var explicitBlockConfig = config with
        {
            AppBlocker = new AppBlockerPolicy
            {
                AlwaysBlockedAppIdentifiers = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "widgets" }
            }
        };
        Assert.True(ProcessPolicyEvaluator.Evaluate(widgets, explicitBlockConfig, now).ShouldTerminate);
    }

    [Fact]
    public void RemoteKeywordFilter_ExcludesNoisyAndUnder3CharTerms_WhilePreservingExplicitAdultKeywords()
    {
        Assert.True(RemoteKeywordFilter.ShouldExcludeRemoteKeyword("mofo"));
        Assert.True(RemoteKeywordFilter.ShouldExcludeRemoteKeyword("Bikini Bottom"));
        Assert.True(RemoteKeywordFilter.ShouldExcludeRemoteKeyword("la perla"));
        Assert.True(RemoteKeywordFilter.ShouldExcludeRemoteKeyword("LaPerla"));
        Assert.True(RemoteKeywordFilter.ShouldExcludeRemoteKeyword("ab"));
        Assert.True(RemoteKeywordFilter.ShouldExcludeRemoteKeyword("  "));

        Assert.False(RemoteKeywordFilter.ShouldExcludeRemoteKeyword("xxx"));
        Assert.False(RemoteKeywordFilter.ShouldExcludeRemoteKeyword("pornography"));
        Assert.False(RemoteKeywordFilter.ShouldExcludeRemoteKeyword("adultkeyword1"));
    }

    [Fact]
    public void PolicyEngine_ScanTypedTextFields_EnforcesAsymmetricCooldown()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromHours(4) }
        };
        Assert.True(engine.Configuration.WebFilter.ScanTypedTextFields);

        // Activate restrictions first so loosening queues cooldown.
        var tightenFilter = engine.SetWebFilter(
            engine.Configuration.WebFilter with
            {
                BlockedKeywords = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "badword" },
                ScanTypedTextFields = true
            },
            t0);
        Assert.True(tightenFilter.AppliedImmediately);

        // Turning off ScanTypedTextFields is loosening -> queued behind Standard cooldown.
        var disableTypedScan = engine.SetWebFilter(
            engine.Configuration.WebFilter with { ScanTypedTextFields = false },
            t0.AddSeconds(1));
        Assert.False(disableTypedScan.AppliedImmediately);
        Assert.NotNull(disableTypedScan.QueuedChange);
        Assert.True(engine.Configuration.WebFilter.ScanTypedTextFields);

        var confirmed = engine.ConfirmPendingChange(disableTypedScan.QueuedChange!.Id, disableTypedScan.QueuedChange.ReadyAt);
        Assert.True(confirmed.Succeeded);
        Assert.False(engine.Configuration.WebFilter.ScanTypedTextFields);

        // Turning it back ON tightens -> applies immediately.
        var reenable = engine.SetWebFilter(
            engine.Configuration.WebFilter with { ScanTypedTextFields = true },
            disableTypedScan.QueuedChange.ReadyAt.AddSeconds(1));
        Assert.True(reenable.AppliedImmediately);
        Assert.True(engine.Configuration.WebFilter.ScanTypedTextFields);
    }

    [Fact]
    public void BrowserExtensions_SupportPluckyLiteAdGuardBlockSiteAndBlocksiPresets()
    {
        var pluckyUri = BrowserExtensionParser.Parse("extension://mbiehjpcjnckjbpegnahbjgeddpmeigj/");
        Assert.NotNull(pluckyUri);
        Assert.Equal(ExtensionStoreKind.BuiltInPreset, pluckyUri!.Store);
        Assert.Equal("Plucky Lite", pluckyUri.NormalizedRule);

        var config = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                ForcedExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "Plucky Lite",
                    "AdGuard AdBlocker",
                    "BlockSite",
                    "Blocksi AI Web Filter"
                }
            }
        };

        var chromePlan = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Chrome);
        Assert.Contains(chromePlan.ExtensionInstallForcelist, x => x.StartsWith("bgnkhhnnamicmpeenaelnjfhikgbkllg;", StringComparison.Ordinal));
        Assert.Contains(chromePlan.ExtensionInstallForcelist, x => x.StartsWith("eiimnmioipafcokbfikbljfdeojpcgbh;", StringComparison.Ordinal));
        Assert.Contains(chromePlan.ExtensionInstallForcelist, x => x.StartsWith("celjchjgliegnlalhjegfcaacphgdkij;", StringComparison.Ordinal));
        Assert.DoesNotContain(chromePlan.ExtensionInstallForcelist, x => x.StartsWith("mbiehjpcjnckjbpegnahbjgeddpmeigj;", StringComparison.Ordinal));

        var edgePlan = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Edge);
        Assert.Contains(edgePlan.ExtensionInstallForcelist, x => x == $"mbiehjpcjnckjbpegnahbjgeddpmeigj;{BrowserExtensionParser.EdgeUpdateUrl}");

        var firefoxJson = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(config);
        Assert.Contains("adguardadblocker@adguard.com", firefoxJson, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void PolicyEngine_SetShieldsCore_TighteningWithCommaRuleAppliesImmediately()
    {
        var t0 = new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);
        var engine = new PolicyEngine();

        var initialDto = new ShieldsCoreUpdateDto(
            ServiceDaclHardeningEnabled: false,
            SafeModeRegistrationEnabled: true,
            SystemTimeAndAuthProtectionEnabled: true,
            BlockShellsAndAdminToolsWhenLocked: true,
            LockEnforcementFilesImmutable: true,
            BlockVpnAndProxyAppsWhenLocked: true,
            ProtectSensitiveSettingsPanesWhenLocked: true,
            BlockedSettingsItems: ["lock_on:Set time, date and zone", "proxy"],
            BlockVirtualizationAndWslWhenLocked: false,
            CliSelfProtectionLevel: CliSelfProtectionLevel.Balanced);
        Assert.True(engine.SetShieldsCore(initialDto, t0).AppliedImmediately);

        // Tightening another shield while preserving the full comma-containing rule must apply immediately.
        var tightenDto = initialDto with { BlockVirtualizationAndWslWhenLocked = true };
        var res = engine.SetShieldsCore(tightenDto, t0.AddSeconds(5));
        Assert.True(res.AppliedImmediately);
        Assert.True(engine.Configuration.Shields.BlockVirtualizationAndWslWhenLocked);
        Assert.Empty(engine.PendingChanges);
    }

    [Fact]
    public void Release105_SystemCriticalProcesses_InboxWebView2_And_AutoTokenApprovals_AreNeverSelfBricked()
    {
        var now = new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);
        var aggressiveConfig = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                AutoDetectHeuristicBrowsers = true,
                BlockEmbeddedWebViewApps = true
            },
            AppBlocker = new AppBlockerPolicy
            {
                NewAppGuard = NewAppGuardMode.LockCompletely,
                BlockUnsignedOrTamperedApps = true,
                ApprovedAppIdentifiers = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "auto:name=customtool",
                    @"path:C:\Tools\SafeApp.exe"
                }
            },
            Shields = new ShieldProtectionPolicy
            {
                BlockShellsAndAdminToolsWhenLocked = true,
                SystemTimeAndAuthProtectionEnabled = true,
                CliSelfProtectionLevel = CliSelfProtectionLevel.Strict
            }
        };

        // Win11 24H2 ShellHost / LockApp / LogonUI / CredentialUIBroker / TextInputHost / sshd with valid Microsoft catalog/Authenticode signatures must never be terminated.
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(201, "ShellHost", @"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\ShellHost.exe", AuthenticodeValid: true, AuthenticodeSigner: "CN=Microsoft Windows", HasWebView2Engine: true, SignatureStatus: SignatureVerificationStatus.Valid),
            aggressiveConfig, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(202, "LockApp", @"C:\Windows\SystemApps\Microsoft.LockApp_cw5n1h2txyewy\LockApp.exe", AuthenticodeValid: true, AuthenticodeSigner: "CN=Microsoft Windows", HasWebView2Engine: true, SignatureStatus: SignatureVerificationStatus.Valid),
            aggressiveConfig, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(203, "LogonUI", @"C:\Windows\System32\LogonUI.exe", AuthenticodeValid: true, AuthenticodeSigner: "CN=Microsoft Windows", SignatureStatus: SignatureVerificationStatus.Valid),
            aggressiveConfig, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(204, "CredentialUIBroker", @"C:\Windows\System32\CredentialUIBroker.exe", AuthenticodeValid: true, AuthenticodeSigner: "CN=Microsoft Windows", SignatureStatus: SignatureVerificationStatus.Valid),
            aggressiveConfig, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(205, "TextInputHost", @"C:\Windows\SystemApps\MicrosoftWindows.Client.Core_cw5n1h2txyewy\TextInputHost.exe", AuthenticodeValid: true, AuthenticodeSigner: "CN=Microsoft Windows", SignatureStatus: SignatureVerificationStatus.Valid),
            aggressiveConfig, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(206, "sshd", @"C:\Windows\System32\OpenSSH\sshd.exe", AuthenticodeValid: true, AuthenticodeSigner: "CN=Microsoft Windows", SignatureStatus: SignatureVerificationStatus.Valid),
            aggressiveConfig, now).ShouldTerminate);

        // Unsigned or tampered binaries inside %SystemRoot% MUST be blocked (no blind %SystemRoot% exemption).
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(299, "LogonUI", @"C:\Windows\System32\LogonUI.exe", SignatureStatus: SignatureVerificationStatus.Unsigned),
            aggressiveConfig, now).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(298, "ShellHost", @"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\ShellHost.exe", SignatureStatus: SignatureVerificationStatus.Tampered),
            aggressiveConfig, now).ShouldTerminate);

        // WindowsApps inbox UWP apps & shared EdgeWebView2 runtime must be exempt from heuristic/quarantine/WebView2 blocks.
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(207, "wt", @"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.22.0.0_arm64__8wekyb3d8bbwe\wt.exe", AuthenticodeValid: true, HasWebView2Engine: true),
            aggressiveConfig, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(208, "msedgewebview2", @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0.0.0\msedgewebview2.exe", AuthenticodeValid: true, HasEmbeddedBrowserEngine: true, HasWebView2Engine: true),
            aggressiveConfig, now).ShouldTerminate);

        // Approved auto:name= and path: tokens exempt matching binaries even under Heuristic/NewAppGuard/WebView2.
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(209, "customtool", @"C:\Custom\customtool.exe", AuthenticodeValid: true, HasEmbeddedBrowserEngine: true, HasWebView2Engine: true),
            aggressiveConfig, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(210, "SafeApp", @"C:\Tools\SafeApp.exe", AuthenticodeValid: true, HasEmbeddedBrowserEngine: true),
            aggressiveConfig, now).ShouldTerminate);

        // w32tm read-only /query and /resync must not spam blocks, while tamper flags remain blocked.
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(211, "w32tm", @"C:\Windows\System32\w32tm.exe", AuthenticodeValid: true, CommandLine: "w32tm /query /status"),
            aggressiveConfig, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(212, "w32tm", @"C:\Windows\System32\w32tm.exe", AuthenticodeValid: true, CommandLine: "w32tm /resync"),
            aggressiveConfig, now).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(213, "w32tm", @"C:\Windows\System32\w32tm.exe", AuthenticodeValid: true, CommandLine: "w32tm /config /syncfromflags:manual"),
            aggressiveConfig, now).ShouldTerminate);
    }

    [Fact]
    public void Release105_Defaults_EdgeExtensions_And_YouTubeDomainDetection_MatchSpec()
    {
        var cooldownDefaults = new CooldownSettings();
        Assert.Equal(TimeSpan.FromMinutes(15), cooldownDefaults.StandardDelay);
        Assert.Equal(TimeSpan.FromMinutes(15), cooldownDefaults.CriticalMinimumDelay);
        Assert.Equal(TimeSpan.FromMinutes(15), cooldownDefaults.EffectiveDelay(PolicyChangeSeverity.Standard));
        Assert.Equal(TimeSpan.FromMinutes(15), cooldownDefaults.EffectiveDelay(PolicyChangeSeverity.Critical));

        var configDefaults = new PolicyConfiguration();
        Assert.Equal(KeywordBlockingScope.BrowsersOnly, configDefaults.WebFilter.KeywordScope);

        Assert.True(SafeSearchDnsCatalog.IsYouTubeDomain("www.youtube.com"));
        Assert.True(SafeSearchDnsCatalog.IsYouTubeDomain("music.youtube.com"));
        Assert.True(SafeSearchDnsCatalog.IsYouTubeDomain("youtu.be"));
        Assert.True(SafeSearchDnsCatalog.IsYouTubeDomain("youtubei.googleapis.com"));
        Assert.False(SafeSearchDnsCatalog.IsYouTubeDomain("www.google.com"));

        var extConfig = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                ForcedExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "uBlock Origin Lite",
                    "AdGuard AdBlocker",
                    "BlockSite",
                    "Blocksi AI Web Filter"
                }
            }
        };

        var edgePlan = BrowserPolicyPayloadBuilder.BuildChromiumPlan(extConfig, ManagedBrowserKind.Edge);
        Assert.Contains(edgePlan.ExtensionInstallForcelist, x => x == $"pdffkfellgipmhklpdmokmckkkfcopbh;{BrowserExtensionParser.EdgeUpdateUrl}");
        Assert.Contains(edgePlan.ExtensionInstallForcelist, x => x == $"{BrowserExtensionParser.UBlockOriginLiteEdgeExtensionId};{BrowserExtensionParser.EdgeUpdateUrl}");
        Assert.Contains(edgePlan.ExtensionInstallForcelist, x => x == $"eiimnmioipafcokbfikbljfdeojpcgbh;{BrowserExtensionParser.ChromeUpdateUrl}");
        Assert.Contains(edgePlan.ExtensionInstallForcelist, x => x == $"celjchjgliegnlalhjegfcaacphgdkij;{BrowserExtensionParser.ChromeUpdateUrl}");
    }

    [Fact]
    public void CompositeSetters_RebasePendingLooseningOnOtherFieldTighten_AndMergeMultipleLoosenings()
    {
        var t0 = new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings
            {
                StandardDelay = TimeSpan.FromMinutes(15),
                CriticalMinimumDelay = TimeSpan.FromMinutes(15)
            }
        };

        // 1. SetShieldsCore: queue loosening A, then tighten B -> pending A must survive with its original ReadyAt and rebased B.
        var shieldsInit = new ShieldsCoreUpdateDto(
            ServiceDaclHardeningEnabled: true,
            SafeModeRegistrationEnabled: true,
            SystemTimeAndAuthProtectionEnabled: true,
            BlockShellsAndAdminToolsWhenLocked: true,
            LockEnforcementFilesImmutable: false,
            BlockVpnAndProxyAppsWhenLocked: false,
            ProtectSensitiveSettingsPanesWhenLocked: true,
            BlockedSettingsItems: ["proxy"]);
        Assert.True(engine.SetShieldsCore(shieldsInit, t0).AppliedImmediately);

        var shieldsLoosenA = engine.SetShieldsCore(shieldsInit with { ServiceDaclHardeningEnabled = false }, t0.AddMinutes(1));
        Assert.False(shieldsLoosenA.AppliedImmediately);
        var pendShieldId = shieldsLoosenA.QueuedChange!.Id;
        var pendShieldReady = shieldsLoosenA.QueuedChange!.ReadyAt;

        // UI resets ServiceDaclHardeningEnabled back to active true, user tightens BlockVpnAndProxyAppsWhenLocked = true.
        var shieldsTightenB = engine.SetShieldsCore(shieldsInit with { BlockVpnAndProxyAppsWhenLocked = true }, t0.AddMinutes(2));
        Assert.True(shieldsTightenB.AppliedImmediately);
        Assert.True(engine.Configuration.Shields.BlockVpnAndProxyAppsWhenLocked);
        var survivingShield = Assert.Single(engine.PendingChanges, p => p.DeduplicationKey == "shields.core");
        Assert.Equal(pendShieldId, survivingShield.Id);
        Assert.Equal(pendShieldReady, survivingShield.ReadyAt);

        // User also queues loosening of BlockShellsAndAdminToolsWhenLocked (while UI still shows ServiceDaclHardeningEnabled = true) -> both must merge.
        var shieldsLoosenC = engine.SetShieldsCore(
            shieldsInit with { BlockVpnAndProxyAppsWhenLocked = true, BlockShellsAndAdminToolsWhenLocked = false },
            t0.AddMinutes(3));
        Assert.False(shieldsLoosenC.AppliedImmediately);
        Assert.True(engine.ConfirmPendingChange(pendShieldId, shieldsLoosenC.QueuedChange!.ReadyAt.AddSeconds(1)).Succeeded);
        Assert.False(engine.Configuration.Shields.ServiceDaclHardeningEnabled);
        Assert.False(engine.Configuration.Shields.BlockShellsAndAdminToolsWhenLocked);
        Assert.True(engine.Configuration.Shields.BlockVpnAndProxyAppsWhenLocked);

        // 2. SetWebFilter: queue domain removal, then add keyword -> pending removal survives & confirmed filter keeps new keyword.
        var webInit = new WebFilterPolicy
        {
            BlockedDomains = new HashSet<string>(["bad.example"], StringComparer.OrdinalIgnoreCase),
            BlockedKeywords = new HashSet<string>(["kw1"], StringComparer.OrdinalIgnoreCase)
        };
        Assert.True(engine.SetWebFilter(webInit, t0).AppliedImmediately);
        var webLoosen = engine.SetWebFilter(webInit with { BlockedDomains = [] }, t0.AddMinutes(1));
        Assert.False(webLoosen.AppliedImmediately);
        var webPendId = webLoosen.QueuedChange!.Id;

        Assert.True(engine.SetWebFilter(
            webInit with { BlockedKeywords = new HashSet<string>(["kw1", "kw2"], StringComparer.OrdinalIgnoreCase) },
            t0.AddMinutes(2)).AppliedImmediately);
        Assert.Contains(engine.PendingChanges, p => p.Id == webPendId);
        Assert.True(engine.ConfirmPendingChange(webPendId, webLoosen.QueuedChange.ReadyAt.AddSeconds(1)).Succeeded);
        Assert.Empty(engine.Configuration.WebFilter.BlockedDomains);
        Assert.Contains("kw2", engine.Configuration.WebFilter.BlockedKeywords);

        // 3. SetBrowserHardening: queue DisableIncognito=false, then tighten DisableDeveloperTools=true -> pending survives.
        var brInit = new BrowserHardeningPolicy { ManagedBrowsersEnabled = true, DisableIncognito = true, DisableDeveloperTools = false };
        Assert.True(engine.SetBrowserHardening(brInit, t0).AppliedImmediately);
        var brLoosen = engine.SetBrowserHardening(brInit with { DisableIncognito = false }, t0.AddMinutes(1));
        Assert.False(brLoosen.AppliedImmediately);
        var brPendId = brLoosen.QueuedChange!.Id;

        Assert.True(engine.SetBrowserHardening(brInit with { DisableDeveloperTools = true }, t0.AddMinutes(2)).AppliedImmediately);
        Assert.Contains(engine.PendingChanges, p => p.Id == brPendId);
        Assert.True(engine.ConfirmPendingChange(brPendId, brLoosen.QueuedChange.ReadyAt.AddSeconds(1)).Succeeded);
        Assert.False(engine.Configuration.BrowserHardening.DisableIncognito);
        Assert.True(engine.Configuration.BrowserHardening.DisableDeveloperTools);

        // 4. SetAppBlocker: queue FocusModeEnabled=false, then add always-blocked app -> pending survives.
        var appInit = new AppBlockerUpdateDto(NewAppGuardMode.Off, ["app1.exe"], [], [], FocusModeEnabled: true);
        Assert.True(engine.SetAppBlocker(appInit, t0).AppliedImmediately);
        var appLoosen = engine.SetAppBlocker(appInit with { FocusModeEnabled = false }, t0.AddMinutes(1));
        Assert.False(appLoosen.AppliedImmediately);
        var appPendId = appLoosen.QueuedChange!.Id;

        Assert.True(engine.SetAppBlocker(appInit with { AlwaysBlockedAppIdentifiers = ["app1.exe", "app2.exe"] }, t0.AddMinutes(2)).AppliedImmediately);
        Assert.Contains(engine.PendingChanges, p => p.Id == appPendId);
        Assert.True(engine.ConfirmPendingChange(appPendId, appLoosen.QueuedChange.ReadyAt.AddSeconds(1)).Succeeded);
        Assert.False(engine.Configuration.AppBlocker.FocusModeEnabled);
        Assert.Contains("app2.exe", engine.Configuration.AppBlocker.AlwaysBlockedAppIdentifiers);
    }

    [Fact]
    public void SettingsGuardRules_GranularVisibility_KeepsWifiAndWindowsUpdateIndependentFromVpnAndRecovery()
    {
        var vpnAndRecoveryOnly = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            Shields = new ShieldProtectionPolicy
            {
                ProtectSensitiveSettingsPanesWhenLocked = true,
                BlockedSettingsItems = new HashSet<string>(["vpn", "recovery"], StringComparer.OrdinalIgnoreCase)
            }
        };

        var visOnly = SettingsGuardRules.BuildSettingsPageVisibilityValue(vpnAndRecoveryOnly);
        Assert.NotNull(visOnly);
        Assert.Contains("network-vpn", visOnly, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("recovery", visOnly, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("network-wifisettings", visOnly, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("network-ethernet", visOnly, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("windowsupdate", visOnly, StringComparison.OrdinalIgnoreCase);

        var explicitPages = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            Shields = new ShieldProtectionPolicy
            {
                ProtectSensitiveSettingsPanesWhenLocked = true,
                BlockedSettingsItems = new HashSet<string>(["wifi & ethernet", "windows update", "apps & features"], StringComparer.OrdinalIgnoreCase)
            }
        };

        var visExplicit = SettingsGuardRules.BuildSettingsPageVisibilityValue(explicitPages);
        Assert.NotNull(visExplicit);
        Assert.Contains("network-wifisettings", visExplicit, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("network-ethernet", visExplicit, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("windowsupdate", visExplicit, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("appsfeatures", visExplicit, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SettingsGuardRules_AppScopedBlock_DoesNotMatchWindowTitleOrUnrelatedControls()
    {
        var shields = new ShieldProtectionPolicy
        {
            ProtectSensitiveSettingsPanesWhenLocked = true,
            BlockedSettingsItems = new HashSet<string>(["block@msedge:sign in"], StringComparer.OrdinalIgnoreCase)
        };

        // Tab title containing "Sign in" must NOT lock the entire browser window, address bar, or Cancel button.
        Assert.False(SettingsGuardRules.EvaluateUiInteraction(
            new SettingsUiElementInfo("msedge", "Sign in - Microsoft Edge", null, null, "Window"),
            shields,
            isEnforcementActive: true).BlockInput);
        Assert.False(SettingsGuardRules.EvaluateUiInteraction(
            new SettingsUiElementInfo("msedge", "Sign in - Microsoft Edge", "Address and search bar", "view_1022", "Edit"),
            shields,
            isEnforcementActive: true).BlockInput);
        Assert.False(SettingsGuardRules.EvaluateUiInteraction(
            new SettingsUiElementInfo("msedge", "Sign in - Microsoft Edge", "Cancel", "cancelBtn", "Button"),
            shields,
            isEnforcementActive: true).BlockInput);

        // The actual matching button IS still blocked.
        Assert.True(SettingsGuardRules.EvaluateUiInteraction(
            new SettingsUiElementInfo("msedge", "Sign in - Microsoft Edge", "Sign in with Apple", "appleAuthBtn", "Button"),
            shields,
            isEnforcementActive: true).BlockInput);
    }

    [Fact]
    public void ProcessPolicyEvaluator_SparesTrustedVmAndRdpClipboardAgents_WhileBlockingUserSpaceCopies()
    {
        var now = new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);
        var config = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                NewAppGuard = NewAppGuardMode.LockCompletely,
                BlockUnsignedOrTamperedApps = true
            }
        };

        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(301, "vdagent", @"C:\Program Files\SPICE Guest Tools\vdagent.exe", AuthenticodeValid: false),
            config, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(302, "vdagent", @"C:\Program Files (x86)\UTM Guest Tools\ARM64\vdagent.exe", AuthenticodeValid: false),
            config, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(303, "vdservice", @"C:\Program Files (x86)\UTM Guest Tools\ARM64\vdservice.exe", AuthenticodeValid: false),
            config, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(304, "spice-webdavd", @"C:\Program Files\SPICE webdavd\spice-webdavd.exe", AuthenticodeValid: false),
            config, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(305, "rdpclip", @"C:\Windows\System32\rdpclip.exe", AuthenticodeValid: true, AuthenticodeSigner: "CN=Microsoft Windows", SignatureStatus: SignatureVerificationStatus.Valid),
            config, now).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(306, "WinStore.App", @"C:\Program Files\WindowsApps\Microsoft.WindowsStore_22610.1401.18.0_arm64__8wekyb3d8bbwe\WinStore.App.exe", AuthenticodeValid: true, AuthenticodeSigner: "CN=Microsoft Corporation", SignatureStatus: SignatureVerificationStatus.Valid),
            config, now).ShouldTerminate);

        // Unsigned binaries inside System32 or Microsoft WindowsApps MUST be blocked.
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(308, "rdpclip", @"C:\Windows\System32\rdpclip.exe", SignatureStatus: SignatureVerificationStatus.Unsigned),
            config, now).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(309, "WinStore.App", @"C:\Program Files\WindowsApps\Microsoft.WindowsStore_22610.1401.18.0_arm64__8wekyb3d8bbwe\WinStore.App.exe", SignatureStatus: SignatureVerificationStatus.Unsigned),
            config, now).ShouldTerminate);

        // User-space impostor with same name in Downloads is still blocked.
        Assert.True(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(307, "vdagent", @"C:\Users\you\Downloads\vdagent.exe", AuthenticodeValid: false),
            config, now).ShouldTerminate);
    }

    [Fact]
    public void CoreVetoRebrandBridge_AcceptsRenamedReleasesAndSelfProtects()
    {
        var key = new byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(key);
        var pub = new Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters(key, 0).GeneratePublicKey().GetEncoded();
        var pubB64 = Convert.ToBase64String(pub);
        var sha = new string('a', 64);

        var vetoManifest = new ReleaseManifest(
            Version: "2.0.0",
            BuildNumber: 100,
            AppBinarySha256: sha,
            ServiceBinarySha256: sha,
            AgentBinarySha256: sha,
            PublishedAtIso8601: "2026-12-23T00:00:00Z",
            GitlabProject: "blockerlab/coreveto-windows");
        var vetoEnv = ReleaseSignatureVerifier.SignManifestForTesting(vetoManifest, key);
        var vetoBytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(vetoEnv);
        var verified = ReleaseSignatureVerifier.VerifyEnvelopeBytes(vetoBytes, pubB64, "1.5.0");
        Assert.Equal("2.0.0", verified.Version);

        var evilManifest = vetoManifest with { GitlabProject = "otheruser/coreveto-windows" };
        var evilBytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(
            ReleaseSignatureVerifier.SignManifestForTesting(evilManifest, key));
        Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseSignatureVerifier.VerifyEnvelopeBytes(evilBytes, pubB64, "1.5.0"));

        Assert.True(UpdatePackageValidator.TryValidateGitLabAssetUrl(
            "https://gitlab.com/blockerlab/coreveto-windows/-/releases/v2.0.0/downloads/ReleaseSignature.json", out _));
        Assert.False(UpdatePackageValidator.TryValidateGitLabAssetUrl(
            "https://gitlab.com/otheruser/coreveto-windows/-/releases/v2.0.0/downloads/ReleaseSignature.json", out _));

        const string vetoReleaseJson = """
            {
              "tag_name": "v2.0.0",
              "released_at": "2026-12-23T12:00:00Z",
              "_links": { "self": "https://gitlab.com/blockerlab/coreveto-windows/-/releases/v2.0.0" },
              "assets": {
                "links": [
                  { "name": "ReleaseSignature.json", "direct_asset_url": "https://gitlab.com/blockerlab/coreveto-windows/-/releases/v2.0.0/downloads/ReleaseSignature.json" },
                  { "name": "CoreVeto-Windows-win-arm64-2.0.0.zip", "direct_asset_url": "https://gitlab.com/blockerlab/coreveto-windows/-/releases/v2.0.0/downloads/CoreVeto-Windows-win-arm64-2.0.0.zip" }
                ]
              }
            }
            """;
        Assert.True(UpdatePackageValidator.TryParseGitLabLatestReleaseAssets(
            vetoReleaseJson, "win-arm64", out var selection, out var parseErr));
        Assert.Null(parseErr);
        Assert.Equal("2.0.0", selection!.Version);

        var strictConfig = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                FocusModeEnabled = true,
                AlwaysBlockedAppIdentifiers = new HashSet<string>(["CoreVeto.App.exe"], StringComparer.OrdinalIgnoreCase),
                NewAppGuard = NewAppGuardMode.LockCompletely
            },
            Shields = new ShieldProtectionPolicy
            {
                ServiceDaclHardeningEnabled = true,
                BlockShellsAndAdminToolsWhenLocked = false,
                CliSelfProtectionLevel = CliSelfProtectionLevel.Balanced
            }
        };
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(401, "CoreVeto.App", @"C:\Program Files\CoreVeto\App\CoreVeto.App.exe"),
            strictConfig, now).ShouldTerminate);
        var cliDecision = ProcessPolicyEvaluator.Evaluate(
            new ProcessInspectionInfo(402, "powershell", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                CommandLine: "powershell.exe -Command Stop-Service coreveto",
                AuthenticodeValid: true, AuthenticodeSigner: "CN=Microsoft Windows", SignatureStatus: SignatureVerificationStatus.Valid),
            strictConfig, now);
        Assert.True(cliDecision.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier2ShieldCliTamper, cliDecision.MatchedRule);
        Assert.Contains("CoreVeto", cliDecision.Reason, StringComparison.Ordinal);
    }
}
