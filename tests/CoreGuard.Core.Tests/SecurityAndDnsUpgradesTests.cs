using System.Net;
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
        var engine = new PolicyEngine();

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
        var engine = new PolicyEngine();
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
}
