using System.Net;
using CoreGuard.Core.Models;
using CoreGuard.Core.Network;
using CoreGuard.Core.Processes;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class Milestone3Tests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 11, 26, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void CaptivePortalGraceTracker_CapsAt300Seconds_EnforcesReprobeCooldown_AndClearsWhenOnline()
    {
        var tracker = new CaptivePortalGraceTracker();

        // Captive portal detected -> starts 300s grace window
        var s1 = tracker.EvaluateProbe(captivePortalDetected: true, captivePortalBypassAllowed: true, BaseTime);
        Assert.True(s1.GraceActive);
        Assert.Equal(BaseTime.AddSeconds(300), s1.GraceExpiresUtc);

        // Still active at +200s
        var s2 = tracker.EvaluateProbe(true, true, BaseTime.AddSeconds(200));
        Assert.True(s2.GraceActive);

        // Expired at +301s -> triggers 10-minute reprobe cooldown so fake captive portal cannot keep unlocking WFP
        var s3 = tracker.EvaluateProbe(true, true, BaseTime.AddSeconds(301));
        Assert.False(s3.GraceActive);

        var s4 = tracker.EvaluateProbe(true, true, BaseTime.AddMinutes(8));
        Assert.False(s4.GraceActive);

        // After reprobe cooldown elapses -> new grace allowed
        var s5 = tracker.EvaluateProbe(true, true, BaseTime.AddMinutes(16));
        Assert.True(s5.GraceActive);

        // Direct connectivity restored -> immediately ends grace
        var s6 = tracker.EvaluateProbe(false, true, BaseTime.AddMinutes(17));
        Assert.False(s6.GraceActive);
        Assert.False(tracker.IsGraceActive(BaseTime.AddMinutes(17)));
    }

    [Fact]
    public void WfpFilterPlanBuilder_NeverSelfBlocksActiveUpstreamDns_AndExemptsCaptiveGrace()
    {
        // User selected Quad9 (9.9.9.9) — which is also in DefaultUnfilteredDohIps.
        // WfpFilterPlanBuilder MUST exempt 9.9.9.9 so CoreGuard never self-blocks its own upstream!
        var dnsPolicy = new DnsPolicy
        {
            Enabled = true,
            Provider = DnsProvider.Quad9,
            FirewallMode = FirewallMode.StrictAntiBypass
        };

        var plan = WfpFilterPlanBuilder.Build(
            dnsPolicy,
            hageziDohBypassIps: ["1.1.1.1", "9.9.9.9", "127.0.0.1", "2606:4700:4700::1111"],
            captivePortalGraceActive: false);

        Assert.True(plan.EnforcementActive);
        Assert.True(plan.BlockExternalDnsPorts);
        Assert.True(plan.BlockQuicUdp443);
        Assert.Contains(IPAddress.Parse("1.1.1.1"), plan.BlockedDohIpv4);
        Assert.Contains(IPAddress.Parse("2606:4700:4700::1111"), plan.BlockedDohIpv6);
        Assert.DoesNotContain(IPAddress.Parse("9.9.9.9"), plan.BlockedDohIpv4);
        Assert.DoesNotContain(IPAddress.Loopback, plan.BlockedDohIpv4);

        // Captive portal grace suspends WFP blocks cleanly.
        var gracePlan = WfpFilterPlanBuilder.Build(dnsPolicy, ["1.1.1.1"], captivePortalGraceActive: true);
        Assert.False(gracePlan.EnforcementActive);
        Assert.False(gracePlan.BlockExternalDnsPorts);
    }

    [Fact]
    public void ProcessPolicyEvaluator_NeverKillsCriticalWindowsOrSelfProcesses()
    {
        var strictConfig = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                FocusModeEnabled = true,
                AlwaysBlockedAppIdentifiers = new HashSet<string>(["explorer.exe", "CoreGuard.App.exe", "lsass.exe"], StringComparer.OrdinalIgnoreCase),
                NewAppGuard = NewAppGuardMode.LockCompletely
            },
            Shields = new ShieldProtectionPolicy
            {
                ServiceDaclHardeningEnabled = true,
                BlockShellsAndAdminToolsWhenLocked = true
            }
        };

        Assert.False(ProcessPolicyEvaluator.Evaluate(new(100, "explorer", @"C:\Windows\explorer.exe"), strictConfig, BaseTime).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(new(200, "CoreGuard.App", @"C:\Program Files\CoreGuard\App\CoreGuard.App.exe"), strictConfig, BaseTime).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(new(300, "lsass", @"C:\Windows\System32\lsass.exe"), strictConfig, BaseTime).ShouldTerminate);
    }

    [Fact]
    public void ProcessPolicyEvaluator_CatchesRenamedShellsVpnAndUnmanagedBrowsers_ViaPeMetadata()
    {
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                BlockUnmanagedBrowsers = true,
                AllowedManagedBrowsers = [ManagedBrowserKind.Edge]
            },
            Shields = new ShieldProtectionPolicy
            {
                ServiceDaclHardeningEnabled = true,
                BlockShellsAndAdminToolsWhenLocked = true,
                BlockVpnAndProxyAppsWhenLocked = true
            }
        };

        // Renamed powershell.exe -> "homework.exe" caught via PE OriginalFileName
        var renamedShell = new ProcessInspectionInfo(10, "homework", @"C:\Users\Alice\Desktop\homework.exe",
            OriginalFileName: "PowerShell.EXE");
        var shellRes = ProcessPolicyEvaluator.Evaluate(renamedShell, config, BaseTime);
        Assert.True(shellRes.ShouldTerminate);
        Assert.Equal(BlockedEventKind.TamperAttempt, shellRes.EventKind);

        // Renamed Opera portable browser caught via PE ProductName
        var renamedOpera = new ProcessInspectionInfo(11, "reader", @"C:\Temp\reader.exe",
            ProductName: "Opera GX");
        Assert.True(ProcessPolicyEvaluator.Evaluate(renamedOpera, config, BaseTime).ShouldTerminate);

        // VPN client blocked
        var wireguard = new ProcessInspectionInfo(12, "wireguard", @"C:\Program Files\WireGuard\wireguard.exe");
        Assert.True(ProcessPolicyEvaluator.Evaluate(wireguard, config, BaseTime).ShouldTerminate);

        // Single-Browser Mode: Chrome blocked when only Edge is allowed, Edge permitted
        Assert.True(ProcessPolicyEvaluator.Evaluate(new(13, "chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe"), config, BaseTime).ShouldTerminate);
        Assert.False(ProcessPolicyEvaluator.Evaluate(new(14, "msedge", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"), config, BaseTime).ShouldTerminate);
    }

    [Fact]
    public void ProcessPolicyEvaluator_HonorsDailyAllowance_AndEnforcesSmartQuarantine()
    {
        var config = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                FocusModeEnabled = true,
                BlockedAppIdentifiers = new HashSet<string>(["Discord.exe"], StringComparer.OrdinalIgnoreCase),
                DailyAllowance = new DailyAllowanceConfig
                {
                    Enabled = true,
                    DailyBudgetMinutes = 15,
                    EligibleAppIdentifiers = new HashSet<string>(["Discord.exe"], StringComparer.OrdinalIgnoreCase)
                },
                ActiveAllowanceLease = new TemporaryAllowanceLease
                {
                    DayKey = TemporaryAllowanceLease.ComputeDayKey(BaseTime),
                    SecondsUsedToday = 600,
                    ActiveUntil = BaseTime.AddMinutes(10)
                },
                NewAppGuard = NewAppGuardMode.DelayBeforeLaunch,
                ApprovedAppIdentifiers = new HashSet<string>(["Code.exe"], StringComparer.OrdinalIgnoreCase)
            }
        };

        // Discord permitted while Daily Allowance lease is active
        Assert.False(ProcessPolicyEvaluator.Evaluate(new(20, "Discord", @"C:\Users\Alice\AppData\Local\Discord\Discord.exe"), config, BaseTime.AddMinutes(5)).ShouldTerminate);
        // Discord blocked once lease expires
        Assert.True(ProcessPolicyEvaluator.Evaluate(new(20, "Discord", @"C:\Users\Alice\AppData\Local\Discord\Discord.exe"), config, BaseTime.AddMinutes(11)).ShouldTerminate);

        // Smart Quarantine permits approved VS Code, blocks unknown user-space binary
        Assert.False(ProcessPolicyEvaluator.Evaluate(new(21, "Code", @"C:\Users\Alice\AppData\Local\Programs\Microsoft VS Code\Code.exe"), config, BaseTime).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(new(22, "UnknownGame", @"C:\Games\UnknownGame.exe"), config, BaseTime).ShouldTerminate);
    }
}
