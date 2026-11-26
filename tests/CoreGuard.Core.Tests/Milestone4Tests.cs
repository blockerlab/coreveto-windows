using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class Milestone4Tests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 11, 26, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void SettingsPageVisibilityBuilder_MapsShieldsAndDnsToWindowsSettingsUris()
    {
        var disabled = new PolicyConfiguration();
        Assert.Null(SettingsGuardRules.BuildSettingsPageVisibilityValue(disabled));

        var hardened = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            Shields = new ShieldProtectionPolicy
            {
                ProtectSensitiveSettingsPanesWhenLocked = true,
                SystemTimeAndAuthProtectionEnabled = true,
                DemoteAdminWhileLocked = true
            }
        };

        var value = SettingsGuardRules.BuildSettingsPageVisibilityValue(hardened);
        Assert.NotNull(value);
        Assert.StartsWith("hide:", value, StringComparison.Ordinal);
        Assert.Contains("dateandtime", value);
        Assert.Contains("network-proxy", value);
        Assert.Contains("network-vpn", value);
        Assert.Contains("accounts-otherusers", value);
        Assert.Contains("recovery", value);
    }

    [Fact]
    public void SettingsGuardRules_EnforcesBlockTrapCloseLockOnLockOffAndLockValueModes()
    {
        var shields = new ShieldProtectionPolicy
        {
            ProtectSensitiveSettingsPanesWhenLocked = true,
            BlockedSettingsItems = new HashSet<string>(
            [
                "lock_on:set time automatically",
                "lock_off:manual proxy setup",
                "lock_value:web content=limit adult websites",
                "trap_close:reset this pc",
                "block:change date and time"
            ], StringComparer.OrdinalIgnoreCase)
        };

        // LockOn: blocks click when toggle is ON, allows click when toggle is OFF (so user can turn it back ON)
        var timeOn = new SettingsUiElementInfo("SystemSettings", "Date & time", "Set time automatically", "AutoTimeToggle", "ToggleSwitch", ToggleIsOn: true);
        Assert.True(SettingsGuardRules.EvaluateUiInteraction(timeOn, shields, isEnforcementActive: true).BlockInput);

        var timeOff = timeOn with { ToggleIsOn = false };
        Assert.False(SettingsGuardRules.EvaluateUiInteraction(timeOff, shields, isEnforcementActive: true).BlockInput);

        // LockOff: blocks click when toggle is OFF, allows click when toggle is ON (to turn it back OFF)
        var proxyOff = new SettingsUiElementInfo("SystemSettings", "Proxy", "Manual proxy setup", "ProxyToggle", "ToggleSwitch", ToggleIsOn: false);
        Assert.True(SettingsGuardRules.EvaluateUiInteraction(proxyOff, shields, isEnforcementActive: true).BlockInput);
        Assert.False(SettingsGuardRules.EvaluateUiInteraction(proxyOff with { ToggleIsOn = true }, shields, isEnforcementActive: true).BlockInput);

        // LockValue: blocks modifying away from locked value, allows restoring if currently different
        var lockedVal = new SettingsUiElementInfo("SystemSettings", "Family", "Web content", "WebContentCombo", "ComboBox", CurrentValue: "Limit Adult Websites");
        Assert.True(SettingsGuardRules.EvaluateUiInteraction(lockedVal, shields, isEnforcementActive: true).BlockInput);
        Assert.False(SettingsGuardRules.EvaluateUiInteraction(lockedVal with { CurrentValue = "Unrestricted" }, shields, isEnforcementActive: true).BlockInput);

        // TrapClose: swallows input AND closes Settings window
        var resetBtn = new SettingsUiElementInfo("SystemSettings", "Recovery", "Reset this PC", "ResetPcButton", "Button");
        var trapRes = SettingsGuardRules.EvaluateUiInteraction(resetBtn, shields, isEnforcementActive: true);
        Assert.True(trapRes.BlockInput);
        Assert.True(trapRes.CloseWindow);

        // ElementPickerTarget encodes back into canonical rule syntax
        var picked = new ElementPickerTarget("SystemSettings", "ToggleSwitch", "AutoTimeToggle", "Set Time Automatically", SettingsControlLockMode.LockOn);
        Assert.Equal("lock_on:set time automatically", picked.ToRuleString());
    }

    [Fact]
    public void OnlineClockVerifier_ComputesMultiSourceMedianConsensus_AndDetectsOfflineBiosJump()
    {
        var realUtc = BaseTime;
        var samples = new[]
        {
            realUtc.AddSeconds(-2),
            realUtc.AddSeconds(1),
            realUtc.AddSeconds(3)
        };

        // Normal local wall clock within 120s tolerance -> verified, not tampered
        var ok = OnlineClockVerifier.EvaluateSamples(samples, localWallUtc: realUtc.AddSeconds(10));
        Assert.True(ok.Verified);
        Assert.False(ok.ClockTamperConfirmed);

        // Local wall clock jumped +3 hours ahead (BIOS clock cheat) -> confirmed tamper!
        var cheated = OnlineClockVerifier.EvaluateSamples(samples, localWallUtc: realUtc.AddHours(3));
        Assert.True(cheated.Verified);
        Assert.True(cheated.ClockTamperConfirmed);
        Assert.True(cheated.SkewFromLocalWall > TimeSpan.FromHours(2.9));

        // Disjoint/corrupted samples (2 sources disagreeing by 2 hours) -> rejected as unverified (no false positive)
        var disjoint = OnlineClockVerifier.EvaluateSamples([realUtc, realUtc.AddHours(2)], localWallUtc: realUtc);
        Assert.False(disjoint.Verified);
        Assert.False(disjoint.ClockTamperConfirmed);
    }
}
