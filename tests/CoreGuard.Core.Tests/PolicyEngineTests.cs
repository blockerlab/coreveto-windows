using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class PolicyEngineTests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 11, 26, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void TighteningChange_AppliesImmediately_AndCancelsMatchingPendingLoosening()
    {
        var engine = new PolicyEngine();
        engine.SetFirewallMode(FirewallMode.StrictAntiBypass, BaseTime);

        var downgrade = engine.SetFirewallMode(FirewallMode.Standard, BaseTime.AddMinutes(1));
        Assert.False(downgrade.AppliedImmediately);
        Assert.Single(engine.PendingChanges);

        var tighten = engine.SetFirewallMode(FirewallMode.AllowlistOnly, BaseTime.AddMinutes(2));
        Assert.True(tighten.AppliedImmediately);
        Assert.Empty(engine.PendingChanges);
        Assert.Equal(FirewallMode.AllowlistOnly, engine.Configuration.Dns.FirewallMode);
        Assert.Contains(engine.AuditLog, e => e.Kind == AuditActionKind.CancelledPending);
    }

    [Fact]
    public void CriticalLoosening_EnforcesFourHourFloor_And24HourConfirmWindow()
    {
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings
            {
                StandardDelay = TimeSpan.FromMinutes(15),
                CriticalMinimumDelay = TimeSpan.FromHours(4)
            }
        };
        engine.SetDnsEnabled(true, BaseTime);

        var result = engine.SetDnsEnabled(false, BaseTime);

        Assert.False(result.AppliedImmediately);
        Assert.NotNull(result.QueuedChange);
        Assert.Equal(BaseTime.AddHours(4), result.QueuedChange!.ReadyAt);
        Assert.Equal(DateTimeOffset.MaxValue, result.QueuedChange.ExpiresAt);

        // Pending changes never auto-expire or auto-apply: confirming 48h later still succeeds cleanly.
        Assert.Equal(0, engine.PruneExpiredPendingChanges(BaseTime.AddHours(48)));
        Assert.Single(engine.PendingChanges);
        Assert.True(engine.Configuration.Dns.Enabled);
        var late = engine.ConfirmPendingChange(result.QueuedChange.Id, BaseTime.AddHours(48));
        Assert.True(late.Succeeded);
        Assert.Empty(engine.PendingChanges);
        Assert.False(engine.Configuration.Dns.Enabled);
    }

    [Fact]
    public void DuplicateLooseningSubmission_ReturnsExistingPendingChange()
    {
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromHours(4) }
        };

        var first = engine.SubmitChange("web:allow-example", "Allow example.com", ChangeDirection.Loosening, PolicyChangeSeverity.Standard, "{}", BaseTime);
        var second = engine.SubmitChange("web:allow-example", "Allow example.com", ChangeDirection.Loosening, PolicyChangeSeverity.Standard, "{}", BaseTime.AddMinutes(5));

        Assert.Single(engine.PendingChanges);
        Assert.Equal(first.QueuedChange!.Id, second.QueuedChange!.Id);
    }

    [Fact]
    public void LockFocusSession_ExtendsExistingPendingChanges_AndBlocksEarlyConfirmation()
    {
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromHours(4) }
        };
        var queued = engine.SubmitChange("web:allow-social", "Allow social media", ChangeDirection.Loosening, PolicyChangeSeverity.Standard, "{}", BaseTime);
        Assert.Equal(BaseTime.AddMinutes(15), queued.QueuedChange!.ReadyAt);

        var lockUntil = BaseTime.AddHours(6);
        engine.LockFocusSession(lockUntil, BaseTime.AddMinutes(1));

        Assert.True(engine.Configuration.AppBlocker.FocusModeEnabled);
        Assert.Equal(lockUntil, engine.PendingChanges[0].ReadyAt);
        Assert.Equal(DateTimeOffset.MaxValue, engine.PendingChanges[0].ExpiresAt);

        var premature = engine.ConfirmPendingChange(queued.QueuedChange.Id, BaseTime.AddHours(2));
        Assert.False(premature.Succeeded);
        Assert.Single(engine.PendingChanges);

        var confirmed = engine.ConfirmPendingChange(queued.QueuedChange.Id, lockUntil.AddMinutes(1));
        Assert.True(confirmed.Succeeded);
        Assert.Empty(engine.PendingChanges);
    }

    [Fact]
    public void EmergencyPasscode_HandlesInitialSet_VerifiedRotation_AndOverride()
    {
        var engine = new PolicyEngine();

        // Initial passcode sets immediately during setup (before restrictions are locked).
        var initial = engine.SetPasscode("First-Secret-123", null, BaseTime);
        Assert.True(initial.AppliedImmediately);
        Assert.NotNull(engine.PasscodeDigest);

        engine.SetDnsEnabled(true, BaseTime);

        // Changing without current passcode queues at Critical.
        var unauthChange = engine.SetPasscode("New-Secret-456", null, BaseTime.AddMinutes(1));
        Assert.False(unauthChange.AppliedImmediately);
        Assert.Single(engine.PendingChanges);

        // Changing WITH valid current passcode applies immediately and cancels pending change.
        var authChange = engine.SetPasscode("Rotated-Secret-789", "First-Secret-123", BaseTime.AddMinutes(2));
        Assert.True(authChange.AppliedImmediately);
        Assert.Empty(engine.PendingChanges);
        Assert.True(engine.PasscodeDigest!.Verify("Rotated-Secret-789"));

        // Override pending uninstall with passcode.
        var uninstall = engine.RequestUninstall(BaseTime.AddMinutes(3));
        Assert.False(uninstall.AppliedImmediately);

        var wrong = engine.OverridePendingChangeWithPasscode(uninstall.QueuedChange!.Id, "wrong", BaseTime.AddMinutes(4));
        Assert.False(wrong.Succeeded);
        Assert.False(engine.IsUninstallAuthorized);

        var right = engine.OverridePendingChangeWithPasscode(uninstall.QueuedChange.Id, "Rotated-Secret-789", BaseTime.AddMinutes(5));
        Assert.True(right.Succeeded);
        Assert.True(engine.IsUninstallAuthorized);
        Assert.Contains(engine.AuditLog, e => e.Kind == AuditActionKind.UninstallAuthorized);
    }

    [Fact]
    public void DailyAllowance_TracksBudget_ResetsNextDay_AndBlocksDuringCommitmentLock()
    {
        var engine = new PolicyEngine();
        engine.Configuration = engine.Configuration with
        {
            AppBlocker = engine.Configuration.AppBlocker with
            {
                DailyAllowance = new DailyAllowanceConfig
                {
                    Enabled = true,
                    DailyBudgetMinutes = 15,
                    EligibleAppIdentifiers = new HashSet<string>(["Discord.exe"], StringComparer.OrdinalIgnoreCase)
                }
            }
        };

        var break1 = engine.StartAllowanceBreak(10, BaseTime);
        Assert.True(break1.AppliedImmediately);
        Assert.True(engine.Configuration.AppBlocker.IsAllowanceTemporarilyActive(["discord.exe"], BaseTime.AddMinutes(5)));

        // End early and use remaining 5 minutes.
        Assert.True(engine.EndAllowanceBreakEarly(BaseTime.AddMinutes(5)));
        Assert.False(engine.Configuration.AppBlocker.IsAllowanceTemporarilyActive(["discord.exe"], BaseTime.AddMinutes(6)));

        var break2 = engine.StartAllowanceBreak(10, BaseTime.AddMinutes(6));
        Assert.True(break2.AppliedImmediately);
        Assert.Equal(BaseTime.AddMinutes(11), engine.Configuration.AppBlocker.ActiveAllowanceLease.ActiveUntil);

        // Budget exhausted today.
        var break3 = engine.StartAllowanceBreak(5, BaseTime.AddMinutes(12));
        Assert.False(break3.AppliedImmediately);

        // Next day resets budget, but Commitment Lock blocks breaks.
        var nextDay = BaseTime.AddDays(1);
        engine.LockFocusSession(nextDay.AddHours(2), nextDay);
        var blockedByLock = engine.StartAllowanceBreak(5, nextDay.AddMinutes(1));
        Assert.False(blockedByLock.AppliedImmediately);
    }

    [Fact]
    public void TemporaryAdminWindow_UsesAdminCustomDelayFloor_AndAppliesOnConfirm()
    {
        var engine = new PolicyEngine();
        engine.Configuration = engine.Configuration with
        {
            Shields = engine.Configuration.Shields with
            {
                DemoteAdminWhileLocked = true,
                AdminPrivilegeCustomDelay = TimeSpan.FromHours(12)
            }
        };

        var req = engine.RequestTemporaryAdminWindow(30, BaseTime);
        Assert.False(req.AppliedImmediately);
        Assert.Equal(BaseTime.AddHours(12), req.QueuedChange!.ReadyAt);

        var confirmAt = BaseTime.AddHours(12).AddMinutes(1);
        var confirmed = engine.ConfirmPendingChange(req.QueuedChange.Id, confirmAt);
        Assert.True(confirmed.Succeeded);
        Assert.Equal(confirmAt.AddMinutes(30), engine.Configuration.Shields.TemporaryAdminWindowUntil);
    }

    [Fact]
    public void ProtectFolder_RejectsSystemRoots_AndQueuesModeDowngrade()
    {
        var engine = new PolicyEngine();

        Assert.Throws<ArgumentException>(() =>
            engine.ProtectFolder(@"C:\Windows\System32", "Sys32", FolderProtectionMode.StrictImmutableVault, BaseTime));
        Assert.Throws<ArgumentException>(() =>
            engine.ProtectFolder(@"C:\Users\Alice", "Home", FolderProtectionMode.StrictImmutableVault, BaseTime));

        var lockVault = engine.ProtectFolder(@"C:\Users\Alice\Documents\Vault", "Vault", FolderProtectionMode.StrictImmutableVault, BaseTime);
        Assert.True(lockVault.AppliedImmediately);
        Assert.Single(engine.Configuration.ResourceProtection.ProtectedFolders);

        var downgrade = engine.ProtectFolder(@"C:\Users\Alice\Documents\Vault", "Vault", FolderProtectionMode.PreventFolderDeleteAllowAppWrites, BaseTime.AddMinutes(1));
        Assert.False(downgrade.AppliedImmediately);
        Assert.Single(engine.PendingChanges);
    }

    [Fact]
    public void BackupExportAndImport_IsSecretFree_AndEnforcesCooldownAsymmetry()
    {
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromHours(4) }
        };
        engine.SetPasscode("Top-Secret-Pass", null, BaseTime);
        engine.SetFirewallMode(FirewallMode.StrictAntiBypass, BaseTime);
        engine.Configuration = engine.Configuration with
        {
            WebFilter = engine.Configuration.WebFilter with
            {
                BlockedDomains = new HashSet<string>(["existing.com"], StringComparer.OrdinalIgnoreCase)
            }
        };

        var exportedJson = PolicyEngineJson.SerializeBackup(engine.ExportBackup(BaseTime));
        Assert.DoesNotContain("Top-Secret-Pass", exportedJson, StringComparison.Ordinal);
        Assert.DoesNotContain("passcodeDigest", exportedJson, StringComparison.OrdinalIgnoreCase);

        // Build an incoming backup that BOTH tightens (adds newbad.com, enables DemoteAdmin)
        // AND loosens (lowers firewall to Standard, removes existing.com).
        var incoming = PolicyEngineJson.DeserializeBackup(exportedJson);
        incoming = incoming with
        {
            Configuration = incoming.Configuration with
            {
                Dns = incoming.Configuration.Dns with { FirewallMode = FirewallMode.Standard },
                WebFilter = incoming.Configuration.WebFilter with
                {
                    BlockedDomains = new HashSet<string>(["newbad.com"], StringComparer.OrdinalIgnoreCase)
                },
                Shields = incoming.Configuration.Shields with { DemoteAdminWhileLocked = true }
            }
        };

        var result = engine.ImportBackup(incoming, BaseTime.AddMinutes(5));
        Assert.Equal(2, result.AppliedCount); // DemoteAdmin + newbad.com applied immediately
        Assert.Equal(2, result.QueuedCount);  // Firewall downgrade + remove existing.com queued
        Assert.True(engine.Configuration.Shields.DemoteAdminWhileLocked);
        Assert.Contains("newbad.com", engine.Configuration.WebFilter.BlockedDomains);
        Assert.Contains("existing.com", engine.Configuration.WebFilter.BlockedDomains);
        Assert.Equal(FirewallMode.StrictAntiBypass, engine.Configuration.Dns.FirewallMode);
    }

    [Fact]
    public void ClockTamperDefense_NeutralizesSameBootForwardJump_AndFlagsCrossRebootBackwardJump()
    {
        var engine = new PolicyEngine
        {
            Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(15), CriticalMinimumDelay = TimeSpan.FromHours(4) }
        };
        engine.DefendClockTamper(new SystemBootClockReading("boot-1", 10_000, BaseTime));

        var queued = engine.SubmitChange("dns:disable", "Disable DNS", ChangeDirection.Loosening, PolicyChangeSeverity.Standard, "{}", BaseTime);
        var originalReadyAt = queued.QueuedChange!.ReadyAt;

        // Forward wall clock jump (+2h) within same boot while GetTickCount64 advanced 5s.
        var tamperedWallTime = BaseTime.AddHours(2);
        var eval = engine.DefendClockTamper(new SystemBootClockReading("boot-1", 15_000, tamperedWallTime));

        Assert.True(eval.TamperDetected);
        Assert.True(engine.PendingChanges[0].ReadyAt > originalReadyAt.AddHours(1.9));
        Assert.False(engine.PendingChanges[0].IsReady(tamperedWallTime));
        Assert.Equal(1, engine.Stats.TotalTamperBlocks);

        // Cross-reboot backward jump below high-water mark triggers tamper + online verification requirement.
        var crossReboot = engine.DefendClockTamper(new SystemBootClockReading("boot-2", 5_000, BaseTime.AddHours(-1)));
        Assert.True(crossReboot.TamperDetected);
        Assert.True(crossReboot.RequiresOnlineVerification);
        Assert.Equal(2, engine.Stats.TotalTamperBlocks);
    }

    [Fact]
    public void PolicyEngineJson_RoundTripsFullStateCleanly()
    {
        var engine = new PolicyEngine();
        engine.SetPasscode("State-Roundtrip-42", null, BaseTime);
        engine.SetFirewallMode(FirewallMode.StrictAntiBypass, BaseTime);
        engine.DemotedAdminUserSids.Add("S-1-5-21-1000-2000-3000-1001");
        engine.RequestUninstall(BaseTime.AddMinutes(1));

        var json = PolicyEngineJson.SerializeState(engine);
        var restored = PolicyEngineJson.DeserializeState(json);

        Assert.Equal(FirewallMode.StrictAntiBypass, restored.Configuration.Dns.FirewallMode);
        Assert.True(restored.PasscodeDigest!.Verify("State-Roundtrip-42"));
        Assert.Contains("S-1-5-21-1000-2000-3000-1001", restored.DemotedAdminUserSids);
        Assert.Single(restored.PendingChanges);
    }
}
