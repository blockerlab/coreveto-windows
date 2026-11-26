using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class Milestone5Tests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 11, 26, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void AdminDemotionPlanner_NeverDemotesBuiltInRid500OrSystem_AndRestoresOnAllRecoveryConditions()
    {
        const string builtInAdmin = "S-1-5-21-123456789-987654321-111111111-500";
        const string localSystem = "S-1-5-18";
        const string interactiveUser = "S-1-5-21-123456789-987654321-111111111-1001";

        Assert.False(AdminDemotionPlanner.IsEligibleUserAdminSid(builtInAdmin));
        Assert.False(AdminDemotionPlanner.IsEligibleUserAdminSid(localSystem));
        Assert.True(AdminDemotionPlanner.IsEligibleUserAdminSid(interactiveUser));

        var lockedConfig = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true },
            Shields = new ShieldProtectionPolicy { DemoteAdminWhileLocked = true }
        };

        // Active lock -> demotes ONLY interactive RID >= 1000 admin, leaving RID-500 untouched
        var demotePlan = AdminDemotionPlanner.BuildPlan(
            lockedConfig,
            isUninstallAuthorized: false,
            currentAdminMemberSids: [builtInAdmin, interactiveUser],
            trackedDemotedSids: [],
            nowUtc: BaseTime);

        Assert.Equal([interactiveUser], demotePlan.SidsToDemote);
        Assert.Empty(demotePlan.SidsToRestore);
        Assert.True(demotePlan.KillElevatedShells);

        // Temporary Admin Window active -> restores demoted user SID immediately
        var tempWindowConfig = lockedConfig with
        {
            Shields = lockedConfig.Shields with { TemporaryAdminWindowUntil = BaseTime.AddMinutes(30) }
        };
        var tempRestorePlan = AdminDemotionPlanner.BuildPlan(
            tempWindowConfig,
            isUninstallAuthorized: false,
            currentAdminMemberSids: [builtInAdmin],
            trackedDemotedSids: [interactiveUser],
            nowUtc: BaseTime.AddMinutes(5));

        Assert.Empty(tempRestorePlan.SidsToDemote);
        Assert.Equal([interactiveUser], tempRestorePlan.SidsToRestore);

        // Uninstall authorized -> restores demoted user SID immediately even while DemoteAdminWhileLocked=true
        var uninstallRestorePlan = AdminDemotionPlanner.BuildPlan(
            lockedConfig,
            isUninstallAuthorized: true,
            currentAdminMemberSids: [builtInAdmin],
            trackedDemotedSids: [interactiveUser],
            nowUtc: BaseTime.AddMinutes(5));

        Assert.Empty(uninstallRestorePlan.SidsToDemote);
        Assert.Equal([interactiveUser], uninstallRestorePlan.SidsToRestore);
    }

    [Fact]
    public void ServiceHardeningDefinitions_HardenedSddlStripsAdminStopDeleteWriteDac_StandardRestoresIt()
    {
        // Hardened SDDL gives LocalSystem (SY) full control, restricts Builtin Administrators (BA) to CCLCSWRPLO
        Assert.Contains("(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)", ServiceHardeningDefinitions.HardenedServiceSddl);
        Assert.Contains("(A;;CCLCSWRPLO;;;BA)", ServiceHardeningDefinitions.HardenedServiceSddl);
        Assert.DoesNotContain("WP;;;BA", ServiceHardeningDefinitions.HardenedServiceSddl);
        Assert.DoesNotContain("SD;;;BA", ServiceHardeningDefinitions.HardenedServiceSddl);
        Assert.DoesNotContain("WD;;;BA", ServiceHardeningDefinitions.HardenedServiceSddl);

        // Standard SDDL restores full control to BA on uninstall/unlock
        Assert.Contains("(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)", ServiceHardeningDefinitions.StandardServiceSddl);
    }
}
