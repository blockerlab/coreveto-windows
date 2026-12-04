using System.Xml.Linq;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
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

        var demotePlan = AdminDemotionPlanner.BuildPlan(
            lockedConfig,
            isUninstallAuthorized: false,
            currentAdminMemberSids: [builtInAdmin, interactiveUser],
            trackedDemotedSids: [],
            nowUtc: BaseTime);

        Assert.Equal([interactiveUser], demotePlan.SidsToDemote);
        Assert.Empty(demotePlan.SidsToRestore);
        Assert.True(demotePlan.KillElevatedShells);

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
        Assert.Contains("(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)", ServiceHardeningDefinitions.HardenedServiceSddl);
        Assert.Contains("(A;;CCLCSWRPLORC;;;BA)", ServiceHardeningDefinitions.HardenedServiceSddl);
        Assert.DoesNotContain("WP;;;BA", ServiceHardeningDefinitions.HardenedServiceSddl);
        Assert.DoesNotContain("SD;;;BA", ServiceHardeningDefinitions.HardenedServiceSddl);
        Assert.DoesNotContain("WD;;;BA", ServiceHardeningDefinitions.HardenedServiceSddl);
        Assert.Contains("(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)", ServiceHardeningDefinitions.StandardServiceSddl);
    }

    [Fact]
    public void AppLockerPolicyBuilder_GeneratesSafeBaselineAndCustomCustomizableRules()
    {
        var config = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy { BlockUnmanagedBrowsers = true },
            AppBlocker = new AppBlockerPolicy
            {
                AlwaysBlockedAppIdentifiers = new HashSet<string>(["Steam.exe", "CoreGuard.App.exe"], StringComparer.OrdinalIgnoreCase)
            },
            Shields = new ShieldProtectionPolicy
            {
                BlockShellsAndAdminToolsWhenLocked = true,
                OsTamperLocks = new OsTamperLockOptions
                {
                    ExemptShellAndAdminTokens = new HashSet<string>(["powershell"], StringComparer.OrdinalIgnoreCase)
                },
                AppLocker = new AppLockerOptions
                {
                    Mode = AppLockerEnforcementMode.Enforce,
                    BlockUnmanagedBrowsers = true,
                    BlockAlwaysBlockedApps = true,
                    BlockShellsAndAdminTools = true,
                    CustomAllowPaths = new HashSet<string>([@"%LOCALAPPDATA%\Programs\Microsoft VS Code\*"], StringComparer.OrdinalIgnoreCase),
                    CustomDenyPaths = new HashSet<string>([@"%USERPROFILE%\Downloads\*.exe"], StringComparer.OrdinalIgnoreCase),
                    CustomDenyHashes = [new AppLockerHashRule("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "bad.exe", 4096)]
                }
            }
        };

        var xml = AppLockerPolicyBuilder.BuildXml(config);
        var doc = XDocument.Parse(xml);
        var exeColl = doc.Root!.Element("RuleCollection");
        Assert.NotNull(exeColl);
        Assert.Equal("EnforceRules", (string?)exeColl!.Attribute("EnforcementMode"));

        var rules = exeColl.Elements().ToList();
        // Safety rules always present (Windows rule excludes user-writable subdirs)
        Assert.Contains(rules, r => ((string?)r.Attribute("Name"))?.StartsWith("CoreGuard: Allow Windows OS", StringComparison.Ordinal) == true);
        Assert.Contains(rules, r => (string?)r.Attribute("Name") == "CoreGuard: Allow Program Files");

        // Custom allow & deny rules included
        Assert.Contains(rules, r => (string?)r.Attribute("Action") == "Allow" && ((string?)r.Attribute("Name"))!.Contains("VS Code"));
        Assert.Contains(rules, r => (string?)r.Attribute("Action") == "Deny" && ((string?)r.Attribute("Name"))!.Contains("Steam.exe"));
        Assert.Contains(rules, r => (string?)r.Attribute("Action") == "Deny" && ((string?)r.Attribute("Name"))!.Contains("Downloads"));
        Assert.Contains(rules, r => r.Name == "FileHashRule");

        // Self-protection: CoreGuard.App.exe must never receive a Deny rule
        Assert.DoesNotContain(rules, r => ((string?)r.Attribute("Name"))!.Contains("CoreGuard.App.exe"));

        // Exempt shell ("powershell") is NOT denied, while "regedit.exe" IS denied
        Assert.DoesNotContain(rules, r => ((string?)r.Attribute("Name"))!.Contains("powershell.exe"));
        Assert.Contains(rules, r => ((string?)r.Attribute("Name"))!.Contains("regedit.exe"));
    }

    [Fact]
    public void OsTamperLocks_RespectCooldownAsymmetry_AndShellExemptionsInProcessEvaluator()
    {
        var engine = new PolicyEngine();

        var tightened = new OsTamperLockOptions
        {
            DisableTaskManager = true,
            DisableRegistryTools = true,
            CommandPromptLock = CommandPromptLockMode.BlockAll,
            ExemptShellAndAdminTokens = new HashSet<string>(["pwsh"], StringComparer.OrdinalIgnoreCase)
        };

        // Initial setup (when no restrictions are active yet) applies immediately
        Assert.True(engine.SetOsTamperLocks(tightened, BaseTime).AppliedImmediately);

        // Process evaluator respects custom shell exemption ("pwsh" allowed while "regedit" killed)
        engine.Configuration = engine.Configuration with
        {
            Shields = engine.Configuration.Shields with
            {
                ServiceDaclHardeningEnabled = true,
                BlockShellsAndAdminToolsWhenLocked = true
            }
        };
        Assert.False(ProcessPolicyEvaluator.Evaluate(new(50, "pwsh", @"C:\Program Files\PowerShell\7\pwsh.exe"), engine.Configuration, BaseTime).ShouldTerminate);
        Assert.True(ProcessPolicyEvaluator.Evaluate(new(51, "regedit", @"C:\Windows\regedit.exe"), engine.Configuration, BaseTime).ShouldTerminate);

        // Relaxing DisableTaskManager or adding a new exemption while locked queues at Critical delay
        var relaxed = tightened with { DisableTaskManager = false };
        var res = engine.SetOsTamperLocks(relaxed, BaseTime.AddMinutes(1));
        Assert.False(res.AppliedImmediately);
        Assert.Equal(PolicyChangeSeverity.Critical, res.QueuedChange!.Severity);

        var addedExemption = tightened with
        {
            ExemptShellAndAdminTokens = new HashSet<string>(["pwsh", "cmd"], StringComparer.OrdinalIgnoreCase)
        };
        var exRes = engine.SetOsTamperLocks(addedExemption, BaseTime.AddMinutes(2));
        Assert.False(exRes.AppliedImmediately);
        Assert.Equal(PolicyChangeSeverity.Critical, exRes.QueuedChange!.Severity);
    }
}
