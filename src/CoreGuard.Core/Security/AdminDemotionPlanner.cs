using CoreGuard.Core.Models;

namespace CoreGuard.Core.Security;

public sealed record AdminDemotionPlan(
    IReadOnlyList<string> SidsToDemote,
    IReadOnlyList<string> SidsToRestore,
    bool KillElevatedShells,
    string Reason);

/// <summary>
/// Pure failsafe planner for Temporary Standard-User Demotion (SID S-1-5-32-544).
/// Guarantees:
/// 1. Built-in RID-500 Administrator (-500) and well-known system SIDs are NEVER demoted.
/// 2. All previously demoted user SIDs are automatically restored on uninstall authorization,
///    active Temporary Admin Window, disabled demotion policy, or zero active restrictions.
/// </summary>
public static class AdminDemotionPlanner
{
    public static bool IsEligibleUserAdminSid(string sid)
    {
        var trimmed = sid.Trim();
        // Local/AD domain user SIDs start with S-1-5-21-... (RID >= 1000; built-in RID-500 NEVER eligible).
        // Microsoft Entra ID (Azure AD) user SIDs start with S-1-12-1-... (always non-built-in user accounts).
        if (trimmed.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!trimmed.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var lastDash = trimmed.LastIndexOf('-');
        if (lastDash < 0 || !uint.TryParse(trimmed[(lastDash + 1)..], out var rid))
        {
            return false;
        }

        return rid >= 1000;
    }

    public static AdminDemotionPlan BuildPlan(
        PolicyConfiguration config,
        bool isUninstallAuthorized,
        IReadOnlyCollection<string> currentAdminMemberSids,
        IReadOnlyCollection<string> trackedDemotedSids,
        DateTimeOffset nowUtc)
    {
        var tempWindowActive = config.Shields.TemporaryAdminWindowUntil is { } until && nowUtc < until;
        var shouldDemote = config.Shields.DemoteAdminWhileLocked &&
                           !isUninstallAuthorized &&
                           !tempWindowActive &&
                           config.HasActiveRestrictions;

        if (!shouldDemote)
        {
            var toRestore = trackedDemotedSids
                .Where(s => !currentAdminMemberSids.Contains(s, StringComparer.OrdinalIgnoreCase))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var reason = isUninstallAuthorized
                ? "Uninstall authorized — restoring demoted Administrator SIDs."
                : tempWindowActive
                    ? "Temporary Administrator window active — restoring Administrator SIDs."
                    : "Admin demotion inactive — ensuring previously demoted SIDs are restored.";

            return new AdminDemotionPlan([], toRestore, KillElevatedShells: false, reason);
        }

        var toDemote = currentAdminMemberSids
            .Where(IsEligibleUserAdminSid)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new AdminDemotionPlan(
            SidsToDemote: toDemote,
            SidsToRestore: [],
            KillElevatedShells: toDemote.Count > 0 || trackedDemotedSids.Count > 0,
            Reason: toDemote.Count > 0
                ? $"Demoting {toDemote.Count} interactive Administrator account(s) while shields are locked."
                : "Interactive Administrator accounts already demoted to Standard User.");
    }
}
