using System.Security.Principal;
using CoreGuard.Core;
using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using CoreGuard.Service.Storage;
using Microsoft.Extensions.Logging;
using Windows.Win32;
using Windows.Win32.NetworkManagement.NetManagement;
using Windows.Win32.Security;

namespace CoreGuard.Service.Security;

/// <summary>
/// Manages Temporary Standard-User Demotion on Windows using NetLocalGroup* Level 0 (raw PSID)
/// and resolving the local Administrators group dynamically via well-known SID S-1-5-32-544.
/// Never hardcodes English "Administrators" and never demotes built-in RID-500 Administrator.
/// </summary>
public sealed class WindowsAdminDemotionManager(
    StateStore stateStore,
    ILogger<WindowsAdminDemotionManager> logger) : IAdminDemotionManager
{
    private const uint NerrSuccess = 0;
    private const uint ErrorMemberInAlias = 1378;
    private const uint ErrorMemberNotInAlias = 1377;
    private const uint MaxPreferredLength = 0xFFFFFFFF;

    public async Task ReconcileAsync(DateTimeOffset nowUtc, CancellationToken cancellationToken)
    {
        try
        {
            var currentAdmins = await GetCurrentAdminMemberSidsAsync(cancellationToken);
            var (config, isUninstallAuthorized, trackedDemoted) = await stateStore.ReadAsync(
                e => (e.Configuration, e.IsUninstallAuthorized, e.DemotedAdminUserSids.ToList()),
                cancellationToken);

            var plan = AdminDemotionPlanner.BuildPlan(
                config,
                isUninstallAuthorized,
                currentAdmins,
                trackedDemoted,
                nowUtc);

            foreach (var sid in plan.SidsToRestore)
            {
                if (await RestoreUserAsync(sid, cancellationToken))
                {
                    await stateStore.MutateAsync(e =>
                    {
                        e.DemotedAdminUserSids.Remove(sid);
                        return true;
                    }, cancellationToken);
                    logger.LogInformation("Restored Administrator SID {Sid} ({Reason}).", sid, plan.Reason);
                }
            }

            foreach (var sid in plan.SidsToDemote)
            {
                if (await DemoteUserAsync(sid, cancellationToken))
                {
                    await stateStore.MutateAsync(e =>
                    {
                        e.DemotedAdminUserSids.Add(sid);
                        return true;
                    }, cancellationToken);
                    logger.LogInformation("Temporarily demoted Administrator SID {Sid} to Standard User.", sid);
                }
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
        {
            logger.LogDebug(ex, "NetLocalGroup API unavailable on non-Windows host.");
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Admin demotion reconciliation failed.");
        }
    }

    public Task<bool> DemoteUserAsync(string userSid, CancellationToken cancellationToken)
    {
        if (!AdminDemotionPlanner.IsEligibleUserAdminSid(userSid))
        {
            logger.LogWarning("Refused to demote ineligible SID {Sid} (built-in RID-500/system protected).", userSid);
            return Task.FromResult(false);
        }

        return Task.FromResult(ModifyLocalAdminGroupBySid(userSid, addMember: false));
    }

    public Task<bool> RestoreUserAsync(string userSid, CancellationToken cancellationToken) =>
        Task.FromResult(ModifyLocalAdminGroupBySid(userSid, addMember: true));

    public Task<IReadOnlyList<string>> GetCurrentAdminMemberSidsAsync(CancellationToken cancellationToken) =>
        Task.FromResult(EnumerateLocalAdminMemberSidsInternal());

    private static string ResolveLocalizedAdminGroupName()
    {
        var adminGroupSid = new SecurityIdentifier(CoreGuardConstants.BuiltinAdministratorsSid);
        var ntAccount = (NTAccount)adminGroupSid.Translate(typeof(NTAccount));
        var fullName = ntAccount.Value;
        var slashIdx = fullName.IndexOf('\\');
        return slashIdx >= 0 ? fullName[(slashIdx + 1)..] : fullName;
    }

    private unsafe IReadOnlyList<string> EnumerateLocalAdminMemberSidsInternal()
    {
        var groupName = ResolveLocalizedAdminGroupName();
        var sids = new List<string>();
        byte* buffer = null;

        var status = PInvoke.NetLocalGroupGetMembers(
            null,
            groupName,
            level: 0,
            out buffer,
            MaxPreferredLength,
            out var entriesRead,
            out _);

        if (status != NerrSuccess || buffer is null)
        {
            return sids;
        }

        try
        {
            var items = (LOCALGROUP_MEMBERS_INFO_0*)buffer;
            for (uint i = 0; i < entriesRead; i++)
            {
                if (items[i].lgrmi0_sid.Value is not null)
                {
                    var sid = new SecurityIdentifier((nint)items[i].lgrmi0_sid.Value);
                    sids.Add(sid.Value);
                }
            }
        }
        finally
        {
            PInvoke.NetApiBufferFree(buffer);
        }

        return sids;
    }

    private unsafe bool ModifyLocalAdminGroupBySid(string userSid, bool addMember)
    {
        var groupName = ResolveLocalizedAdminGroupName();
        var sid = new SecurityIdentifier(userSid);
        var sidBytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(sidBytes, 0);

        fixed (byte* pSid = sidBytes)
        {
            var entry = new LOCALGROUP_MEMBERS_INFO_0
            {
                lgrmi0_sid = new PSID(pSid)
            };

            var span = new Span<byte>(&entry, sizeof(LOCALGROUP_MEMBERS_INFO_0));
            var status = addMember
                ? PInvoke.NetLocalGroupAddMembers(null, groupName, level: 0, span, 1)
                : PInvoke.NetLocalGroupDelMembers(null, groupName, level: 0, span, 1);

            if (status == NerrSuccess ||
                (addMember && status == ErrorMemberInAlias) ||
                (!addMember && status == ErrorMemberNotInAlias))
            {
                return true;
            }

            logger.LogWarning("NetLocalGroup{Op}Members failed for SID {Sid} with code {Code}.",
                addMember ? "Add" : "Del", userSid, status);
            return false;
        }
    }
}
