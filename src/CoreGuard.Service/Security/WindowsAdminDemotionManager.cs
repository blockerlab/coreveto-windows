using System.Runtime.InteropServices;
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
    private const uint UfAccountDisable = 0x0002;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct USER_INFO_1
    {
        public string? usri1_name;
        public string? usri1_password;
        public uint usri1_password_age;
        public uint usri1_priv;
        public string? usri1_home_dir;
        public string? usri1_comment;
        public uint usri1_flags;
        public string? usri1_script_path;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserGetInfo(
        string? servername,
        string username,
        uint level,
        out nint bufptr);

    public async Task ReconcileAsync(DateTimeOffset nowUtc, CancellationToken cancellationToken)
    {
        try
        {
            var currentAdmins = await GetCurrentAdminMemberSidsAsync(cancellationToken);
            var builtInAdminEnabled = IsBuiltInAdministratorEnabled(currentAdmins);
            var (config, isUninstallAuthorized, trackedDemoted) = await stateStore.ReadAsync(
                e => (e.Configuration, e.IsUninstallAuthorized, e.DemotedAdminUserSids.ToList()),
                cancellationToken);

            var plan = AdminDemotionPlanner.BuildPlan(
                config,
                isUninstallAuthorized,
                currentAdmins,
                trackedDemoted,
                nowUtc,
                builtInAdminEnabled);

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

            var demotedAny = false;
            foreach (var sid in plan.SidsToDemote)
            {
                // Persist BEFORE NetLocalGroupDelMembers so a crash mid-demotion can NEVER orphan the SID.
                await stateStore.MutateAsync(e =>
                {
                    e.DemotedAdminUserSids.Add(sid);
                    return true;
                }, cancellationToken);

                if (await DemoteUserAsync(sid, cancellationToken))
                {
                    demotedAny = true;
                    logger.LogInformation("Temporarily demoted Administrator SID {Sid} to Standard User.", sid);
                }
                else
                {
                    await stateStore.MutateAsync(e =>
                    {
                        e.DemotedAdminUserSids.Remove(sid);
                        return true;
                    }, cancellationToken);
                }
            }

            if (demotedAny && plan.KillElevatedShells)
            {
                TerminateStaleInteractiveShells();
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

    private void TerminateStaleInteractiveShells()
    {
        // Close lingering interactive Session 1+ admin shells opened prior to demotion (never touch Session 0/SSH).
        string[] shellNames = ["cmd", "powershell", "pwsh", "wt", "regedit", "mmc", "taskmgr"];
        foreach (var name in shellNames)
        {
            try
            {
                foreach (var proc in System.Diagnostics.Process.GetProcessesByName(name))
                {
                    using (proc)
                    {
                        if (proc.SessionId > 0)
                        {
                            try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
                        }
                    }
                }
            }
            catch
            {
                // Ignore enumeration error.
            }
        }
    }

    private static string ResolveLocalizedAdminGroupName()
    {
        try
        {
            var adminGroupSid = new SecurityIdentifier(CoreGuardConstants.BuiltinAdministratorsSid);
            var ntAccount = (NTAccount)adminGroupSid.Translate(typeof(NTAccount));
            var fullName = ntAccount.Value;
            var slashIdx = fullName.IndexOf('\\');
            return slashIdx >= 0 ? fullName[(slashIdx + 1)..] : fullName;
        }
        catch (IdentityNotMappedException)
        {
            return "Administrators";
        }
    }

    private unsafe bool IsBuiltInAdministratorEnabled(IReadOnlyList<string> currentAdmins)
    {
        try
        {
            var rid500SidString = currentAdmins.FirstOrDefault(s =>
                s.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) &&
                s.EndsWith("-500", StringComparison.OrdinalIgnoreCase));
            if (rid500SidString is null)
            {
                return false;
            }

            var sid = new SecurityIdentifier(rid500SidString);
            var ntAccount = (NTAccount)sid.Translate(typeof(NTAccount));
            var fullName = ntAccount.Value;
            var slashIdx = fullName.IndexOf('\\');
            var userName = slashIdx >= 0 ? fullName[(slashIdx + 1)..] : fullName;

            var status = NetUserGetInfo(null, userName, 1, out var buf);
            if (status != NerrSuccess || buf == nint.Zero)
            {
                return false;
            }

            try
            {
                var info = Marshal.PtrToStructure<USER_INFO_1>(buf);
                return (info.usri1_flags & UfAccountDisable) == 0;
            }
            finally
            {
                PInvoke.NetApiBufferFree((void*)buf);
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not determine RID-500 built-in Administrator enabled status; assuming disabled.");
            return false;
        }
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
