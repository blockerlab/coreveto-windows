namespace CoreGuard.Service.Security;

/// <summary>
/// Manages temporary Standard-User demotion for local Administrators during active locks.
/// Always resolves the local Administrators group via well-known SID S-1-5-32-544
/// and tracks demoted accounts by user SID (never localized group or user names).
/// </summary>
public interface IAdminDemotionManager
{
    Task<bool> DemoteUserAsync(string userSid, CancellationToken cancellationToken);
    Task<bool> RestoreUserAsync(string userSid, CancellationToken cancellationToken);
    Task<IReadOnlyList<string>> GetCurrentAdminMemberSidsAsync(CancellationToken cancellationToken);
}
