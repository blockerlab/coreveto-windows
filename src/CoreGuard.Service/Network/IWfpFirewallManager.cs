using CoreGuard.Core.Models;

namespace CoreGuard.Service.Network;

/// <summary>
/// Controls Windows Filtering Platform (fwpuclnt.dll via CsWin32) using a dedicated Provider
/// and high-weight Sublayer (0xFFFF) with both BOOTTIME and PERSISTENT IPv4 + IPv6 filters.
/// </summary>
public interface IWfpFirewallManager
{
    Task ReconcileAsync(
        DnsPolicy dnsPolicy,
        IReadOnlyCollection<string> dohBypassIps,
        bool captivePortalGraceActive,
        CancellationToken cancellationToken);

    Task ClearAllFiltersAsync(CancellationToken cancellationToken);
}
