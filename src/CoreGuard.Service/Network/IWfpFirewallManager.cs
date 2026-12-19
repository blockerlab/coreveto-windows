using System.Net;
using CoreGuard.Core.Models;

namespace CoreGuard.Service.Network;

/// <summary>
/// Controls Windows Filtering Platform (fwpuclnt.dll via CsWin32) using a dedicated Provider
/// and high-weight Sublayer (0xFFFF) with separate BOOTTIME and PERSISTENT IPv4 + IPv6 filters.
/// </summary>
public interface IWfpFirewallManager
{
    bool IsActive { get; }

    Task ReconcileAsync(
        DnsPolicy dnsPolicy,
        IReadOnlyCollection<string> dohBypassIps,
        bool captivePortalGraceActive,
        bool scheduleBlackoutActive,
        CancellationToken cancellationToken,
        IReadOnlyCollection<IPAddress>? allowlistResolvedIps = null,
        bool youTubeUnrestrictedSplitDns = false);

    Task ClearAllFiltersAsync(CancellationToken cancellationToken);
}
