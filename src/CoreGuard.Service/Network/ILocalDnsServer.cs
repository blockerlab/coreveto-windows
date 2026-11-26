using CoreGuard.Core.Models;

namespace CoreGuard.Service.Network;

/// <summary>
/// Built-in Apache-2.0-clean loopback DNS server listening on 127.0.0.1:53 and [::1]:53.
/// Enforces bulk coredpc/HaGeZi blocklists, SafeSearch VIP/CNAME rewrites (including Firefox),
/// and forwards permitted queries upstream via encrypted DoH/DoT.
/// </summary>
public interface ILocalDnsServer
{
    Task StartAsync(DnsPolicy policy, CancellationToken cancellationToken);
    Task ReloadBlocklistsAsync(IReadOnlySet<string> blockedDomains, IReadOnlySet<string> allowedDomains, CancellationToken cancellationToken);
    Task StopAsync(CancellationToken cancellationToken);
}
