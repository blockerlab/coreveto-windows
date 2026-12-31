using System.Net;
using CoreGuard.Core.Models;

namespace CoreGuard.Service.Network;

/// <summary>
/// Built-in Apache-2.0-clean loopback DNS server listening on 127.0.0.1:53 and [::1]:53 (UDP + TCP).
/// Enforces bulk community DNS blocklists, SafeSearch &amp; custom DNS overrides,
/// and forwards permitted queries upstream via RFC 8484 encrypted DoH.
/// </summary>
public interface ILocalDnsServer : IAsyncDisposable
{
    bool IsRunning { get; }
    Action? OnAllowlistIpsChanged { get; set; }
    Action<string, string>? OnQueryBlocked { get => null; set { } }
    IReadOnlyCollection<IPAddress> GetAllowlistResolvedIps();
    string? TryResolveRecentHostname(IPAddress address) => null;
    Task StartAsync(PolicyConfiguration config, IReadOnlySet<string>? remoteDomains, CancellationToken cancellationToken);
    Task EnsureAllSocketsBoundAsync(CancellationToken cancellationToken);
    void ApplyPolicy(
        PolicyConfiguration config,
        IReadOnlySet<string>? remoteDomains,
        bool captivePortalGraceActive = false,
        DateTimeOffset? remoteLastSyncedUtc = null);
    void UpdateDynamicBlockedDomains(IReadOnlyCollection<string> domains) { }
    Task StopAsync(CancellationToken cancellationToken);
}
