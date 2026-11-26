using System.Net;
using System.Net.Sockets;
using CoreGuard.Core.Models;

namespace CoreGuard.Service.Network;

/// <summary>
/// Resolves active upstream DoH hostnames directly to their configured static IP addresses
/// (IPv4-first, then IPv6) so CoreGuard's LocalDnsServer can connect to upstream DoH over HTTPS
/// without ever invoking Windows OS DNS (which points to 127.0.0.1 and would deadlock).
/// </summary>
public sealed class DohBootstrapResolver
{
    private volatile DnsProvider _activeProvider = DnsProvider.CleanBrowsingFamily;

    public void SetActiveProvider(DnsProvider provider)
    {
        if (provider is not null)
        {
            _activeProvider = provider;
        }
    }

    public IReadOnlyList<IPAddress> GetBootstrapAddressesForHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return [];
        }

        // First check active provider; also check built-in presets in case provider switched mid-flight.
        DnsProvider? matched = MatchesProvider(_activeProvider, host)
            ? _activeProvider
            : DnsProvider.BuiltInPresets.FirstOrDefault(p => MatchesProvider(p, host));

        if (matched is null)
        {
            return [];
        }

        var ipv4 = new List<IPAddress>();
        var ipv6 = new List<IPAddress>();
        foreach (var raw in matched.ServerAddresses)
        {
            if (!IPAddress.TryParse(raw.Trim(), out var ip))
            {
                continue;
            }

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                ipv4.Add(ip);
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                ipv6.Add(ip);
            }
        }

        // Prefer IPv4 first because many NAT/VM environments lack global IPv6 routing.
        ipv4.AddRange(ipv6);
        return ipv4;
    }

    public SocketsHttpHandler CreateSocketsHttpHandler()
    {
        return new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            AutomaticDecompression = DecompressionMethods.All,
            EnableMultipleHttp2Connections = true,
            ConnectTimeout = TimeSpan.FromSeconds(4),
            ConnectCallback = async (context, cancellationToken) =>
            {
                var bootstrapIps = GetBootstrapAddressesForHost(context.DnsEndPoint.Host);
                if (bootstrapIps.Count > 0)
                {
                    Exception? lastEx = null;
                    foreach (var ip in bootstrapIps)
                    {
                        var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                        {
                            NoDelay = true
                        };

                        try
                        {
                            using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                            attemptCts.CancelAfter(TimeSpan.FromSeconds(2.5));
                            await socket.ConnectAsync(new IPEndPoint(ip, context.DnsEndPoint.Port), attemptCts.Token);
                            return new NetworkStream(socket, ownsSocket: true);
                        }
                        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
                        {
                            lastEx = ex;
                            socket.Dispose();
                        }
                    }

                    throw lastEx ?? new SocketException((int)SocketError.HostUnreachable);
                }

                // Non-DoH host (e.g., remote blocklists / clock probe): use standard socket connect.
                var defaultSocket = new Socket(SocketType.Stream, ProtocolType.Tcp)
                {
                    NoDelay = true
                };
                try
                {
                    await defaultSocket.ConnectAsync(context.DnsEndPoint, cancellationToken);
                    return new NetworkStream(defaultSocket, ownsSocket: true);
                }
                catch
                {
                    defaultSocket.Dispose();
                    throw;
                }
            }
        };
    }

    private static bool MatchesProvider(DnsProvider provider, string host) =>
        Uri.TryCreate(provider.ServerUrl, UriKind.Absolute, out var uri) &&
        string.Equals(uri.Host, host, StringComparison.OrdinalIgnoreCase);
}
