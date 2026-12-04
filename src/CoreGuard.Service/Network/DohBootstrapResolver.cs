using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using CoreGuard.Core.Dns;
using CoreGuard.Core.Models;

namespace CoreGuard.Service.Network;

public sealed record DnsProviderProbeResult(
    string ProviderName,
    bool Reachable,
    long LatencyMs,
    string Message);

/// <summary>
/// Resolves active upstream DoH hostnames directly to their configured static IP addresses
/// (IPv4-first, remembering last working IP for sub-millisecond reuse) so CoreGuard's LocalDnsServer
/// can connect to upstream DoH over HTTPS without ever invoking Windows OS DNS (which points to 127.0.0.1).
/// </summary>
public sealed class DohBootstrapResolver
{
    private volatile DnsProvider _activeProvider = DnsProvider.CleanBrowsingFamily;
    private readonly ConcurrentDictionary<string, IPAddress> _preferredIpByHost = new(StringComparer.OrdinalIgnoreCase);

    public void SetActiveProvider(DnsProvider provider)
    {
        if (provider is not null)
        {
            _activeProvider = provider;
        }
    }

    public IReadOnlyList<IPAddress> GetBootstrapAddressesForHost(string host, DnsProvider? explicitProvider = null)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return [];
        }

        DnsProvider? matched = explicitProvider is not null && MatchesProvider(explicitProvider, host)
            ? explicitProvider
            : MatchesProvider(_activeProvider, host)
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

        // Prefer IPv4 first because many NAT/VM environments lack global IPv6 routing,
        // and bubble the last-known-working IP to position 0 so dead IPs never add latency.
        ipv4.AddRange(ipv6);
        if (_preferredIpByHost.TryGetValue(host, out var preferred))
        {
            var idx = ipv4.FindIndex(ip => ip.Equals(preferred));
            if (idx > 0)
            {
                ipv4.RemoveAt(idx);
                ipv4.Insert(0, preferred);
            }
        }

        return ipv4;
    }

    public SocketsHttpHandler CreateSocketsHttpHandler(DnsProvider? pinnedProvider = null)
    {
        return new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            AutomaticDecompression = DecompressionMethods.All,
            EnableMultipleHttp2Connections = true,
            ConnectTimeout = TimeSpan.FromSeconds(8),
            ConnectCallback = async (context, cancellationToken) =>
            {
                var bootstrapIps = GetBootstrapAddressesForHost(context.DnsEndPoint.Host, pinnedProvider);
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
                            attemptCts.CancelAfter(TimeSpan.FromMilliseconds(750));
                            await socket.ConnectAsync(new IPEndPoint(ip, context.DnsEndPoint.Port), attemptCts.Token);
                            _preferredIpByHost[context.DnsEndPoint.Host] = ip;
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

    /// <summary>
    /// Live pre-flight probe: sends a real RFC 8484 DoH query for example.com directly to the provider's
    /// bootstrap IPs so the user knows BEFORE enabling DNS Lock whether their ISP can reach this provider.
    /// </summary>
    public async Task<DnsProviderProbeResult> ProbeProviderAsync(DnsProvider provider, CancellationToken cancellationToken)
    {
        if (!provider.TryValidate(out var err))
        {
            return new DnsProviderProbeResult(provider.DisplayName, false, 0, err ?? "Invalid provider.");
        }

        var sw = Stopwatch.StartNew();
        try
        {
            using var handler = CreateSocketsHttpHandler(pinnedProvider: provider);
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(6) };

            var queryBytes = DnsWireCodec.BuildQueryPacket("example.com", DnsRecordType.A, transactionId: 0x4347);
            using var req = new HttpRequestMessage(HttpMethod.Post, provider.ServerUrl)
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
                Content = new ByteArrayContent(queryBytes)
            };
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

            using var resp = await client.SendAsync(req, cancellationToken);
            sw.Stop();
            if (!resp.IsSuccessStatusCode)
            {
                return new DnsProviderProbeResult(provider.DisplayName, false, sw.ElapsedMilliseconds,
                    $"HTTP {(int)resp.StatusCode} from {provider.DisplayName}.");
            }

            var bytes = await resp.Content.ReadAsByteArrayAsync(cancellationToken);
            var ips = DnsWireCodec.ExtractResponseAddresses(bytes);
            return new DnsProviderProbeResult(
                provider.DisplayName,
                Reachable: ips.Count > 0,
                LatencyMs: sw.ElapsedMilliseconds,
                Message: ips.Count > 0
                    ? $"Reachable: {provider.DisplayName} resolved example.com -> {ips[0]} in {sw.ElapsedMilliseconds} ms."
                    : $"Connected to {provider.DisplayName}, but DNS response contained no A records.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            sw.Stop();
            return new DnsProviderProbeResult(
                provider.DisplayName,
                Reachable: false,
                LatencyMs: sw.ElapsedMilliseconds,
                Message: $"Unreachable ({provider.DisplayName}): {ex.Message}");
        }
    }

    private static bool MatchesProvider(DnsProvider provider, string host) =>
        Uri.TryCreate(provider.ServerUrl, UriKind.Absolute, out var uri) &&
        string.Equals(uri.Host, host, StringComparison.OrdinalIgnoreCase);
}
