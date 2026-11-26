using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using CoreGuard.Core.Dns;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

/// <summary>
/// Dual-stack (127.0.0.1 &amp; [::1], UDP + TCP) loopback DNS server with RFC 8484 DoH upstream forwarding,
/// direct-IP DoH bootstrap resolution (preventing 127.0.0.1 DNS deadlocks), in-memory SafeSearch CNAME/VIP
/// resolution, and zero-restart blocklist reloads.
/// </summary>
public sealed class LocalDnsServer : ILocalDnsServer
{
    private sealed record CachedTargetIps(IReadOnlyList<IPAddress> Addresses, DateTimeOffset ExpiresUtc);

    private readonly HttpClient _httpClient;
    private readonly DohBootstrapResolver? _bootstrapResolver;
    private readonly ILogger<LocalDnsServer> _logger;
    private readonly DnsFilterEngine _filterEngine = new();
    private readonly ConcurrentDictionary<string, CachedTargetIps> _safeSearchTargetCache = new(StringComparer.OrdinalIgnoreCase);

    private CancellationTokenSource? _runCts;
    private UdpClient? _udpV4;
    private UdpClient? _udpV6;
    private TcpListener? _tcpV4;
    private TcpListener? _tcpV6;
    private Task? _loopTask;

    private volatile string _upstreamDohUrl = DnsProvider.CleanBrowsingFamily.ServerUrl;

    public LocalDnsServer(
        HttpClient httpClient,
        ILogger<LocalDnsServer> logger,
        DohBootstrapResolver? bootstrapResolver = null)
    {
        _httpClient = httpClient;
        _logger = logger;
        _bootstrapResolver = bootstrapResolver;
    }

    public int ListenPort { get; init; } = 53;
    public bool IsRunning => _runCts is { IsCancellationRequested: false } &&
                             (_udpV4 is not null || _udpV6 is not null || _tcpV4 is not null || _tcpV6 is not null);
    public Action<string, string>? OnQueryBlocked { get; set; }

    public Task StartAsync(
        PolicyConfiguration config,
        IReadOnlySet<string>? remoteDomains,
        CancellationToken cancellationToken)
    {
        ApplyPolicy(config, remoteDomains);
        if (IsRunning)
        {
            return Task.CompletedTask;
        }

        var runCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var token = runCts.Token;
        var tasks = new List<Task>();

        try
        {
            _udpV4 = new UdpClient(new IPEndPoint(IPAddress.Loopback, ListenPort));
            tasks.Add(RunUdpLoopAsync(_udpV4, "127.0.0.1", token));
        }
        catch (Exception ex)
        {
            _udpV4?.Dispose();
            _udpV4 = null;
            _logger.LogError(ex, "Failed to bind IPv4 UDP loopback DNS on 127.0.0.1:{Port}.", ListenPort);
        }

        try
        {
            _tcpV4 = new TcpListener(IPAddress.Loopback, ListenPort);
            _tcpV4.Start();
            tasks.Add(RunTcpLoopAsync(_tcpV4, "127.0.0.1", token));
        }
        catch (Exception ex)
        {
            _tcpV4?.Stop();
            _tcpV4 = null;
            _logger.LogWarning(ex, "Failed to bind IPv4 TCP loopback DNS on 127.0.0.1:{Port}.", ListenPort);
        }

        if (Socket.OSSupportsIPv6)
        {
            try
            {
                _udpV6 = new UdpClient(new IPEndPoint(IPAddress.IPv6Loopback, ListenPort));
                tasks.Add(RunUdpLoopAsync(_udpV6, "[::1]", token));
            }
            catch (Exception ex)
            {
                _udpV6?.Dispose();
                _udpV6 = null;
                _logger.LogWarning(ex, "Failed to bind IPv6 UDP loopback DNS on [::1]:{Port}.", ListenPort);
            }

            try
            {
                _tcpV6 = new TcpListener(IPAddress.IPv6Loopback, ListenPort);
                _tcpV6.Start();
                tasks.Add(RunTcpLoopAsync(_tcpV6, "[::1]", token));
            }
            catch (Exception ex)
            {
                _tcpV6?.Stop();
                _tcpV6 = null;
                _logger.LogWarning(ex, "Failed to bind IPv6 TCP loopback DNS on [::1]:{Port}.", ListenPort);
            }
        }

        if (tasks.Count == 0)
        {
            runCts.Cancel();
            runCts.Dispose();
            _runCts = null;
            _logger.LogError("LocalDnsServer could not bind ANY loopback socket on port {Port}. DNS enforcement will remain inactive to prevent blackholing traffic.", ListenPort);
            return Task.CompletedTask;
        }

        _runCts = runCts;
        _loopTask = Task.WhenAll(tasks);
        _logger.LogInformation(
            "LocalDnsServer started on loopback port {Port} (UDP4={U4}, TCP4={T4}, UDP6={U6}, TCP6={T6}) -> upstream DoH {Upstream}.",
            ListenPort, _udpV4 is not null, _tcpV4 is not null, _udpV6 is not null, _tcpV6 is not null, _upstreamDohUrl);
        return Task.CompletedTask;
    }

    public void ApplyPolicy(
        PolicyConfiguration config,
        IReadOnlySet<string>? remoteDomains,
        bool captivePortalGraceActive = false)
    {
        if (!string.IsNullOrWhiteSpace(config.Dns.Provider.ServerUrl))
        {
            _upstreamDohUrl = config.Dns.Provider.ServerUrl;
        }

        _bootstrapResolver?.SetActiveProvider(config.Dns.Provider);
        _filterEngine.UpdateSnapshot(config, remoteDomains, captivePortalGraceActive);
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (_runCts is null)
        {
            return;
        }

        await _runCts.CancelAsync();

        _udpV4?.Dispose();
        _udpV6?.Dispose();
        _tcpV4?.Stop();
        _tcpV6?.Stop();

        if (_loopTask is not null)
        {
            try
            {
                await _loopTask.WaitAsync(TimeSpan.FromSeconds(3), cancellationToken);
            }
            catch (Exception)
            {
                // Ignore cancellation / timeout during shutdown.
            }
        }

        _runCts.Dispose();
        _runCts = null;
        _udpV4 = null;
        _udpV6 = null;
        _tcpV4 = null;
        _tcpV6 = null;
        _loopTask = null;
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync(CancellationToken.None);
    }

    private async Task RunUdpLoopAsync(UdpClient udp, string label, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var received = await udp.ReceiveAsync(ct);
                _ = Task.Run(async () =>
                {
                    try
                    {
                        var response = await HandleDnsPacketAsync(received.Buffer, ct);
                        if (response is not null)
                        {
                            await udp.SendAsync(response, response.Length, received.RemoteEndPoint);
                        }
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        _logger.LogDebug(ex, "Error processing UDP DNS query on {Label}.", label);
                    }
                }, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "UDP DNS receive error on {Label}.", label);
            }
        }
    }

    private async Task RunTcpLoopAsync(TcpListener listener, string label, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var client = await listener.AcceptTcpClientAsync(ct);
                _ = Task.Run(() => HandleTcpClientAsync(client, ct), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "TCP DNS accept error on {Label}.", label);
            }
        }
    }

    private async Task HandleTcpClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            var stream = client.GetStream();
            var lenBuf = new byte[2];
            try
            {
                await ReadExactAsync(stream, lenBuf, ct);
                var msgLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                if (msgLen < 12 || msgLen > 4096)
                {
                    return;
                }

                var queryBuf = new byte[msgLen];
                await ReadExactAsync(stream, queryBuf, ct);

                var response = await HandleDnsPacketAsync(queryBuf, ct);
                if (response is null || response.Length > ushort.MaxValue)
                {
                    return;
                }

                var respLenBuf = new byte[2];
                BinaryPrimitives.WriteUInt16BigEndian(respLenBuf, (ushort)response.Length);
                await stream.WriteAsync(respLenBuf, ct);
                await stream.WriteAsync(response, ct);
                await stream.FlushAsync(ct);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException)
            {
                // Client disconnected.
            }
        }
    }

    internal async Task<byte[]?> HandleDnsPacketAsync(byte[] packet, CancellationToken ct)
    {
        if (!DnsWireCodec.TryParseQuery(packet, out var query) || query is null)
        {
            return null;
        }

        var decision = _filterEngine.Evaluate(query.Question.Name);

        switch (decision.Kind)
        {
            case DnsDecisionKind.BlockSinkhole:
                OnQueryBlocked?.Invoke(query.Question.Name, decision.Reason);
                return DnsWireCodec.BuildBlockedResponse(query);

            case DnsDecisionKind.RewriteSafeSearchCname when !string.IsNullOrEmpty(decision.SafeSearchTarget):
            {
                // For HTTPS/SVCB queries on SafeSearch domains, return NODATA so browsers fall back
                // cleanly to A/AAAA against the SafeSearch VIP rather than bypassing via SVCB hints.
                if (query.Question.Type is DnsRecordType.HTTPS or DnsRecordType.SVCB)
                {
                    return DnsWireCodec.BuildEmptyResponse(query, DnsResponseCode.NoError);
                }

                var targetIps = await ResolveSafeSearchTargetAsync(decision.SafeSearchTarget, query.Question.Type, ct);
                return DnsWireCodec.BuildCnameAndAddressResponse(query, decision.SafeSearchTarget, targetIps);
            }

            default:
                return await ForwardViaDohAsync(query, ct);
        }
    }

    private async Task<IReadOnlyList<IPAddress>> ResolveSafeSearchTargetAsync(
        string targetDomain,
        DnsRecordType qtype,
        CancellationToken ct)
    {
        var cacheKey = $"{targetDomain}:{(ushort)qtype}";
        if (_safeSearchTargetCache.TryGetValue(cacheKey, out var cached) && cached.ExpiresUtc > DateTimeOffset.UtcNow)
        {
            return cached.Addresses;
        }

        var lookupType = qtype == DnsRecordType.AAAA ? DnsRecordType.AAAA : DnsRecordType.A;
        var subQueryBytes = DnsWireCodec.BuildQueryPacket(targetDomain, lookupType, transactionId: 0);
        if (!DnsWireCodec.TryParseQuery(subQueryBytes, out var subQuery) || subQuery is null)
        {
            return [];
        }

        var rawResp = await ForwardViaDohAsync(subQuery, ct);
        var ips = rawResp is not null ? DnsWireCodec.ExtractResponseAddresses(rawResp) : [];
        if (ips.Count > 0)
        {
            _safeSearchTargetCache[cacheKey] = new CachedTargetIps(ips, DateTimeOffset.UtcNow.AddMinutes(5));
        }

        return ips;
    }

    private async Task<byte[]> ForwardViaDohAsync(DnsQueryPacket query, CancellationToken ct)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, _upstreamDohUrl)
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
                Content = new ByteArrayContent(query.RawBytes)
            };
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));

            using var resp = await _httpClient.SendAsync(req, timeoutCts.Token);
            if (!resp.IsSuccessStatusCode)
            {
                return DnsWireCodec.BuildEmptyResponse(query, DnsResponseCode.ServerFailure);
            }

            var bytes = await resp.Content.ReadAsByteArrayAsync(timeoutCts.Token);
            return bytes.Length >= 12
                ? DnsWireCodec.RewriteTransactionId(bytes, query.TransactionId)
                : DnsWireCodec.BuildEmptyResponse(query, DnsResponseCode.ServerFailure);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            _logger.LogDebug("DoH upstream timed out for {QName}.", query.Question.Name);
            return DnsWireCodec.BuildEmptyResponse(query, DnsResponseCode.ServerFailure);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(ex, "DoH upstream forward failed for {QName}.", query.Question.Name);
            return DnsWireCodec.BuildEmptyResponse(query, DnsResponseCode.ServerFailure);
        }
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var readTotal = 0;
        while (readTotal < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(readTotal, buffer.Length - readTotal), ct);
            if (n == 0)
            {
                throw new EndOfStreamException();
            }

            readTotal += n;
        }
    }
}
