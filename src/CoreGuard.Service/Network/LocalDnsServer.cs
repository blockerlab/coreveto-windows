using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;
using CoreGuard.Core.Dns;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

/// <summary>
/// Dual-stack (127.0.0.1 &amp; [::1], UDP + persistent RFC 7766 TCP) loopback DNS server with:
/// - Direct-IP RFC 8484 DoH upstream forwarding (preventing 127.0.0.1 DNS deadlocks)
/// - Bounded TTL-respecting in-memory DNS response cache (drops repeat queries to &lt;1ms)
/// - Concurrency-capped UDP workers and FORMERR handling
/// - In-memory SafeSearch CNAME/VIP resolution and zero-restart blocklist reloads
/// </summary>
public sealed class LocalDnsServer : ILocalDnsServer
{
    private sealed record CachedTargetIps(IReadOnlyList<IPAddress> Addresses, DateTimeOffset ExpiresUtc);
    private sealed record CachedDnsResponse(
        byte[] WireBytes,
        DateTimeOffset StoredAtUtc,
        DateTimeOffset ExpiresUtc,
        DateTimeOffset StaleUntilUtc,
        uint OriginalTtlSeconds,
        long LastAccessSeq);
    private sealed record CachedReverseHostname(string Hostname, DateTimeOffset ExpiresUtc);

    private const int MaxResponseCacheEntries = 4096;
    private const int MaxReverseHostnameEntries = 4096;
    private static readonly TimeSpan StaleGrace = TimeSpan.FromHours(24);
    private const uint StaleResponseTtlSeconds = 30;
    private static readonly TimeSpan StaleUpstreamTimeout = TimeSpan.FromMilliseconds(1500);
    private const double OptimisticRefreshFraction = 0.15;
    private static readonly TimeSpan ReverseHostnameTtl = TimeSpan.FromMinutes(30);
    private const int MaxConcurrentUdpQueries = 64;
    private const int MaxConcurrentTcpClients = 64;
    private const int MaxUpstreamDohResponseBytes = 65_535;
    private const int SioUdpConnReset = unchecked((int)0x9800000C);

    private readonly HttpClient _httpClient;
    private readonly DohBootstrapResolver? _bootstrapResolver;
    private readonly ILogger<LocalDnsServer> _logger;
    private readonly DnsFilterEngine _filterEngine = new();
    private readonly ConcurrentDictionary<string, CachedTargetIps> _safeSearchTargetCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, CachedDnsResponse> _responseCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _inFlightRefreshes = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<IPAddress, CachedReverseHostname> _reverseHostnameCache = new();
    private readonly ConcurrentDictionary<IPAddress, DateTimeOffset> _allowlistResolvedIps = new();
    private readonly SemaphoreSlim _udpConcurrency = new(MaxConcurrentUdpQueries, MaxConcurrentUdpQueries);
    private readonly SemaphoreSlim _tcpConcurrency = new(MaxConcurrentTcpClients, MaxConcurrentTcpClients);
    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private readonly List<Task> _listenerTasks = [];
    private long _cacheAccessSeq;

    private CancellationTokenSource? _runCts;
    private UdpClient? _udpV4;
    private UdpClient? _udpV6;
    private TcpListener? _tcpV4;
    private TcpListener? _tcpV6;

    private readonly object _policyLock = new();
    private long _policyGeneration;
    private volatile string _upstreamDohUrl = DnsProvider.CleanBrowsingFamily.ServerUrl;
    private volatile string? _youTubeUnrestrictedDohUrl;
    private volatile string? _redditSplitDohUrl;
    private volatile string? _lastPolicyFingerprint;
    private volatile bool _allowlistOnlyActive;
    private volatile PolicyConfiguration? _lastConfig;
    private volatile IReadOnlySet<string>? _lastRemoteDomains;
    private volatile bool _lastCaptivePortalGraceActive;
    private volatile HashSet<string> _dynamicBlockedDomains = new(StringComparer.OrdinalIgnoreCase);
    private volatile string _dynamicDomainsFingerprint = string.Empty;
    private long _lastUpstreamLatencyMs;
    private int _upstreamHealthy = 1;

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
    public bool IsIpv4Running => _runCts is { IsCancellationRequested: false } && _udpV4 is not null;
    public bool IsIpv6Running => _runCts is { IsCancellationRequested: false } && _udpV6 is not null;
    public bool IsRunning => IsIpv4Running || IsIpv6Running;
    public long LastUpstreamLatencyMs => Interlocked.Read(ref _lastUpstreamLatencyMs);
    public bool IsUpstreamHealthy => Volatile.Read(ref _upstreamHealthy) == 1;
    public Action<string, string>? OnQueryBlocked { get; set; }
    public Action? OnAllowlistIpsChanged { get; set; }

    public IReadOnlyCollection<IPAddress> GetAllowlistResolvedIps()
    {
        if (!_allowlistOnlyActive || _allowlistResolvedIps.IsEmpty)
        {
            return [];
        }

        var now = DateTimeOffset.UtcNow;
        var results = new List<IPAddress>();
        foreach (var kv in _allowlistResolvedIps)
        {
            if (kv.Value > now)
            {
                results.Add(kv.Key);
            }
            else
            {
                _allowlistResolvedIps.TryRemove(kv.Key, out _);
            }
        }

        return results;
    }

    public string? TryResolveRecentHostname(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (_reverseHostnameCache.TryGetValue(address, out var entry))
        {
            if (entry.ExpiresUtc > DateTimeOffset.UtcNow)
            {
                return entry.Hostname;
            }

            _reverseHostnameCache.TryRemove(address, out _);
        }

        return null;
    }

    internal void RecordResolvedHostnames(string hostname, IReadOnlyList<IPAddress> addresses)
    {
        if (string.IsNullOrWhiteSpace(hostname) || addresses.Count == 0)
        {
            return;
        }

        var normalizedHost = hostname.Trim().TrimEnd('.').ToLowerInvariant();
        if (normalizedHost.Length == 0 || normalizedHost.Length > 253)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (_reverseHostnameCache.Count >= MaxReverseHostnameEntries)
        {
            var removed = 0;
            foreach (var kv in _reverseHostnameCache)
            {
                if (kv.Value.ExpiresUtc <= now && _reverseHostnameCache.TryRemove(kv.Key, out _))
                {
                    removed++;
                }
            }

            if (removed < MaxReverseHostnameEntries / 4)
            {
                _reverseHostnameCache.Clear();
            }
        }

        var expires = now + ReverseHostnameTtl;
        foreach (var rawIp in addresses)
        {
            var ip = rawIp.IsIPv4MappedToIPv6 ? rawIp.MapToIPv4() : rawIp;
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            {
                continue;
            }

            _reverseHostnameCache[ip] = new CachedReverseHostname(normalizedHost, expires);
        }
    }

    public async Task StartAsync(
        PolicyConfiguration config,
        IReadOnlySet<string>? remoteDomains,
        CancellationToken cancellationToken)
    {
        ApplyPolicy(config, remoteDomains);
        await _lifecycleGate.WaitAsync(cancellationToken);
        try
        {
            if (IsRunning)
            {
                BindMissingSocketsLocked();
                return;
            }

            var runCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _runCts = runCts;
            _listenerTasks.Clear();

            BindMissingSocketsLocked();

            if (_tcpV4 is null && _udpV4 is not null)
            {
                _logger.LogError("IPv4 UDP DNS bound without TCP fallback on 127.0.0.1:{Port}.", ListenPort);
            }

            if (_listenerTasks.Count == 0)
            {
                runCts.Cancel();
                runCts.Dispose();
                _runCts = null;
                _logger.LogError("LocalDnsServer could not bind ANY loopback socket on port {Port}. DNS enforcement will remain inactive.", ListenPort);
                return;
            }

            _logger.LogInformation(
                "LocalDnsServer started on loopback port {Port} (UDP4={U4}, TCP4={T4}, UDP6={U6}, TCP6={T6}) -> upstream DoH {Upstream}.",
                ListenPort, _udpV4 is not null, _tcpV4 is not null, _udpV6 is not null, _tcpV6 is not null, _upstreamDohUrl);
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    public async Task EnsureAllSocketsBoundAsync(CancellationToken cancellationToken)
    {
        if (_runCts is not { IsCancellationRequested: false })
        {
            return;
        }

        await _lifecycleGate.WaitAsync(cancellationToken);
        try
        {
            if (_runCts is not { IsCancellationRequested: false })
            {
                return;
            }

            var newlyBound = BindMissingSocketsLocked();
            if (newlyBound > 0)
            {
                _logger.LogInformation(
                    "LocalDnsServer bound {Count} previously missing loopback socket(s) on port {Port} (UDP4={U4}, TCP4={T4}, UDP6={U6}, TCP6={T6}).",
                    newlyBound, ListenPort, _udpV4 is not null, _tcpV4 is not null, _udpV6 is not null, _tcpV6 is not null);
            }
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    private int BindMissingSocketsLocked()
    {
        var token = _runCts?.Token ?? CancellationToken.None;
        if (token.IsCancellationRequested)
        {
            return 0;
        }

        var bound = 0;
        if (_udpV4 is null)
        {
            try
            {
                _udpV4 = BindHardenedUdpSocket(IPAddress.Loopback, ListenPort);
                _listenerTasks.Add(RunUdpLoopAsync(_udpV4, "127.0.0.1", token));
                bound++;
            }
            catch (Exception ex)
            {
                _udpV4?.Dispose();
                _udpV4 = null;
                _logger.LogError(ex, "Failed to bind IPv4 UDP loopback DNS on 127.0.0.1:{Port}.", ListenPort);
            }
        }

        if (_tcpV4 is null && _udpV4 is not null)
        {
            try
            {
                _tcpV4 = new TcpListener(IPAddress.Loopback, ListenPort) { ExclusiveAddressUse = true };
                _tcpV4.Start();
                _listenerTasks.Add(RunTcpLoopAsync(_tcpV4, "127.0.0.1", token));
                bound++;
            }
            catch (Exception ex)
            {
                _tcpV4?.Stop();
                _tcpV4 = null;
                _logger.LogWarning(ex, "Failed to bind IPv4 TCP loopback DNS on 127.0.0.1:{Port}.", ListenPort);
            }
        }

        if (Socket.OSSupportsIPv6)
        {
            if (_udpV6 is null)
            {
                try
                {
                    _udpV6 = BindHardenedUdpSocket(IPAddress.IPv6Loopback, ListenPort);
                    _listenerTasks.Add(RunUdpLoopAsync(_udpV6, "[::1]", token));
                    bound++;
                }
                catch (Exception ex)
                {
                    _udpV6?.Dispose();
                    _udpV6 = null;
                    _logger.LogWarning(ex, "Failed to bind IPv6 UDP loopback DNS on [::1]:{Port}.", ListenPort);
                }
            }

            if (_tcpV6 is null && _udpV6 is not null)
            {
                try
                {
                    _tcpV6 = new TcpListener(IPAddress.IPv6Loopback, ListenPort) { ExclusiveAddressUse = true };
                    _tcpV6.Start();
                    _listenerTasks.Add(RunTcpLoopAsync(_tcpV6, "[::1]", token));
                    bound++;
                }
                catch (Exception ex)
                {
                    _tcpV6?.Stop();
                    _tcpV6 = null;
                    _logger.LogWarning(ex, "Failed to bind IPv6 TCP loopback DNS on [::1]:{Port}.", ListenPort);
                }
            }
        }

        return bound;
    }

    public void ApplyPolicy(
        PolicyConfiguration config,
        IReadOnlySet<string>? remoteDomains,
        bool captivePortalGraceActive = false,
        DateTimeOffset? remoteLastSyncedUtc = null)
    {
        if (!string.IsNullOrWhiteSpace(config.Dns.Provider.ServerUrl) &&
            !string.Equals(_upstreamDohUrl, config.Dns.Provider.ServerUrl, StringComparison.OrdinalIgnoreCase))
        {
            _upstreamDohUrl = config.Dns.Provider.ServerUrl;
            _safeSearchTargetCache.Clear();
        }

        string? ytOverrideUrl = null;
        if (config.Dns.Enabled && config.BrowserHardening.YouTubeMode == YouTubeRestrictionMode.Unrestricted)
        {
            ytOverrideUrl = SafeSearchDnsCatalog
                .GetUnrestrictedYouTubeUpstreamOverride(config.Dns.Provider)?
                .ServerUrl;
        }

        _youTubeUnrestrictedDohUrl = ytOverrideUrl;
        _redditSplitDohUrl = config.Dns.Enabled
            ? SafeSearchDnsCatalog.GetAllowedMixedSiteUpstreamOverride(config.Dns.Provider)?.ServerUrl
            : null;

        _bootstrapResolver?.SetActiveProvider(config.Dns.Provider);

        var nextAllowlistOnly = config.Dns.FirewallMode == FirewallMode.AllowlistOnly && !captivePortalGraceActive;
        var fingerprint = BuildPolicyFingerprint(config, remoteDomains, captivePortalGraceActive, remoteLastSyncedUtc);
        lock (_policyLock)
        {
            if (string.Equals(fingerprint, _lastPolicyFingerprint, StringComparison.Ordinal))
            {
                return;
            }

            _allowlistOnlyActive = nextAllowlistOnly;
            if (!nextAllowlistOnly)
            {
                _allowlistResolvedIps.Clear();
            }

            _lastConfig = config;
            _lastRemoteDomains = remoteDomains;
            _lastCaptivePortalGraceActive = captivePortalGraceActive;
            _filterEngine.UpdateSnapshot(config, remoteDomains, captivePortalGraceActive, _dynamicBlockedDomains);
            Interlocked.Increment(ref _policyGeneration);
            _responseCache.Clear();
            _inFlightRefreshes.Clear();
            _lastPolicyFingerprint = fingerprint;
        }
    }

    public void UpdateDynamicBlockedDomains(IReadOnlyCollection<string> domains)
    {
        var normalized = domains
            .Select(d => d.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(d => d.Length > 0)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var nextFingerprint = string.Join('|', normalized);
        lock (_policyLock)
        {
            if (string.Equals(nextFingerprint, _dynamicDomainsFingerprint, StringComparison.Ordinal))
            {
                return;
            }

            _dynamicDomainsFingerprint = nextFingerprint;
            _dynamicBlockedDomains = new HashSet<string>(normalized, StringComparer.OrdinalIgnoreCase);

            if (_lastConfig is { } cfg)
            {
                _filterEngine.UpdateSnapshot(cfg, _lastRemoteDomains, _lastCaptivePortalGraceActive, _dynamicBlockedDomains);
                Interlocked.Increment(ref _policyGeneration);
                _responseCache.Clear();
                _inFlightRefreshes.Clear();
            }
        }
    }

    private static string BuildPolicyFingerprint(
        PolicyConfiguration config,
        IReadOnlySet<string>? remoteDomains,
        bool captivePortalGraceActive,
        DateTimeOffset? remoteLastSyncedUtc)
    {
        var dnsJson = JsonSerializer.Serialize(config.Dns, PolicyEngineJson.Options);
        var webJson = JsonSerializer.Serialize(config.WebFilter, PolicyEngineJson.Options);
        return $"{dnsJson}|{webJson}|{config.BrowserHardening.YouTubeMode}|{captivePortalGraceActive}|{remoteDomains?.Count ?? 0}|{remoteLastSyncedUtc?.UtcTicks ?? 0}";
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        await _lifecycleGate.WaitAsync(cancellationToken);
        try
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

            if (_listenerTasks.Count > 0)
            {
                try
                {
                    await Task.WhenAll(_listenerTasks).WaitAsync(TimeSpan.FromSeconds(3), cancellationToken);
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
            _listenerTasks.Clear();
            _responseCache.Clear();
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync(CancellationToken.None);
        _udpConcurrency.Dispose();
        _tcpConcurrency.Dispose();
        _lifecycleGate.Dispose();
    }

    private async Task RunUdpLoopAsync(UdpClient udp, string label, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var received = await udp.ReceiveAsync(ct);
                if (!_udpConcurrency.Wait(0))
                {
                    continue; // Shed excess burst load cleanly rather than spawning unbounded tasks.
                }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        var response = await HandleDnsPacketAsync(received.Buffer, ct);
                        if (response is not null)
                        {
                            var maxUdpPayload = DnsWireCodec.GetEdnsMaxUdpPayload(received.Buffer);
                            if (response.Length > maxUdpPayload &&
                                DnsWireCodec.TryParseQuery(received.Buffer, out var udpQuery) &&
                                udpQuery is not null)
                            {
                                response = DnsWireCodec.BuildTruncatedResponse(udpQuery, response);
                            }

                            await udp.SendAsync(response, response.Length, received.RemoteEndPoint);
                        }
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        _logger.LogDebug(ex, "Error processing UDP DNS query on {Label}.", label);
                    }
                    finally
                    {
                        try { _udpConcurrency.Release(); } catch (ObjectDisposedException) { }
                    }
                }, CancellationToken.None);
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
                if (!_tcpConcurrency.Wait(0))
                {
                    client.Dispose();
                    continue;
                }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        await HandleTcpClientAsync(client, ct);
                    }
                    finally
                    {
                        try { _tcpConcurrency.Release(); } catch (ObjectDisposedException) { }
                    }
                }, CancellationToken.None);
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
        try
        {
            using (client)
            {
                var stream = client.GetStream();
                var lenBuf = new byte[2];
                try
                {
                    // RFC 7766: handle multiple sequential DNS queries over one TCP connection with idle timeout.
                    for (var queries = 0; queries < 32 && !ct.IsCancellationRequested; queries++)
                    {
                        using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        idleCts.CancelAfter(TimeSpan.FromSeconds(10));

                        if (!await TryReadExactAsync(stream, lenBuf, idleCts.Token))
                        {
                            break;
                        }

                        var msgLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                        if (msgLen < 12 || msgLen > 4096)
                        {
                            break;
                        }

                        var queryBuf = new byte[msgLen];
                        if (!await TryReadExactAsync(stream, queryBuf, idleCts.Token))
                        {
                            break;
                        }

                        var response = await HandleDnsPacketAsync(queryBuf, ct);
                        if (response is null || response.Length > ushort.MaxValue)
                        {
                            continue;
                        }

                        var respLenBuf = new byte[2];
                        BinaryPrimitives.WriteUInt16BigEndian(respLenBuf, (ushort)response.Length);

                        using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        writeCts.CancelAfter(TimeSpan.FromSeconds(10));
                        await stream.WriteAsync(respLenBuf, writeCts.Token);
                        await stream.WriteAsync(response, writeCts.Token);
                        await stream.FlushAsync(writeCts.Token);
                    }
                }
                catch (Exception ex) when (ex is IOException or OperationCanceledException)
                {
                    // Client disconnected or idle/write timeout elapsed.
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "TCP DNS client session failed.");
        }
    }

    internal async Task<byte[]?> HandleDnsPacketAsync(byte[] packet, CancellationToken ct)
    {
        if (!DnsWireCodec.TryParseQuery(packet, out var query) || query is null)
        {
            // Return minimal FORMERR when a 12-byte DNS header is present rather than blackholing.
            if (packet.Length >= 12)
            {
                var formErr = new byte[12];
                formErr[0] = packet[0];
                formErr[1] = packet[1];
                formErr[2] = 0x80; // QR=1
                formErr[3] = (byte)DnsResponseCode.FormatError;
                return formErr;
            }

            return null;
        }

        var decision = _filterEngine.Evaluate(query.Question.Name, query.Question.Type);

        switch (decision.Kind)
        {
            case DnsDecisionKind.BlockSinkhole:
                OnQueryBlocked?.Invoke(query.Question.Name, decision.Reason);
                return DnsWireCodec.BuildBlockedResponse(query, useNxDomain: true);

            case DnsDecisionKind.ReturnNodata:
                return DnsWireCodec.BuildEmptyResponse(query, DnsResponseCode.NoError);

            case DnsDecisionKind.RewriteStaticIps when decision.StaticAddresses is { Count: > 0 }:
            {
                var matching = decision.StaticAddresses
                    .Where(ip => query.Question.Type switch
                    {
                        DnsRecordType.A => ip.AddressFamily == AddressFamily.InterNetwork,
                        DnsRecordType.AAAA => ip.AddressFamily == AddressFamily.InterNetworkV6,
                        DnsRecordType.ANY => true,
                        _ => false
                    })
                    .ToList();

                if (matching.Count == 0)
                {
                    return DnsWireCodec.BuildEmptyResponse(query, DnsResponseCode.NoError);
                }

                if (_allowlistOnlyActive)
                {
                    RecordAllowlistResolvedIps(matching);
                }

                RecordResolvedHostnames(query.Question.Name, matching);
                return DnsWireCodec.BuildAddressResponse(query, matching, ttlSeconds: 60);
            }

            case DnsDecisionKind.RewriteSafeSearchCname when !string.IsNullOrEmpty(decision.SafeSearchTarget):
            {
                if (query.Question.Type is DnsRecordType.HTTPS or DnsRecordType.SVCB)
                {
                    return DnsWireCodec.BuildEmptyResponse(query, DnsResponseCode.NoError);
                }

                if (query.Question.Type is not (DnsRecordType.A or DnsRecordType.AAAA or DnsRecordType.CNAME))
                {
                    return await ForwardWithCacheAsync(query, ct);
                }

                var targetIps = await ResolveSafeSearchTargetAsync(decision.SafeSearchTarget, query.Question.Type, ct);
                if (query.Question.Type == DnsRecordType.AAAA && targetIps.Count == 0)
                {
                    return DnsWireCodec.BuildEmptyResponse(query, DnsResponseCode.NoError);
                }

                if (_allowlistOnlyActive && targetIps.Count > 0)
                {
                    RecordAllowlistResolvedIps(targetIps);
                }

                if (targetIps.Count > 0)
                {
                    RecordResolvedHostnames(query.Question.Name, targetIps);
                }

                return DnsWireCodec.BuildCnameAndAddressResponse(query, decision.SafeSearchTarget, targetIps);
            }

            default:
            {
                var raw = await ForwardWithCacheAsync(query, ct);
                if (raw.Length >= 12)
                {
                    var cnameTargets = DnsWireCodec.ExtractCnameTargets(raw);
                    foreach (var cname in cnameTargets)
                    {
                        var cnameDecision = _filterEngine.EvaluateCnameTarget(cname);
                        if (cnameDecision.Kind == DnsDecisionKind.BlockSinkhole)
                        {
                            OnQueryBlocked?.Invoke(cname, $"CNAME target blocked ({cnameDecision.Reason})");
                            var blockedResp = DnsWireCodec.BuildBlockedResponse(query, useNxDomain: true);
                            var cacheKey = $"{query.Question.Name.ToLowerInvariant()}:{(ushort)query.Question.Type}:{(ushort)query.Question.Class}:{_upstreamDohUrl}:{_youTubeUnrestrictedDohUrl ?? string.Empty}";
                            StoreCachedResponse(cacheKey, blockedResp, DateTimeOffset.UtcNow, fixedTtlOverride: 60);
                            return blockedResp;
                        }
                    }

                    var addrs = DnsWireCodec.ExtractResponseAddresses(raw);
                    if (addrs.Count > 0)
                    {
                        RecordResolvedHostnames(query.Question.Name, addrs);
                        if (_allowlistOnlyActive)
                        {
                            RecordAllowlistResolvedIps(addrs);
                        }
                    }
                }

                return raw;
            }
        }
    }

    private void RecordAllowlistResolvedIps(IReadOnlyList<IPAddress> addresses)
    {
        var now = DateTimeOffset.UtcNow;
        var expires = now.AddMinutes(15);
        var addedNew = false;

        if (_allowlistResolvedIps.Count >= 512)
        {
            foreach (var kv in _allowlistResolvedIps)
            {
                if (kv.Value <= now)
                {
                    _allowlistResolvedIps.TryRemove(kv.Key, out _);
                }
            }

            while (_allowlistResolvedIps.Count >= 512)
            {
                var first = _allowlistResolvedIps.Keys.FirstOrDefault();
                if (first is null || !_allowlistResolvedIps.TryRemove(first, out _))
                {
                    break;
                }
            }
        }

        foreach (var ip in addresses)
        {
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            {
                continue;
            }

            var existed = _allowlistResolvedIps.ContainsKey(ip);
            _allowlistResolvedIps[ip] = expires;
            if (!existed)
            {
                addedNew = true;
            }
        }

        if (addedNew)
        {
            OnAllowlistIpsChanged?.Invoke();
        }
    }

    private async Task<byte[]> ForwardWithCacheAsync(DnsQueryPacket query, CancellationToken ct)
    {
        var expectedGen = Volatile.Read(ref _policyGeneration);
        var cacheKey = $"{query.Question.Name.ToLowerInvariant()}:{(ushort)query.Question.Type}:{(ushort)query.Question.Class}:{_upstreamDohUrl}:{_youTubeUnrestrictedDohUrl ?? string.Empty}";
        var now = DateTimeOffset.UtcNow;

        if (_responseCache.TryGetValue(cacheKey, out var cached))
        {
            if (now < cached.ExpiresUtc)
            {
                var seq = Interlocked.Increment(ref _cacheAccessSeq);
                _responseCache[cacheKey] = cached with { LastAccessSeq = seq };

                var remainingSeconds = (cached.ExpiresUtc - now).TotalSeconds;
                var refreshThreshold = Math.Max(5.0, cached.OriginalTtlSeconds * OptimisticRefreshFraction);
                if (remainingSeconds <= refreshThreshold)
                {
                    ScheduleBackgroundRefresh(cacheKey, query, expectedGen);
                }

                var elapsedSeconds = (uint)Math.Max(0, Math.Floor((now - cached.StoredAtUtc).TotalSeconds));
                return DnsWireCodec.RewriteTransactionIdAndTtls(
                    cached.WireBytes,
                    query.TransactionId,
                    ttlDecrementSeconds: elapsedSeconds);
            }

            if (now < cached.StaleUntilUtc)
            {
                var seq = Interlocked.Increment(ref _cacheAccessSeq);
                _responseCache[cacheKey] = cached with { LastAccessSeq = seq };

                using var staleCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                staleCts.CancelAfter(StaleUpstreamTimeout);
                try
                {
                    var fresh = await TryForwardViaDohAsync(query, staleCts.Token);
                    if (fresh is { Length: >= 12 })
                    {
                        var rcode = fresh[3] & 0x0F;
                        if (IsCacheableNoErrorResponse(fresh))
                        {
                            if (Volatile.Read(ref _policyGeneration) == expectedGen)
                            {
                                StoreCachedResponse(cacheKey, fresh, DateTimeOffset.UtcNow);
                            }

                            return fresh;
                        }

                        if (rcode is (byte)DnsResponseCode.NxDomain or (byte)DnsResponseCode.Refused)
                        {
                            // Authoritative negative answer supersedes stale cached record.
                            _responseCache.TryRemove(cacheKey, out _);
                            return fresh;
                        }
                    }
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    // Upstream exceeded RFC 8767 serve-stale probe timeout; fall through to stale answer.
                }

                ScheduleBackgroundRefresh(cacheKey, query, expectedGen);
                return DnsWireCodec.RewriteTransactionIdAndTtls(
                    cached.WireBytes,
                    query.TransactionId,
                    fixedTtlSeconds: StaleResponseTtlSeconds);
            }
        }

        var raw = await ForwardViaDohAsync(query, ct);
        if (IsCacheableNoErrorResponse(raw) && Volatile.Read(ref _policyGeneration) == expectedGen)
        {
            StoreCachedResponse(cacheKey, raw, DateTimeOffset.UtcNow);
        }

        return raw;
    }

    private static bool IsCacheableNoErrorResponse(byte[]? raw) =>
        raw is { Length: >= 12 } &&
        (raw[2] & 0x02) == 0 &&
        (raw[3] & 0x0F) == (byte)DnsResponseCode.NoError;

    private void StoreCachedResponse(string cacheKey, byte[] raw, DateTimeOffset now, uint? fixedTtlOverride = null)
    {
        if (_responseCache.Count >= MaxResponseCacheEntries)
        {
            EvictCacheEntries(now);
        }

        var ttlSeconds = fixedTtlOverride ?? DnsWireCodec.ExtractMinAnswerTtlSeconds(
            raw,
            minClamp: 15,
            maxClamp: 1800,
            noAnswerDefault: 30,
            fallbackDefault: 60);
        var seq = Interlocked.Increment(ref _cacheAccessSeq);
        _responseCache[cacheKey] = new CachedDnsResponse(
            raw,
            now,
            now.AddSeconds(ttlSeconds),
            now + StaleGrace,
            ttlSeconds,
            seq);
    }

    private void ScheduleBackgroundRefresh(string cacheKey, DnsQueryPacket query, long expectedGen)
    {
        var runToken = _runCts?.Token ?? CancellationToken.None;
        if (runToken.IsCancellationRequested || !_inFlightRefreshes.TryAdd(cacheKey, 0))
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                using var bgCts = CancellationTokenSource.CreateLinkedTokenSource(runToken);
                bgCts.CancelAfter(TimeSpan.FromSeconds(5));
                var fresh = await TryForwardViaDohAsync(query, bgCts.Token);
                if (IsCacheableNoErrorResponse(fresh) && Volatile.Read(ref _policyGeneration) == expectedGen)
                {
                    StoreCachedResponse(cacheKey, fresh!, DateTimeOffset.UtcNow);
                }
            }
            catch
            {
                // Background refresh is best-effort.
            }
            finally
            {
                _inFlightRefreshes.TryRemove(cacheKey, out _);
            }
        });
    }

    private void EvictCacheEntries(DateTimeOffset now)
    {
        foreach (var kv in _responseCache)
        {
            if (now >= kv.Value.StaleUntilUtc)
            {
                _responseCache.TryRemove(kv.Key, out _);
            }
        }

        if (_responseCache.Count < MaxResponseCacheEntries)
        {
            return;
        }

        var toDrop = Math.Max(1, _responseCache.Count / 10);
        var oldest = _responseCache
            .OrderBy(kv => kv.Value.LastAccessSeq)
            .Take(toDrop)
            .Select(kv => kv.Key)
            .ToArray();
        foreach (var key in oldest)
        {
            _responseCache.TryRemove(key, out _);
        }
    }

    private async Task<byte[]?> TryForwardViaDohAsync(DnsQueryPacket query, CancellationToken ct)
    {
        var ytOverrideUrl = _youTubeUnrestrictedDohUrl;
        if (!string.IsNullOrEmpty(ytOverrideUrl) &&
            CoreGuard.Core.Dns.SafeSearchDnsCatalog.IsYouTubeDomain(query.Question.Name))
        {
            var overrideBytes = await SendDohQueryAsync(ytOverrideUrl, query, updateTelemetry: false, ct);
            if (overrideBytes is not null)
            {
                return overrideBytes;
            }
        }
        var mixedOverrideUrl = _redditSplitDohUrl;
        if (!string.IsNullOrEmpty(mixedOverrideUrl) &&
            CoreGuard.Core.Dns.SafeSearchDnsCatalog.IsRedditDomain(query.Question.Name))
        {
            var overrideBytes = await SendDohQueryAsync(mixedOverrideUrl, query, updateTelemetry: false, ct);
            if (overrideBytes is not null)
            {
                return overrideBytes;
            }
        }

        return await SendDohQueryAsync(_upstreamDohUrl, query, updateTelemetry: true, ct);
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
        if (ips.Count > 0 || (rawResp is { Length: >= 12 } && (rawResp[3] & 0x0F) == 0))
        {
            _safeSearchTargetCache[cacheKey] = new CachedTargetIps(ips, DateTimeOffset.UtcNow.AddMinutes(5));
        }

        return ips;
    }

    private async Task<byte[]> ForwardViaDohAsync(DnsQueryPacket query, CancellationToken ct)
    {
        var ytOverrideUrl = _youTubeUnrestrictedDohUrl;
        if (!string.IsNullOrEmpty(ytOverrideUrl) &&
            CoreGuard.Core.Dns.SafeSearchDnsCatalog.IsYouTubeDomain(query.Question.Name))
        {
            var overrideBytes = await SendDohQueryAsync(ytOverrideUrl, query, updateTelemetry: false, ct);
            if (overrideBytes is not null)
            {
                return overrideBytes;
            }
        }
        var mixedOverrideUrl = _redditSplitDohUrl;
        if (!string.IsNullOrEmpty(mixedOverrideUrl) &&
            CoreGuard.Core.Dns.SafeSearchDnsCatalog.IsRedditDomain(query.Question.Name))
        {
            var overrideBytes = await SendDohQueryAsync(mixedOverrideUrl, query, updateTelemetry: false, ct);
            if (overrideBytes is not null)
            {
                return overrideBytes;
            }
        }

        return await SendDohQueryAsync(_upstreamDohUrl, query, updateTelemetry: true, ct)
               ?? DnsWireCodec.BuildEmptyResponse(query, DnsResponseCode.ServerFailure);
    }

    private async Task<byte[]?> SendDohQueryAsync(string targetUrl, DnsQueryPacket query, bool updateTelemetry, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, targetUrl)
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
            sw.Stop();
            if (!resp.IsSuccessStatusCode)
            {
                if (updateTelemetry) Volatile.Write(ref _upstreamHealthy, 0);
                return null;
            }

            if (resp.Content.Headers.ContentLength is > MaxUpstreamDohResponseBytes)
            {
                if (updateTelemetry) Volatile.Write(ref _upstreamHealthy, 0);
                _logger.LogWarning("Rejected oversized DoH response ({Len} bytes) for {QName}.",
                    resp.Content.Headers.ContentLength, query.Question.Name);
                return null;
            }

            await using var bodyStream = await resp.Content.ReadAsStreamAsync(timeoutCts.Token);
            using var ms = new MemoryStream(capacity: 512);
            var chunk = new byte[4096];
            int n;
            while ((n = await bodyStream.ReadAsync(chunk, timeoutCts.Token)) > 0)
            {
                if (ms.Length + n > MaxUpstreamDohResponseBytes)
                {
                    if (updateTelemetry) Volatile.Write(ref _upstreamHealthy, 0);
                    _logger.LogWarning("Aborted oversized DoH stream (>{Limit} bytes) for {QName}.",
                        MaxUpstreamDohResponseBytes, query.Question.Name);
                    return null;
                }

                ms.Write(chunk, 0, n);
            }

            var bytes = ms.ToArray();
            if (bytes.Length >= 12)
            {
                if (updateTelemetry)
                {
                    Interlocked.Exchange(ref _lastUpstreamLatencyMs, sw.ElapsedMilliseconds);
                    Volatile.Write(ref _upstreamHealthy, 1);
                }
                return DnsWireCodec.RewriteTransactionId(bytes, query.TransactionId);
            }

            return null;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            if (updateTelemetry) Volatile.Write(ref _upstreamHealthy, 0);
            _logger.LogDebug("DoH upstream timed out for {QName}.", query.Question.Name);
            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (updateTelemetry) Volatile.Write(ref _upstreamHealthy, 0);
            _logger.LogDebug(ex, "DoH upstream forward failed for {QName}.", query.Question.Name);
            return null;
        }
    }

    private static UdpClient BindHardenedUdpSocket(IPAddress bindAddress, int port)
    {
        var udp = new UdpClient(bindAddress.AddressFamily);
        try
        {
            udp.Client.ExclusiveAddressUse = true;
            try
            {
                udp.Client.IOControl(SioUdpConnReset, [0, 0, 0, 0], null);
            }
            catch (Exception ex) when (ex is PlatformNotSupportedException or SocketException)
            {
                // Ignore SIO_UDP_CONNRESET on non-Windows dev hosts.
            }

            udp.Client.Bind(new IPEndPoint(bindAddress, port));
            return udp;
        }
        catch
        {
            udp.Dispose();
            throw;
        }
    }

    private static async Task<bool> TryReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var readTotal = 0;
        while (readTotal < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(readTotal, buffer.Length - readTotal), ct);
            if (n == 0)
            {
                return false;
            }

            readTotal += n;
        }

        return true;
    }
}
