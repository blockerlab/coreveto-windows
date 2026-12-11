using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace CoreGuard.Core.Security;

public sealed record OnlineClockVerificationResult(
    bool Verified,
    int SampleCount,
    DateTimeOffset? ConsensusUtc,
    TimeSpan SkewFromLocalWall,
    bool ClockTamperConfirmed);

/// <summary>
/// Multi-source HTTPS Date header consensus evaluator &amp; client for hybrid cross-reboot clock-tamper defense.
/// Complements GetTickCount64() when an offline BIOS/UEFI clock jump happens across a reboot.
/// </summary>
public static class OnlineClockVerifier
{
    public static readonly TimeSpan DefaultTolerance = TimeSpan.FromSeconds(120);

    public static IReadOnlyList<string> DefaultTimeProbeUrls { get; } =
    [
        "https://www.cloudflare.com",
        "https://www.google.com",
        "https://www.microsoft.com"
    ];

    public static OnlineClockVerificationResult EvaluateSamples(
        IReadOnlyList<DateTimeOffset> serverDatesUtc,
        DateTimeOffset localWallUtc,
        TimeSpan? tolerance = null)
    {
        var tol = tolerance ?? DefaultTolerance;
        if (serverDatesUtc.Count < 2)
        {
            return new OnlineClockVerificationResult(false, serverDatesUtc.Count, null, TimeSpan.Zero, false);
        }

        var sorted = serverDatesUtc.OrderBy(d => d).ToList();
        var median = sorted[sorted.Count / 2];

        // Require at least two independent HTTPS sources within 60s of the median
        // so a single misconfigured proxy/server cannot forge consensus.
        var agreeing = sorted.Count(d => (d - median).Duration() <= TimeSpan.FromSeconds(60));
        if (agreeing < 2)
        {
            return new OnlineClockVerificationResult(false, sorted.Count, null, TimeSpan.Zero, false);
        }

        var skew = localWallUtc - median;
        var tampered = skew.Duration() > tol;
        return new OnlineClockVerificationResult(true, sorted.Count, median, skew, tampered);
    }

    public static async Task<OnlineClockVerificationResult> ProbeAsync(
        HttpClient httpClient,
        DateTimeOffset localWallUtc,
        CancellationToken cancellationToken)
    {
        var samples = new List<DateTimeOffset>(DefaultTimeProbeUrls.Count);

        foreach (var url in DefaultTimeProbeUrls)
        {
            if (await TryProbeUrlAsync(httpClient, url, cancellationToken) is { } dt)
            {
                samples.Add(dt);
            }
        }

        // If system clock was jumped far past certificate NotAfter/NotBefore, retry HTTPS probes
        // using a dedicated handler that tolerates ONLY X509ChainStatusFlags.NotTimeValid / NotTimeNested
        // while still enforcing full CA trust and hostname verification (never falling back to plain HTTP).
        if (samples.Count < 2)
        {
            using var clockSkewClient = CreateClockSkewTolerantHttpsClient();
            samples.Clear();
            foreach (var url in DefaultTimeProbeUrls)
            {
                if (await TryProbeUrlAsync(clockSkewClient, url, cancellationToken) is { } dt)
                {
                    samples.Add(dt);
                }
            }
        }

        // Fallback to pinned bootstrap anycast NTP IPs (UDP 123) when AllowlistOnly or Blackout
        // blocks DNS resolution of HTTPS clock probe hostnames, preventing an offline clock deadlock.
        if (samples.Count < 2)
        {
            var sntpSamples = await ProbeSntpFallbackAsync(cancellationToken);
            foreach (var dt in sntpSamples)
            {
                samples.Add(dt);
            }
        }

        return EvaluateSamples(samples, localWallUtc);
    }

    private static readonly string[] PinnedSntpServers =
    [
        "162.159.200.1",  // Cloudflare time.cloudflare.com
        "216.239.35.0",   // Google time1.google.com
        "216.239.35.4"    // Google time2.google.com
    ];

    private static readonly DateTimeOffset NtpEpoch = new(1900, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static async Task<IReadOnlyList<DateTimeOffset>> ProbeSntpFallbackAsync(CancellationToken cancellationToken)
    {
        var tasks = PinnedSntpServers.Select(ip => TryQuerySntpAsync(ip, cancellationToken));
        var results = await Task.WhenAll(tasks);
        return results.Where(r => r.HasValue).Select(r => r!.Value).ToList();
    }

    private static async Task<DateTimeOffset?> TryQuerySntpAsync(string ipAddress, CancellationToken cancellationToken)
    {
        try
        {
            using var udp = new UdpClient();
            var request = new byte[48];
            request[0] = 0x23; // LI = 0, VN = 4, Mode = 3 (client)

            var endpoint = new IPEndPoint(IPAddress.Parse(ipAddress), 123);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(3));

            await udp.SendAsync(request, endpoint, timeoutCts.Token);
            var receive = await udp.ReceiveAsync(timeoutCts.Token);
            if (receive.Buffer.Length < 48)
            {
                return null;
            }

            var mode = receive.Buffer[0] & 0x07;
            if (mode is not (4 or 5))
            {
                return null;
            }

            var seconds = BinaryPrimitives.ReadUInt32BigEndian(receive.Buffer.AsSpan(40, 4));
            var fraction = BinaryPrimitives.ReadUInt32BigEndian(receive.Buffer.AsSpan(44, 4));
            if (seconds < 0x8000_0000u)
            {
                return null;
            }

            var millis = (double)fraction * 1000.0 / uint.MaxValue;
            return NtpEpoch.AddSeconds(seconds).AddMilliseconds(millis);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }

    private static HttpClient CreateClockSkewTolerantHttpsClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(4),
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = static (_, certificate, chain, sslPolicyErrors) =>
                {
                    if (sslPolicyErrors == SslPolicyErrors.None)
                    {
                        return true;
                    }

                    if (sslPolicyErrors != SslPolicyErrors.RemoteCertificateChainErrors ||
                        certificate is null ||
                        chain is null)
                    {
                        return false;
                    }

                    foreach (var status in chain.ChainStatus)
                    {
                        if (status.Status == X509ChainStatusFlags.NoError)
                        {
                            continue;
                        }

                        if (status.Status is not (X509ChainStatusFlags.NotTimeValid or X509ChainStatusFlags.NotTimeNested))
                        {
                            return false;
                        }
                    }

                    return true;
                }
            }
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(6)
        };
    }

    private static async Task<DateTimeOffset?> TryProbeUrlAsync(
        HttpClient httpClient,
        string url,
        CancellationToken cancellationToken)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Head, url);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(4));

            using var resp = await httpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token);
            if (resp.Headers.Date is { } serverDate)
            {
                return serverDate.ToUniversalTime();
            }
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            // Ignore individual probe failure; try remaining sources.
        }

        return null;
    }
}
