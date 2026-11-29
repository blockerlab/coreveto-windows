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

    /// <summary>
    /// Plain HTTP fallback endpoints used when a large BIOS/system clock jump causes TLS certificate
    /// NotBefore/NotAfter validation errors on HTTPS probes before NTP/HTTP time sync runs.
    /// </summary>
    public static IReadOnlyList<string> HttpFallbackProbeUrls { get; } =
    [
        "http://www.msftconnecttest.com/connecttest.txt",
        "http://detectportal.firefox.com/success.txt",
        "http://captive.apple.com/hotspot-detect.html"
    ];

    public static OnlineClockVerificationResult EvaluateSamples(
        IReadOnlyList<DateTimeOffset> serverDatesUtc,
        DateTimeOffset localWallUtc,
        TimeSpan? tolerance = null)
    {
        var tol = tolerance ?? DefaultTolerance;
        if (serverDatesUtc.Count == 0)
        {
            return new OnlineClockVerificationResult(false, 0, null, TimeSpan.Zero, false);
        }

        var sorted = serverDatesUtc.OrderBy(d => d).ToList();
        var median = sorted[sorted.Count / 2];

        // If 2+ samples were retrieved, require at least two sources within 60s of the median
        // so a single misconfigured proxy/server cannot create a false positive.
        if (sorted.Count >= 2)
        {
            var agreeing = sorted.Count(d => (d - median).Duration() <= TimeSpan.FromSeconds(60));
            if (agreeing < 2)
            {
                return new OnlineClockVerificationResult(false, sorted.Count, null, TimeSpan.Zero, false);
            }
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

        if (samples.Count == 0)
        {
            foreach (var url in HttpFallbackProbeUrls)
            {
                if (await TryProbeUrlAsync(httpClient, url, cancellationToken) is { } dt)
                {
                    samples.Add(dt);
                }
            }
        }

        return EvaluateSamples(samples, localWallUtc);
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
