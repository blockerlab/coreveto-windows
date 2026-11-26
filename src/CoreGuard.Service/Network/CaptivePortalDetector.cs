using CoreGuard.Core;
using CoreGuard.Core.Network;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

/// <summary>
/// Probes Microsoft's NCSI endpoint (http://www.msftconnecttest.com/connecttest.txt) without following redirects
/// to detect hotel/campus captive portals and grant a capped 300s WFP grace window.
/// </summary>
public sealed class CaptivePortalDetector(ILogger<CaptivePortalDetector> logger) : IDisposable
{
    private readonly HttpClient _probeClient = new(new SocketsHttpHandler { AllowAutoRedirect = false })
    {
        Timeout = TimeSpan.FromSeconds(4)
    };

    private readonly CaptivePortalGraceTracker _tracker = new();
    private DateTimeOffset _lastProbeUtc = DateTimeOffset.MinValue;

    public CaptivePortalState LastState { get; private set; } =
        new(false, false, null, "Not yet probed.");

    public async Task<CaptivePortalState> CheckIfDueAsync(
        bool captivePortalBypassAllowed,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (!captivePortalBypassAllowed)
        {
            _tracker.Clear();
            LastState = new CaptivePortalState(false, false, null, "Captive portal bypass disabled.");
            return LastState;
        }

        if (now - _lastProbeUtc < TimeSpan.FromSeconds(30))
        {
            return LastState;
        }

        _lastProbeUtc = now;
        var captiveDetected = await ProbeCaptivePortalAsync(cancellationToken);
        LastState = _tracker.EvaluateProbe(captiveDetected, captivePortalBypassAllowed, now);
        if (LastState.GraceActive)
        {
            logger.LogInformation("CaptivePortalDetector: {Message}", LastState.StatusMessage);
        }

        return LastState;
    }

    private async Task<bool> ProbeCaptivePortalAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var resp = await _probeClient.GetAsync(CoreGuardConstants.CaptivePortalProbeUrl, cancellationToken);
            if ((int)resp.StatusCode is >= 300 and < 400)
            {
                return true; // HTTP redirect to captive login portal
            }

            if (!resp.IsSuccessStatusCode)
            {
                return false;
            }

            var body = (await resp.Content.ReadAsStringAsync(cancellationToken)).Trim();
            return !string.Equals(body, CoreGuardConstants.CaptivePortalExpectedBody, StringComparison.Ordinal);
        }
        catch (Exception)
        {
            // Offline or unreachable -> do NOT assume captive portal.
            return false;
        }
    }

    public void Dispose()
    {
        _probeClient.Dispose();
    }
}
