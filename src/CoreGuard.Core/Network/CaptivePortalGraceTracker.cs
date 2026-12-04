namespace CoreGuard.Core.Network;

public sealed record CaptivePortalState(
    bool CaptivePortalDetected,
    bool GraceActive,
    DateTimeOffset? GraceExpiresUtc,
    string StatusMessage);

/// <summary>
/// Tracks hotel/campus captive portal grace windows capped at 300 seconds (5 minutes)
/// with a reprobe cooldown so fake captive portal redirects cannot permanently bypass WFP.
/// Mirrors CoreGuard for macOS (CaptivePortalDetector.swift).
/// </summary>
public sealed class CaptivePortalGraceTracker
{
    public static readonly TimeSpan MaxGraceDuration = TimeSpan.FromSeconds(CoreGuardConstants.CaptivePortalMaxGraceSeconds);
    public static readonly TimeSpan ReprobeCooldown = TimeSpan.FromMinutes(10);

    private DateTimeOffset? _graceStartedUtc;
    private DateTimeOffset? _graceExpiresUtc;
    private DateTimeOffset? _cooldownUntilUtc;

    public bool IsGraceActive(DateTimeOffset now) =>
        _graceExpiresUtc is { } expires && now < expires;

    public CaptivePortalState EvaluateProbe(
        bool captivePortalDetected,
        bool captivePortalBypassAllowed,
        DateTimeOffset now)
    {
        if (!captivePortalBypassAllowed)
        {
            Clear();
            return new CaptivePortalState(captivePortalDetected, false, null, "Captive portal bypass disabled by policy.");
        }

        if (!captivePortalDetected)
        {
            // Normal internet connectivity restored -> immediately end active grace period and
            // enforce reprobe cooldown so alternating spoofed portal responses cannot grant unlimited bypasses.
            if (_graceExpiresUtc is not null)
            {
                _graceStartedUtc = null;
                _graceExpiresUtc = null;
                _cooldownUntilUtc = now + ReprobeCooldown;
            }

            return new CaptivePortalState(false, false, null, "Direct internet connectivity confirmed.");
        }

        // Already inside an active grace window.
        if (_graceExpiresUtc is { } expires && now < expires)
        {
            return new CaptivePortalState(
                true,
                true,
                expires,
                $"Captive portal sign-in grace active ({(expires - now).TotalSeconds:F0}s remaining).");
        }

        // Previous grace window expired -> enforce cooldown before granting another grace window.
        if (_graceExpiresUtc is not null && now >= _graceExpiresUtc)
        {
            _graceStartedUtc = null;
            _graceExpiresUtc = null;
            _cooldownUntilUtc = now + ReprobeCooldown;
        }

        if (_cooldownUntilUtc is { } cooldownUntil && now < cooldownUntil)
        {
            return new CaptivePortalState(
                true,
                false,
                null,
                $"Captive portal grace expired; reprobe cooldown active until {cooldownUntil:HH:mm:ss}Z.");
        }

        // Start a fresh capped 300s grace window.
        _graceStartedUtc = now;
        _graceExpiresUtc = now + MaxGraceDuration;
        return new CaptivePortalState(
            true,
            true,
            _graceExpiresUtc,
            $"Captive portal detected; granted {MaxGraceDuration.TotalSeconds:F0}s grace window.");
    }

    public void Clear()
    {
        _graceStartedUtc = null;
        _graceExpiresUtc = null;
        _cooldownUntilUtc = null;
    }
}
