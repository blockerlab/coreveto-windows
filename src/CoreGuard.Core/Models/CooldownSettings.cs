namespace CoreGuard.Core.Models;

/// <summary>
/// Asymmetric two-tier Pluckeye/CoreDPC cooldown settings matching CoreGuard for macOS.
/// Tightening applies immediately when <see cref="PermitDirectTightening"/> is enabled;
/// loosening, disabling, or uninstalling queues a delayed pending change with a 30-minute confirmation window.
/// </summary>
public sealed record CooldownSettings
{
    public static readonly TimeSpan MinimumDelay = TimeSpan.Zero;
    public static readonly TimeSpan MaximumDelay = TimeSpan.FromHours(48);
    public static readonly TimeSpan ConfirmationWindow = TimeSpan.FromMinutes(30);

    public TimeSpan StandardDelay { get; init; } = TimeSpan.FromMinutes(15);
    public TimeSpan CriticalMinimumDelay { get; init; } = TimeSpan.FromHours(4);
    public bool PermitDirectTightening { get; init; } = true;

    public TimeSpan EffectiveDelay(PolicyChangeSeverity severity, TimeSpan? customDelay = null)
    {
        var baseDelay = customDelay ?? StandardDelay;
        var clamped = Clamp(baseDelay);

        if (severity == PolicyChangeSeverity.Critical)
        {
            var criticalFloor = Clamp(CriticalMinimumDelay);
            return clamped > criticalFloor ? clamped : criticalFloor;
        }

        return clamped;
    }

    public static TimeSpan Clamp(TimeSpan value)
    {
        if (value < MinimumDelay)
        {
            return MinimumDelay;
        }

        if (value > MaximumDelay)
        {
            return MaximumDelay;
        }

        return value;
    }
}

public enum PolicyChangeSeverity
{
    Standard,
    Critical
}

public enum ChangeDirection
{
    Tightening,
    Loosening
}
