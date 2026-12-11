namespace CoreGuard.Core.Models;

/// <summary>
/// Reading from GetTickCount64() (which includes sleep/hibernate, unlike QueryUnbiasedInterruptTime)
/// paired with the Windows boot session identifier and UTC wall clock.
/// </summary>
public sealed record SystemBootClockReading(
    string BootSessionId,
    long TickCount64Milliseconds,
    DateTimeOffset WallClockUtc);

public sealed record MonotonicClockAnchor(
    string BootSessionId,
    long TickCount64Milliseconds,
    DateTimeOffset WallClockUtc,
    DateTimeOffset HighestObservedUtc,
    TimeSpan TentativeLockedUntilShift = default,
    TimeSpan TentativePasscodeLockoutShift = default,
    bool PendingOnlineClockVerification = false,
    TimeSpan UnverifiedCrossRebootForwardDrift = default);

public sealed record ClockTamperEvaluation(
    bool TamperDetected,
    TimeSpan Skew,
    bool RequiresOnlineVerification);
