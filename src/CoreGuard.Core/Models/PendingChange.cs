namespace CoreGuard.Core.Models;

public sealed record PendingChange
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public required string DeduplicationKey { get; init; }
    public required string Summary { get; init; }
    public required PolicyChangeSeverity Severity { get; init; }
    public required DateTimeOffset RequestedAt { get; init; }
    public required DateTimeOffset ReadyAt { get; init; }
    public DateTimeOffset ExpiresAt { get; init; } = DateTimeOffset.MaxValue;
    public required string PayloadJson { get; init; }
    public TimeSpan TentativeForwardShift { get; init; } = TimeSpan.Zero;
    public bool AutoApplyWhenReady { get; init; }

    public bool IsReady(DateTimeOffset now) => now >= ReadyAt;
    public bool IsExpired(DateTimeOffset now) => false;

    public PendingChange ShiftBy(TimeSpan skew) => this with
    {
        RequestedAt = SafeShift(RequestedAt, skew),
        ReadyAt = SafeShift(ReadyAt, skew),
        ExpiresAt = ExpiresAt == DateTimeOffset.MaxValue ? DateTimeOffset.MaxValue : SafeShift(ExpiresAt, skew)
    };

    public PendingChange ShiftTentatively(TimeSpan forwardSkew)
    {
        if (forwardSkew <= TimeSpan.Zero)
        {
            return this;
        }

        return this with
        {
            RequestedAt = SafeShift(RequestedAt, forwardSkew),
            ReadyAt = SafeShift(ReadyAt, forwardSkew),
            ExpiresAt = ExpiresAt == DateTimeOffset.MaxValue ? DateTimeOffset.MaxValue : SafeShift(ExpiresAt, forwardSkew),
            TentativeForwardShift = TentativeForwardShift + forwardSkew
        };
    }

    public PendingChange RollbackTentativeShift()
    {
        if (TentativeForwardShift <= TimeSpan.Zero)
        {
            return TentativeForwardShift == TimeSpan.Zero ? this : this with { TentativeForwardShift = TimeSpan.Zero };
        }

        var back = -TentativeForwardShift;
        return this with
        {
            RequestedAt = SafeShift(RequestedAt, back),
            ReadyAt = SafeShift(ReadyAt, back),
            ExpiresAt = ExpiresAt == DateTimeOffset.MaxValue ? DateTimeOffset.MaxValue : SafeShift(ExpiresAt, back),
            TentativeForwardShift = TimeSpan.Zero
        };
    }

    public static DateTimeOffset SafeShift(DateTimeOffset dt, TimeSpan skew)
    {
        if (skew >= TimeSpan.Zero)
        {
            var maxRemaining = DateTimeOffset.MaxValue - dt;
            return skew >= maxRemaining ? DateTimeOffset.MaxValue : dt + skew;
        }

        var minRemaining = dt - DateTimeOffset.MinValue;
        return (-skew) >= minRemaining ? DateTimeOffset.MinValue : dt + skew;
    }

    public static bool IsDnsOrFirewallKey(string? key) =>
        !string.IsNullOrWhiteSpace(key) &&
        (key.StartsWith("dns.", StringComparison.OrdinalIgnoreCase) ||
         key.StartsWith("backup.dns.", StringComparison.OrdinalIgnoreCase));

    public static bool IsBrowserHardeningKey(string? key) =>
        !string.IsNullOrWhiteSpace(key) &&
        (key.StartsWith("browser.", StringComparison.OrdinalIgnoreCase) ||
         key.StartsWith("backup.browser.", StringComparison.OrdinalIgnoreCase));

    public static bool IsWebFilterKey(string? key) =>
        !string.IsNullOrWhiteSpace(key) &&
        (key.StartsWith("web.", StringComparison.OrdinalIgnoreCase) ||
         key.StartsWith("webFilter.", StringComparison.OrdinalIgnoreCase) ||
         key.StartsWith("remoteLists.", StringComparison.OrdinalIgnoreCase) ||
         key.StartsWith("backup.web", StringComparison.OrdinalIgnoreCase) ||
         key.StartsWith("backup.remoteLists", StringComparison.OrdinalIgnoreCase));
}

public enum AuditActionKind
{
    AppliedImmediately,
    QueuedPending,
    ConfirmedPending,
    OverriddenWithPasscode,
    OverrideFailedInvalidPasscode,
    CancelledPending,
    ExpiredPending,
    TamperDefended,
    TamperAttempt,
    UninstallAuthorized,
    OverriddenWithCustodian,
    ReflectionNoteRecorded
}

public sealed record AuditEntry(
    Guid Id,
    DateTimeOffset Timestamp,
    AuditActionKind Kind,
    string Summary,
    string? Details = null);
