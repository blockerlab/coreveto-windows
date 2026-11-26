namespace CoreGuard.Core.Models;

public sealed record PendingChange
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public required string DeduplicationKey { get; init; }
    public required string Summary { get; init; }
    public required PolicyChangeSeverity Severity { get; init; }
    public required DateTimeOffset RequestedAt { get; init; }
    public required DateTimeOffset ReadyAt { get; init; }
    public required DateTimeOffset ExpiresAt { get; init; }
    public required string PayloadJson { get; init; }

    public bool IsReady(DateTimeOffset now) => now >= ReadyAt && now <= ExpiresAt;
    public bool IsExpired(DateTimeOffset now) => now > ExpiresAt;

    public PendingChange ShiftBy(TimeSpan skew) => this with
    {
        RequestedAt = RequestedAt + skew,
        ReadyAt = ReadyAt + skew,
        ExpiresAt = ExpiresAt + skew
    };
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
    UninstallAuthorized
}

public sealed record AuditEntry(
    Guid Id,
    DateTimeOffset Timestamp,
    AuditActionKind Kind,
    string Summary,
    string? Details = null);
