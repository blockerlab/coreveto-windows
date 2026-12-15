namespace CoreGuard.Core.Models;

public sealed record DailyAllowanceConfig
{
    public bool Enabled { get; init; }
    public int DailyBudgetMinutes { get; init; } = 15;
    public HashSet<string> EligibleAppIdentifiers { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    public DailyAllowanceConfig Normalized() => this with
    {
        DailyBudgetMinutes = Math.Clamp(DailyBudgetMinutes, 0, 240),
        EligibleAppIdentifiers = EligibleAppIdentifiers
            .Select(x => x.Trim())
            .Where(x => !string.IsNullOrEmpty(x))
            .ToHashSet(StringComparer.OrdinalIgnoreCase)
    };

    public bool Equals(DailyAllowanceConfig? other)
    {
        if (other is null)
        {
            return false;
        }

        if (ReferenceEquals(this, other))
        {
            return true;
        }

        return Enabled == other.Enabled &&
               DailyBudgetMinutes == other.DailyBudgetMinutes &&
               EligibleAppIdentifiers.SetEquals(other.EligibleAppIdentifiers);
    }

    public override int GetHashCode()
    {
        var hc = new HashCode();
        hc.Add(Enabled);
        hc.Add(DailyBudgetMinutes);
        foreach (var id in EligibleAppIdentifiers.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            hc.Add(id, StringComparer.OrdinalIgnoreCase);
        }

        return hc.ToHashCode();
    }
}

public sealed record TemporaryAllowanceLease
{
    public string DayKey { get; init; } = string.Empty;
    public int SecondsUsedToday { get; init; }
    public DateTimeOffset? ActiveUntil { get; init; }

    public bool IsActive(DateTimeOffset now) => ActiveUntil is { } until && now < until;

    public static string ComputeDayKey(DateTimeOffset localDateTime) =>
        localDateTime.ToLocalTime().ToString("yyyy-MM-dd");
}

public enum BlockedEventKind
{
    ProcessTerminated,
    KeywordMatch,
    TamperAttempt,
    DnsBlocked,
    AppNetworkBlocked
}

public sealed record BlockedEventRecord(
    Guid Id,
    DateTimeOffset Timestamp,
    BlockedEventKind Kind,
    string Target,
    string Reason,
    string? GroupKey = null);

public sealed class EnforcementStats
{
    public const int MaxRecentEvents = 100;

    public int TotalProcessBlocks { get; set; }
    public int TotalKeywordBlocks { get; set; }
    public int TotalTamperBlocks { get; set; }
    public int TotalDnsBlocks { get; set; }
    public int TotalNetworkSandboxBlocks { get; set; }
    public List<BlockedEventRecord> RecentBlockedEvents { get; init; } = [];

    public void Record(BlockedEventRecord record)
    {
        var sanitized = record with
        {
            Target = Truncate(record.Target, 256),
            Reason = Truncate(record.Reason, 512),
            GroupKey = string.IsNullOrWhiteSpace(record.GroupKey) ? null : Truncate(record.GroupKey.Trim(), 256)
        };

        switch (sanitized.Kind)
        {
            case BlockedEventKind.ProcessTerminated:
                TotalProcessBlocks++;
                break;
            case BlockedEventKind.KeywordMatch:
                TotalKeywordBlocks++;
                break;
            case BlockedEventKind.TamperAttempt:
                TotalTamperBlocks++;
                break;
            case BlockedEventKind.DnsBlocked:
                TotalDnsBlocks++;
                break;
            case BlockedEventKind.AppNetworkBlocked:
                TotalNetworkSandboxBlocks++;
                break;
        }

        RecentBlockedEvents.Add(sanitized);
        if (RecentBlockedEvents.Count > MaxRecentEvents)
        {
            RecentBlockedEvents.RemoveRange(0, RecentBlockedEvents.Count - MaxRecentEvents);
        }
    }

    private static string Truncate(string? value, int maxLen)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        return value.Length <= maxLen ? value : value[..maxLen];
    }
}

/// <summary>
/// Secret-free JSON backup envelope matching CoreGuard for macOS (BackupModels.swift).
/// Intentionally excludes passcodes and recovery lockbox secrets.
/// </summary>
public sealed record CoreGuardBackupPayload
{
    public const int CurrentSchemaVersion = 1;

    public int SchemaVersion { get; init; } = CurrentSchemaVersion;
    public required DateTimeOffset ExportedAt { get; init; }
    public required PolicyConfiguration Configuration { get; init; }
    public required CooldownSettings Cooldown { get; init; }
}
