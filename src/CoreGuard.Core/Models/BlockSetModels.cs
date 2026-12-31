using System.Text.Json.Serialization;

namespace CoreGuard.Core.Models;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum DelayTier
{
    Standard,
    Critical
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum BlockSetBudgetKind
{
    AlwaysBlock,
    Daily,
    Rolling
}

public sealed record BlockSetBudget
{
    public BlockSetBudgetKind Kind { get; init; } = BlockSetBudgetKind.AlwaysBlock;
    public int AllowedMinutes { get; init; } = 30;
    public int WindowMinutes { get; init; } = 60;

    public static BlockSetBudget AlwaysBlock() => new() { Kind = BlockSetBudgetKind.AlwaysBlock };

    public static BlockSetBudget Daily(int minutes) => new()
    {
        Kind = BlockSetBudgetKind.Daily,
        AllowedMinutes = Math.Clamp(minutes, 1, 240),
        WindowMinutes = 1440
    };

    public static BlockSetBudget Rolling(int allowedMinutes, int windowMinutes)
    {
        var window = Math.Clamp(windowMinutes, 2, 1440);
        var allowed = Math.Clamp(allowedMinutes, 1, window - 1);
        return new BlockSetBudget
        {
            Kind = BlockSetBudgetKind.Rolling,
            AllowedMinutes = allowed,
            WindowMinutes = window
        };
    }

    public BlockSetBudget Normalized() => Kind switch
    {
        BlockSetBudgetKind.Daily => Daily(AllowedMinutes),
        BlockSetBudgetKind.Rolling => Rolling(AllowedMinutes, WindowMinutes),
        _ => AlwaysBlock()
    };

    /// <summary>
    /// SEC-07 monotonicity check matching macOS BlockSetBudget.isStricterOrEqual(than:).
    /// Switching between Daily and Rolling is never considered strictly tighter.
    /// </summary>
    public bool IsStricterOrEqual(BlockSetBudget previous)
    {
        var nextNorm = Normalized();
        var prevNorm = previous.Normalized();
        if (nextNorm.Kind == BlockSetBudgetKind.AlwaysBlock)
        {
            return true;
        }

        if (prevNorm.Kind == BlockSetBudgetKind.AlwaysBlock)
        {
            return false;
        }

        if (nextNorm.Kind == BlockSetBudgetKind.Daily && prevNorm.Kind == BlockSetBudgetKind.Daily)
        {
            return nextNorm.AllowedMinutes <= prevNorm.AllowedMinutes;
        }

        if (nextNorm.Kind == BlockSetBudgetKind.Rolling && prevNorm.Kind == BlockSetBudgetKind.Rolling)
        {
            return nextNorm.AllowedMinutes <= prevNorm.AllowedMinutes &&
                   nextNorm.WindowMinutes >= prevNorm.WindowMinutes;
        }

        return false;
    }

    public string DisplaySummary() => Kind switch
    {
        BlockSetBudgetKind.Daily => $"{Math.Clamp(AllowedMinutes, 1, 240)}m / day",
        BlockSetBudgetKind.Rolling => $"{Normalized().AllowedMinutes}m per {Normalized().WindowMinutes}m",
        _ => "Always blocked"
    };
}

public sealed record IndependentBlockSet
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public string Name { get; init; } = "New Block Set";
    public bool Enabled { get; init; } = true;
    public HashSet<string> BlockedDomains { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> BlockedApps { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<BlocklistCategoryPack> CategoryPacks { get; init; } = [];
    public DailyScheduleWindow? Schedule { get; init; }
    public BlockSetBudget Budget { get; init; } = BlockSetBudget.AlwaysBlock();
    public DelayTier CooldownTier { get; init; } = DelayTier.Standard;

    [JsonIgnore]
    public HashSet<string> EffectiveDomains
    {
        get
        {
            var result = new HashSet<string>(BlockedDomains, StringComparer.OrdinalIgnoreCase);
            foreach (var pack in CategoryPacks)
            {
                foreach (var d in BlocklistCategoryPackCatalog.GetDomains(pack))
                {
                    result.Add(d);
                }
            }

            return result;
        }
    }

    [JsonIgnore]
    public HashSet<string> EffectiveApps
    {
        get
        {
            var result = new HashSet<string>(BlockedApps, StringComparer.OrdinalIgnoreCase);
            foreach (var pack in CategoryPacks)
            {
                foreach (var app in BlocklistCategoryPackCatalog.GetDefaultAppNames(pack))
                {
                    result.Add(app);
                }
            }

            return result;
        }
    }

    public bool IsScheduleActive(DateTimeOffset localDateTime) =>
        Enabled && (Schedule is null || !Schedule.Enabled || Schedule.IsActive(localDateTime));

    public IndependentBlockSet Normalized()
    {
        var name = (Name ?? string.Empty).Trim();
        if (name.Length == 0)
        {
            name = "Block Set";
        }
        else if (name.Length > 80)
        {
            name = name[..80];
        }

        var domains = (BlockedDomains ?? [])
            .Select(d => (d ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant())
            .Where(d => d.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var apps = (BlockedApps ?? [])
            .Select(a => (a ?? string.Empty).Trim())
            .Where(a => a.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var packs = (CategoryPacks ?? [])
            .Where(Enum.IsDefined)
            .ToHashSet();

        return this with
        {
            Id = Id == Guid.Empty ? Guid.NewGuid() : Id,
            Name = name,
            BlockedDomains = domains,
            BlockedApps = apps,
            CategoryPacks = packs,
            Schedule = Schedule?.Normalized(),
            Budget = (Budget ?? BlockSetBudget.AlwaysBlock()).Normalized()
        };
    }

    /// <summary>
    /// All 7 SEC-07 invariants matching macOS IndependentBlockSet.hasTighterOrEqualRules(than:).
    /// </summary>
    public bool HasTighterOrEqualRules(IndependentBlockSet previous)
    {
        var nextNorm = Normalized();
        var prevNorm = previous.Normalized();

        // 1. Cannot disable an active block set.
        if (prevNorm.Enabled && !nextNorm.Enabled)
        {
            return false;
        }

        // 2. Domains must be a superset.
        if (!prevNorm.BlockedDomains.IsSubsetOf(nextNorm.BlockedDomains))
        {
            return false;
        }

        // 3. Apps must be a superset.
        if (!prevNorm.BlockedApps.IsSubsetOf(nextNorm.BlockedApps))
        {
            return false;
        }

        // 4. Category packs must be a superset.
        if (!prevNorm.CategoryPacks.IsSubsetOf(nextNorm.CategoryPacks))
        {
            return false;
        }

        // 5. Cannot downgrade cooldown tier Critical -> Standard.
        if (prevNorm.CooldownTier == DelayTier.Critical && nextNorm.CooldownTier == DelayTier.Standard)
        {
            return false;
        }

        // 6. Budget must be strictly tighter or equal.
        if (!nextNorm.Budget.IsStricterOrEqual(prevNorm.Budget))
        {
            return false;
        }

        // 7. Schedule: preserve screen lock / internet blackout / focus enforcement flags and active window.
        if (prevNorm.Schedule is { Enabled: true } prevSched)
        {
            if (nextNorm.Schedule is { Enabled: true } nextSched)
            {
                if (!prevSched.ActiveWeekdays.IsSubsetOf(nextSched.ActiveWeekdays) ||
                    prevSched.StartHour != nextSched.StartHour ||
                    prevSched.StartMinute != nextSched.StartMinute ||
                    prevSched.EndHour != nextSched.EndHour ||
                    prevSched.EndMinute != nextSched.EndMinute ||
                    (prevSched.EnforcesScreenLock && !nextSched.EnforcesScreenLock) ||
                    (prevSched.EnforcesInternetBlackout && !nextSched.EnforcesInternetBlackout) ||
                    (prevSched.EnforcesFocusAppsAndWeb && !nextSched.EnforcesFocusAppsAndWeb))
                {
                    return false;
                }
            }
            else if (prevSched.EnforcesScreenLock || prevSched.EnforcesInternetBlackout)
            {
                return false;
            }
        }

        return true;
    }

    public bool Equals(IndependentBlockSet? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return Id == other.Id &&
               string.Equals(Name, other.Name, StringComparison.Ordinal) &&
               Enabled == other.Enabled &&
               BlockedDomains.SetEquals(other.BlockedDomains) &&
               BlockedApps.SetEquals(other.BlockedApps) &&
               CategoryPacks.SetEquals(other.CategoryPacks) &&
               Equals(Schedule, other.Schedule) &&
               Equals(Budget, other.Budget) &&
               CooldownTier == other.CooldownTier;
    }

    public override int GetHashCode() => HashCode.Combine(Id, Name, Enabled, Budget, CooldownTier);
}

/// <summary>
/// Monotonic minute-bucket usage state resistant to wall-clock tampering and reconciled cleanly across OS reboots.
/// </summary>
public sealed class BlockSetRollingUsageState
{
    public Dictionary<long, int> MinuteBuckets { get; set; } = new();
    public string DailyDayKey { get; set; } = string.Empty;
    public int DailySecondsUsed { get; set; }
    public string BootSessionId { get; set; } = string.Empty;
    public DateTimeOffset? LastRecordedUtc { get; set; }

    public void ReconcileBootSession(string currentBootSessionId, double monotonicCursorSeconds, DateTimeOffset nowUtc)
    {
        if (string.IsNullOrEmpty(currentBootSessionId))
        {
            return;
        }

        if (!string.IsNullOrEmpty(BootSessionId) && !string.Equals(BootSessionId, currentBootSessionId, StringComparison.Ordinal))
        {
            var currentBucket = (long)Math.Floor(Math.Max(0, monotonicCursorSeconds) / 60.0);
            if (MinuteBuckets.Count > 0 && LastRecordedUtc is { } lastUtc)
            {
                var maxOldBucket = MinuteBuckets.Keys.Max();
                var elapsedMins = Math.Max(0L, (long)Math.Floor((nowUtc - lastUtc).TotalMinutes));
                var minKeep = currentBucket - 1500;
                var remapped = new Dictionary<long, int>();
                foreach (var kv in MinuteBuckets)
                {
                    var age = maxOldBucket - kv.Key;
                    var newBucket = currentBucket - elapsedMins - age;
                    if (newBucket >= minKeep && newBucket <= currentBucket)
                    {
                        remapped.TryGetValue(newBucket, out var existing);
                        remapped[newBucket] = Math.Clamp(existing + kv.Value, 0, 60);
                    }
                }

                MinuteBuckets = remapped;
            }
            else
            {
                MinuteBuckets.Clear();
            }
        }

        BootSessionId = currentBootSessionId;
    }

    public void RecordSeconds(int deltaSeconds, double monotonicCursorSeconds, DateTimeOffset localNow, string bootSessionId = "")
    {
        var clampedDelta = Math.Clamp(deltaSeconds, 0, 60);
        if (clampedDelta <= 0)
        {
            return;
        }

        if (!string.IsNullOrEmpty(bootSessionId))
        {
            ReconcileBootSession(bootSessionId, monotonicCursorSeconds, localNow.ToUniversalTime());
        }

        var bucket = (long)Math.Floor(Math.Max(0, monotonicCursorSeconds) / 60.0);
        MinuteBuckets.TryGetValue(bucket, out var existing);
        MinuteBuckets[bucket] = Math.Clamp(existing + clampedDelta, 0, 60);
        LastRecordedUtc = localNow.ToUniversalTime();

        if (MinuteBuckets.Count > 64)
        {
            var cutoff = bucket - 1500;
            var toRemove = MinuteBuckets.Keys.Where(k => k < cutoff).ToArray();
            foreach (var k in toRemove)
            {
                MinuteBuckets.Remove(k);
            }
        }

        var dayKey = localNow.ToLocalTime().ToString("yyyy-MM-dd");
        if (!string.Equals(DailyDayKey, dayKey, StringComparison.Ordinal))
        {
            DailyDayKey = dayKey;
            DailySecondsUsed = 0;
        }

        DailySecondsUsed = Math.Min(86_400, DailySecondsUsed + clampedDelta);
    }

    public int DailyUsedSecondsFor(DateTimeOffset localNow)
    {
        var dayKey = localNow.ToLocalTime().ToString("yyyy-MM-dd");
        return string.Equals(DailyDayKey, dayKey, StringComparison.Ordinal) ? DailySecondsUsed : 0;
    }

    public int RollingUsedSeconds(int windowMinutes, double monotonicCursorSeconds)
    {
        var currentBucket = (long)Math.Floor(Math.Max(0, monotonicCursorSeconds) / 60.0);
        var minBucket = currentBucket - (Math.Max(1, windowMinutes) - 1);
        var sum = 0;
        foreach (var kv in MinuteBuckets)
        {
            if (kv.Key >= minBucket && kv.Key <= currentBucket)
            {
                sum += kv.Value;
            }
        }

        return sum;
    }

    public int? NextAllowanceAvailableInSeconds(int allowedMinutes, int windowMinutes, double monotonicCursorSeconds)
    {
        var budgetSeconds = Math.Max(1, allowedMinutes) * 60;
        var currentBucket = (long)Math.Floor(Math.Max(0, monotonicCursorSeconds) / 60.0);
        var minBucket = currentBucket - (Math.Max(1, windowMinutes) - 1);
        var contributing = MinuteBuckets
            .Where(kv => kv.Key >= minBucket && kv.Key <= currentBucket && kv.Value > 0)
            .OrderBy(kv => kv.Key)
            .ToList();

        var remaining = contributing.Sum(kv => kv.Value);
        if (remaining < budgetSeconds)
        {
            return 0;
        }

        foreach (var kv in contributing)
        {
            remaining -= kv.Value;
            if (remaining < budgetSeconds)
            {
                var unlockAtSeconds = (kv.Key + windowMinutes) * 60.0;
                return Math.Max(1, (int)Math.Ceiling(unlockAtSeconds - monotonicCursorSeconds));
            }
        }

        return null;
    }
}

public sealed record BlockSetRuntimeStatus(
    Guid BlockSetId,
    bool IsScheduleActive,
    bool IsCurrentlyEnforcing,
    bool IsBudgetExhausted,
    int UsedSecondsInWindow,
    int? BudgetSeconds,
    int? NextAllowanceAvailableInSeconds);

public sealed record ForegroundActivityReport(
    int Pid,
    string? ProcessName,
    string? ExecutablePath,
    string? ActiveBrowserUrl,
    bool IsUserActive,
    DateTimeOffset ObservedAtUtc);
