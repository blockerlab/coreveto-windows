using CoreGuard.Core.Models;

namespace CoreGuard.Core.Engine;

public sealed record HabitEpisode(
    BlockedEventKind Kind,
    string Target,
    string CategoryLabel,
    DateTimeOffset StartedAt,
    DateTimeOffset LastSeenAt,
    int EventCount);

public sealed record HabitHeatmapCell(
    int Weekday,
    int Hour,
    int EpisodeCount);

public sealed record HabitPeakWindow(
    int StartHour,
    int EndHour,
    int EpisodeCount,
    double Share,
    int SuggestedLockStartHour,
    int SuggestedLockStartMinute,
    int SuggestedLockEndHour,
    int SuggestedLockEndMinute);

public sealed record HabitTriggerStat(
    BlockedEventKind Kind,
    string Target,
    string CategoryLabel,
    int EpisodeCount,
    int RawEventCount);

public enum HabitCoachingActionKind
{
    ScheduleBedtimeOrPeakLock,
    RaiseTamperProtectionStrict,
    AddAlwaysBlockedApp
}

public sealed record HabitCoachingSuggestion(
    string Id,
    string Title,
    string Message,
    HabitCoachingActionKind ActionKind,
    int SuggestedStartHour = 0,
    int SuggestedStartMinute = 0,
    int SuggestedEndHour = 0,
    int SuggestedEndMinute = 0,
    string? SuggestedAppIdentifier = null);

public sealed record HabitInsightsReport(
    int TotalEpisodes,
    int RawEventsAnalyzed,
    int CooldownSavesCount,
    int TamperAttemptsCount,
    IReadOnlyList<HabitHeatmapCell> HeatmapCells,
    HabitPeakWindow? PeakWindow,
    IReadOnlyList<HabitTriggerStat> TopTriggers,
    IReadOnlyList<HabitCoachingSuggestion> CoachingSuggestions);

/// <summary>
/// 100% local-first behavioral coaching &amp; vulnerability heatmap engine matching macOS HabitInsightsEngine.swift.
/// Uses 5-minute sliding episode coalescing, a 7x24 heatmap, and circular 2-hour peak detection.
/// </summary>
public static class HabitInsightsEngine
{
    public const double DefaultDedupWindowSeconds = 300.0;

    public static HabitInsightsReport Analyze(
        IEnumerable<BlockedEventRecord> blockedEvents,
        IEnumerable<AuditEntry> auditLog,
        PolicyConfiguration config,
        double dedupWindowSeconds = DefaultDedupWindowSeconds)
    {
        var sortedEvents = blockedEvents
            .OrderBy(e => e.Timestamp)
            .ToList();
        var auditList = auditLog as IReadOnlyCollection<AuditEntry> ?? auditLog.ToList();

        var episodes = CoalesceEpisodes(sortedEvents, dedupWindowSeconds);

        // 7x24 heatmap (weekday 1=Sun..7=Sat, hour 0..23).
        var counts = new int[7 * 24];
        foreach (var ep in episodes)
        {
            var local = ep.StartedAt.ToLocalTime();
            var weekday = DailyScheduleWindow.ToCoreGuardWeekday(local.DayOfWeek);
            var idx = ((weekday - 1) * 24) + local.Hour;
            if ((uint)idx < (uint)counts.Length)
            {
                counts[idx]++;
            }
        }

        var cells = new List<HabitHeatmapCell>(7 * 24);
        for (var weekday = 1; weekday <= 7; weekday++)
        {
            for (var hour = 0; hour < 24; hour++)
            {
                cells.Add(new HabitHeatmapCell(weekday, hour, counts[((weekday - 1) * 24) + hour]));
            }
        }

        var peakWindow = DetectPeakWindow(counts, episodes.Count);
        var cooldownSaves = auditList.Count(e =>
            e.Kind is AuditActionKind.CancelledPending or AuditActionKind.ExpiredPending);
        var tamperCount = episodes.Count(e => e.Kind == BlockedEventKind.TamperAttempt);

        var topTriggers = episodes
            .GroupBy(e => (e.Kind, Key: e.Target.ToLowerInvariant()))
            .Select(g =>
            {
                var first = g.First();
                return new HabitTriggerStat(
                    first.Kind,
                    first.Target,
                    first.CategoryLabel,
                    g.Count(),
                    g.Sum(x => x.EventCount));
            })
            .OrderByDescending(t => t.EpisodeCount)
            .ThenByDescending(t => t.RawEventCount)
            .Take(8)
            .ToList();

        var suggestions = BuildCoachingSuggestions(peakWindow, tamperCount, topTriggers, config);

        return new HabitInsightsReport(
            TotalEpisodes: episodes.Count,
            RawEventsAnalyzed: sortedEvents.Count,
            CooldownSavesCount: cooldownSaves,
            TamperAttemptsCount: tamperCount,
            HeatmapCells: cells,
            PeakWindow: peakWindow,
            TopTriggers: topTriggers,
            CoachingSuggestions: suggestions);
    }

    private static List<HabitEpisode> CoalesceEpisodes(List<BlockedEventRecord> sortedEvents, double dedupWindowSeconds)
    {
        var episodes = new List<HabitEpisode>();
        var activeIndexByKey = new Dictionary<(BlockedEventKind, string), int>();

        foreach (var ev in sortedEvents)
        {
            var category = CategoryLabel(ev.Kind);
            var target = string.IsNullOrWhiteSpace(ev.Target) ? category : ev.Target.Trim();
            var key = (ev.Kind, target.ToLowerInvariant());

            if (activeIndexByKey.TryGetValue(key, out var idx))
            {
                var prev = episodes[idx];
                if ((ev.Timestamp - prev.LastSeenAt).TotalSeconds <= dedupWindowSeconds)
                {
                    episodes[idx] = prev with
                    {
                        LastSeenAt = ev.Timestamp,
                        EventCount = prev.EventCount + 1
                    };
                    continue;
                }
            }

            activeIndexByKey[key] = episodes.Count;
            episodes.Add(new HabitEpisode(ev.Kind, target, category, ev.Timestamp, ev.Timestamp, 1));
        }

        return episodes;
    }

    private static HabitPeakWindow? DetectPeakWindow(int[] weekdayHourCounts, int totalEpisodes)
    {
        if (totalEpisodes < 3)
        {
            return null;
        }

        var hourTotals = new int[24];
        for (var weekday = 0; weekday < 7; weekday++)
        {
            for (var hour = 0; hour < 24; hour++)
            {
                hourTotals[hour] += weekdayHourCounts[(weekday * 24) + hour];
            }
        }

        var bestStart = 0;
        var bestCount = 0;
        for (var start = 0; start < 24; start++)
        {
            var sum = hourTotals[start] + hourTotals[(start + 1) % 24];
            if (sum > bestCount)
            {
                bestCount = sum;
                bestStart = start;
            }
        }

        var share = (double)bestCount / totalEpisodes;
        if (bestCount < 3 || share < 0.35)
        {
            return null;
        }

        var endHour = (bestStart + 2) % 24;
        var suggestedStartHour = (bestStart + 23) % 24;
        return new HabitPeakWindow(
            bestStart,
            endHour,
            bestCount,
            share,
            suggestedStartHour,
            30,
            endHour,
            0);
    }

    private static List<HabitCoachingSuggestion> BuildCoachingSuggestions(
        HabitPeakWindow? peakWindow,
        int tamperAttempts,
        IReadOnlyList<HabitTriggerStat> topTriggers,
        PolicyConfiguration config)
    {
        var list = new List<HabitCoachingSuggestion>();

        if (peakWindow is not null && !ScheduleCoversWindow(config.AppBlocker.DailySchedule, peakWindow.StartHour, peakWindow.EndHour))
        {
            var pct = (int)Math.Round(peakWindow.Share * 100);
            list.Add(new HabitCoachingSuggestion(
                $"peak-window-{peakWindow.StartHour}",
                "Schedule Peak-Window Protection",
                $"{pct}% of your blocked episodes occurred between {FormatHour(peakWindow.StartHour)} and {FormatHour(peakWindow.EndHour)}. Schedule an automatic lock starting 30 minutes earlier.",
                HabitCoachingActionKind.ScheduleBedtimeOrPeakLock,
                peakWindow.SuggestedLockStartHour,
                peakWindow.SuggestedLockStartMinute,
                peakWindow.SuggestedLockEndHour,
                peakWindow.SuggestedLockEndMinute));
        }

        if (tamperAttempts >= 2 && config.Shields.EffectiveTamperProtectionTier != TamperProtectionTier.Strict)
        {
            list.Add(new HabitCoachingSuggestion(
                "raise-tamper-strict",
                "Strengthen Tamper Protection",
                $"{tamperAttempts} tamper attempts were recorded. Consider raising Tamper Protection to Strict.",
                HabitCoachingActionKind.RaiseTamperProtectionStrict));
        }

        var canonicalAlwaysBlocked = config.AppBlocker.AlwaysBlockedAppIdentifiers
            .Select(PolicyConfiguration.CanonicalAppToken)
            .Where(t => !string.IsNullOrEmpty(t))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var topApp = topTriggers.FirstOrDefault(t =>
            t.Kind == BlockedEventKind.ProcessTerminated &&
            t.EpisodeCount >= 3 &&
            !canonicalAlwaysBlocked.Contains(PolicyConfiguration.CanonicalAppToken(t.Target)));
        if (topApp is not null)
        {
            list.Add(new HabitCoachingSuggestion(
                $"always-block-{topApp.Target.ToLowerInvariant()}",
                $"Add '{topApp.Target}' to Always Blocked",
                $"'{topApp.Target}' triggered {topApp.EpisodeCount} separate blocked episodes.",
                HabitCoachingActionKind.AddAlwaysBlockedApp,
                SuggestedAppIdentifier: topApp.Target));
        }

        return list;
    }

    private static bool ScheduleCoversWindow(DailyScheduleWindow schedule, int startHour, int endHour)
    {
        if (!schedule.Enabled || !schedule.EnforcesFocusAppsAndWeb)
        {
            return false;
        }

        var s = schedule.Normalized();
        var schedStart = (s.StartHour * 60) + s.StartMinute;
        var schedEnd = (s.EndHour * 60) + s.EndMinute;
        var mid = (((startHour * 60) + 60) % 1440);
        if (schedStart == schedEnd)
        {
            return true;
        }

        return schedStart < schedEnd
            ? mid >= schedStart && mid < schedEnd
            : mid >= schedStart || mid < schedEnd;
    }

    private static string CategoryLabel(BlockedEventKind kind) => kind switch
    {
        BlockedEventKind.KeywordMatch => "Blocked Keyword",
        BlockedEventKind.ProcessTerminated => "Blocked App",
        BlockedEventKind.TamperAttempt => "Tamper Attempt",
        BlockedEventKind.DnsBlocked => "Blocked Domain",
        BlockedEventKind.AppNetworkBlocked => "Blocked Network",
        _ => "Blocked Event"
    };

    private static string FormatHour(int hour) =>
        $"{((hour % 24) + 24) % 24:00}:00";
}
