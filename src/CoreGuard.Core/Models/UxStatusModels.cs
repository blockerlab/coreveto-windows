using System;
using System.Collections.Generic;
using System.Linq;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Processes;

namespace CoreGuard.Core.Models;

public enum TrayStatusSeverity
{
    Healthy = 0,
    Info = 1,
    Warning = 2,
    Critical = 3,
    Disconnected = 4
}

public sealed record TrayPendingItemSummary(
    Guid Id,
    string Summary,
    string CountdownText,
    bool CanConfirmNow,
    bool IsExpired);

public sealed record TrayFlyoutSummary(
    TrayStatusSeverity Severity,
    string Headline,
    string Subheadline,
    string TooltipText,
    string ProtectionModeText,
    string ActiveDnsText,
    string FocusOrLockText,
    string InstallWindowText,
    bool IsInstallWindowActive,
    bool CanStartInstallWindow,
    int InboxAppCount,
    int PendingCount,
    int ReadyToConfirmCount,
    IReadOnlyList<TrayPendingItemSummary> TopPendingItems,
    string? AlertTitle,
    string? AlertDetail,
    bool HasUpdateAvailable,
    string? AvailableUpdateVersion,
    bool FocusModeEnabled,
    bool IsServiceConnected);

/// <summary>
/// Builds cross-platform plain-English status summaries and compact WinForms-safe (&lt;= 63 char) tooltips
/// for the CoreGuard tray menu &amp; flyout from live service/policy snapshots.
/// </summary>
public static class TrayFlyoutSummaryBuilder
{
    public const int MaxTrayTooltipLength = 63;

    public static TrayFlyoutSummary Build(
        ServiceStatusSnapshot? status,
        PolicyEngine? policy,
        DateTimeOffset nowUtc)
    {
        if (status is null || !status.ServiceHealthy)
        {
            const string offlineTip = "CoreGuard: Service Disconnected";
            return new TrayFlyoutSummary(
                Severity: TrayStatusSeverity.Disconnected,
                Headline: "CoreGuard Service Offline",
                Subheadline: "Background service is unreachable or starting up.",
                TooltipText: ClampTooltip(offlineTip),
                ProtectionModeText: "Unknown",
                ActiveDnsText: "Unknown",
                FocusOrLockText: "Unavailable",
                InstallWindowText: "Unavailable",
                IsInstallWindowActive: false,
                CanStartInstallWindow: false,
                InboxAppCount: 0,
                PendingCount: 0,
                ReadyToConfirmCount: 0,
                TopPendingItems: [],
                AlertTitle: "Protection Service Offline",
                AlertDetail: "Wait a moment for CoreGuard.Service to reconnect, or check Windows Services.",
                HasUpdateAvailable: false,
                AvailableUpdateVersion: null,
                FocusModeEnabled: false,
                IsServiceConnected: false);
        }

        var cfg = policy?.Configuration;
        var mode = cfg?.AppBlocker.EffectiveProtectionMode ?? status.EffectiveAppProtectionMode;
        var modeText = mode switch
        {
            AppProtectionMode.StrictLockdown => "Strict Lockdown",
            AppProtectionMode.SmartProtection => "Smart Protection",
            _ => "Off"
        };

        var dnsText = cfg is not null
            ? (cfg.Dns.Enabled ? cfg.Dns.Provider.DisplayName : "Off")
            : (status.LocalDnsActive ? "Active" : "Off");

        var isCommittedLocked = cfg?.AppBlocker.IsLocked(nowUtc) == true ||
                                (status.LockedUntil is { } su && su > nowUtc);
        var lockUntil = cfg?.AppBlocker.LockedUntil ?? status.LockedUntil;
        var focusEnabled = cfg?.AppBlocker.FocusModeEnabled == true;
        var focusOrLockText = isCommittedLocked && lockUntil is { } lu && lu > nowUtc
            ? $"Locked ({FormatShortRemaining(lu - nowUtc)} left)"
            : (focusEnabled ? "Focus Mode ON" : "Unlocked");

        var installUntil = cfg?.AppBlocker.ActiveInstallWindow.ActiveUntilUtc ?? status.InstallWindowActiveUntilUtc;
        var winActive = !isCommittedLocked && installUntil is { } iu && iu > nowUtc;
        var installWindowText = isCommittedLocked
            ? "Disabled (Locked)"
            : (winActive && installUntil is not null
                ? $"Open ({FormatShortRemaining(installUntil.Value - nowUtc)} left)"
                : "Closed");

        var pendingItems = policy?.PendingChanges ?? [];
        var topPending = new List<TrayPendingItemSummary>(Math.Min(3, pendingItems.Count));
        var readyCount = 0;
        foreach (var change in pendingItems)
        {
            var isExpired = change.IsExpired(nowUtc);
            var canConfirm = change.IsReady(nowUtc);
            if (canConfirm)
            {
                readyCount++;
            }

            if (topPending.Count < 3)
            {
                var countdown = isExpired
                    ? "Expired"
                    : canConfirm
                        ? $"Confirm within {FormatShortRemaining(change.ExpiresAt - nowUtc)}"
                        : $"Ready in {FormatShortRemaining(change.ReadyAt - nowUtc)}";
                topPending.Add(new TrayPendingItemSummary(
                    Id: change.Id,
                    Summary: change.Summary,
                    CountdownText: countdown,
                    CanConfirmNow: canConfirm,
                    IsExpired: isExpired));
            }
        }

        var pendingCount = pendingItems.Count > 0 ? pendingItems.Count : status.PendingChangeCount;
        var inboxCount = status.InboxAppCount;

        string? alertTitle = null;
        string? alertDetail = null;
        var severity = mode == AppProtectionMode.Off && !(cfg?.Dns.Enabled ?? status.LocalDnsActive)
            ? TrayStatusSeverity.Info
            : TrayStatusSeverity.Healthy;

        if (status.BootCircuitBreakerTripped)
        {
            severity = TrayStatusSeverity.Critical;
            alertTitle = "Safe Mode Fallback Active (Tier 6 Paused)";
            alertDetail = status.BootCircuitBreakerReason ??
                          "CoreGuard paused heuristic new-app blocks after repeated boot/shell instability. Core DNS, Firewall, Cooldowns & Anti-Tamper remain enforced.";
        }
        else if (!status.AgentConnected && cfg is not null &&
                 (cfg.WebFilter.BlockedKeywords.Count > 0 ||
                  cfg.RemoteLists.Enabled ||
                  cfg.Shields.ProtectSensitiveSettingsPanesWhenLocked))
        {
            severity = TrayStatusSeverity.Warning;
            alertTitle = "User Agent Reconnecting";
            alertDetail = "CoreGuard.Agent is restarting or inactive in this desktop session; keyword & Settings UI scans will resume once connected.";
        }

        var headline = $"CoreGuard v{status.Version} — {modeText}";
        var subheadline = isCommittedLocked
            ? $"{focusOrLockText} · DNS: {dnsText}"
            : winActive
                ? $"Install Window {installWindowText} · DNS: {dnsText}"
                : $"WFP: {(status.WfpActive ? "Active" : "Standby")} · DNS: {dnsText}";

        var rawTooltip = readyCount > 0
            ? $"CoreGuard ({modeText}) · {readyCount} ready to confirm"
            : status.BootCircuitBreakerTripped
                ? "CoreGuard: Safe Mode Fallback Active"
                : $"CoreGuard: {modeText} · DNS {dnsText}";

        return new TrayFlyoutSummary(
            Severity: severity,
            Headline: headline,
            Subheadline: subheadline,
            TooltipText: ClampTooltip(rawTooltip),
            ProtectionModeText: modeText,
            ActiveDnsText: dnsText,
            FocusOrLockText: focusOrLockText,
            InstallWindowText: installWindowText,
            IsInstallWindowActive: winActive,
            CanStartInstallWindow: !isCommittedLocked && !winActive,
            InboxAppCount: inboxCount,
            PendingCount: pendingCount,
            ReadyToConfirmCount: readyCount,
            TopPendingItems: topPending,
            AlertTitle: alertTitle,
            AlertDetail: alertDetail,
            HasUpdateAvailable: status.UpdateAvailable && !string.IsNullOrWhiteSpace(status.AvailableUpdateVersion),
            AvailableUpdateVersion: status.AvailableUpdateVersion,
            FocusModeEnabled: focusEnabled,
            IsServiceConnected: true);
    }

    public static string ClampTooltip(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return "CoreGuard";
        }

        var trimmed = text.Trim();
        return trimmed.Length <= MaxTrayTooltipLength
            ? trimmed
            : trimmed[..(MaxTrayTooltipLength - 1)] + "…";
    }

    private static string FormatShortRemaining(TimeSpan span)
    {
        if (span <= TimeSpan.Zero)
        {
            return "0m";
        }

        if (span.TotalDays >= 1)
        {
            var days = (int)span.TotalDays;
            var hours = span.Hours;
            return hours > 0 ? $"{days}d {hours}h" : $"{days}d";
        }

        if (span.TotalHours >= 1)
        {
            var hours = (int)span.TotalHours;
            var mins = span.Minutes;
            return mins > 0 ? $"{hours}h {mins}m" : $"{hours}h";
        }

        return $"{Math.Max(1, (int)Math.Ceiling(span.TotalMinutes))}m";
    }
}

public sealed record TrayLockAlertSnapshot(
    bool IsConnected,
    bool BootCircuitBreakerTripped,
    string? BootCircuitBreakerReason,
    bool IsCommitmentLocked,
    bool FocusModeEnabled,
    bool IsInstallWindowActive,
    int ReadyToConfirmCount);

public sealed record TrayTransitionAlert(
    string Title,
    string Message,
    TrayStatusSeverity Severity);

/// <summary>
/// Detects meaningful lock, circuit-breaker, install-window, and cooldown-ready state transitions
/// for tray notifications without spamming steady-state refreshes or startup.
/// </summary>
public static class TrayLockAlertDetector
{
    public static IReadOnlyList<TrayTransitionAlert> DetectTransitionAlerts(
        TrayLockAlertSnapshot? previous,
        TrayLockAlertSnapshot current)
    {
        if (previous is null || !current.IsConnected)
        {
            return [];
        }

        var alerts = new List<TrayTransitionAlert>();

        if (!previous.BootCircuitBreakerTripped && current.BootCircuitBreakerTripped)
        {
            alerts.Add(new TrayTransitionAlert(
                "CoreGuard Safe Mode Fallback",
                current.BootCircuitBreakerReason ??
                "Repeated boot/shell instability detected; Tier 6 guards switched to Learning Mode while core protections stay active.",
                TrayStatusSeverity.Critical));
        }

        if (!previous.IsCommitmentLocked && current.IsCommitmentLocked)
        {
            alerts.Add(new TrayTransitionAlert(
                "Commitment Lock Engaged",
                "Strict lockdown is active until the timer expires.",
                TrayStatusSeverity.Info));
        }
        else if (previous.IsCommitmentLocked && !current.IsCommitmentLocked)
        {
            alerts.Add(new TrayTransitionAlert(
                "Commitment Lock Ended",
                "Your scheduled lock timer finished cleanly.",
                TrayStatusSeverity.Info));
        }

        if (!previous.FocusModeEnabled && current.FocusModeEnabled)
        {
            alerts.Add(new TrayTransitionAlert(
                "Focus Mode Enabled",
                "Blocked apps and distraction rules are now enforced.",
                TrayStatusSeverity.Info));
        }
        else if (previous.FocusModeEnabled && !current.FocusModeEnabled)
        {
            alerts.Add(new TrayTransitionAlert(
                "Focus Mode Ended",
                "Focus session rules are no longer active.",
                TrayStatusSeverity.Info));
        }

        if (!previous.IsInstallWindowActive && current.IsInstallWindowActive)
        {
            alerts.Add(new TrayTransitionAlert(
                "Install Window Open",
                "New installers can temporarily add apps; CoreGuard will auto-register them when closed.",
                TrayStatusSeverity.Info));
        }
        else if (previous.IsInstallWindowActive && !current.IsInstallWindowActive)
        {
            alerts.Add(new TrayTransitionAlert(
                "Install Window Closed",
                "Strict app enforcement resumed cleanly.",
                TrayStatusSeverity.Info));
        }

        if (current.ReadyToConfirmCount > previous.ReadyToConfirmCount)
        {
            alerts.Add(new TrayTransitionAlert(
                "Cooldown Delay Ready",
                $"{current.ReadyToConfirmCount} pending change(s) ready to confirm inside CoreGuard.",
                TrayStatusSeverity.Healthy));
        }

        return alerts;
    }
}

public sealed record KeywordHudNotification(
    string Title,
    string Subtitle,
    string TargetName,
    double DwellSeconds);

public static class KeywordHudFormatter
{
    public const double DefaultDwellSeconds = 4.5;

    public static KeywordHudNotification Format(BlockedEventRecord ev)
    {
        var rawTarget = string.IsNullOrWhiteSpace(ev.Target) ? "Browser / App" : ev.Target.Trim();
        var target = rawTarget.Length <= 42 ? rawTarget : rawTarget[..39] + "…";

        var rawReason = string.IsNullOrWhiteSpace(ev.Reason)
            ? "Blocked keyword matched; closed tab or minimized window cleanly."
            : ev.Reason.Trim();
        var reason = rawReason.Length <= 110 ? rawReason : rawReason[..107] + "…";

        return new KeywordHudNotification(
            Title: $"CoreGuard: Blocked keyword in {target}",
            Subtitle: reason,
            TargetName: target,
            DwellSeconds: DefaultDwellSeconds);
    }
}

public enum QuickSetupDelayPreset
{
    TestingZeroDelay = 0,
    BalancedRecommended = 1,
    StrictLockdown = 2
}

public static class QuickSetupPresetCatalog
{
    public static (TimeSpan StandardDelay, TimeSpan CriticalDelay, string Label) ResolveDelays(QuickSetupDelayPreset preset) =>
        preset switch
        {
            QuickSetupDelayPreset.TestingZeroDelay => (
                TimeSpan.Zero,
                TimeSpan.Zero,
                "Testing (0m Standard / 0m Critical)"),
            QuickSetupDelayPreset.StrictLockdown => (
                TimeSpan.FromHours(1),
                TimeSpan.FromHours(24),
                "Strict (1h Standard / 24h Critical)"),
            _ => (
                TimeSpan.FromMinutes(15),
                TimeSpan.FromHours(4),
                "Balanced (15m Standard / 4h Critical — Recommended)")
        };
}
