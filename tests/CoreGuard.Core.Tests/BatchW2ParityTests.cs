using System;
using System.IO;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Core.Security;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class BatchW2ParityTests
{
    [Fact]
    public void HttpRateLimitBackoff_ParsesHeaders_ScalesExponentially_AndPersistsLegacySafeManifests()
    {
        var now = new DateTimeOffset(2026, 12, 16, 18, 0, 0, TimeSpan.Zero);

        // 1. Delta seconds and HTTP-date parsing
        Assert.Equal(TimeSpan.FromSeconds(120), HttpRateLimitBackoff.ParseRetryAfter(TimeSpan.FromSeconds(120), null, now));
        Assert.Equal(TimeSpan.FromMinutes(15), HttpRateLimitBackoff.ParseRetryAfter(null, now.AddMinutes(15), now));
        Assert.Null(HttpRateLimitBackoff.ParseRetryAfter(TimeSpan.Zero, now.AddMinutes(-5), now));

        // 2. Exponential sequence (30m -> 1h -> 2h -> 4h -> 6h cap)
        var (u1, c1, d1) = HttpRateLimitBackoff.ComputeNextRateLimit(0, null, now);
        Assert.Equal(1, c1);
        Assert.Equal(TimeSpan.FromMinutes(30), d1);
        Assert.Equal(now.AddMinutes(30), u1);

        var (_, c2, d2) = HttpRateLimitBackoff.ComputeNextRateLimit(c1, null, now);
        Assert.Equal(2, c2);
        Assert.Equal(TimeSpan.FromHours(1), d2);

        var (_, c3, d3) = HttpRateLimitBackoff.ComputeNextRateLimit(c2, null, now);
        Assert.Equal(3, c3);
        Assert.Equal(TimeSpan.FromHours(2), d3);

        var (_, c4, d4) = HttpRateLimitBackoff.ComputeNextRateLimit(c3, null, now);
        Assert.Equal(4, c4);
        Assert.Equal(TimeSpan.FromHours(4), d4);

        var (_, c5, d5) = HttpRateLimitBackoff.ComputeNextRateLimit(c4, null, now);
        Assert.Equal(5, c5);
        Assert.Equal(TimeSpan.FromHours(6), d5);

        // Honors larger explicit server Retry-After (up to max cap)
        var (_, _, dHint) = HttpRateLimitBackoff.ComputeNextRateLimit(0, TimeSpan.FromHours(3), now);
        Assert.Equal(TimeSpan.FromHours(3), dHint);

        // IsRateLimited check
        Assert.True(HttpRateLimitBackoff.IsRateLimited(now.AddMinutes(10), now, out var rem));
        Assert.Equal(TimeSpan.FromMinutes(10), rem);
        Assert.False(HttpRateLimitBackoff.IsRateLimited(now.AddMinutes(-1), now, out _));

        // 3. Backward-compatible JSON loading of legacy manifest & ReleaseCheckCacheState round-trip
        var tempDir = Path.Combine(Path.GetTempPath(), $"cg-w2-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var legacyManifestPath = Path.Combine(tempDir, "manifest.json");
            File.WriteAllText(legacyManifestPath, """{"lastSyncedUtc":"2026-12-16T10:00:00Z","feedsSynced":7}""");
            var loadedLegacy = HttpRateLimitBackoff.TryLoadJson<SyncManifestState>(legacyManifestPath);
            Assert.NotNull(loadedLegacy);
            Assert.Equal(7, loadedLegacy!.FeedsSynced);
            Assert.Equal(0, loadedLegacy.ConsecutiveRateLimits);
            Assert.Null(loadedLegacy.RateLimitedUntilUtc);

            var cachePath = Path.Combine(tempDir, "update-check-cache.json");
            var cacheState = new ReleaseCheckCacheState(
                ReleaseApiETag: "\"etag-rel-1\"",
                CachedReleaseJson: "{\"tag_name\":\"v1.2.1\"}",
                SignatureETag: "\"etag-sig-1\"",
                CachedSignatureBase64: "AQID",
                LastCheckedUtc: now,
                RateLimitedUntilUtc: now.AddHours(1),
                ConsecutiveRateLimits: 2);
            HttpRateLimitBackoff.TrySaveJsonAtomic(cachePath, cacheState);
            var roundTripped = HttpRateLimitBackoff.TryLoadJson<ReleaseCheckCacheState>(cachePath);
            Assert.Equal(cacheState, roundTripped);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void TrayFlyoutSummaryBuilder_ClampsTooltip_SummarizesPending_AndSurfacesCircuitBreaker()
    {
        var now = new DateTimeOffset(2026, 12, 16, 18, 0, 0, TimeSpan.Zero);

        // 1. Disconnected state
        var offline = TrayFlyoutSummaryBuilder.Build(null, null, now);
        Assert.Equal(TrayStatusSeverity.Disconnected, offline.Severity);
        Assert.False(offline.IsServiceConnected);
        Assert.True(offline.TooltipText.Length <= TrayFlyoutSummaryBuilder.MaxTrayTooltipLength);

        // 2. Active Strict Lockdown + Install Window + Pending changes (1 ready, 1 cooling down) + Circuit Breaker tripped
        var status = new ServiceStatusSnapshot(
            Version: "1.2.0",
            ServiceHealthy: true,
            WfpActive: true,
            LocalDnsActive: true,
            AgentConnected: true,
            PendingChangeCount: 2,
            LockedUntil: null,
            TimestampUtc: now,
            UpdateAvailable: true,
            AvailableUpdateVersion: "1.3.0",
            BootCircuitBreakerTripped: true,
            BootCircuitBreakerReason: "Repeated explorer restarts detected",
            InboxAppCount: 4,
            EffectiveAppProtectionMode: AppProtectionMode.StrictLockdown,
            InstallWindowActiveUntilUtc: now.AddMinutes(12));

        var policy = new PolicyEngine
        {
            Configuration = new PolicyConfiguration
            {
                Dns = new DnsPolicy
                {
                    Enabled = true,
                    Provider = DnsProvider.Custom(
                        "Very Long Enterprise Custom Filtering DNS Provider Name For Length Stress Test",
                        "https://dns.example/dns-query",
                        ["1.1.1.1"])
                },
                AppBlocker = new AppBlockerPolicy
                {
                    ProtectionMode = AppProtectionMode.StrictLockdown,
                    FocusModeEnabled = true,
                    ActiveInstallWindow = new InstallWindowState
                    {
                        StartedAtUtc = now.AddMinutes(-3),
                        DurationMinutes = 15,
                        ActiveUntilUtc = now.AddMinutes(12)
                    }
                }
            },
            PendingChanges =
            [
                new PendingChange
                {
                    DeduplicationKey = "dns.disable",
                    Summary = "Disable DNS lock",
                    Severity = PolicyChangeSeverity.Critical,
                    RequestedAt = now.AddHours(-5),
                    ReadyAt = now.AddMinutes(-10),
                    ExpiresAt = now.AddHours(19),
                    PayloadJson = "{}"
                },
                new PendingChange
                {
                    DeduplicationKey = "browser.incognito",
                    Summary = "Allow incognito",
                    Severity = PolicyChangeSeverity.Standard,
                    RequestedAt = now.AddMinutes(-5),
                    ReadyAt = now.AddMinutes(10),
                    ExpiresAt = now.AddHours(24),
                    PayloadJson = "{}"
                }
            ]
        };

        var summary = TrayFlyoutSummaryBuilder.Build(status, policy, now);
        Assert.Equal(TrayStatusSeverity.Critical, summary.Severity);
        Assert.Equal("Strict Lockdown", summary.ProtectionModeText);
        Assert.True(summary.IsInstallWindowActive);
        Assert.False(summary.CanStartInstallWindow);
        Assert.True(summary.HasUpdateAvailable);
        Assert.Equal("1.3.0", summary.AvailableUpdateVersion);
        Assert.Equal(4, summary.InboxAppCount);
        Assert.Equal(2, summary.PendingCount);
        Assert.Equal(1, summary.ReadyToConfirmCount);
        Assert.True(summary.TopPendingItems[0].CanConfirmNow);
        Assert.False(summary.TopPendingItems[1].CanConfirmNow);
        Assert.True(summary.TooltipText.Length <= TrayFlyoutSummaryBuilder.MaxTrayTooltipLength);

        var clamped = TrayFlyoutSummaryBuilder.ClampTooltip(new string('A', 120));
        Assert.Equal(TrayFlyoutSummaryBuilder.MaxTrayTooltipLength, clamped.Length);
    }

    [Fact]
    public void TrayLockAlertDetector_AndHudFormatter_EmitOnlyOnTransitions()
    {
        var initial = new TrayLockAlertSnapshot(true, false, null, false, false, false, 0);
        Assert.Empty(TrayLockAlertDetector.DetectTransitionAlerts(null, initial));
        Assert.Empty(TrayLockAlertDetector.DetectTransitionAlerts(initial, initial));

        var transitioned = new TrayLockAlertSnapshot(true, true, "Shell restart loop", true, true, true, 2);
        var alerts = TrayLockAlertDetector.DetectTransitionAlerts(initial, transitioned);
        Assert.Equal(5, alerts.Count);
        Assert.Contains(alerts, a => a.Title.Contains("Safe Mode", StringComparison.Ordinal));
        Assert.Contains(alerts, a => a.Title.Contains("Commitment Lock", StringComparison.Ordinal));
        Assert.Contains(alerts, a => a.Title.Contains("Focus Mode", StringComparison.Ordinal));
        Assert.Contains(alerts, a => a.Title.Contains("Install Window", StringComparison.Ordinal));
        Assert.Contains(alerts, a => a.Title.Contains("Cooldown Delay Ready", StringComparison.Ordinal));

        var hud = KeywordHudFormatter.Format(new BlockedEventRecord(
            Guid.NewGuid(),
            DateTimeOffset.UtcNow,
            BlockedEventKind.KeywordMatch,
            "msedge.exe",
            "Matched blocked keyword rule; closed browser tab."));
        Assert.Contains("msedge.exe", hud.Title, StringComparison.Ordinal);
        Assert.Equal(KeywordHudFormatter.DefaultDwellSeconds, hud.DwellSeconds);

        var (std, crit, _) = QuickSetupPresetCatalog.ResolveDelays(QuickSetupDelayPreset.BalancedRecommended);
        Assert.Equal(TimeSpan.FromMinutes(15), std);
        Assert.Equal(TimeSpan.FromMinutes(15), crit);
    }
}
