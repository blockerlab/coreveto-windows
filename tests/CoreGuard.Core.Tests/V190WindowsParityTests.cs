using System.Buffers.Binary;
using System.Text.Json;
using CoreGuard.Core.Browsers;
using CoreGuard.Core.Dns;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class V190WindowsParityTests
{
    private static byte[] BuildResponsePacketWithOpt(ushort txId, uint answerTtl, uint optExtRcodeAndFlags)
    {
        var query = DnsWireCodec.BuildQueryPacket("example.com", DnsRecordType.A, txId);
        // Header (12) + Question (query.Length - 12) + A Answer (16 bytes) + OPT AR (11 bytes)
        var qLen = query.Length - 12;
        var resp = new byte[12 + qLen + 16 + 11];
        Buffer.BlockCopy(query, 0, resp, 0, query.Length);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), 0x8180); // QR=1, RD=1, RA=1, NOERROR
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), 1);      // QDCOUNT=1
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(6, 2), 1);      // ANCOUNT=1
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(8, 2), 0);      // NSCOUNT=0
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(10, 2), 1);     // ARCOUNT=1 (OPT)

        var off = 12 + qLen;
        // Pointer to question name (0xC00C), Type A, Class IN, TTL, RDLEN=4, 1.2.3.4
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(off, 2), 0xC00C);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(off + 2, 2), (ushort)DnsRecordType.A);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(off + 4, 2), 1);
        BinaryPrimitives.WriteUInt32BigEndian(resp.AsSpan(off + 6, 4), answerTtl);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(off + 10, 2), 4);
        resp[off + 12] = 1;
        resp[off + 13] = 2;
        resp[off + 14] = 3;
        resp[off + 15] = 4;

        // EDNS0 OPT pseudo-RR: root name (0x00), Type OPT (41), UDP payload 1232, TTL=optExtRcodeAndFlags, RDLEN=0
        off += 16;
        resp[off] = 0x00;
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(off + 1, 2), (ushort)DnsRecordType.OPT);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(off + 3, 2), 1232);
        BinaryPrimitives.WriteUInt32BigEndian(resp.AsSpan(off + 5, 4), optExtRcodeAndFlags);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(off + 9, 2), 0);
        return resp;
    }

    [Fact]
    public void DnsWireCodec_RewriteTransactionIdAndTtls_SkipsEdns0OptRecord()
    {
        const uint ednsFlags = 0x01008000u; // extRCODE=1, version=0, DO=1
        var pkt = BuildResponsePacketWithOpt(0x1111, answerTtl: 120, optExtRcodeAndFlags: ednsFlags);

        Assert.Equal(120u, DnsWireCodec.ExtractMinAnswerTtlSeconds(pkt));

        var dec = DnsWireCodec.RewriteTransactionIdAndTtls(pkt, 0xABCD, ttlDecrementSeconds: 45);
        Assert.Equal(0xABCD, BinaryPrimitives.ReadUInt16BigEndian(dec.AsSpan(0, 2)));
        var ansOffset = pkt.Length - 11 - 16;
        var optTtlOffset = pkt.Length - 6;
        Assert.Equal(75u, BinaryPrimitives.ReadUInt32BigEndian(dec.AsSpan(ansOffset + 6, 4)));
        Assert.Equal(ednsFlags, BinaryPrimitives.ReadUInt32BigEndian(dec.AsSpan(optTtlOffset, 4)));

        var stale = DnsWireCodec.RewriteTransactionIdAndTtls(pkt, 0x2222, fixedTtlSeconds: 30);
        Assert.Equal(0x2222, BinaryPrimitives.ReadUInt16BigEndian(stale.AsSpan(0, 2)));
        Assert.Equal(30u, BinaryPrimitives.ReadUInt32BigEndian(stale.AsSpan(ansOffset + 6, 4)));
        Assert.Equal(ednsFlags, BinaryPrimitives.ReadUInt32BigEndian(stale.AsSpan(optTtlOffset, 4)));
    }

    [Fact]
    public void CommunityDnsFeeds_AndOisdWildcardParsing_WorkWithCooldowns()
    {
        Assert.Equal(14, RemoteBlocklistCatalog.AllFeeds.Count);
        Assert.Equal(4, RemoteBlocklistCatalog.CommunityDnsFeeds.Count);
        Assert.Contains(RemoteBlocklistCatalog.CommunityDnsFeeds, f => f.Id == "community_oisd_big" && f.PrimaryUrl == "https://big.oisd.nl/domainswild2");
        Assert.Contains(RemoteBlocklistCatalog.CommunityDnsFeeds, f => f.Id == "community_hagezi_multi_pro");
        Assert.Contains(RemoteBlocklistCatalog.CommunityDnsFeeds, f => f.Id == "community_hagezi_gambling");
        Assert.Contains(RemoteBlocklistCatalog.CommunityDnsFeeds, f => f.Id == "community_hagezi_threat_intel");

        var engine = new PolicyEngine();
        var now = DateTimeOffset.UtcNow;
        var enable = engine.SetRemoteCommunityFeeds(new SetRemoteCommunityFeedsDto(true, false, false, true), now);
        Assert.True(enable.AppliedImmediately);
        Assert.True(engine.Configuration.RemoteLists.SyncHageziMultiPro);
        Assert.True(engine.Configuration.RemoteLists.SyncOisdBig);

        var disable = engine.SetRemoteCommunityFeeds(new SetRemoteCommunityFeedsDto(false, false, false, false), now.AddSeconds(1));
        Assert.False(disable.AppliedImmediately);
        Assert.NotNull(disable.QueuedChange);
    }

    [Fact]
    public void DistractionRemovalPresets_EmitZeroExtensionAndCompanion3rdPartySchema()
    {
        var now = DateTimeOffset.UtcNow;
        var expiredRule = new BrowserMediaRule
        {
            HostPattern = "expired.example",
            Action = BrowserMediaRuleAction.BlockImagesOnly,
            ExpiresAtUtc = now.AddMinutes(-5)
        };
        var activeRule = new BrowserMediaRule
        {
            HostPattern = "reddit.com",
            Action = BrowserMediaRuleAction.BlockVideoAndAudio,
            CssSelectors = [".promoted"],
            ExpiresAtUtc = now.AddHours(2)
        };

        var config = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                ForcedExtensions = ["CoreVeto"],
                DistractionRemovalPresets =
                [
                    DistractionRemovalPreset.YoutubeShorts,
                    DistractionRemovalPreset.YoutubeHomeFeed,
                    DistractionRemovalPreset.InstagramReelsAndExplore,
                    DistractionRemovalPreset.FacebookFeedAndReels
                ],
                MediaRules = [expiredRule, activeRule],
                BlockPageStyle = BrowserBlockPageStyle.Simple
            },
            WebFilter = new WebFilterPolicy
            {
                BlockedKeywords = ["focus-kw"],
                IgnoredKeywords = ["safe-kw"],
                AllowedWebPatterns = ["docs.example.com/guide"]
            }
        };

        var chromePlan = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Chrome);
        Assert.Contains("youtube.com/shorts", chromePlan.UrlBlocklist);
        Assert.Contains("m.youtube.com/shorts", chromePlan.UrlBlocklist);
        Assert.Contains("instagram.com/reels", chromePlan.UrlBlocklist);
        Assert.Contains("instagram.com/explore", chromePlan.UrlBlocklist);
        Assert.Contains("facebook.com/watch", chromePlan.UrlBlocklist);

        Assert.True(BrowserPolicyPayloadBuilder.ShouldProvisionBuiltInCoreVetoPolicy(config));
        var payload = BrowserPolicyPayloadBuilder.BuildCompanionManagedPolicyPayload(config, now);
        Assert.Equal(1, payload["schemaVersion"]);
        Assert.Equal("simple", payload["blockPageStyle"]);
        var presets = Assert.IsType<string[]>(payload["distractionPresets"]);
        Assert.Contains("youtubeShorts", presets);
        Assert.Contains("youtubeHomeFeed", presets);
        var mediaRules = Assert.IsType<Dictionary<string, object>[]>(payload["mediaRules"]);
        Assert.Single(mediaRules);
        Assert.Equal("reddit.com", mediaRules[0]["hostPattern"]);
        Assert.Contains("focus-kw", Assert.IsType<string[]>(payload["fleeKeywords"]));
        Assert.Contains("safe-kw", Assert.IsType<string[]>(payload["ignoredKeywords"]));
        Assert.Contains("docs.example.com", Assert.IsType<string[]>(payload["allowedDomains"]));

        var ffJson = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(config);
        Assert.Contains("*://youtube.com/shorts*", ffJson);
        Assert.Contains("\"3rdparty\"", ffJson);
        Assert.Contains(BrowserExtensionParser.CoreVetoFirefoxExtensionId, ffJson);
    }

    [Fact]
    public void BrowserExtensionWatchdog_InspectsChromiumAndFirefoxAndHonorsGraces()
    {
        var extId = BrowserExtensionParser.CoreVetoChromeExtensionId;
        var expected = new[] { new ExpectedForcedExtension("CoreVeto", extId, "CoreVeto", null) };

        var prefs = "{\"extensions\":{\"settings\":{\"" + extId + "\":{\"state\":1}}}}";
        var secureTampered = "{\"extensions\":{\"settings\":{\"" + extId + "\":{\"state\":0,\"disable_reasons\":[1]}}}}";

        var okViolations = BrowserExtensionWatchdogEvaluator.InspectChromiumMergedPreferences(
            "chrome", "Google Chrome", "Default", prefs, null, expected, _ => true);
        Assert.Empty(okViolations);

        var tamperedViolations = BrowserExtensionWatchdogEvaluator.InspectChromiumMergedPreferences(
            "chrome", "Google Chrome", "Default", prefs, secureTampered, expected, _ => true);
        Assert.Single(tamperedViolations);

        var missingManifest = BrowserExtensionWatchdogEvaluator.InspectChromiumMergedPreferences(
            "chrome", "Google Chrome", "Default", prefs, null, expected, _ => false);
        Assert.Single(missingManifest);

        var ffExpected = new[] { new ExpectedForcedExtension("CoreVeto", BrowserExtensionParser.CoreVetoFirefoxExtensionId, "CoreVeto", null) };
        var ffDisabled = "{\"addons\":[{\"id\":\"coreveto@blockerlab.com\",\"active\":false,\"userDisabled\":true,\"appDisabled\":false}]}";
        var ffViolations = BrowserExtensionWatchdogEvaluator.InspectFirefoxExtensionsJson(
            "firefox", "Mozilla Firefox", "default-release", ffDisabled, ffExpected);
        Assert.Single(ffViolations);

        var tracker = new BrowserExtensionWatchdogTracker();
        var t0 = new DateTimeOffset(2026, 12, 30, 12, 0, 0, TimeSpan.Zero);
        var starts = new Dictionary<string, DateTimeOffset> { ["chrome"] = t0 };
        var added = new Dictionary<string, DateTimeOffset?> { [extId] = t0.AddMinutes(-10) };

        // Within 60s launch grace -> suppressed.
        var duringLaunch = tracker.Evaluate(tamperedViolations, starts, added, t0.AddSeconds(30));
        Assert.Empty(duringLaunch.ActiveAlerts);

        // Past 60s launch grace -> alert active, not yet terminated.
        var alertRes = tracker.Evaluate(tamperedViolations, starts, added, t0.AddSeconds(70));
        Assert.Single(alertRes.ActiveAlerts);
        Assert.Empty(alertRes.BrowserKindsToTerminate);

        // Past 10s termination countdown -> terminate browser.
        var expiredRes = tracker.Evaluate(tamperedViolations, starts, added, t0.AddSeconds(81));
        Assert.Contains("chrome", expiredRes.BrowserKindsToTerminate);
        Assert.Single(expiredRes.NewlyExpiredAlerts);

        // Within 300s install grace -> suppressed.
        var tracker2 = new BrowserExtensionWatchdogTracker();
        var recentAdded = new Dictionary<string, DateTimeOffset?> { [extId] = t0 };
        Assert.Empty(tracker2.Evaluate(tamperedViolations, starts, recentAdded, t0.AddSeconds(120)).ActiveAlerts);
    }

    [Fact]
    public void IndependentBlockSets_RollingBudgetAndSec07Invariants_WorkCorrectly()
    {
        var baseSet = new IndependentBlockSet
        {
            Name = "Social",
            Enabled = true,
            BlockedDomains = ["reddit.com"],
            BlockedApps = ["discord"],
            Schedule = new DailyScheduleWindow
            {
                Enabled = true,
                StartHour = 9,
                StartMinute = 0,
                EndHour = 17,
                EndMinute = 0,
                ActiveWeekdays = [2, 3, 4, 5, 6]
            },
            Budget = BlockSetBudget.Rolling(allowedMinutes: 1, windowMinutes: 60),
            CooldownTier = DelayTier.Critical
        };

        // SEC-07 invariant checks.
        Assert.True((baseSet with { BlockedDomains = ["reddit.com", "x.com"] }).HasTighterOrEqualRules(baseSet));
        Assert.False((baseSet with { Enabled = false }).HasTighterOrEqualRules(baseSet));
        Assert.False((baseSet with { BlockedDomains = [] }).HasTighterOrEqualRules(baseSet));
        Assert.False((baseSet with { BlockedApps = [] }).HasTighterOrEqualRules(baseSet));
        Assert.False((baseSet with { CooldownTier = DelayTier.Standard }).HasTighterOrEqualRules(baseSet));
        Assert.False((baseSet with { Budget = BlockSetBudget.Rolling(2, 60) }).HasTighterOrEqualRules(baseSet));
        Assert.False((baseSet with { Budget = BlockSetBudget.Daily(1) }).HasTighterOrEqualRules(baseSet));
        Assert.False((baseSet with { Schedule = baseSet.Schedule with { EndHour = 16 } }).HasTighterOrEqualRules(baseSet));

        // Monotonic rolling usage test.
        var engine = new PolicyEngine();
        var wednesday10am = new DateTimeOffset(2026, 12, 30, 10, 0, 0, TimeSpan.Zero); // Wednesday (weekday 4)
        var added = engine.UpsertIndependentBlockSet(baseSet, wednesday10am);
        Assert.True(added.AppliedImmediately);

        var fg = new ForegroundActivityReport(1234, "chrome", null, "https://www.reddit.com/r/all", true, wednesday10am);
        for (var i = 0; i < 12; i++)
        {
            engine.RecordBlockSetForegroundActivity(fg, [], 5, 100.0 + (i * 5), wednesday10am);
        }

        var statuses = engine.ComputeBlockSetStatuses(160.0, wednesday10am);
        Assert.Single(statuses);
        Assert.True(statuses[0].IsBudgetExhausted);
        Assert.True(statuses[0].IsCurrentlyEnforcing);
        Assert.True(statuses[0].NextAllowanceAvailableInSeconds > 0);
        Assert.Contains("reddit.com", engine.ActiveEnforcingBlockSetDomains(160.0, wednesday10am));
        Assert.Contains("discord", engine.ActiveEnforcingBlockSetApps(160.0, wednesday10am).Keys);

        // After rolling window expires, budget resets cleanly.
        var afterWindow = engine.ComputeBlockSetStatuses(160.0 + (61 * 60), wednesday10am);
        Assert.False(afterWindow[0].IsBudgetExhausted);
        Assert.False(afterWindow[0].IsCurrentlyEnforcing);

        // Removing active critical set queues behind Critical cooldown.
        var removeRes = engine.RemoveIndependentBlockSet(baseSet.Id, wednesday10am);
        Assert.False(removeRes.AppliedImmediately);
        Assert.Equal(PolicyChangeSeverity.Critical, removeRes.QueuedChange?.Severity);
    }

    [Fact]
    public void FrozenScreen_ClampsDuration_LocksAndUnlocksWithScheduleOverride()
    {
        var engine = new PolicyEngine();
        var now = new DateTimeOffset(2026, 12, 30, 23, 0, 0, TimeSpan.Zero);
        Assert.True(engine.SetPasscode("123456", null, now).AppliedImmediately);

        var lockRes = engine.LockFrozenScreen(now.AddHours(72), now);
        Assert.True(lockRes.AppliedImmediately);
        var demand = engine.RawFrozenScreenDemand(now.AddMinutes(1));
        Assert.True(demand.IsActive);
        Assert.NotNull(demand.LockedUntilUtc);
        Assert.True((demand.LockedUntilUtc!.Value - now).TotalHours <= 24.01);

        var badUnlock = engine.UnlockFrozenScreen("wrong", now.AddMinutes(2));
        Assert.False(badUnlock.Succeeded);

        var goodUnlock = engine.UnlockFrozenScreen("123456", now.AddMinutes(3));
        Assert.True(goodUnlock.Succeeded);
        Assert.False(engine.RawFrozenScreenDemand(now.AddMinutes(4)).IsActive);
    }

    [Fact]
    public void HabitInsightsEngine_CoalescesEpisodes_DetectsMidnightPeak_AndSuggestsCoaching()
    {
        var day = new DateTimeOffset(2026, 12, 30, 23, 10, 0, DateTimeOffset.Now.Offset);
        var events = new List<BlockedEventRecord>
        {
            new(Guid.NewGuid(), day, BlockedEventKind.ProcessTerminated, "Steam", "Blocked"),
            new(Guid.NewGuid(), day.AddSeconds(60), BlockedEventKind.ProcessTerminated, "Steam", "Blocked"), // coalesced
            new(Guid.NewGuid(), day.AddMinutes(20), BlockedEventKind.ProcessTerminated, "Steam", "Blocked"),
            new(Guid.NewGuid(), day.AddMinutes(60), BlockedEventKind.ProcessTerminated, "Steam", "Blocked"),
            new(Guid.NewGuid(), day.AddMinutes(75), BlockedEventKind.TamperAttempt, "Settings", "Blocked"),
            new(Guid.NewGuid(), day.AddMinutes(90), BlockedEventKind.TamperAttempt, "Settings", "Blocked")
        };
        var audits = new List<AuditEntry>
        {
            new(Guid.NewGuid(), day, AuditActionKind.CancelledPending, "Cancelled"),
            new(Guid.NewGuid(), day, AuditActionKind.ExpiredPending, "Expired")
        };

        var report = HabitInsightsEngine.Analyze(events, audits, new PolicyConfiguration());
        Assert.Equal(5, report.TotalEpisodes);
        Assert.Equal(6, report.RawEventsAnalyzed);
        Assert.Equal(2, report.CooldownSavesCount);
        Assert.Equal(168, report.HeatmapCells.Count);
        Assert.NotNull(report.PeakWindow);
        Assert.Equal(23, report.PeakWindow!.StartHour);
        Assert.Equal(1, report.PeakWindow.EndHour);
        Assert.Contains(report.CoachingSuggestions, s => s.ActionKind == HabitCoachingActionKind.ScheduleBedtimeOrPeakLock);
        Assert.Contains(report.CoachingSuggestions, s => s.ActionKind == HabitCoachingActionKind.RaiseTamperProtectionStrict);
        Assert.Contains(report.CoachingSuggestions, s => s.ActionKind == HabitCoachingActionKind.AddAlwaysBlockedApp);
    }

    [Fact]
    public void StarterProfileCatalog_ExportsValidJsonForAllFourProfiles_AndRoundTripsImportBackup()
    {
        var now = DateTimeOffset.UtcNow;
        Assert.Equal(4, StarterProfileCatalog.AllPresets.Count);

        foreach (var preset in StarterProfileCatalog.AllPresets)
        {
            var json = StarterProfileCatalog.ExportJson(preset, now);
            var payload = JsonSerializer.Deserialize<CoreGuardBackupPayload>(json, PolicyEngineJson.Options);
            Assert.NotNull(payload);

            var engine = new PolicyEngine();
            var result = engine.ImportBackup(payload!, now);
            Assert.True(result.AppliedCount > 0);
            Assert.True(engine.Configuration.Dns.Enabled);
            Assert.True(engine.Configuration.BrowserHardening.ManagedBrowsersEnabled);
        }

        // Strict Unbypassable diff preview includes warning message.
        var strictPreview = StarterProfileCatalog.PreviewDiff(
            StarterProfilePreset.StrictUnbypassable,
            new PolicyConfiguration(),
            new CooldownSettings());
        Assert.NotNull(strictPreview.WarningMessage);
        Assert.Equal("Cooldown 24h", strictPreview.CooldownSummary);

        // Importing Focus & Study on top of Strict Unbypassable queues loosening under 24h cooldown.
        var strictEngine = new PolicyEngine();
        strictEngine.ImportBackup(StarterProfileCatalog.BuildBackupPayload(StarterProfilePreset.StrictUnbypassable, now), now);
        var downgraded = strictEngine.ImportBackup(StarterProfileCatalog.BuildBackupPayload(StarterProfilePreset.FocusAndStudy, now.AddMinutes(1)), now.AddMinutes(1));
        Assert.True(downgraded.QueuedCount > 0);
    }

    [Fact]
    public void AuditRegression_CommunityFeedsDoNotFlipMasterEnabled_AndStarterProfilesKeepOffline()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = new PolicyEngine();
        Assert.False(engine.Configuration.RemoteLists.Enabled);

        var res = engine.SetRemoteCommunityFeeds(new SetRemoteCommunityFeedsDto(true, false, false, true), now);
        Assert.True(res.AppliedImmediately);
        Assert.False(engine.Configuration.RemoteLists.Enabled);
        Assert.True(engine.Configuration.RemoteLists.HasActiveRestrictions);

        foreach (var preset in new[]
                 {
                     StarterProfilePreset.FocusAndStudy,
                     StarterProfilePreset.DigitalMinimalist,
                     StarterProfilePreset.FamilyCleanDevice
                 })
        {
            var fresh = new PolicyEngine();
            var imp = fresh.ImportBackup(StarterProfileCatalog.BuildBackupPayload(preset, now), now);
            Assert.Equal(0, imp.QueuedCount);
            Assert.Equal(AppProtectionMode.SmartProtection, fresh.Configuration.AppBlocker.EffectiveProtectionMode);
            Assert.Equal(UnknownSignedAppHandling.KeepOffline, fresh.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);
        }
    }

    [Fact]
    public void AuditRegression_BlockSetRollingUsage_ReconcilesAcrossReboot()
    {
        var t0 = new DateTimeOffset(2026, 12, 30, 12, 0, 0, TimeSpan.Zero);
        var state = new BlockSetRollingUsageState();
        state.RecordSeconds(60, monotonicCursorSeconds: 6000.0, t0, bootSessionId: "boot-1");
        Assert.Equal(60, state.RollingUsedSeconds(60, 6000.0));

        // Simulate OS reboot 10 minutes later (TickCount64 resets near 0).
        state.ReconcileBootSession("boot-2", monotonicCursorSeconds: 120.0, t0.AddMinutes(10));
        Assert.Equal(60, state.RollingUsedSeconds(60, 120.0));

        // Simulate reboot 2 hours later -> old bucket expired & pruned.
        state.ReconcileBootSession("boot-3", monotonicCursorSeconds: 60.0, t0.AddMinutes(120));
        Assert.Equal(0, state.RollingUsedSeconds(60, 60.0));
    }

    [Fact]
    public void AuditRegression_Sec07BypassesBlocked_ForMediaRulesCompanionIdAndBlockSetSchedule()
    {
        var now = DateTimeOffset.UtcNow;
        var ruleId = Guid.NewGuid();
        var engine = new PolicyEngine();
        var initial = new BrowserHardeningPolicy
        {
            ManagedBrowsersEnabled = true,
            CompanionExtensionId = "iaklhmkmdacfefcfnndhpjegcanbjnag",
            MediaRules =
            [
                new BrowserMediaRule
                {
                    Id = ruleId,
                    HostPattern = "*",
                    Action = BrowserMediaRuleAction.BlockMedia
                },
                new BrowserMediaRule
                {
                    Id = Guid.NewGuid(),
                    HostPattern = "example.com",
                    Action = BrowserMediaRuleAction.BlotSelectors,
                    CssSelectors = [".feed", ".ads"]
                }
            ]
        };
        Assert.True(engine.SetBrowserHardening(initial, now).AppliedImmediately);

        // Narrowing HostPattern must queue.
        var narrowed = initial with
        {
            MediaRules = [initial.MediaRules[0] with { HostPattern = "nonexistent.invalid" }, initial.MediaRules[1]]
        };
        Assert.False(engine.SetBrowserHardening(narrowed, now.AddSeconds(1)).AppliedImmediately);

        // Weakening BlockMedia -> BlockImagesOnly must queue.
        var weakened = initial with
        {
            MediaRules = [initial.MediaRules[0] with { Action = BrowserMediaRuleAction.BlockImagesOnly }, initial.MediaRules[1]]
        };
        Assert.False(engine.SetBrowserHardening(weakened, now.AddSeconds(2)).AppliedImmediately);

        // Dropping CSS selector on BlotSelectors must queue.
        var droppedSelector = initial with
        {
            MediaRules = [initial.MediaRules[0], initial.MediaRules[1] with { CssSelectors = [".feed"] }]
        };
        Assert.False(engine.SetBrowserHardening(droppedSelector, now.AddSeconds(3)).AppliedImmediately);

        // Changing CompanionExtensionId must queue.
        var changedComp = initial with { CompanionExtensionId = null };
        Assert.False(engine.SetBrowserHardening(changedComp, now.AddSeconds(4)).AppliedImmediately);

        // BlockSet schedule flags cannot be disabled without cooldown.
        var bs = new IndependentBlockSet
        {
            Name = "BedtimeLock",
            Enabled = true,
            Schedule = new DailyScheduleWindow
            {
                Enabled = true,
                StartHour = 22,
                StartMinute = 0,
                EndHour = 6,
                EndMinute = 0,
                EnforcesScreenLock = true,
                EnforcesInternetBlackout = true
            }
        };
        Assert.False((bs with { Schedule = bs.Schedule with { EnforcesScreenLock = false } }).HasTighterOrEqualRules(bs));
        Assert.False((bs with { Schedule = bs.Schedule with { EnforcesInternetBlackout = false } }).HasTighterOrEqualRules(bs));
        Assert.False((bs with { Schedule = bs.Schedule with { Enabled = false } }).HasTighterOrEqualRules(bs));
    }

    [Fact]
    public void AuditRegression_FrozenScreen24hSchedule_DnsSkipReservedLabel_HabitCanonical_AndLegacyExtGrace()
    {
        // 24h schedule (Start == End) unlocks past the next hour (until local midnight).
        var engine = new PolicyEngine();
        var morning = new DateTimeOffset(DateTime.Today.Year, DateTime.Today.Month, DateTime.Today.Day, 8, 0, 0, DateTimeOffset.Now.Offset);
        Assert.True(engine.SetPasscode("999999", null, morning).AppliedImmediately);
        engine.Configuration = engine.Configuration with
        {
            AppBlocker = engine.Configuration.AppBlocker with
            {
                DailySchedule = new DailyScheduleWindow
                {
                    Enabled = true,
                    StartHour = 9,
                    StartMinute = 0,
                    EndHour = 9,
                    EndMinute = 0,
                    EnforcesScreenLock = true
                }
            }
        };
        Assert.True(engine.UnlockFrozenScreen("999999", morning).Succeeded);
        Assert.False(engine.RawFrozenScreenDemand(morning.AddHours(2)).IsActive); // Must stay unlocked past 09:00!

        // SafeLocalToUtc never throws even on arbitrary dates.
        _ = PolicyEngine.SafeLocalToUtc(new DateTime(2026, 3, 8, 2, 30, 0));

        // Legacy v1.8.0 deserialization seeds ForcedExtensionAddedAtUtc for 300s install grace.
        var legacyJson = JsonSerializer.Serialize(new PolicyEngine
        {
            Configuration = new PolicyConfiguration
            {
                BrowserHardening = new BrowserHardeningPolicy
                {
                    ManagedBrowsersEnabled = true,
                    ForcedExtensions = ["CoreVeto"],
                    ForcedExtensionAddedAtUtc = new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase)
                }
            }
        }, PolicyEngineJson.Options);
        var restored = PolicyEngineJson.DeserializeState(legacyJson)!;
        Assert.True(restored.Configuration.BrowserHardening.ForcedExtensionAddedAtUtc.ContainsKey("CoreVeto"));

        // DnsWireCodec rejects reserved label prefix 0x40 / 0x80 inside RewriteTransactionIdAndTtls.
        var badLabel = new byte[24];
        badLabel[5] = 1; // QDCOUNT=1
        badLabel[12] = 0x40; // Invalid EDNS label prefix
        var untouched = DnsWireCodec.RewriteTransactionIdAndTtls(badLabel, 0x1234, fixedTtlSeconds: 30);
        Assert.Equal(0x1234, BinaryPrimitives.ReadUInt16BigEndian(untouched.AsSpan(0, 2)));

        // HabitInsightsEngine canonicalizes discord vs discord.exe.
        var baseTime = DateTimeOffset.UtcNow;
        var evs = new[]
        {
            new BlockedEventRecord(Guid.NewGuid(), baseTime, BlockedEventKind.ProcessTerminated, "discord.exe", "Blocked"),
            new BlockedEventRecord(Guid.NewGuid(), baseTime.AddMinutes(10), BlockedEventKind.ProcessTerminated, "discord.exe", "Blocked"),
            new BlockedEventRecord(Guid.NewGuid(), baseTime.AddMinutes(20), BlockedEventKind.ProcessTerminated, "discord.exe", "Blocked")
        };
        var cfg = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy { AlwaysBlockedAppIdentifiers = ["discord"] }
        };
        var insights = HabitInsightsEngine.Analyze(evs, [], cfg);
        Assert.DoesNotContain(insights.CoachingSuggestions, s => s.ActionKind == HabitCoachingActionKind.AddAlwaysBlockedApp);
    }

    [Fact]
    public void CompanionSyncParity_ProvisionsForKeywordsAndTopics_AndMergesRemoteListsUpTo4000()
    {
        Assert.False(BrowserPolicyPayloadBuilder.ShouldProvisionBuiltInCoreVetoPolicy(new PolicyConfiguration()));

        var kwConfig = new PolicyConfiguration
        {
            WebFilter = new WebFilterPolicy { BlockedKeywords = ["local-kw"] }
        };
        Assert.True(BrowserPolicyPayloadBuilder.ShouldProvisionBuiltInCoreVetoPolicy(kwConfig));

        var topicConfig = new PolicyConfiguration
        {
            WebFilter = new WebFilterPolicy { BrainStrictTopics = ["gambling"] }
        };
        Assert.True(BrowserPolicyPayloadBuilder.ShouldProvisionBuiltInCoreVetoPolicy(topicConfig));

        var remoteKeywords = Enumerable.Range(1, 4100).Select(i => $"rkw-{i:D4}").ToArray();
        var remoteDomains = Enumerable.Range(1, 4100).Select(i => $"bad{i:D4}.example").ToArray();
        var mergedConfig = new PolicyConfiguration
        {
            WebFilter = new WebFilterPolicy
            {
                BlockedKeywords = ["local-kw"],
                BlockedDomains = ["local-bad.example"]
            },
            RemoteLists = new RemoteBlocklistsPolicy { Enabled = true }
        };
        Assert.True(BrowserPolicyPayloadBuilder.ShouldProvisionBuiltInCoreVetoPolicy(mergedConfig));

        var payload = BrowserPolicyPayloadBuilder.BuildCompanionManagedPolicyPayload(
            mergedConfig,
            DateTimeOffset.UtcNow,
            remoteKeywords,
            remoteDomains);

        var fleeKeywords = Assert.IsType<string[]>(payload["fleeKeywords"]);
        Assert.Equal(4000, fleeKeywords.Length);
        Assert.Contains("local-kw", fleeKeywords);
        Assert.Contains("rkw-0001", fleeKeywords);

        var blockedDomains = Assert.IsType<string[]>(payload["blockedDomains"]);
        Assert.Equal(4000, blockedDomains.Length);
        Assert.Contains("local-bad.example", blockedDomains);
        Assert.Contains("bad0001.example", blockedDomains);
    }

    [Fact]
    public void BrowserPolicy_PrioritizesUserDomainsOverPacks_AndForwardsRemoteListsToFirefox()
    {
        var config = new PolicyConfiguration
        {
            Dns = new DnsPolicy { Enabled = true, Provider = DnsProvider.CleanBrowsingFamily, BlockQuicAndDohBypassIps = true },
            BrowserHardening = new BrowserHardeningPolicy { ManagedBrowsersEnabled = true },
            WebFilter = new WebFilterPolicy
            {
                EnabledCategoryPacks = [BlocklistCategoryPack.AdultAndMixed],
                BlockedDomains = ["zzz-user-explicit.example"],
                BlockedKeywords = ["local-kw"]
            },
            RemoteLists = new RemoteBlocklistsPolicy { Enabled = true }
        };

        var chromium = BrowserPolicyPayloadBuilder.BuildChromiumPlan(config, ManagedBrowserKind.Edge);
        Assert.Contains("zzz-user-explicit.example", chromium.UrlBlocklist);
        Assert.Contains("dns.google", chromium.UrlBlocklist);
        Assert.DoesNotContain("doh.cleanbrowsing.org", chromium.UrlBlocklist);

        var firefoxJson = BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(
            config,
            remoteKeywords: ["remote-kw-1"],
            remoteDomains: ["remote-bad.example"]);
        Assert.Contains("zzz-user-explicit.example", firefoxJson);
        Assert.Contains("dns.google", firefoxJson);
        Assert.Contains("remote-kw-1", firefoxJson);
        Assert.Contains("remote-bad.example", firefoxJson);
    }
}
