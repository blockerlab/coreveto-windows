using System.Text.Json;
using CoreGuard.Core.Dns;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Core.Security;

namespace CoreGuard.Core.Engine;

public sealed record ChangeSubmissionResult(
    bool AppliedImmediately,
    PendingChange? QueuedChange,
    string Message);

public sealed record ConfirmationResult(
    bool Succeeded,
    PendingChange? ConfirmedChange,
    string Message);

public sealed record BackupImportResult(
    int AppliedCount,
    int QueuedCount);

/// <summary>
/// Platform-independent CoreGuard policy engine implementing asymmetric two-tier cooldowns,
/// Commitment Lock enforcement, Daily Allowance breaks, temporary admin windows, uninstall authorization,
/// salted SHA-256 emergency passcode overrides, secret-free asymmetric backup import/export,
/// hybrid GetTickCount64() clock-tamper defense, stats, and audit logging.
/// </summary>
public sealed class PolicyEngine
{
    public const int MaxAuditEntries = 1000;
    public static readonly TimeSpan ClockSkewThreshold = TimeSpan.FromSeconds(120);

    public PolicyConfiguration Configuration { get; set; } = new();
    public CooldownSettings Cooldown { get; set; } = new();
    public PasscodeDigest? PasscodeDigest { get; set; }
    public List<PendingChange> PendingChanges { get; set; } = [];
    public DateTimeOffset? UninstallAuthorizedAt { get; set; }
    public HashSet<string> DemotedAdminUserSids { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public MonotonicClockAnchor? ClockAnchor { get; set; }
    public EnforcementStats Stats { get; set; } = new();
    public List<AuditEntry> AuditLog { get; set; } = [];
    public int FailedPasscodeAttempts { get; set; }
    public DateTimeOffset? PasscodeLockoutUntil { get; set; }
    public BootCircuitBreakerState BootCircuitBreaker { get; set; } = new();
    public Dictionary<Guid, BlockSetRollingUsageState> BlockSetUsageStates { get; set; } = new();

    public bool IsUninstallAuthorized => UninstallAuthorizedAt is not null;

    /// <summary>
    /// Creates a baseline PolicyEngine for a brand-new installation with safe, non-intrusive
    /// protections enabled (SafeSearch, hosts auto-heal, remote blocklists, Safe Mode survival,
    /// clock-tamper defense, and immediate tightening) while keeping disruptive locks OFF.
    /// </summary>
    public static PolicyEngine CreateRecommendedInitialState()
    {
        var baseConfig = new PolicyConfiguration();
        return new PolicyEngine
        {
            Cooldown = new CooldownSettings
            {
                PermitDirectTightening = true
            },
            Configuration = baseConfig with
            {
                WebFilter = baseConfig.WebFilter with
                {
                    SafeSearchEnforced = true,
                    HostsProtectionEnabled = true,
                    AutoTrustSafeWindowsApps = true
                },
                RemoteLists = baseConfig.RemoteLists with
                {
                    Enabled = true,
                    AutoSyncEnabled = true
                },
                Shields = baseConfig.Shields with
                {
                    SafeModeRegistrationEnabled = true,
                    SystemTimeAndAuthProtectionEnabled = true,
                    LockEnforcementFilesImmutable = true
                },
                AppBlocker = baseConfig.AppBlocker with
                {
                    UnknownSignedAppBehavior = UnknownSignedAppHandling.KeepOffline
                }
            }
        };
    }

    private static readonly string[] ReservedDeduplicationKeyPrefixes =
    [
        "system.", "passcode.", "dns.", "shields.", "appBlocker.",
        "cooldown.", "resource.", "browser.", "web.filter", "osLocks.",
        "appLocker.", "allowance.", "backup.", "accountability."
    ];

    private static void EnsureDefined<TEnum>(TEnum value, string paramName) where TEnum : struct, Enum
    {
        if (!Enum.IsDefined(value))
        {
            throw new ArgumentOutOfRangeException(paramName, value, $"Invalid {typeof(TEnum).Name} value.");
        }
    }

    private bool IsUnmodifiedRecommendedInitialBaseline() =>
        Configuration == CreateRecommendedInitialState().Configuration;

    private static HashSet<string> CleanStringSet(IEnumerable<string>? items) =>
        items is null
            ? new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            : items.Where(s => !string.IsNullOrWhiteSpace(s))
                   .Select(s => s.Trim())
                   .ToHashSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Low-level generic change evaluator for IPC mutations and custom rule changes.
    /// Rejects reserved internal policy deduplication keys to prevent severity downgrades or payload injection.
    /// </summary>
    public ChangeSubmissionResult SubmitChange(
        string deduplicationKey,
        string summary,
        ChangeDirection direction,
        PolicyChangeSeverity severity,
        string payloadJson,
        DateTimeOffset now,
        TimeSpan? customDelay = null)
    {
        EnsureDefined(direction, nameof(direction));
        EnsureDefined(severity, nameof(severity));

        if (string.IsNullOrWhiteSpace(deduplicationKey))
        {
            throw new ArgumentException("Deduplication key cannot be empty.", nameof(deduplicationKey));
        }

        var trimmedKey = deduplicationKey.Trim();
        if (ReservedDeduplicationKeyPrefixes.Any(p =>
            trimmedKey.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException($"Reserved policy key '{trimmedKey}' cannot be submitted via generic SubmitChange.", nameof(deduplicationKey));
        }

        PruneExpiredPendingChanges(now);

        if (direction == ChangeDirection.Tightening && Cooldown.PermitDirectTightening)
        {
            CancelPendingByKey(trimmedKey, now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, summary);
            return new ChangeSubmissionResult(true, null, "Applied immediately (tightening).");
        }

        return QueuePending(trimmedKey, summary, severity, payloadJson, now, customDelay);
    }

    public ChangeSubmissionResult SetCooldownSettings(
        TimeSpan standardDelay,
        TimeSpan criticalMinimumDelay,
        bool permitDirectTightening,
        DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var clampedStd = CooldownSettings.Clamp(standardDelay);
        var clampedCrit = CooldownSettings.Clamp(criticalMinimumDelay);

        var loosening =
            clampedStd < Cooldown.StandardDelay ||
            clampedCrit < Cooldown.CriticalMinimumDelay ||
            (!Cooldown.PermitDirectTightening && permitDirectTightening);

        if (!loosening || !Configuration.HasActiveRestrictions)
        {
            Cooldown = new CooldownSettings
            {
                StandardDelay = clampedStd,
                CriticalMinimumDelay = clampedCrit,
                PermitDirectTightening = permitDirectTightening
            };
            CancelPendingByKey("cooldown.settings", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Updated cooldown settings");
            return new ChangeSubmissionResult(true, null, "Cooldown settings updated immediately.");
        }

        var payload = JsonSerializer.Serialize(new CooldownSettings
        {
            StandardDelay = clampedStd,
            CriticalMinimumDelay = clampedCrit,
            PermitDirectTightening = permitDirectTightening
        }, PolicyEngineJson.Options);

        return QueuePending(
            "cooldown.settings",
            $"Lower cooldown to {clampedStd.TotalMinutes:F0}m std / {clampedCrit.TotalMinutes:F0}m critical",
            PolicyChangeSeverity.Critical,
            payload,
            now);
    }

    public ChangeSubmissionResult SetUnifiedCooldownDelay(TimeSpan newDelay, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var clamped = CooldownSettings.Clamp(newDelay);

        if (Cooldown.StandardDelay == clamped && Cooldown.CriticalMinimumDelay == clamped)
        {
            return new ChangeSubmissionResult(true, null, "Cooldown delay is already set to this duration.");
        }

        if (!Configuration.HasActiveRestrictions ||
            (clamped >= Cooldown.StandardDelay && clamped >= Cooldown.CriticalMinimumDelay))
        {
            Cooldown = new CooldownSettings
            {
                StandardDelay = clamped,
                CriticalMinimumDelay = clamped,
                PermitDirectTightening = Cooldown.PermitDirectTightening
            };
            CancelPendingByKey("cooldown.settings", now);
            CancelPendingByKey("cooldown.unifiedDelay", now);
            var verb = clamped > TimeSpan.Zero ? "Configured" : "Set";
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"{verb} unified cooldown delay to {clamped.TotalMinutes:F0}m");
            return new ChangeSubmissionResult(true, null, $"Cooldown delay updated to {clamped.TotalMinutes:F0}m.");
        }

        var severity = clamped < Cooldown.CriticalMinimumDelay
            ? PolicyChangeSeverity.Critical
            : PolicyChangeSeverity.Standard;
        var payload = JsonSerializer.Serialize(
            new Ipc.SetUnifiedCooldownDelayDto((int)Math.Round(clamped.TotalMinutes), clamped.TotalSeconds),
            PolicyEngineJson.Options);
        var label = clamped.TotalSeconds > 0 && clamped.TotalSeconds < 60
            ? $"{clamped.TotalSeconds:F0}s"
            : $"{clamped.TotalMinutes:F0}m";
        return QueuePending(
            "cooldown.unifiedDelay",
            $"Lower cooldown delay to {label}",
            severity,
            payload,
            now);
    }

    public ChangeSubmissionResult SetDnsProtectionBundle(bool enabled, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var currentDns = Configuration.Dns;

        if (enabled)
        {
            if (currentDns.IsFullAntiBypassActive)
            {
                return new ChangeSubmissionResult(true, null, "DNS filtering and full anti-bypass are already active.");
            }

            if (!Cooldown.PermitDirectTightening)
            {
                var enablePayload = JsonSerializer.Serialize(new Ipc.SetDnsProtectionBundleDto(true), PolicyEngineJson.Options);
                return QueuePending("dns.bundle", "Enable DNS Filtering & Full Anti-Bypass", PolicyChangeSeverity.Critical, enablePayload, now);
            }

            var targetMode = currentDns.FirewallMode >= FirewallMode.StrictAntiBypass
                ? currentDns.FirewallMode
                : FirewallMode.StrictAntiBypass;
            Configuration = Configuration with
            {
                Dns = currentDns with
                {
                    Enabled = true,
                    WfpPortBlockEnabled = true,
                    BlockQuicAndDohBypassIps = true,
                    AllowQuicCompatibilityOptOut = false,
                    FirewallMode = targetMode
                }
            };
            CancelPendingByKey("dns.bundle", now);
            CancelPendingByKey("dns.enabled", now);
            CancelPendingByKey("dns.firewallMode", now);
            CancelPendingByKey("dns.options", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Enabled DNS filtering & full anti-bypass bundle");
            return new ChangeSubmissionResult(true, null, "DNS filtering and full anti-bypass protection enabled.");
        }

        if (!currentDns.HasActiveRestrictions)
        {
            return new ChangeSubmissionResult(true, null, "DNS filtering is already off.");
        }

        var summary = currentDns.IsEmergencyLockdownActive
            ? "Disable DNS Filtering, Firewall & Emergency Lockdown"
            : "Disable DNS Filtering & Firewall";
        var payload = JsonSerializer.Serialize(new Ipc.SetDnsProtectionBundleDto(false), PolicyEngineJson.Options);
        return QueuePending("dns.bundle", summary, PolicyChangeSeverity.Critical, payload, now);
    }

    public ChangeSubmissionResult SetPasscode(string newPasscode, string? currentPasscode, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        if (string.IsNullOrWhiteSpace(newPasscode))
        {
            throw new ArgumentException("Passcode cannot be empty.", nameof(newPasscode));
        }

        if (PasscodeDigest is not null && !string.IsNullOrEmpty(currentPasscode))
        {
            if (PasscodeLockoutUntil is { } lockUntil && now < lockUntil)
            {
                var remainingMins = Math.Max(1, (int)Math.Ceiling((lockUntil - now).TotalMinutes));
                return new ChangeSubmissionResult(false, null, $"Too many failed passcode attempts. Try again in {remainingMins} min.");
            }

            if (PasscodeDigest.Verify(currentPasscode))
            {
                FailedPasscodeAttempts = 0;
                PasscodeLockoutUntil = null;
                PasscodeDigest = PasscodeDigest.Create(newPasscode);
                CancelPendingByKey("passcode.set", now);
                CancelPendingByKey("passcode.clear", now);
                AppendAudit(now, AuditActionKind.AppliedImmediately, "Configured emergency override passcode");
                return new ChangeSubmissionResult(true, null, "Emergency passcode updated immediately.");
            }

            FailedPasscodeAttempts++;
            if (FailedPasscodeAttempts >= 5)
            {
                PasscodeLockoutUntil = now.AddMinutes(15);
                FailedPasscodeAttempts = 0;
                AppendAudit(now, AuditActionKind.OverrideFailedInvalidPasscode, "Locked emergency passcode attempts for 15 minutes after 5 failed attempts");
                return new ChangeSubmissionResult(false, null, "Current emergency passcode is invalid. Verification locked for 15 minutes.");
            }

            AppendAudit(now, AuditActionKind.OverrideFailedInvalidPasscode, "Failed current emergency passcode check while rotating passcode");
            return new ChangeSubmissionResult(false, null, "Current emergency passcode is invalid.");
        }

        if (PasscodeLockoutUntil is { } activeLock && now < activeLock)
        {
            var remainingMins = Math.Max(1, (int)Math.Ceiling((activeLock - now).TotalMinutes));
            return new ChangeSubmissionResult(false, null, $"Too many failed passcode attempts. Try again in {remainingMins} min.");
        }

        var canApplyImmediately = PasscodeDigest is null &&
                                  (!Configuration.HasActiveRestrictions || IsUnmodifiedRecommendedInitialBaseline());
        var nextDigest = PasscodeDigest.Create(newPasscode);
        if (canApplyImmediately)
        {
            PasscodeDigest = nextDigest;
            CancelPendingByKey("passcode.set", now);
            CancelPendingByKey("passcode.clear", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Configured emergency override passcode");
            return new ChangeSubmissionResult(true, null, "Emergency passcode updated immediately.");
        }

        var payload = JsonSerializer.Serialize(nextDigest, PolicyEngineJson.Options);
        return QueuePending(
            "passcode.set",
            "Replace emergency override passcode",
            PolicyChangeSeverity.Critical,
            payload,
            now);
    }

    public ChangeSubmissionResult ClearPasscode(string? currentPasscode, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        if (PasscodeDigest is null)
        {
            return new ChangeSubmissionResult(true, null, "No emergency passcode is configured.");
        }

        if (!string.IsNullOrEmpty(currentPasscode))
        {
            if (PasscodeLockoutUntil is { } lockUntil && now < lockUntil)
            {
                var remainingMins = Math.Max(1, (int)Math.Ceiling((lockUntil - now).TotalMinutes));
                return new ChangeSubmissionResult(false, null, $"Too many failed passcode attempts. Try again in {remainingMins} min.");
            }

            if (PasscodeDigest.Verify(currentPasscode))
            {
                FailedPasscodeAttempts = 0;
                PasscodeLockoutUntil = null;
                PasscodeDigest = null;
                CancelPendingByKey("passcode.clear", now);
                AppendAudit(now, AuditActionKind.AppliedImmediately, "Cleared emergency override passcode");
                return new ChangeSubmissionResult(true, null, "Emergency passcode cleared.");
            }

            FailedPasscodeAttempts++;
            if (FailedPasscodeAttempts >= 5)
            {
                PasscodeLockoutUntil = now.AddMinutes(15);
                FailedPasscodeAttempts = 0;
                AppendAudit(now, AuditActionKind.OverrideFailedInvalidPasscode, "Locked emergency passcode attempts for 15 minutes after 5 failed attempts");
                return new ChangeSubmissionResult(false, null, "Current emergency passcode is invalid. Verification locked for 15 minutes.");
            }

            AppendAudit(now, AuditActionKind.OverrideFailedInvalidPasscode, "Failed current emergency passcode check while clearing passcode");
            return new ChangeSubmissionResult(false, null, "Current emergency passcode is invalid.");
        }

        return QueuePending(
            "passcode.clear",
            "Clear emergency override passcode",
            PolicyChangeSeverity.Critical,
            "{}",
            now);
    }

    /// <summary>
    /// Engages or extends a Focus Commitment Lock.
    /// Automatically activates Focus Mode and pushes any earlier PendingChange forward to LockedUntil.
    /// </summary>
    public ChangeSubmissionResult LockFocusSession(DateTimeOffset until, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var maxUntil = DateTimeOffset.MaxValue - TimeSpan.FromDays(1);
        if (until > maxUntil)
        {
            until = maxUntil;
        }

        var currentFloor = Configuration.AppBlocker.LockedUntil ?? now;
        if (until <= currentFloor)
        {
            return new ChangeSubmissionResult(true, null, "Commitment Lock already extends at least that far.");
        }

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with
            {
                FocusModeEnabled = true,
                LockedUntil = until,
                ActiveInstallWindow = new InstallWindowState()
            }
        };

        if (ClockAnchor is not null && ClockAnchor.TentativeLockedUntilShift != TimeSpan.Zero)
        {
            ClockAnchor = ClockAnchor with { TentativeLockedUntilShift = TimeSpan.Zero };
        }

        for (var i = 0; i < PendingChanges.Count; i++)
        {
            if (PendingChanges[i].ReadyAt < until)
            {
                PendingChanges[i] = PendingChanges[i] with
                {
                    ReadyAt = until,
                    ExpiresAt = DateTimeOffset.MaxValue
                };
            }
        }

        AppendAudit(now, AuditActionKind.AppliedImmediately, $"Locked Focus Session until {until:O}");
        return new ChangeSubmissionResult(true, null, $"Commitment Lock active until {until:O}.");
    }

    public ChangeSubmissionResult SetFirewallMode(FirewallMode targetMode, DateTimeOffset now)
    {
        EnsureDefined(targetMode, nameof(targetMode));
        PruneExpiredPendingChanges(now);
        if (Configuration.Dns.FirewallMode == targetMode)
        {
            return new ChangeSubmissionResult(true, null, "Firewall mode unchanged.");
        }

        var isTightening = targetMode > Configuration.Dns.FirewallMode;
        if (isTightening && Cooldown.PermitDirectTightening)
        {
            Configuration = Configuration with
            {
                Dns = Configuration.Dns with
                {
                    Enabled = true,
                    WfpPortBlockEnabled = true,
                    FirewallMode = targetMode
                }
            };
            CancelPendingByKey("dns.firewallMode", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Tightened firewall mode to {targetMode}");
            return new ChangeSubmissionResult(true, null, $"Firewall mode set to {targetMode}.");
        }

        return QueuePending(
            "dns.firewallMode",
            $"Change firewall mode to {targetMode}",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(targetMode, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult SetDnsEnabled(bool enabled, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        if (Configuration.Dns.Enabled == enabled)
        {
            return new ChangeSubmissionResult(true, null, "DNS enforcement unchanged.");
        }

        if (enabled && Cooldown.PermitDirectTightening)
        {
            Configuration = Configuration with { Dns = Configuration.Dns with { Enabled = true } };
            CancelPendingByKey("dns.enabled", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Enabled DNS enforcement");
            return new ChangeSubmissionResult(true, null, "DNS enforcement enabled.");
        }

        return QueuePending(
            "dns.enabled",
            enabled ? "Enable DNS enforcement" : "Disable DNS enforcement",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(enabled, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult SetDnsProvider(DnsProvider provider, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        if (!provider.TryValidate(out var err))
        {
            throw new ArgumentException(err ?? "Invalid DNS provider.", nameof(provider));
        }

        if (Configuration.Dns.Provider == provider)
        {
            return new ChangeSubmissionResult(true, null, "DNS provider unchanged.");
        }

        if (!Configuration.Dns.Enabled)
        {
            Configuration = Configuration with { Dns = Configuration.Dns with { Provider = provider } };
            CancelPendingByKey("dns.provider", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Selected DNS provider {provider.DisplayName}");
            return new ChangeSubmissionResult(true, null, $"DNS provider set to {provider.DisplayName}.");
        }

        return QueuePending(
            "dns.provider",
            $"Switch active DNS provider to {provider.DisplayName}",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(provider, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult SetDnsOptions(
        bool disableSmhnr,
        bool captivePortalBypassAllowed,
        bool autoBindInterfaceDns,
        bool enforceSafeSearchAtDns,
        bool remoteListsEnabled,
        DateTimeOffset now,
        bool? blockQuicAndDohBypassIps = null,
        bool? blockVpnTunnelPorts = null,
        bool? allowQuicCompatibilityOptOut = null)
    {
        PruneExpiredPendingChanges(now);
        var currentDns = Configuration.Dns;
        var currentRemote = Configuration.RemoteLists;
        var nextBlockQuic = blockQuicAndDohBypassIps ?? currentDns.BlockQuicAndDohBypassIps;
        var nextBlockVpnPorts = blockVpnTunnelPorts ?? currentDns.BlockVpnTunnelPorts;
        var nextAllowQuicOptOut = allowQuicCompatibilityOptOut ?? currentDns.AllowQuicCompatibilityOptOut;

        var isLoosening =
            (currentDns.DisableSmartMultiHomedNameResolution && !disableSmhnr) ||
            (!currentDns.CaptivePortalBypassAllowed && captivePortalBypassAllowed) ||
            (currentDns.AutoBindInterfaceDns && !autoBindInterfaceDns) ||
            (currentDns.EnforceSafeSearchAtDns && !enforceSafeSearchAtDns) ||
            (currentDns.BlockQuicAndDohBypassIps && !nextBlockQuic) ||
            (currentDns.BlockVpnTunnelPorts && !nextBlockVpnPorts) ||
            (!currentDns.AllowQuicCompatibilityOptOut && nextAllowQuicOptOut) ||
            (currentRemote.Enabled && !remoteListsEnabled);

        var nextDns = currentDns with
        {
            DisableSmartMultiHomedNameResolution = disableSmhnr,
            CaptivePortalBypassAllowed = captivePortalBypassAllowed,
            AutoBindInterfaceDns = autoBindInterfaceDns,
            EnforceSafeSearchAtDns = enforceSafeSearchAtDns,
            BlockQuicAndDohBypassIps = nextBlockQuic,
            BlockVpnTunnelPorts = nextBlockVpnPorts,
            AllowQuicCompatibilityOptOut = nextAllowQuicOptOut
        };
        var nextRemote = currentRemote with { Enabled = remoteListsEnabled };

        var currentDto = new Ipc.DnsOptionsDto(
            currentDns.DisableSmartMultiHomedNameResolution,
            currentDns.CaptivePortalBypassAllowed,
            currentDns.AutoBindInterfaceDns,
            currentDns.EnforceSafeSearchAtDns,
            currentRemote.Enabled,
            currentDns.BlockQuicAndDohBypassIps,
            currentDns.BlockVpnTunnelPorts,
            currentDns.AllowQuicCompatibilityOptOut);
        var incomingDto = new Ipc.DnsOptionsDto(
            disableSmhnr,
            captivePortalBypassAllowed,
            autoBindInterfaceDns,
            enforceSafeSearchAtDns,
            remoteListsEnabled,
            nextBlockQuic,
            nextBlockVpnPorts,
            nextAllowQuicOptOut);

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with { Dns = nextDns, RemoteLists = nextRemote };
            RebaseOrCancelCompositePending("dns.options", currentDto, incomingDto, MergeDnsOptionsDelta, Equals, now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Updated DNS & remote blocklist options");
            return new ChangeSubmissionResult(true, null, "DNS & remote blocklist options applied.");
        }

        var mergedDnsDto = MergeCompositeLoosening("dns.options", currentDto, incomingDto, MergeDnsOptionsDelta);
        var payload = JsonSerializer.Serialize(mergedDnsDto, PolicyEngineJson.Options);
        return QueuePending(
            "dns.options",
            "Relax DNS or remote blocklist protection options",
            PolicyChangeSeverity.Critical,
            payload,
            now);
    }

    public ChangeSubmissionResult SetBrowserHardening(BrowserHardeningPolicy next, DateTimeOffset now)
    {
        EnsureDefined(next.YouTubeMode, nameof(next.YouTubeMode));
        foreach (var b in next.AllowedManagedBrowsers)
        {
            EnsureDefined(b, nameof(next.AllowedManagedBrowsers));
        }

        PruneExpiredPendingChanges(now);
        var current = Configuration.BrowserHardening;
        var cleanedForced = CleanStringSet(next.ForcedExtensions);
        var nextAddedAt = new Dictionary<string, DateTimeOffset>(
            current.ForcedExtensionAddedAtUtc ?? new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase),
            StringComparer.OrdinalIgnoreCase);
        foreach (var token in cleanedForced)
        {
            if (!nextAddedAt.ContainsKey(token))
            {
                nextAddedAt[token] = now;
            }
        }
        foreach (var existingKey in nextAddedAt.Keys.Where(k => !cleanedForced.Contains(k)).ToArray())
        {
            nextAddedAt.Remove(existingKey);
        }

        var normalizedPresets = (next.DistractionRemovalPresets ?? [])
            .Where(Enum.IsDefined)
            .ToHashSet();
        var normalizedMediaRules = (next.MediaRules ?? [])
            .Where(r => r is not null)
            .Select(r => r.Normalized())
            .ToList();
        var normalizedCompanionId = string.IsNullOrWhiteSpace(next.CompanionExtensionId)
            ? null
            : next.CompanionExtensionId.Trim().ToLowerInvariant();
        var normalizedBlockPageStyle = Enum.IsDefined(next.BlockPageStyle)
            ? next.BlockPageStyle
            : BrowserBlockPageStyle.Standard;

        var normalized = next with
        {
            ManagedBrowsersEnabled = next.ManagedBrowsersEnabled ||
                                     (next.LockBrowserProxyDirect && !current.LockBrowserProxyDirect) ||
                                     (normalizedPresets.Count > 0 && current.DistractionRemovalPresets.Count == 0) ||
                                     (normalizedMediaRules.Count > 0 && current.MediaRules.Count == 0),
            ForcedExtensions = cleanedForced,
            AllowedExtensions = CleanStringSet(next.AllowedExtensions),
            BlockedBrowserNames = CleanStringSet(next.BlockedBrowserNames),
            AllowedManagedBrowsers = new HashSet<ManagedBrowserKind>(next.AllowedManagedBrowsers),
            DistractionRemovalPresets = normalizedPresets,
            MediaRules = normalizedMediaRules,
            BlockPageStyle = normalizedBlockPageStyle,
            CompanionExtensionId = normalizedCompanionId,
            ForcedExtensionAddedAtUtc = nextAddedAt
        };

        var browserRestrictionsActive =
            current.ManagedBrowsersEnabled ||
            current.BlockUnmanagedBrowsers ||
            current.BlockEmbeddedWebViewApps ||
            Configuration.AppBlocker.NewAppGuard != NewAppGuardMode.Off;

        var currentActiveBlockingMediaIds = current.MediaRules
            .Where(r => r.Action.IsBlocking() && r.IsActive(now))
            .Select(r => r.Id)
            .ToHashSet();
        var nextActiveBlockingMediaById = normalized.MediaRules
            .Where(r => r.Action.IsBlocking() && r.IsActive(now))
            .ToDictionary(r => r.Id);
        var currentAllowMediaById = current.MediaRules
            .Where(r => !r.Action.IsBlocking() && r.IsActive(now))
            .ToDictionary(r => r.Id);
        var mediaRulesLoosened =
            currentActiveBlockingMediaIds.Any(id =>
            {
                if (!nextActiveBlockingMediaById.TryGetValue(id, out var updatedRule))
                {
                    return true;
                }

                var oldRule = current.MediaRules.First(r => r.Id == id);
                if (!string.Equals(oldRule.HostPattern, updatedRule.HostPattern, StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(updatedRule.HostPattern, "*", StringComparison.Ordinal))
                {
                    return true;
                }

                if (!IsMediaActionTighterOrEqual(oldRule.Action, updatedRule.Action, oldRule.CssSelectors, updatedRule.CssSelectors))
                {
                    return true;
                }

                if (oldRule.ExpiresAtUtc is null && updatedRule.ExpiresAtUtc is not null)
                {
                    return true;
                }

                if (oldRule.ExpiresAtUtc is { } oe && updatedRule.ExpiresAtUtc is { } ne && ne < oe)
                {
                    return true;
                }

                return false;
            }) ||
            (currentActiveBlockingMediaIds.Count > 0 &&
             normalized.MediaRules.Any(r =>
             {
                 if (r.Action.IsBlocking() || !r.IsActive(now))
                 {
                     return false;
                 }

                 if (!currentAllowMediaById.TryGetValue(r.Id, out var prevAllow))
                 {
                     return true;
                 }

                 if (!string.Equals(prevAllow.HostPattern, r.HostPattern, StringComparison.OrdinalIgnoreCase))
                 {
                     return true;
                 }

                 if (prevAllow.ExpiresAtUtc is { } prevExp && (r.ExpiresAtUtc is null || r.ExpiresAtUtc > prevExp))
                 {
                     return true;
                 }

                 return false;
             }));

        var companionIdLoosened =
            current.ManagedBrowsersEnabled &&
            !string.IsNullOrWhiteSpace(current.CompanionExtensionId) &&
            !string.Equals(current.CompanionExtensionId, normalized.CompanionExtensionId, StringComparison.OrdinalIgnoreCase);

        var isLoosening =
            (current.ManagedBrowsersEnabled && !normalized.ManagedBrowsersEnabled) ||
            (current.DisableIncognito && !normalized.DisableIncognito) ||
            (current.DisableHistoryDeletion && !normalized.DisableHistoryDeletion) ||
            (current.DisableGuestAndProfileCreation && !normalized.DisableGuestAndProfileCreation) ||
            (current.DisableDeveloperTools && !normalized.DisableDeveloperTools) ||
            (current.TextOnlyNoImagesMode && !normalized.TextOnlyNoImagesMode) ||
            (current.ForceBrowserDoH && !normalized.ForceBrowserDoH && !Configuration.Dns.Enabled) ||
            (current.BlockUnmanagedBrowsers && !normalized.BlockUnmanagedBrowsers) ||
            (current.AutoDetectHeuristicBrowsers && !normalized.AutoDetectHeuristicBrowsers) ||
            (current.BlockEmbeddedWebViewApps && !normalized.BlockEmbeddedWebViewApps) ||
            (current.BlockInternalBrowserEscapeRoutes && !normalized.BlockInternalBrowserEscapeRoutes) ||
            (current.BlockInstallerDownloads && !normalized.BlockInstallerDownloads) ||
            (current.LockSafeSearchUrlParameters && !normalized.LockSafeSearchUrlParameters) ||
            (current.BlockUnapprovedExtensions && !normalized.BlockUnapprovedExtensions) ||
            (current.ProtectForcedExtensionSettingsOnDisk && !normalized.ProtectForcedExtensionSettingsOnDisk) ||
            (current.LockBrowserProxyDirect && !normalized.LockBrowserProxyDirect) ||
            normalized.YouTubeMode < current.YouTubeMode ||
            current.ForcedExtensions.Any(e => !normalized.ForcedExtensions.Contains(e)) ||
            current.DistractionRemovalPresets.Any(p => !normalized.DistractionRemovalPresets.Contains(p)) ||
            mediaRulesLoosened ||
            companionIdLoosened ||
            ((current.BlockUnapprovedExtensions || current.ManagedBrowsersEnabled) &&
             normalized.AllowedExtensions.Any(e => !current.AllowedExtensions.Contains(e))) ||
            (browserRestrictionsActive && normalized.AllowedManagedBrowsers.Any(b => !current.AllowedManagedBrowsers.Contains(b))) ||
            (current.BlockUnmanagedBrowsers && current.BlockedBrowserNames.Any(b => !normalized.BlockedBrowserNames.Contains(b)));

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with { BrowserHardening = normalized };
            RebaseOrCancelCompositePending("browser.hardening", current, normalized, MergeBrowserHardeningDelta, Equals, now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Updated Browser Hardening policy");
            return new ChangeSubmissionResult(true, null, "Browser Hardening applied immediately.");
        }

        var mergedBrowser = MergeCompositeLoosening("browser.hardening", current, normalized, MergeBrowserHardeningDelta);
        return QueuePending(
            "browser.hardening",
            "Relax Browser Hardening policy",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(mergedBrowser, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult SetWebFilter(WebFilterPolicy next, DateTimeOffset now)
    {
        EnsureDefined(next.KeywordScope, nameof(next.KeywordScope));
        EnsureDefined(next.SearchEngineMode, nameof(next.SearchEngineMode));
        foreach (var pack in next.EnabledCategoryPacks)
        {
            EnsureDefined(pack, nameof(next.EnabledCategoryPacks));
        }

        foreach (var mb in next.MixedServiceBlocks)
        {
            EnsureDefined(mb.Service, nameof(next.MixedServiceBlocks));
            EnsureDefined(mb.Scope, nameof(next.MixedServiceBlocks));
        }

        PruneExpiredPendingChanges(now);
        var current = Configuration.WebFilter;
        var dedupedMixed = next.MixedServiceBlocks
            .GroupBy(m => m.Service)
            .Select(g => g.OrderBy(m => m.Scope switch
            {
                MixedServiceScope.AppAndWeb => 0,
                MixedServiceScope.AppOnly => 1,
                MixedServiceScope.WebOnly => 2,
                _ => 3
            }).First())
            .ToList();

        var normalized = next with
        {
            BlockedDomains = CleanStringSet(next.BlockedDomains),
            AllowedWebPatterns = CleanStringSet(next.AllowedWebPatterns),
            BlockedKeywords = CleanStringSet(next.BlockedKeywords),
            IgnoredKeywords = CleanStringSet(next.IgnoredKeywords),
            BrainStrictTopics = ContextBrain.NormalizeBrainSet(next.BrainStrictTopics, 80, 30),
            BrainAllowedContextNotes = ContextBrain.NormalizeBrainSet(next.BrainAllowedContextNotes, 100, 20),
            TrustedScannerAppIdentifiers = CleanStringSet(next.TrustedScannerAppIdentifiers),
            ApprovedSearchEngineIds = CleanStringSet(next.ApprovedSearchEngineIds),
            EnabledCategoryPacks = new HashSet<BlocklistCategoryPack>(next.EnabledCategoryPacks),
            MixedServiceBlocks = dedupedMixed
        };

        var currentMixedMap = current.MixedServiceBlocks
            .GroupBy(m => m.Service)
            .ToDictionary(g => g.Key, g => g.First().Scope);
        var nextMixedMap = normalized.MixedServiceBlocks.ToDictionary(m => m.Service, m => m.Scope);
        var mixedLoosened = currentMixedMap.Any(kv =>
        {
            if (kv.Value == MixedServiceScope.Off) return false;
            if (!nextMixedMap.TryGetValue(kv.Key, out var nextScope) || nextScope == MixedServiceScope.Off) return true;
            if (kv.Value == MixedServiceScope.AppAndWeb && nextScope != MixedServiceScope.AppAndWeb) return true;
            return kv.Value != nextScope && nextScope != MixedServiceScope.AppAndWeb;
        });

        var coreGuardLoosened =
            (current.SafeSearchEnforced && !normalized.SafeSearchEnforced) ||
            (current.HostsProtectionEnabled && !normalized.HostsProtectionEnabled);

        var isLoosening =
            coreGuardLoosened ||
            (!current.AllowlistExemptsKeywords && normalized.AllowlistExemptsKeywords) ||
            (!current.AutoTrustSafeWindowsApps && normalized.AutoTrustSafeWindowsApps) ||
            (current.ScanTypedTextFields && !normalized.ScanTypedTextFields) ||
            (current.ContextBrainEnabled && !normalized.ContextBrainEnabled) ||
            normalized.KeywordScope < current.KeywordScope ||
            normalized.SearchEngineMode < current.SearchEngineMode ||
            (current.SearchEngineMode != SearchEngineEnforcementMode.Unrestricted &&
             normalized.ApprovedSearchEngineIds.Any(id => !current.ApprovedSearchEngineIds.Contains(id))) ||
            current.BlockedDomains.Any(d => !normalized.BlockedDomains.Contains(d)) ||
            current.BlockedKeywords.Any(k => !normalized.BlockedKeywords.Contains(k)) ||
            normalized.IgnoredKeywords.Any(k => !current.IgnoredKeywords.Contains(k)) ||
            current.BrainStrictTopics.Any(t => !normalized.BrainStrictTopics.Contains(t)) ||
            normalized.BrainAllowedContextNotes.Any(n => !current.BrainAllowedContextNotes.Contains(n)) ||
            normalized.AllowedWebPatterns.Any(a => !current.AllowedWebPatterns.Contains(a)) ||
            normalized.TrustedScannerAppIdentifiers.Any(t => !current.TrustedScannerAppIdentifiers.Contains(t)) ||
            current.EnabledCategoryPacks.Any(p => !normalized.EnabledCategoryPacks.Contains(p)) ||
            mixedLoosened;

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with { WebFilter = normalized };
            RebaseOrCancelCompositePending("web.filter", current, normalized, MergeWebFilterDelta, Equals, now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Updated Web & Keyword Filter rules");
            return new ChangeSubmissionResult(true, null, "Web & Keyword Filter applied immediately.");
        }

        var mergedWeb = MergeCompositeLoosening("web.filter", current, normalized, MergeWebFilterDelta);
        var adultWebFilterLoosened =
            coreGuardLoosened ||
            (!current.AllowlistExemptsKeywords && mergedWeb.AllowlistExemptsKeywords) ||
            mergedWeb.KeywordScope < current.KeywordScope ||
            mergedWeb.SearchEngineMode < current.SearchEngineMode ||
            (current.SearchEngineMode != SearchEngineEnforcementMode.Unrestricted &&
             mergedWeb.ApprovedSearchEngineIds.Any(id => !current.ApprovedSearchEngineIds.Contains(id))) ||
            current.BlockedDomains.Any(d => !mergedWeb.BlockedDomains.Contains(d)) ||
            current.BlockedKeywords.Any(k => !mergedWeb.BlockedKeywords.Contains(k)) ||
            mergedWeb.IgnoredKeywords.Any(k => !current.IgnoredKeywords.Contains(k)) ||
            (current.ContextBrainEnabled && !mergedWeb.ContextBrainEnabled) ||
            current.BrainStrictTopics.Any(t => !mergedWeb.BrainStrictTopics.Contains(t)) ||
            mergedWeb.BrainAllowedContextNotes.Any(n => !current.BrainAllowedContextNotes.Contains(n)) ||
            mergedWeb.AllowedWebPatterns.Any(a => !current.AllowedWebPatterns.Contains(a)) ||
            current.EnabledCategoryPacks.Any(p => !mergedWeb.EnabledCategoryPacks.Contains(p)) ||
            mixedLoosened;

        return QueuePending(
            "web.filter",
            "Relax Web & Keyword Filter rules",
            adultWebFilterLoosened ? PolicyChangeSeverity.Critical : PolicyChangeSeverity.Standard,
            JsonSerializer.Serialize(mergedWeb, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult SetDailySchedule(DailyScheduleWindow next, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        next = next.Normalized();
        var current = Configuration.AppBlocker.DailySchedule.Normalized();

        var isLoosening =
            (current.Enabled && !next.Enabled) ||
            (current.Enabled && current.EnforcesInternetBlackout && !next.EnforcesInternetBlackout) ||
            (current.Enabled && current.EnforcesFocusAppsAndWeb && !next.EnforcesFocusAppsAndWeb) ||
            (current.Enabled && current.EnforcesScreenLock && !next.EnforcesScreenLock) ||
            (current.Enabled && !next.CoversAllMinutesOf(current));

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with
            {
                AppBlocker = Configuration.AppBlocker with { DailySchedule = next }
            };
            CancelPendingByKey("appBlocker.dailySchedule", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, next.Enabled
                ? $"Enabled Daily Schedule ({next.StartHour:D2}:{next.StartMinute:D2}-{next.EndHour:D2}:{next.EndMinute:D2})"
                : "Updated Daily Schedule");
            return new ChangeSubmissionResult(true, null, "Daily Schedule applied immediately.");
        }

        return QueuePending(
            "appBlocker.dailySchedule",
            next.Enabled ? "Modify active Daily Schedule window" : "Disable active Daily Schedule",
            PolicyChangeSeverity.Standard,
            JsonSerializer.Serialize(next, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult UnprotectFolder(string folderPath, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var trimmed = folderPath.Trim();
        var existing = Configuration.ResourceProtection.ProtectedFolders
            .FirstOrDefault(f => string.Equals(f.Path, trimmed, StringComparison.OrdinalIgnoreCase));
        if (existing is null)
        {
            return new ChangeSubmissionResult(true, null, "Folder is not currently protected.");
        }

        if (!Configuration.HasActiveRestrictions)
        {
            var remaining = Configuration.ResourceProtection.ProtectedFolders
                .Where(f => !string.Equals(f.Path, trimmed, StringComparison.OrdinalIgnoreCase))
                .ToList();
            Configuration = Configuration with
            {
                ResourceProtection = Configuration.ResourceProtection with { ProtectedFolders = remaining }
            };
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Unprotected folder {trimmed}");
            return new ChangeSubmissionResult(true, null, "Folder unprotected immediately.");
        }

        return QueuePending(
            $"resource.folder.remove.{trimmed.ToLowerInvariant()}",
            $"Remove NTFS protection from {trimmed}",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(trimmed, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult SetAppBlocker(Ipc.AppBlockerUpdateDto dto, DateTimeOffset now)
    {
        EnsureDefined(dto.NewAppGuard, nameof(dto.NewAppGuard));
        if (dto.UnsignedGuardMode is { } uMode) EnsureDefined(uMode, nameof(dto.UnsignedGuardMode));
        if (dto.UnsignedScope is { } uScope) EnsureDefined(uScope, nameof(dto.UnsignedScope));
        if (dto.NewAppGuardEnforcementMode is { } nMode) EnsureDefined(nMode, nameof(dto.NewAppGuardEnforcementMode));
        if (dto.LearningWindowPreset is { } lPreset) EnsureDefined(lPreset, nameof(dto.LearningWindowPreset));

        PruneExpiredPendingChanges(now);
        var current = Configuration.AppBlocker;
        var currentUnsignedMode = current.EffectiveUnsignedGuardMode;
        var currentNewAppMode = current.EffectiveNewAppGuardEnforcementMode;

        var nextAlways = CleanStringSet(dto.AlwaysBlockedAppIdentifiers);
        var nextBlocked = CleanStringSet(dto.BlockedAppIdentifiers);
        var nextApproved = CleanStringSet(dto.ApprovedAppIdentifiers);

        var nextUnsignedMode = dto.UnsignedGuardMode ??
            (dto.BlockUnsignedOrTamperedApps
                ? (currentUnsignedMode != GuardEnforcementMode.Off ? currentUnsignedMode : GuardEnforcementMode.Enforce)
                : GuardEnforcementMode.Off);
        var nextBlockUnsignedBool = nextUnsignedMode != GuardEnforcementMode.Off;
        var nextUnsignedScope = dto.UnsignedScope ?? current.UnsignedScope;

        var nextNewAppMode = dto.NewAppGuard == NewAppGuardMode.Off
            ? GuardEnforcementMode.Off
            : (dto.NewAppGuardEnforcementMode ??
               (currentNewAppMode != GuardEnforcementMode.Off ? currentNewAppMode : GuardEnforcementMode.Enforce));
        var nextNewAppGuard = nextNewAppMode == GuardEnforcementMode.Off
            ? NewAppGuardMode.Off
            : dto.NewAppGuard;

        var nextLearningPreset = dto.LearningWindowPreset ?? current.LearningWindowPreset;
        var nextTrustRules = dto.AppTrustRules is null
            ? current.AppTrustRules.ToList()
            : SanitizeAppTrustRules(dto.AppTrustRules, now);

        var currentTrustByKey = current.AppTrustRules
            .GroupBy(r => r.CanonicalKey, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var existingNewAppEnforcing = currentNewAppMode == GuardEnforcementMode.Enforce;
        var existingUnsignedEnforcing = currentUnsignedMode == GuardEnforcementMode.Enforce;
        var existingWebViewOrHeuristicEnforcing =
            Configuration.BrowserHardening.BlockEmbeddedWebViewApps ||
            Configuration.BrowserHardening.AutoDetectHeuristicBrowsers;

        // Adding a unified AppTrustRule is ONLY a loosening if it weakens an ALREADY-ENFORCING guard.
        // Turning NewAppGuard ON + seeding baseline rules (or curating rules during AuditLearning) is NEVER misclassified as a loosening.
        var trustRulesLoosened = nextTrustRules.Any(rule =>
        {
            if (currentTrustByKey.TryGetValue(rule.CanonicalKey, out var existing))
            {
                var widenedUnsigned = !existing.OverridesUnsigned && rule.OverridesUnsigned && existingUnsignedEnforcing;
                var widenedWebView = !existing.OverridesHeuristicAndWebView && rule.OverridesHeuristicAndWebView && existingWebViewOrHeuristicEnforcing;
                return widenedUnsigned || widenedWebView;
            }

            if (existingNewAppEnforcing) return true;
            if (existingUnsignedEnforcing && rule.OverridesUnsigned) return true;
            if (existingWebViewOrHeuristicEnforcing && rule.OverridesHeuristicAndWebView) return true;
            return false;
        });

        // Legacy ApprovedAppIdentifiers unconditionally override Unsigned and WebView/Heuristic at Tier 5,
        // so adding new legacy allowlist entries is ALWAYS a loosening whenever ANY Tier 6 guard is already enforcing.
        // (Scoped baseline seeding uses AppTrustRules via ApplyBaselineTrustRules instead.)
        var legacyAllowlistEnforced =
            existingNewAppEnforcing ||
            existingUnsignedEnforcing ||
            existingWebViewOrHeuristicEnforcing;

        var addedLegacyApproved = nextApproved.Any(a => !current.ApprovedAppIdentifiers.Contains(a));
        var criticalTrustLoosening =
            (existingNewAppEnforcing || existingUnsignedEnforcing) &&
            (addedLegacyApproved || trustRulesLoosened);

        var criticalLoosening =
            nextNewAppGuard < current.NewAppGuard ||
            nextNewAppMode < currentNewAppMode ||
            nextUnsignedMode < currentUnsignedMode ||
            (currentUnsignedMode != GuardEnforcementMode.Off && nextUnsignedScope < current.UnsignedScope) ||
            (current.BlockUnsignedOrTamperedApps && !nextBlockUnsignedBool) ||
            current.AlwaysBlockedAppIdentifiers.Any(a => !nextAlways.Contains(a)) ||
            criticalTrustLoosening;

        var isLoosening =
            criticalLoosening ||
            (current.FocusModeEnabled && !dto.FocusModeEnabled) ||
            current.BlockedAppIdentifiers.Any(a => !nextBlocked.Contains(a)) ||
            (legacyAllowlistEnforced && addedLegacyApproved) ||
            trustRulesLoosened;

        var currentDto = new Ipc.AppBlockerUpdateDto(
            current.NewAppGuard,
            [.. current.AlwaysBlockedAppIdentifiers],
            [.. current.BlockedAppIdentifiers],
            [.. current.ApprovedAppIdentifiers],
            current.FocusModeEnabled,
            current.BlockUnsignedOrTamperedApps,
            currentUnsignedMode,
            current.UnsignedScope,
            currentNewAppMode,
            current.LearningWindowPreset,
            current.AppTrustRules.ToList());
        var normalizedDto = new Ipc.AppBlockerUpdateDto(
            nextNewAppGuard,
            [.. nextAlways],
            [.. nextBlocked],
            [.. nextApproved],
            dto.FocusModeEnabled,
            nextBlockUnsignedBool,
            nextUnsignedMode,
            nextUnsignedScope,
            nextNewAppMode,
            nextLearningPreset,
            nextTrustRules);

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            var nextUnsignedLearningEnds = ComputeLearningEndUtc(
                currentUnsignedMode, nextUnsignedMode, current.UnsignedLearningEndsUtc, nextLearningPreset, now);
            var nextNewAppLearningEnds = ComputeLearningEndUtc(
                currentNewAppMode, nextNewAppMode, current.NewAppLearningEndsUtc, nextLearningPreset, now);
            var nextInbox = RebaseInboxEntriesOnEnforcePromotion(
                current.BlockedAndQuarantinedApps,
                currentUnsignedMode,
                nextUnsignedMode,
                currentNewAppMode,
                nextNewAppMode,
                current.LockedUntil,
                now);

            Configuration = Configuration with
            {
                AppBlocker = current with
                {
                    NewAppGuard = nextNewAppGuard,
                    BlockUnsignedOrTamperedApps = nextBlockUnsignedBool,
                    UnsignedGuardMode = nextUnsignedMode,
                    UnsignedScope = nextUnsignedScope,
                    NewAppGuardEnforcementMode = nextNewAppMode,
                    LearningWindowPreset = nextLearningPreset,
                    UnsignedLearningEndsUtc = nextUnsignedLearningEnds,
                    NewAppLearningEndsUtc = nextNewAppLearningEnds,
                    AlwaysBlockedAppIdentifiers = nextAlways,
                    BlockedAppIdentifiers = nextBlocked,
                    ApprovedAppIdentifiers = nextApproved,
                    AppTrustRules = nextTrustRules,
                    BlockedAndQuarantinedApps = nextInbox,
                    FocusModeEnabled = dto.FocusModeEnabled
                }
            };
            RebaseOrCancelCompositePending("appBlocker.rules", currentDto, normalizedDto, MergeAppBlockerDelta, AreAppBlockerDtosEqual, now);
            AppendAudit(now, AuditActionKind.AppliedImmediately,
                $"Updated App Blocker (NewAppGuard={nextNewAppGuard}/{nextNewAppMode}, Unsigned={nextUnsignedMode}/{nextUnsignedScope})");
            return new ChangeSubmissionResult(true, null, "App Blocker settings applied immediately.");
        }

        var mergedAppDto = MergeCompositeLoosening("appBlocker.rules", currentDto, normalizedDto, MergeAppBlockerDelta);
        var severity = criticalLoosening ? PolicyChangeSeverity.Critical : PolicyChangeSeverity.Standard;
        return QueuePending(
            "appBlocker.rules",
            "Relax App Blocker / Smart Quarantine rules",
            severity,
            JsonSerializer.Serialize(mergedAppDto, PolicyEngineJson.Options),
            now);
    }

    /// <summary>
    /// Seeds validated baseline AppTrustRules (from the SYSTEM Machine Baseline Builder) and optionally enables
    /// Block Unsigned / Smart Quarantine in AuditLearning or Enforce mode without false loosening traps.
    /// When BlockUnsigned or WebView/Heuristic guards are already enforcing, newly seeded baseline rules automatically
    /// keep OverridesUnsigned / OverridesHeuristicAndWebView = false so existing guards are never weakened.
    /// </summary>
    public ChangeSubmissionResult ApplyBaselineTrustRules(Ipc.ApplyBaselineTrustRulesDto dto, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var current = Configuration.AppBlocker;
        var existingUnsignedEnforcing = current.EffectiveUnsignedGuardMode == GuardEnforcementMode.Enforce;
        var existingWebViewOrHeuristicEnforcing =
            Configuration.BrowserHardening.BlockEmbeddedWebViewApps ||
            Configuration.BrowserHardening.AutoDetectHeuristicBrowsers;

        var mergedRules = current.AppTrustRules.ToList();
        var existingKeys = mergedRules.Select(r => r.CanonicalKey).ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in SanitizeAppTrustRules(dto.Rules, now))
        {
            if (existingKeys.Contains(raw.CanonicalKey))
            {
                continue;
            }

            var scopedRule = raw with
            {
                OverridesUnsigned = !existingUnsignedEnforcing && raw.OverridesUnsigned,
                OverridesHeuristicAndWebView = !existingWebViewOrHeuristicEnforcing && raw.OverridesHeuristicAndWebView
            };
            mergedRules.Add(scopedRule);
            existingKeys.Add(scopedRule.CanonicalKey);
        }

        var targetNewAppGuard = dto.TargetNewAppGuard ?? current.NewAppGuard;
        var targetNewAppMode = dto.TargetNewAppMode ?? current.EffectiveNewAppGuardEnforcementMode;
        if (targetNewAppMode != GuardEnforcementMode.Off && targetNewAppGuard == NewAppGuardMode.Off)
        {
            targetNewAppGuard = NewAppGuardMode.DelayBeforeLaunch;
        }
        else if (targetNewAppGuard == NewAppGuardMode.Off)
        {
            targetNewAppMode = GuardEnforcementMode.Off;
        }

        var targetUnsignedMode = dto.TargetUnsignedMode ?? current.EffectiveUnsignedGuardMode;
        var targetUnsignedScope = dto.TargetUnsignedScope ?? current.UnsignedScope;
        var targetPreset = dto.LearningWindowPreset ?? current.LearningWindowPreset;

        return SetAppBlocker(
            new Ipc.AppBlockerUpdateDto(
                NewAppGuard: targetNewAppGuard,
                AlwaysBlockedAppIdentifiers: [.. current.AlwaysBlockedAppIdentifiers],
                BlockedAppIdentifiers: [.. current.BlockedAppIdentifiers],
                ApprovedAppIdentifiers: [.. current.ApprovedAppIdentifiers],
                FocusModeEnabled: current.FocusModeEnabled,
                BlockUnsignedOrTamperedApps: targetUnsignedMode != GuardEnforcementMode.Off,
                UnsignedGuardMode: targetUnsignedMode,
                UnsignedScope: targetUnsignedScope,
                NewAppGuardEnforcementMode: targetNewAppMode,
                LearningWindowPreset: targetPreset,
                AppTrustRules: mergedRules),
            now);
    }

    private List<BlockedOrQuarantinedAppEntry> RebaseInboxEntriesOnEnforcePromotion(
        IReadOnlyList<BlockedOrQuarantinedAppEntry> currentInbox,
        GuardEnforcementMode prevUnsigned,
        GuardEnforcementMode nextUnsigned,
        GuardEnforcementMode prevNewApp,
        GuardEnforcementMode nextNewApp,
        DateTimeOffset? lockedUntil,
        DateTimeOffset now)
    {
        var promotedUnsigned = prevUnsigned != GuardEnforcementMode.Enforce && nextUnsigned == GuardEnforcementMode.Enforce;
        var promotedNewApp = prevNewApp != GuardEnforcementMode.Enforce && nextNewApp == GuardEnforcementMode.Enforce;
        if ((!promotedUnsigned && !promotedNewApp) || currentInbox.Count == 0)
        {
            return currentInbox is List<BlockedOrQuarantinedAppEntry> list ? list : currentInbox.ToList();
        }

        var delay = ComputeSmartQuarantineDelay();
        var promotedDeadline = now + delay;
        if (lockedUntil is { } lockEnd && lockEnd > promotedDeadline)
        {
            promotedDeadline = lockEnd;
        }

        var updated = new List<BlockedOrQuarantinedAppEntry>(currentInbox.Count);
        foreach (var entry in currentInbox)
        {
            var matchesPromoted =
                (promotedUnsigned && entry.MatchedRule == ProcessRuleId.Tier6UnsignedInScope) ||
                (promotedNewApp && entry.MatchedRule == ProcessRuleId.Tier6NewAppQuarantine);
            if (matchesPromoted && entry.WasDryRunAudit)
            {
                var nextReady = entry.ReadyToAllowAtUtc > promotedDeadline
                    ? entry.ReadyToAllowAtUtc
                    : promotedDeadline;
                var nextBadge = string.Equals(entry.RuleBadge, "Would Block · Learning", StringComparison.OrdinalIgnoreCase)
                    ? (entry.MatchedRule == ProcessRuleId.Tier6UnsignedInScope ? "Unsigned Executable" : "New App")
                    : entry.RuleBadge;
                updated.Add(entry with
                {
                    WasDryRunAudit = false,
                    ReadyToAllowAtUtc = nextReady,
                    RuleBadge = nextBadge
                });
            }
            else
            {
                updated.Add(entry);
            }
        }

        return updated;
    }

    private static bool HasActiveInboxCooldown(BlockedOrQuarantinedAppEntry entry) =>
        !entry.WasDryRunAudit ||
        entry.ReadyToAllowAtUtc > entry.FirstSeenUtc ||
        entry.TentativeForwardShift > TimeSpan.Zero;

    private static DateTimeOffset? ComputeLearningEndUtc(
        GuardEnforcementMode prevMode,
        GuardEnforcementMode nextMode,
        DateTimeOffset? existingEndsUtc,
        AuditLearningWindowPreset preset,
        DateTimeOffset now)
    {
        if (nextMode != GuardEnforcementMode.AuditLearning)
        {
            return null;
        }

        if (prevMode == GuardEnforcementMode.AuditLearning && existingEndsUtc is not null && preset != AuditLearningWindowPreset.Manual)
        {
            return existingEndsUtc;
        }

        return preset switch
        {
            AuditLearningWindowPreset.Hours24 => now.AddHours(24),
            AuditLearningWindowPreset.Hours72 => now.AddHours(72),
            _ => null
        };
    }

    private static List<AppTrustRule> SanitizeAppTrustRules(IEnumerable<AppTrustRule>? rules, DateTimeOffset now)
    {
        if (rules is null)
        {
            return [];
        }

        var result = new List<AppTrustRule>();
        var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rule in rules)
        {
            if (rule is null || string.IsNullOrWhiteSpace(rule.Value) || !Enum.IsDefined(rule.Scope))
            {
                continue;
            }

            if (rule.Scope == AppTrustScope.InstallFolder &&
                !AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(rule.Value))
            {
                continue;
            }

            if (rule.Scope == AppTrustScope.ExactBinaryHash &&
                !AppGroupKeyBuilder.IsValidExactBinaryHashValue(rule.Value))
            {
                continue;
            }

            var normalized = rule with
            {
                Id = string.IsNullOrWhiteSpace(rule.Id) ? Guid.NewGuid().ToString("N") : rule.Id.Trim(),
                Value = rule.Value.Trim(),
                DisplayName = string.IsNullOrWhiteSpace(rule.DisplayName) ? rule.Value.Trim() : rule.DisplayName.Trim(),
                ApprovedAtUtc = rule.ApprovedAtUtc == default ? now : rule.ApprovedAtUtc,
                PinnedSignerCn = string.IsNullOrWhiteSpace(rule.PinnedSignerCn)
                    ? null
                    : AppGroupKeyBuilder.ExtractSignerCommonName(rule.PinnedSignerCn)
            };

            if (seenKeys.Add(normalized.CanonicalKey))
            {
                result.Add(normalized);
            }
        }

        return result;
    }

    public ChangeSubmissionResult SetShieldsCore(Ipc.ShieldsCoreUpdateDto dto, DateTimeOffset now)
    {
        EnsureDefined(dto.CliSelfProtectionLevel, nameof(dto.CliSelfProtectionLevel));
        PruneExpiredPendingChanges(now);
        var current = Configuration.Shields;
        var nextItems = CleanStringSet(dto.BlockedSettingsItems);

        var settingsItemsLoosened =
            current.ProtectSensitiveSettingsPanesWhenLocked &&
            current.BlockedSettingsItems.Any(i => !nextItems.Contains(i));

        var isLoosening =
            (current.ServiceDaclHardeningEnabled && !dto.ServiceDaclHardeningEnabled) ||
            (current.SafeModeRegistrationEnabled && !dto.SafeModeRegistrationEnabled) ||
            (current.SystemTimeAndAuthProtectionEnabled && !dto.SystemTimeAndAuthProtectionEnabled) ||
            (current.BlockShellsAndAdminToolsWhenLocked && !dto.BlockShellsAndAdminToolsWhenLocked) ||
            (current.LockEnforcementFilesImmutable && !dto.LockEnforcementFilesImmutable) ||
            (current.BlockVpnAndProxyAppsWhenLocked && !dto.BlockVpnAndProxyAppsWhenLocked) ||
            (current.ProtectSensitiveSettingsPanesWhenLocked && !dto.ProtectSensitiveSettingsPanesWhenLocked) ||
            (current.BlockVirtualizationAndWslWhenLocked && !dto.BlockVirtualizationAndWslWhenLocked) ||
            (current.BlockUsbBootAndDiskToolsWhenLocked && !dto.BlockUsbBootAndDiskToolsWhenLocked) ||
            (current.BlockRemovableUsbStorageWhenLocked && !dto.BlockRemovableUsbStorageWhenLocked) ||
            (current.ProtectRecoveryAndBootEntryWhenLocked && !dto.ProtectRecoveryAndBootEntryWhenLocked) ||
            (current.BlockRemoteDesktopWhenLocked && !dto.BlockRemoteDesktopWhenLocked) ||
            (current.BlockSshTunnelsWhenLocked && !dto.BlockSshTunnelsWhenLocked) ||
            dto.CliSelfProtectionLevel < current.CliSelfProtectionLevel ||
            settingsItemsLoosened;

        var currentDto = new Ipc.ShieldsCoreUpdateDto(
            current.ServiceDaclHardeningEnabled,
            current.SafeModeRegistrationEnabled,
            current.SystemTimeAndAuthProtectionEnabled,
            current.BlockShellsAndAdminToolsWhenLocked,
            current.LockEnforcementFilesImmutable,
            current.BlockVpnAndProxyAppsWhenLocked,
            current.ProtectSensitiveSettingsPanesWhenLocked,
            [.. current.BlockedSettingsItems],
            current.BlockVirtualizationAndWslWhenLocked,
            current.CliSelfProtectionLevel,
            current.BlockUsbBootAndDiskToolsWhenLocked,
            current.BlockRemovableUsbStorageWhenLocked,
            current.ProtectRecoveryAndBootEntryWhenLocked,
            current.BlockRemoteDesktopWhenLocked,
            current.BlockSshTunnelsWhenLocked);
        var normalizedDto = dto with { BlockedSettingsItems = [.. nextItems] };

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with
            {
                Shields = current with
                {
                    ServiceDaclHardeningEnabled = dto.ServiceDaclHardeningEnabled,
                    SafeModeRegistrationEnabled = dto.SafeModeRegistrationEnabled,
                    SystemTimeAndAuthProtectionEnabled = dto.SystemTimeAndAuthProtectionEnabled,
                    BlockShellsAndAdminToolsWhenLocked = dto.BlockShellsAndAdminToolsWhenLocked,
                    LockEnforcementFilesImmutable = dto.LockEnforcementFilesImmutable,
                    BlockVpnAndProxyAppsWhenLocked = dto.BlockVpnAndProxyAppsWhenLocked,
                    ProtectSensitiveSettingsPanesWhenLocked = dto.ProtectSensitiveSettingsPanesWhenLocked,
                    BlockedSettingsItems = nextItems,
                    BlockVirtualizationAndWslWhenLocked = dto.BlockVirtualizationAndWslWhenLocked,
                    BlockUsbBootAndDiskToolsWhenLocked = dto.BlockUsbBootAndDiskToolsWhenLocked,
                    BlockRemovableUsbStorageWhenLocked = dto.BlockRemovableUsbStorageWhenLocked,
                    ProtectRecoveryAndBootEntryWhenLocked = dto.ProtectRecoveryAndBootEntryWhenLocked,
                    BlockRemoteDesktopWhenLocked = dto.BlockRemoteDesktopWhenLocked,
                    BlockSshTunnelsWhenLocked = dto.BlockSshTunnelsWhenLocked,
                    CliSelfProtectionLevel = dto.CliSelfProtectionLevel
                }
            };
            RebaseOrCancelCompositePending("shields.core", currentDto, normalizedDto, MergeShieldsCoreDelta, AreShieldsCoreDtosEqual, now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Updated System Shields & Settings Guard");
            return new ChangeSubmissionResult(true, null, "System Shields & Settings Guard applied immediately.");
        }

        var mergedShieldsDto = MergeCompositeLoosening("shields.core", currentDto, normalizedDto, MergeShieldsCoreDelta);
        TimeSpan? customDelay = null;
        if (settingsItemsLoosened)
        {
            var maxDelay = current.MaximumActiveSettingsRuleCustomDelay();
            if (maxDelay > TimeSpan.Zero)
            {
                customDelay = maxDelay;
            }
        }

        return QueuePending(
            "shields.core",
            "Relax System Shields or Settings Guard rules",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(mergedShieldsDto, PolicyEngineJson.Options),
            now,
            customDelay);
    }

    public ChangeSubmissionResult SetDnsCustomOverrides(IReadOnlyList<CustomDnsOverrideRule> next, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var normalized = new List<CustomDnsOverrideRule>();
        var seenDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in next)
        {
            EnsureDefined(raw.Kind, nameof(raw.Kind));
            if (!DnsOverrideValidator.TryNormalize(raw, out var norm, out var error) || norm is null)
            {
                throw new ArgumentException(error ?? "Invalid custom DNS override rule.", nameof(next));
            }

            if (seenDomains.Add(norm.DomainPattern))
            {
                normalized.Add(norm);
            }
        }

        var current = Configuration.Dns.CustomOverrides;
        var currentByDomain = current.ToDictionary(r => r.DomainPattern, StringComparer.OrdinalIgnoreCase);
        var nextByDomain = normalized.ToDictionary(r => r.DomainPattern, StringComparer.OrdinalIgnoreCase);

        var blockedHosts = Configuration.WebFilter.EffectiveHostBlockedDomains();
        var enforceSafeOrYt = Configuration.Dns.EnforceSafeSearchAtDns ||
                              Configuration.WebFilter.SafeSearchEnforced ||
                              Configuration.BrowserHardening.YouTubeMode != YouTubeRestrictionMode.Unrestricted;

        var addedUnsafeOverride = normalized.Any(rule =>
        {
            if (currentByDomain.ContainsKey(rule.DomainPattern))
            {
                return false;
            }

            var bare = rule.DomainPattern.StartsWith("*.", StringComparison.Ordinal)
                ? rule.DomainPattern[2..]
                : rule.DomainPattern;

            if (blockedHosts.Contains(bare))
            {
                return true;
            }

            if (enforceSafeOrYt && SafeSearchDnsCatalog.IsSafeSearchOrYouTubeHost(bare))
            {
                // Allow reinforcing SafeSearch/YouTube targets, block arbitrary override targets.
                var expectedSafe = SafeSearchDnsCatalog.ResolveSafeSearchCnameTarget(
                    bare,
                    Configuration.Dns.EnforceSafeSearchAtDns || Configuration.WebFilter.SafeSearchEnforced,
                    Configuration.BrowserHardening.YouTubeMode);
                if (expectedSafe is not null &&
                    (rule.Kind != DnsOverrideKind.Cname ||
                     !string.Equals(rule.Target, expectedSafe, StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }

            if (Configuration.Dns.FirewallMode == FirewallMode.AllowlistOnly &&
                !Configuration.Dns.AllowedDomains.Contains(bare))
            {
                return true;
            }

            return false;
        });

        var isLoosening =
            addedUnsafeOverride ||
            current.Any(existing =>
                !nextByDomain.TryGetValue(existing.DomainPattern, out var updated) ||
                updated.Kind != existing.Kind ||
                !string.Equals(updated.Target, existing.Target, StringComparison.OrdinalIgnoreCase) ||
                updated.MirrorToHosts != existing.MirrorToHosts);

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with
            {
                Dns = Configuration.Dns with { CustomOverrides = normalized }
            };
            CancelPendingByKey("dns.customOverrides", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Updated Custom DNS Overrides ({normalized.Count} rules)");
            return new ChangeSubmissionResult(true, null, $"Custom DNS Overrides applied ({normalized.Count} rules).");
        }

        return QueuePending(
            "dns.customOverrides",
            "Remove or modify locked Custom DNS Overrides",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(normalized, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult SetDnsAllowedDomains(IReadOnlyList<string> next, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var normalized = next
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Select(d => d.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(d => !string.IsNullOrEmpty(d))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var current = Configuration.Dns.AllowedDomains;
        var firewallOrDnsRestricting =
            Configuration.Dns.Enabled || Configuration.Dns.FirewallMode == FirewallMode.AllowlistOnly;
        var isLoosening = firewallOrDnsRestricting && normalized.Any(d => !current.Contains(d));

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with
            {
                Dns = Configuration.Dns with { AllowedDomains = normalized }
            };
            CancelPendingByKey("dns.allowedDomains", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Updated DNS Allowed Domains ({normalized.Count})");
            return new ChangeSubmissionResult(true, null, $"DNS Allowed Domains applied ({normalized.Count}).");
        }

        return QueuePending(
            "dns.allowedDomains",
            "Expand DNS Allowed Domains while DNS/Firewall active",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(normalized.OrderBy(d => d, StringComparer.OrdinalIgnoreCase).ToList(), PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult SetNetworkBlockedApps(IReadOnlyList<string> next, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var normalized = next
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim().Replace('/', '\\'))
            .Where(p => !string.IsNullOrEmpty(p))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var current = Configuration.Dns.NetworkBlockedAppPaths;
        var isLoosening = current.Any(p => !normalized.Contains(p));

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with
            {
                Dns = Configuration.Dns with { NetworkBlockedAppPaths = normalized }
            };
            CancelPendingByKey("dns.networkBlockedApps", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Updated WFP Per-App Network Blocks ({normalized.Count})");
            return new ChangeSubmissionResult(true, null, $"Per-App Network Blocks applied ({normalized.Count}).");
        }

        return QueuePending(
            "dns.networkBlockedApps",
            "Remove app from WFP Per-App Network Blocker",
            PolicyChangeSeverity.Standard,
            JsonSerializer.Serialize(normalized.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList(), PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult ProtectApp(
        string executablePath,
        string displayName,
        bool immutable,
        string? pinnedThumbprint,
        DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var normalizedPath = executablePath.Trim().Replace('/', '\\');
        if (string.IsNullOrWhiteSpace(normalizedPath) ||
            normalizedPath.Length < 4 ||
            !char.IsAsciiLetter(normalizedPath[0]) ||
            normalizedPath[1] != ':' ||
            normalizedPath[2] != '\\' ||
            normalizedPath.Contains("..", StringComparison.Ordinal) ||
            !normalizedPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"Executable path must be a canonical rooted .exe path: {executablePath}", nameof(executablePath));
        }

        if (normalizedPath.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
            normalizedPath.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
            normalizedPath.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) ||
            normalizedPath.Contains(@"\INetCache\", StringComparison.OrdinalIgnoreCase) ||
            normalizedPath.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"Unsafe system or transient executable path cannot be protected: {executablePath}", nameof(executablePath));
        }

        var id = normalizedPath.ToLowerInvariant();
        var fileName = AppGroupKeyBuilder.ExtractWindowsFileName(normalizedPath);
        var lastDot = fileName.LastIndexOf('.');
        var fileStem = lastDot > 0 ? fileName[..lastDot] : fileName;
        var fileToken = PolicyConfiguration.CanonicalAppToken(fileStem);
        var activeBlocked = new HashSet<string>(
            Configuration.AppBlocker.AlwaysBlockedAppIdentifiers
                .Concat(Configuration.AppBlocker.BlockedAppIdentifiers)
                .Concat(Configuration.BrowserHardening.BlockedBrowserNames),
            StringComparer.OrdinalIgnoreCase);
        var isExplicitlyBlocked = activeBlocked.Any(b =>
        {
            var trimmed = b.Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
                return false;
            }

            if (string.Equals(trimmed, normalizedPath, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(trimmed, fileName, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(trimmed, fileStem, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            var blockedToken = PolicyConfiguration.CanonicalAppToken(trimmed);
            return !string.IsNullOrEmpty(fileToken) &&
                   string.Equals(blockedToken, fileToken, StringComparison.OrdinalIgnoreCase);
        });
        if (isExplicitlyBlocked)
        {
            throw new InvalidOperationException($"Actively blocked executable '{normalizedPath}' cannot be added to Protected Apps.");
        }
        var existing = Configuration.ResourceProtection.ProtectedApps.FirstOrDefault(
            a => string.Equals(a.Id, id, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(a.ExecutablePath, normalizedPath, StringComparison.OrdinalIgnoreCase));

        var effectiveDisplay = string.IsNullOrWhiteSpace(displayName)
            ? Path.GetFileNameWithoutExtension(normalizedPath)
            : displayName.Trim();
        var entry = new ProtectedAppEntry
        {
            Id = existing?.Id ?? id,
            DisplayName = effectiveDisplay,
            ExecutablePath = normalizedPath,
            ProtectExecutableImmutable = immutable,
            UpdateWindowUntil = existing?.UpdateWindowUntil,
            PinnedAuthenticodeThumbprint = !string.IsNullOrWhiteSpace(pinnedThumbprint)
                ? pinnedThumbprint.Trim()
                : existing?.PinnedAuthenticodeThumbprint,
            PinnedPublisherCn = existing?.PinnedPublisherCn,
            LastUpdateVerificationWarning = existing?.LastUpdateVerificationWarning
        };

        var thumbprintChanged = existing is not null &&
            !string.IsNullOrWhiteSpace(existing.PinnedAuthenticodeThumbprint) &&
            !string.IsNullOrWhiteSpace(pinnedThumbprint) &&
            !string.Equals(existing.PinnedAuthenticodeThumbprint, pinnedThumbprint.Trim(), StringComparison.OrdinalIgnoreCase);

        var isLoosening = existing is not null &&
            ((existing.ProtectExecutableImmutable && !immutable) || thumbprintChanged);
        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            var next = Configuration.ResourceProtection.ProtectedApps
                .Where(a => !string.Equals(a.Id, entry.Id, StringComparison.OrdinalIgnoreCase))
                .Append(entry)
                .ToList();
            Configuration = Configuration with
            {
                ResourceProtection = Configuration.ResourceProtection with { ProtectedApps = next }
            };
            CancelPendingByKey($"resource.app.{entry.Id}", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Protected executable {effectiveDisplay} (immutable={immutable})");
            return new ChangeSubmissionResult(true, null, $"Protected executable {effectiveDisplay}.");
        }

        return QueuePending(
            $"resource.app.{entry.Id}",
            $"Relax executable protection for {effectiveDisplay}",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(entry, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult UnprotectApp(string appIdOrPath, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var trimmed = appIdOrPath.Trim();
        var existing = Configuration.ResourceProtection.ProtectedApps.FirstOrDefault(
            a => string.Equals(a.Id, trimmed, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(a.ExecutablePath, trimmed, StringComparison.OrdinalIgnoreCase));
        if (existing is null)
        {
            return new ChangeSubmissionResult(true, null, "App is not currently protected.");
        }

        if (!Configuration.HasActiveRestrictions)
        {
            var remaining = Configuration.ResourceProtection.ProtectedApps
                .Where(a => !string.Equals(a.Id, existing.Id, StringComparison.OrdinalIgnoreCase))
                .ToList();
            Configuration = Configuration with
            {
                ResourceProtection = Configuration.ResourceProtection with { ProtectedApps = remaining }
            };
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Unprotected app {existing.DisplayName}");
            return new ChangeSubmissionResult(true, null, $"Unprotected {existing.DisplayName} immediately.");
        }

        return QueuePending(
            $"resource.app.remove.{existing.Id}",
            $"Remove NTFS/Authenticode protection from {existing.DisplayName}",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(existing.Id, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult GrantAppUpdateWindow(string appId, int durationMinutes, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var trimmed = appId.Trim();
        var existing = Configuration.ResourceProtection.ProtectedApps.FirstOrDefault(
            a => string.Equals(a.Id, trimmed, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(a.ExecutablePath, trimmed, StringComparison.OrdinalIgnoreCase));
        if (existing is null)
        {
            return new ChangeSubmissionResult(true, null, "App is not in protected apps list.");
        }

        var clamped = Math.Clamp(durationMinutes, 5, 60);
        return QueuePending(
            $"resource.app.update.{existing.Id}",
            $"Grant {clamped}m update window for {existing.DisplayName}",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(new Ipc.GrantAppUpdateWindowDto(existing.Id, clamped), PolicyEngineJson.Options),
            now,
            autoApplyWhenReady: true);
    }

    public ChangeSubmissionResult GrantFolderUpdateWindow(string folderPath, int durationMinutes, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var normalized = folderPath.Trim().Replace('/', '\\').TrimEnd('\\');
        var existing = Configuration.ResourceProtection.ProtectedFolders.FirstOrDefault(
            f => string.Equals(f.Path, normalized, StringComparison.OrdinalIgnoreCase));
        if (existing is null)
        {
            return new ChangeSubmissionResult(true, null, "Folder is not in protected folders list.");
        }

        var clamped = Math.Clamp(durationMinutes, 5, 60);
        return QueuePending(
            $"resource.folder.update.{existing.Path.ToLowerInvariant()}",
            $"Grant {clamped}m update window for folder {existing.DisplayName}",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(new Ipc.GrantFolderUpdateWindowDto(existing.Path, clamped), PolicyEngineJson.Options),
            now,
            autoApplyWhenReady: true);
    }

    public bool UpdateProtectedAppVerification(
        string appId,
        string? pinnedThumbprint,
        string? warning,
        string? pinnedPublisherCn = null)
    {
        var idx = Configuration.ResourceProtection.ProtectedApps.FindIndex(
            a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
        if (idx < 0)
        {
            return false;
        }

        var existing = Configuration.ResourceProtection.ProtectedApps[idx];
        var nextThumb = !string.IsNullOrWhiteSpace(pinnedThumbprint)
            ? pinnedThumbprint
            : existing.PinnedAuthenticodeThumbprint;
        var nextPublisher = !string.IsNullOrWhiteSpace(pinnedPublisherCn)
            ? pinnedPublisherCn
            : existing.PinnedPublisherCn;

        if (string.Equals(existing.PinnedAuthenticodeThumbprint, nextThumb, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(existing.PinnedPublisherCn, nextPublisher, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(existing.LastUpdateVerificationWarning, warning, StringComparison.Ordinal))
        {
            return false;
        }

        var updated = new List<ProtectedAppEntry>(Configuration.ResourceProtection.ProtectedApps);
        updated[idx] = existing with
        {
            PinnedAuthenticodeThumbprint = nextThumb,
            PinnedPublisherCn = nextPublisher,
            LastUpdateVerificationWarning = warning
        };
        Configuration = Configuration with
        {
            ResourceProtection = Configuration.ResourceProtection with { ProtectedApps = updated }
        };
        return true;
    }

    public bool RecordPendingNewApp(string token, string displayName, string executablePath, DateTimeOffset now)
    {
        var trimmedToken = PolicyConfiguration.CanonicalAppToken(token);
        if (string.IsNullOrEmpty(trimmedToken) ||
            Configuration.AppBlocker.ApprovedAppIdentifiers.Any(a =>
                string.Equals(PolicyConfiguration.CanonicalAppToken(a), trimmedToken, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        // Enforce a meaningful Smart Quarantine delay (default 15m via CriticalMinimumDelay when StandardDelay == 0).
        var baseQuarantineDelay = Cooldown.StandardDelay > TimeSpan.Zero
            ? Cooldown.StandardDelay
            : Cooldown.CriticalMinimumDelay;
        var delay = baseQuarantineDelay < TimeSpan.Zero ? TimeSpan.Zero : baseQuarantineDelay;
        if (Configuration.AppBlocker.LockedUntil is { } lockedUntil && lockedUntil > now)
        {
            var lockRemaining = lockedUntil - now;
            if (lockRemaining > delay)
            {
                delay = lockRemaining;
            }
        }

        var readyAt = now + delay;
        var list = new List<PendingAppApproval>(Configuration.AppBlocker.PendingNewAppApprovals);
        var existingIdx = list.FindIndex(p => string.Equals(p.Token, trimmedToken, StringComparison.OrdinalIgnoreCase));
        if (existingIdx >= 0)
        {
            var existing = list[existingIdx];
            if (string.Equals(existing.ExecutablePath, executablePath, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // Never shorten ReadyAtUtc when re-seen.
            list[existingIdx] = existing with
            {
                DisplayName = string.IsNullOrWhiteSpace(displayName) ? existing.DisplayName : displayName.Trim(),
                ExecutablePath = executablePath,
                ReadyAtUtc = existing.ReadyAtUtc > readyAt ? existing.ReadyAtUtc : readyAt
            };
        }
        else
        {
            list.Add(new PendingAppApproval
            {
                Token = trimmedToken,
                DisplayName = string.IsNullOrWhiteSpace(displayName) ? trimmedToken : displayName.Trim(),
                ExecutablePath = executablePath,
                FirstSeenUtc = now,
                ReadyAtUtc = readyAt
            });
            if (list.Count > 64)
            {
                list.RemoveRange(0, list.Count - 64);
            }
        }

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with { PendingNewAppApprovals = list }
        };
        return true;
    }

    public (bool Succeeded, string Message) ApprovePendingNewApp(string token, DateTimeOffset now)
    {
        if (Configuration.AppBlocker.IsLocked(now))
        {
            return (false, $"Cannot approve new apps while Commitment Lock is active until {Configuration.AppBlocker.LockedUntil!.Value.ToLocalTime():g}.");
        }

        var canonical = PolicyConfiguration.CanonicalAppToken(token);
        var list = Configuration.AppBlocker.PendingNewAppApprovals;
        var entry = list.FirstOrDefault(p =>
            string.Equals(p.Token, token, StringComparison.OrdinalIgnoreCase) ||
            (!string.IsNullOrEmpty(canonical) && string.Equals(p.Token, canonical, StringComparison.OrdinalIgnoreCase)));
        if (entry is null)
        {
            return (false, "Pending app approval was not found.");
        }

        if (entry.ReadyAtUtc > now)
        {
            return (false, $"App approval delay has not elapsed yet (ready at {entry.ReadyAtUtc.ToLocalTime():g}).");
        }

        var nextApproved = new HashSet<string>(Configuration.AppBlocker.ApprovedAppIdentifiers, StringComparer.OrdinalIgnoreCase)
        {
            entry.Token
        };
        var nextPending = list
            .Where(p => !string.Equals(p.Token, entry.Token, StringComparison.OrdinalIgnoreCase))
            .ToList();

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with
            {
                ApprovedAppIdentifiers = nextApproved,
                PendingNewAppApprovals = nextPending
            }
        };
        AppendAudit(now, AuditActionKind.ConfirmedPending, $"Approved new app {entry.DisplayName} ({entry.Token})");
        return (true, $"Approved {entry.DisplayName}. It may now launch.");
    }

    public bool DismissPendingNewApp(string token, DateTimeOffset now)
    {
        var canonical = PolicyConfiguration.CanonicalAppToken(token);
        var nextPending = Configuration.AppBlocker.PendingNewAppApprovals
            .Where(p =>
                !string.Equals(p.Token, token, StringComparison.OrdinalIgnoreCase) &&
                (string.IsNullOrEmpty(canonical) || !string.Equals(p.Token, canonical, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        if (nextPending.Count == Configuration.AppBlocker.PendingNewAppApprovals.Count)
        {
            return false;
        }

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with { PendingNewAppApprovals = nextPending }
        };
        AppendAudit(now, AuditActionKind.CancelledPending, $"Dismissed pending new app {token}");
        return true;
    }

    private TimeSpan ComputeSmartQuarantineDelay() =>
        Cooldown.EffectiveDelay(PolicyChangeSeverity.Critical);

    private bool IsMatchedGuardConfiguredForZeroDelayLearning(ProcessRuleId matchedRule) =>
        matchedRule switch
        {
            ProcessRuleId.Tier6UnsignedInScope =>
                Configuration.AppBlocker.EffectiveUnsignedGuardMode == GuardEnforcementMode.AuditLearning,
            ProcessRuleId.Tier6NewAppQuarantine =>
                Configuration.AppBlocker.EffectiveNewAppGuardEnforcementMode == GuardEnforcementMode.AuditLearning,
            _ => false
        };

    /// <summary>
    /// Records or updates a grouped Blocked &amp; Quarantined App Inbox entry (both active blocks and AuditLearning dry-run hits).
    /// Deduplicates by deterministic GroupKey, aggregates helper executable paths, preserves the original cooldown deadline
    /// across repeat hits (never resetting the cooldown timer on background retries), and enforces cooldown + Commitment Lock.
    /// </summary>
    public bool RecordBlockedOrQuarantinedApp(BlockedOrQuarantinedAppEntry incoming, DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(incoming.GroupKey))
        {
            return false;
        }

        var groupKey = incoming.GroupKey.Trim();
        var isLocked = Configuration.AppBlocker.IsLocked(now);
        var baseQuarantineDelay = ComputeSmartQuarantineDelay();
        var allowZeroDelay = !isLocked &&
                             incoming.WasDryRunAudit &&
                             IsMatchedGuardConfiguredForZeroDelayLearning(incoming.MatchedRule);
        var delay = allowZeroDelay ? TimeSpan.Zero : baseQuarantineDelay;

        DateTimeOffset? activeLockUntil = isLocked
            ? Configuration.AppBlocker.LockedUntil
            : null;
        if (activeLockUntil is { } lockEnd)
        {
            var lockRemaining = lockEnd - now;
            if (lockRemaining > delay)
            {
                delay = lockRemaining;
            }
        }

        var candidateReadyAt = now + delay;
        var list = new List<BlockedOrQuarantinedAppEntry>(Configuration.AppBlocker.BlockedAndQuarantinedApps);
        var existingIdx = list.FindIndex(e => string.Equals(e.GroupKey, groupKey, StringComparison.OrdinalIgnoreCase));

        if (existingIdx >= 0)
        {
            var existing = list[existingIdx];
            var helpers = new List<string>(existing.HelperExecutablePaths);
            void AddHelper(string? path)
            {
                if (string.IsNullOrWhiteSpace(path)) return;
                var norm = AppGroupKeyBuilder.NormalizePath(path);
                if (!string.Equals(norm, existing.SampleExecutablePath, StringComparison.OrdinalIgnoreCase) &&
                    !helpers.Contains(norm, StringComparer.OrdinalIgnoreCase) &&
                    helpers.Count < 16)
                {
                    helpers.Add(norm);
                }
            }

            AddHelper(incoming.SampleExecutablePath);
            foreach (var h in incoming.HelperExecutablePaths)
            {
                AddHelper(h);
            }

            // Preserve the original cooldown deadline on repeat hits so background retries never reset the timer forever.
            // Transitioning from zero-delay Learning Mode into an active enforced block starts the cooldown once;
            // an active Commitment Lock extending beyond the deadline still pushes ReadyToAllowAtUtc out.
            DateTimeOffset nextReadyAt;
            var wasZeroDelayEntry = existing.WasDryRunAudit && existing.ReadyToAllowAtUtc <= existing.FirstSeenUtc;
            if (wasZeroDelayEntry && !allowZeroDelay)
            {
                nextReadyAt = candidateReadyAt;
            }
            else
            {
                nextReadyAt = existing.ReadyToAllowAtUtc;
                if (activeLockUntil is { } lockDeadline && lockDeadline > nextReadyAt)
                {
                    nextReadyAt = lockDeadline;
                }
            }

            var destinations = new List<string>(existing.BlockedNetworkDestinations);
            void AddDestination(string? dest)
            {
                if (string.IsNullOrWhiteSpace(dest)) return;
                var trimmedDest = dest.Trim();
                if (!destinations.Contains(trimmedDest, StringComparer.OrdinalIgnoreCase))
                {
                    if (destinations.Count >= 24)
                    {
                        destinations.RemoveAt(0);
                    }

                    destinations.Add(trimmedDest);
                }
            }

            foreach (var d in incoming.BlockedNetworkDestinations)
            {
                AddDestination(d);
            }

            var nextIsOfflineSandboxed = incoming.MatchedRule == ProcessRuleId.Tier6OfflineSandbox || incoming.IsOfflineSandboxed
                ? true
                : (incoming.MatchedRule != ProcessRuleId.None ? false : existing.IsOfflineSandboxed);

            list[existingIdx] = existing with
            {
                DisplayName = string.IsNullOrWhiteSpace(incoming.DisplayName) ? existing.DisplayName : incoming.DisplayName.Trim(),
                MatchedRule = incoming.MatchedRule != ProcessRuleId.None ? incoming.MatchedRule : existing.MatchedRule,
                RuleBadge = string.IsNullOrWhiteSpace(incoming.RuleBadge) ? existing.RuleBadge : incoming.RuleBadge,
                RuleExplanation = string.IsNullOrWhiteSpace(incoming.RuleExplanation) ? existing.RuleExplanation : incoming.RuleExplanation,
                WasDryRunAudit = existing.WasDryRunAudit && incoming.WasDryRunAudit,
                IsReversibleViaAllow = incoming.IsReversibleViaAllow,
                DeepLinkSection = incoming.DeepLinkSection ?? existing.DeepLinkSection,
                HelperExecutablePaths = helpers,
                ParentAppGroupKey = incoming.ParentAppGroupKey ?? existing.ParentAppGroupKey,
                ParentDisplayName = incoming.ParentDisplayName ?? existing.ParentDisplayName,
                SignerCn = incoming.SignerCn ?? existing.SignerCn,
                ProductName = incoming.ProductName ?? existing.ProductName,
                PackageFamilyName = incoming.PackageFamilyName ?? existing.PackageFamilyName,
                SignatureStatus = incoming.SignatureStatus != SignatureVerificationStatus.Unknown ? incoming.SignatureStatus : existing.SignatureStatus,
                MotwZoneId = incoming.MotwZoneId ?? existing.MotwZoneId,
                MotwHostUrl = incoming.MotwHostUrl ?? existing.MotwHostUrl,
                Sha256Hash = incoming.Sha256Hash ?? existing.Sha256Hash,
                HitCount = existing.HitCount + Math.Max(1, incoming.HitCount),
                LastSeenUtc = now,
                ReadyToAllowAtUtc = nextReadyAt,
                CanTrustInstallFolder = existing.CanTrustInstallFolder || incoming.CanTrustInstallFolder,
                InstallFolderRoot = existing.InstallFolderRoot ?? incoming.InstallFolderRoot,
                RequiresMegaPublisherWarning = existing.RequiresMegaPublisherWarning || incoming.RequiresMegaPublisherWarning,
                ShadowedByExplicitRuleWarning = incoming.ShadowedByExplicitRuleWarning,
                IsOfflineSandboxed = nextIsOfflineSandboxed,
                BlockedNetworkDestinations = destinations,
                LiveProcessId = incoming.LiveProcessId ?? existing.LiveProcessId
            };
        }
        else
        {
            var installRoot = incoming.InstallFolderRoot ??
                AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(incoming.SampleExecutablePath);
            var canTrustFolder = !string.IsNullOrWhiteSpace(installRoot) &&
                                 AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(installRoot) &&
                                 !(incoming.SignatureStatus == SignatureVerificationStatus.Unsigned &&
                                   AppGroupKeyBuilder.IsUserWritableInstallFolder(installRoot));
            var requiresMegaWarn = incoming.RequiresMegaPublisherWarning ||
                                   AppGroupKeyBuilder.IsMegaPublisher(incoming.SignerCn);

            list.Add(incoming with
            {
                GroupKey = groupKey,
                SampleExecutablePath = AppGroupKeyBuilder.NormalizePath(incoming.SampleExecutablePath),
                HelperExecutablePaths = incoming.HelperExecutablePaths
                    .Where(p => !string.IsNullOrWhiteSpace(p))
                    .Select(AppGroupKeyBuilder.NormalizePath)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Take(16)
                    .ToList(),
                BlockedNetworkDestinations = incoming.BlockedNetworkDestinations
                    .Where(d => !string.IsNullOrWhiteSpace(d))
                    .Select(d => d.Trim())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Take(24)
                    .ToList(),
                IsOfflineSandboxed = incoming.IsOfflineSandboxed || incoming.MatchedRule == ProcessRuleId.Tier6OfflineSandbox,
                HitCount = Math.Max(1, incoming.HitCount),
                FirstSeenUtc = incoming.FirstSeenUtc == default ? now : incoming.FirstSeenUtc,
                LastSeenUtc = now,
                ReadyToAllowAtUtc = candidateReadyAt,
                CanTrustInstallFolder = canTrustFolder,
                InstallFolderRoot = canTrustFolder ? installRoot : null,
                RequiresMegaPublisherWarning = requiresMegaWarn
            });

            if (list.Count > 128)
            {
                list = list.OrderByDescending(e => e.LastSeenUtc).Take(128).ToList();
            }
        }

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with { BlockedAndQuarantinedApps = list }
        };
        return true;
    }

    /// <summary>
    /// Approves an entry from the unified Blocked &amp; Quarantined Apps Inbox into Tier 5 AppTrustRules,
    /// strictly enforcing Commitment Lock, Smart Quarantine cooldown, Tampered refusal, shared-folder invariants,
    /// and mega-publisher confirmation.
    /// </summary>
    public (bool Succeeded, string Message) ApproveInboxApp(
        string groupKey,
        AppTrustScope scope,
        DateTimeOffset now,
        bool confirmedMegaPublisher = false,
        long? approvedWatermarkUsn = null,
        ulong? volumeUsnJournalId = null)
    {
        EnsureDefined(scope, nameof(scope));

        // Commitment Lock ALWAYS wins unconditionally — even if BootHealthCircuitBreaker is tripped or Learning Mode is active.
        if (Configuration.AppBlocker.IsLocked(now))
        {
            return (false, $"Cannot approve apps while Commitment Lock is active until {Configuration.AppBlocker.LockedUntil!.Value.ToLocalTime():g}.");
        }

        var list = Configuration.AppBlocker.BlockedAndQuarantinedApps;
        var entry = list.FirstOrDefault(e => string.Equals(e.GroupKey, groupKey, StringComparison.OrdinalIgnoreCase));
        if (entry is null)
        {
            return (false, "Blocked/quarantined app entry was not found.");
        }

        if (entry.SignatureStatus == SignatureVerificationStatus.Tampered ||
            entry.MatchedRule == ProcessRuleId.Tier4TamperedSignature)
        {
            return (false, "Tampered or revoked binaries cannot be allowed via the Inbox.");
        }

        if (!entry.IsReversibleViaAllow)
        {
            return (false, $"This block ({entry.RuleBadge}) is controlled by {entry.DeepLinkSection ?? "policy rules"} and cannot be overridden via Allow App.");
        }

        var existingUnsignedEnforcing =
            Configuration.AppBlocker.EffectiveUnsignedGuardMode == GuardEnforcementMode.Enforce;
        var existingWebViewOrHeuristicEnforcing =
            Configuration.BrowserHardening.BlockEmbeddedWebViewApps ||
            Configuration.BrowserHardening.AutoDetectHeuristicBrowsers;
        var guardAllowsZeroDelay = entry.WasDryRunAudit &&
                                   IsMatchedGuardConfiguredForZeroDelayLearning(entry.MatchedRule);

        if (!guardAllowsZeroDelay)
        {
            var effectiveReadyAt = entry.ReadyToAllowAtUtc > entry.FirstSeenUtc
                ? entry.ReadyToAllowAtUtc
                : entry.FirstSeenUtc + ComputeSmartQuarantineDelay();
            if (effectiveReadyAt > now)
            {
                return (false, $"Approval cooldown has not elapsed yet (ready at {effectiveReadyAt.ToLocalTime():g}).");
            }
        }
        else if (entry.ReadyToAllowAtUtc > now)
        {
            return (false, $"Approval cooldown has not elapsed yet (ready at {entry.ReadyToAllowAtUtc.ToLocalTime():g}).");
        }

        string? ruleValue;
        string? pinnedSignerCn = null;
        long? ruleWatermarkUsn = null;
        ulong? ruleJournalId = null;

        switch (scope)
        {
            case AppTrustScope.MsixPackage:
                ruleValue = AppGroupKeyBuilder.TryResolvePackageFamilyName(entry.PackageFamilyName, entry.SampleExecutablePath);
                if (string.IsNullOrWhiteSpace(ruleValue))
                {
                    return (false, "This app does not have an MSIX Package Family Name.");
                }
                break;

            case AppTrustScope.InstallFolder:
                ruleValue = entry.InstallFolderRoot ?? AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(entry.SampleExecutablePath);
                if (string.IsNullOrWhiteSpace(ruleValue) || !AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(ruleValue))
                {
                    return (false, "Trust Install Folder is blocked for shared, temporary, or user-drop directories (Downloads, Desktop, Temp, Windows, Common Files).");
                }
                if (AppGroupKeyBuilder.IsUserWritableInstallFolder(ruleValue) &&
                    entry.SignatureStatus != SignatureVerificationStatus.Valid)
                {
                    return (false, "Unsigned apps in user-writable folders can only be allowed by exact binary hash (SHA-256).");
                }
                if (entry.SignatureStatus == SignatureVerificationStatus.Valid &&
                    !string.IsNullOrWhiteSpace(entry.SignerCn))
                {
                    pinnedSignerCn = AppGroupKeyBuilder.ExtractSignerCommonName(entry.SignerCn);
                }
                ruleWatermarkUsn = approvedWatermarkUsn;
                ruleJournalId = volumeUsnJournalId;
                break;

            case AppTrustScope.PublisherAndProduct:
                if (entry.SignatureStatus != SignatureVerificationStatus.Valid ||
                    string.IsNullOrWhiteSpace(entry.SignerCn) ||
                    string.IsNullOrWhiteSpace(entry.ProductName) ||
                    AppGroupKeyBuilder.IsGenericProductName(entry.ProductName))
                {
                    return (false, "Publisher + Product trust requires a valid digital signature and a specific (non-generic) PE ProductName.");
                }
                ruleValue = $"{entry.SignerCn.Trim()}|{entry.ProductName.Trim()}";
                break;

            case AppTrustScope.PublisherGlobal:
                if (entry.SignatureStatus != SignatureVerificationStatus.Valid ||
                    string.IsNullOrWhiteSpace(entry.SignerCn))
                {
                    return (false, "Trust Publisher requires a valid digital signature.");
                }
                if (AppGroupKeyBuilder.IsMegaPublisher(entry.SignerCn) && !confirmedMegaPublisher)
                {
                    return (false, $"Explicit confirmation is required before globally trusting mega-publisher '{entry.SignerCn}'.");
                }
                ruleValue = entry.SignerCn.Trim();
                break;

            case AppTrustScope.ExactBinaryHash:
                if (string.IsNullOrWhiteSpace(entry.Sha256Hash) ||
                    !AppGroupKeyBuilder.IsValidExactBinaryHashValue(entry.Sha256Hash))
                {
                    return (false, "Cannot allow by exact binary hash because the file's SHA-256 hash could not be computed.");
                }
                ruleValue = entry.Sha256Hash.Trim().ToLowerInvariant();
                break;

            default:
                return (false, "Unsupported trust scope.");
        }

        // If approving a zero-cooldown Learning Mode hit while OTHER Tier 6 guards are already enforcing
        // and the full quarantine cooldown has not elapsed, scope overrides so already-enforcing guards are never bypassed.
        var cooldownElapsed = now >= entry.FirstSeenUtc + ComputeSmartQuarantineDelay();
        var isZeroCooldownLearningApproval = guardAllowsZeroDelay && !cooldownElapsed;

        var rule = new AppTrustRule
        {
            Scope = scope,
            Value = ruleValue,
            DisplayName = entry.DisplayName,
            ApprovedAtUtc = now,
            OverridesHeuristicAndWebView = !isZeroCooldownLearningApproval || !existingWebViewOrHeuristicEnforcing,
            OverridesUnsigned = !isZeroCooldownLearningApproval || !existingUnsignedEnforcing,
            PinnedSignerCn = pinnedSignerCn,
            ApprovedWatermarkUsn = ruleWatermarkUsn,
            VolumeUsnJournalId = ruleJournalId
        };

        var nextRules = Configuration.AppBlocker.AppTrustRules
            .Where(r => !string.Equals(r.CanonicalKey, rule.CanonicalKey, StringComparison.OrdinalIgnoreCase))
            .Append(rule)
            .ToList();
        var nextInbox = list
            .Where(e => !string.Equals(e.GroupKey, entry.GroupKey, StringComparison.OrdinalIgnoreCase))
            .ToList();
        var canonicalDisplay = PolicyConfiguration.CanonicalAppToken(entry.DisplayName);
        var nextLegacyPending = Configuration.AppBlocker.PendingNewAppApprovals
            .Where(p => !string.Equals(p.ExecutablePath, entry.SampleExecutablePath, StringComparison.OrdinalIgnoreCase) &&
                        (string.IsNullOrEmpty(canonicalDisplay) || !string.Equals(p.Token, canonicalDisplay, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with
            {
                AppTrustRules = nextRules,
                BlockedAndQuarantinedApps = nextInbox,
                PendingNewAppApprovals = nextLegacyPending
            }
        };

        AppendAudit(now, AuditActionKind.ConfirmedPending, $"Trusted app {entry.DisplayName} via {scope} ({rule.CanonicalKey})");

        var shadowProbe = new ProcessInspectionInfo(
            ProcessId: 0,
            ProcessName: entry.DisplayName,
            ExecutablePath: entry.SampleExecutablePath,
            ProductName: entry.ProductName,
            AuthenticodeSigner: entry.SignerCn,
            PackageFamilyName: entry.PackageFamilyName,
            Sha256Hash: entry.Sha256Hash,
            SignatureStatus: entry.SignatureStatus);
        var shadowWarning = ProcessPolicyEvaluator.DetectTier3ShadowingWarning(shadowProbe, Configuration, now);
        var msg = string.IsNullOrWhiteSpace(shadowWarning)
            ? $"Allowed {entry.DisplayName} ({scope})."
            : $"Allowed {entry.DisplayName} ({scope}). Warning: {shadowWarning}";
        return (true, msg);
    }

    public bool DismissInboxApp(string groupKey, DateTimeOffset now)
    {
        var nextInbox = Configuration.AppBlocker.BlockedAndQuarantinedApps
            .Where(e => !string.Equals(e.GroupKey, groupKey, StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (nextInbox.Count == Configuration.AppBlocker.BlockedAndQuarantinedApps.Count)
        {
            return false;
        }

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with { BlockedAndQuarantinedApps = nextInbox }
        };
        AppendAudit(now, AuditActionKind.CancelledPending, $"Dismissed blocked/quarantined app entry {groupKey}");
        return true;
    }

    public bool RemoveAppTrustRule(string ruleIdOrCanonicalKey, DateTimeOffset now)
    {
        var trimmed = ruleIdOrCanonicalKey.Trim();
        var nextRules = Configuration.AppBlocker.AppTrustRules
            .Where(r => !string.Equals(r.Id, trimmed, StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(r.CanonicalKey, trimmed, StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (nextRules.Count == Configuration.AppBlocker.AppTrustRules.Count)
        {
            return false;
        }

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with { AppTrustRules = nextRules }
        };
        AppendAudit(now, AuditActionKind.AppliedImmediately, $"Revoked App Trust Rule ({trimmed})");
        return true;
    }

    // =========================================================================
    // v1.2.0 Unified 3-Mode App Protection, Hardened Install Window,
    // Opt-in Developer Workspaces, and Strict Lockdown Auto-Learn
    // =========================================================================

    public ChangeSubmissionResult SetAppProtectionMode(AppProtectionMode targetMode, DateTimeOffset now)
    {
        EnsureDefined(targetMode, nameof(targetMode));
        PruneExpiredPendingChanges(now);

        var current = Configuration.AppBlocker;
        var currentMode = current.EffectiveProtectionMode;
        if (current.ProtectionMode == targetMode)
        {
            return new ChangeSubmissionResult(true, null, $"App Protection is already set to {FormatProtectionMode(targetMode)}.");
        }

        var isLoosening = targetMode < currentMode;
        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            ApplyProtectionModeImmediate(targetMode, now);
            CancelPendingByKey("appBlocker.protectionMode", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Set App Protection Mode to {targetMode}");
            return new ChangeSubmissionResult(true, null, $"App Protection switched to {FormatProtectionMode(targetMode)}.");
        }

        if (Configuration.AppBlocker.IsLocked(now))
        {
            return new ChangeSubmissionResult(false, null,
                $"Cannot weaken App Protection while Commitment Lock is active until {Configuration.AppBlocker.LockedUntil!.Value.ToLocalTime():g}.");
        }

        return QueuePending(
            "appBlocker.protectionMode",
            $"Switch App Protection from {FormatProtectionMode(currentMode)} to {FormatProtectionMode(targetMode)}",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(new Ipc.SetAppProtectionModeDto(targetMode), PolicyEngineJson.Options),
            now);
    }

    private void ApplyProtectionModeImmediate(AppProtectionMode targetMode, DateTimeOffset now)
    {
        var current = Configuration.AppBlocker;
        var nextInbox = current.BlockedAndQuarantinedApps;

        switch (targetMode)
        {
            case AppProtectionMode.Off:
                Configuration = Configuration with
                {
                    AppBlocker = current with
                    {
                        ProtectionMode = AppProtectionMode.Off,
                        NewAppGuard = NewAppGuardMode.Off,
                        NewAppGuardEnforcementMode = GuardEnforcementMode.Off,
                        BlockUnsignedOrTamperedApps = false,
                        UnsignedGuardMode = GuardEnforcementMode.Off,
                        StrictAutoLearn = new StrictAutoLearnState(),
                        ActiveInstallWindow = new InstallWindowState()
                    }
                };
                break;

            case AppProtectionMode.SmartProtection:
                nextInbox = RebaseInboxEntriesOnEnforcePromotion(
                    current.BlockedAndQuarantinedApps,
                    current.EffectiveUnsignedGuardMode,
                    GuardEnforcementMode.Enforce,
                    current.EffectiveNewAppGuardEnforcementMode,
                    GuardEnforcementMode.Enforce,
                    current.LockedUntil,
                    now);
                Configuration = Configuration with
                {
                    AppBlocker = current with
                    {
                        ProtectionMode = AppProtectionMode.SmartProtection,
                        UnknownSignedAppBehavior = current.UnknownSignedAppBehavior
                            ?? (current.EffectiveProtectionMode == AppProtectionMode.Off
                                ? UnknownSignedAppHandling.KeepOffline
                                : UnknownSignedAppHandling.BlockCompletely),
                        NewAppGuard = NewAppGuardMode.DelayBeforeLaunch,
                        NewAppGuardEnforcementMode = GuardEnforcementMode.Enforce,
                        BlockUnsignedOrTamperedApps = true,
                        UnsignedGuardMode = GuardEnforcementMode.Enforce,
                        UnsignedScope = UnsignedEnforcementScope.HighRiskAndMotwOnly,
                        StrictAutoLearn = new StrictAutoLearnState(),
                        BlockedAndQuarantinedApps = nextInbox
                    }
                };
                break;

            case AppProtectionMode.StrictLockdown:
                nextInbox = RebaseInboxEntriesOnEnforcePromotion(
                    current.BlockedAndQuarantinedApps,
                    current.EffectiveUnsignedGuardMode,
                    GuardEnforcementMode.Enforce,
                    current.EffectiveNewAppGuardEnforcementMode,
                    GuardEnforcementMode.Enforce,
                    current.LockedUntil,
                    now);
                var nextAutoLearn = current.StrictAutoLearn.IsPromotedToFullStrict
                    ? current.StrictAutoLearn
                    : (current.StrictAutoLearn.IsActive
                        ? current.StrictAutoLearn
                        : new StrictAutoLearnState
                        {
                            IsActive = true,
                            IsPromotedToFullStrict = false,
                            StartedAtUtc = now,
                            LastNewPreBaselineAppSeenUtc = now,
                            ActiveInteractiveSeconds = 0,
                            AutoPromotedRuleCount = 0
                        });
                Configuration = Configuration with
                {
                    AppBlocker = current with
                    {
                        ProtectionMode = AppProtectionMode.StrictLockdown,
                        NewAppGuard = NewAppGuardMode.LockCompletely,
                        NewAppGuardEnforcementMode = GuardEnforcementMode.Enforce,
                        BlockUnsignedOrTamperedApps = true,
                        UnsignedGuardMode = GuardEnforcementMode.Enforce,
                        UnsignedScope = UnsignedEnforcementScope.AllNonSystemPaths,
                        StrictAutoLearn = nextAutoLearn,
                        BlockedAndQuarantinedApps = nextInbox
                    }
                };
                break;
        }
    }

    private static string FormatProtectionMode(AppProtectionMode mode) => mode switch
    {
        AppProtectionMode.Off => "Off",
        AppProtectionMode.SmartProtection => "Smart Protection",
        AppProtectionMode.StrictLockdown => "Strict Lockdown",
        _ => mode.ToString()
    };

    /// <summary>
    /// Configures how Smart Protection handles eligible unknown validly signed non-elevated apps (Decision Q6):
    /// Offline -> BlockCompletely is immediate tightening; BlockCompletely -> KeepOffline obeys Commitment Lock,
    /// Critical Cooldown, and Emergency Passcode override.
    /// </summary>
    public ChangeSubmissionResult SetUnknownSignedAppBehavior(UnknownSignedAppHandling targetBehavior, DateTimeOffset now)
    {
        EnsureDefined(targetBehavior, nameof(targetBehavior));
        PruneExpiredPendingChanges(now);

        var current = Configuration.AppBlocker;
        var currentStored = current.UnknownSignedAppBehavior ?? UnknownSignedAppHandling.BlockCompletely;
        if (currentStored == targetBehavior)
        {
            if (current.UnknownSignedAppBehavior != targetBehavior)
            {
                Configuration = Configuration with
                {
                    AppBlocker = current with { UnknownSignedAppBehavior = targetBehavior }
                };
            }

            return new ChangeSubmissionResult(
                true,
                null,
                $"Unknown signed app behavior is already set to {FormatUnknownSignedBehavior(targetBehavior)}.");
        }

        var isLoosening = currentStored == UnknownSignedAppHandling.BlockCompletely &&
                          targetBehavior == UnknownSignedAppHandling.KeepOffline;
        var smartActive = current.EffectiveProtectionMode != AppProtectionMode.Off;

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !smartActive || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with
            {
                AppBlocker = current with { UnknownSignedAppBehavior = targetBehavior }
            };
            CancelPendingByKey("appBlocker.unknownSignedBehavior", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Set Unknown Signed App Behavior to {targetBehavior}");
            return new ChangeSubmissionResult(
                true,
                null,
                $"Unknown signed app handling switched to {FormatUnknownSignedBehavior(targetBehavior)}.");
        }

        if (Configuration.AppBlocker.IsLocked(now))
        {
            return new ChangeSubmissionResult(
                false,
                null,
                $"Cannot weaken Unknown Signed App handling while Commitment Lock is active until {Configuration.AppBlocker.LockedUntil!.Value.ToLocalTime():g}.");
        }

        return QueuePending(
            "appBlocker.unknownSignedBehavior",
            $"Switch Unknown Signed Apps from {FormatUnknownSignedBehavior(currentStored)} to {FormatUnknownSignedBehavior(targetBehavior)}",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(new Ipc.SetUnknownSignedAppBehaviorDto(targetBehavior), PolicyEngineJson.Options),
            now);
    }

    private static string FormatUnknownSignedBehavior(UnknownSignedAppHandling behavior) => behavior switch
    {
        UnknownSignedAppHandling.KeepOffline => "Keep Unknown Signed Apps Offline",
        UnknownSignedAppHandling.BlockCompletely => "Block All Unknown Apps Completely",
        _ => behavior.ToString()
    };

    /// <summary>
    /// Updates Smart Protection quarantine scope (WebAndDownloaderApps vs. AllNewApps).
    /// Tightening (WebAndDownloaderApps -> AllNewApps) or changing while Off applies immediately;
    /// loosening (AllNewApps -> WebAndDownloaderApps) while active queues a Standard cooldown change.
    /// </summary>
    public ChangeSubmissionResult SetSmartQuarantineScope(SmartQuarantineScope targetScope, DateTimeOffset now)
    {
        EnsureDefined(targetScope, nameof(targetScope));
        PruneExpiredPendingChanges(now);

        var current = Configuration.AppBlocker;
        if (current.SmartQuarantineScope == targetScope)
        {
            CancelPendingByKey("appBlocker.smartQuarantineScope", now);
            return new ChangeSubmissionResult(
                true,
                null,
                $"Smart Protection scope is already set to {FormatSmartQuarantineScope(targetScope)}.");
        }

        var isLoosening = current.EffectiveProtectionMode != AppProtectionMode.Off &&
                          current.SmartQuarantineScope == SmartQuarantineScope.AllNewApps &&
                          targetScope == SmartQuarantineScope.WebAndDownloaderApps;

        if ((!isLoosening && Cooldown.PermitDirectTightening) ||
            current.EffectiveProtectionMode == AppProtectionMode.Off ||
            !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with
            {
                AppBlocker = current with { SmartQuarantineScope = targetScope }
            };
            CancelPendingByKey("appBlocker.smartQuarantineScope", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Set Smart Protection Scope to {targetScope}");
            return new ChangeSubmissionResult(
                true,
                null,
                $"Smart Protection scope switched to {FormatSmartQuarantineScope(targetScope)}.");
        }

        return QueuePending(
            "appBlocker.smartQuarantineScope",
            $"Switch Smart Protection scope to {FormatSmartQuarantineScope(targetScope)}",
            PolicyChangeSeverity.Standard,
            JsonSerializer.Serialize(new Ipc.SetSmartQuarantineScopeDto(targetScope), PolicyEngineJson.Options),
            now);
    }

    private static string FormatSmartQuarantineScope(SmartQuarantineScope scope) => scope switch
    {
        SmartQuarantineScope.WebAndDownloaderApps => "Web, In-App Browsers & Downloaders",
        SmartQuarantineScope.AllNewApps => "All New Apps",
        _ => scope.ToString()
    };

    /// <summary>
    /// Requests a hardened temporary Install New App window (15m / 30m / 60m) (Decision 4).
    /// Completely disabled while Commitment Lock is active, and obeys global Cooldown before activating.
    /// NEVER advances global WatermarkUsn and NEVER disables Tiers 2-4.
    /// </summary>
    public ChangeSubmissionResult RequestInstallWindow(
        int durationMinutes,
        DateTimeOffset now,
        IReadOnlyList<VolumeUsnWatermark>? windowStartUsns = null)
    {
        PruneExpiredPendingChanges(now);

        if (Configuration.AppBlocker.IsLocked(now))
        {
            return new ChangeSubmissionResult(
                false,
                null,
                $"Install New App window is disabled while Commitment Lock is active until {Configuration.AppBlocker.LockedUntil!.Value.ToLocalTime():g}.");
        }

        var clamped = durationMinutes switch
        {
            <= 15 => 15,
            <= 30 => 30,
            _ => 60
        };

        var delay = Cooldown.EffectiveDelay(PolicyChangeSeverity.Critical);
        if (delay == TimeSpan.Zero || !Configuration.HasActiveRestrictions)
        {
            ActivateInstallWindowImmediate(clamped, now, windowStartUsns);
            CancelPendingByKey("appBlocker.installWindow", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Started {clamped}m Install New App window");
            return new ChangeSubmissionResult(true, null, $"Install New App window active for {clamped} minutes.");
        }

        return QueuePending(
            "appBlocker.installWindow",
            $"Open {clamped}-minute Install New App window",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(new Ipc.RequestInstallWindowDto(clamped), PolicyEngineJson.Options),
            now,
            autoApplyWhenReady: false);
    }

    public void ActivateInstallWindowImmediate(
        int durationMinutes,
        DateTimeOffset now,
        IReadOnlyList<VolumeUsnWatermark>? windowStartUsns = null)
    {
        var clamped = Math.Clamp(durationMinutes, 15, 60);
        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with
            {
                ActiveInstallWindow = new InstallWindowState
                {
                    StartedAtUtc = now,
                    ActiveUntilUtc = now.AddMinutes(clamped),
                    DurationMinutes = clamped,
                    WindowStartUsns = windowStartUsns is null ? [] : windowStartUsns.ToList()
                }
            }
        };
    }

    public void StampInstallWindowStartUsns(IReadOnlyList<VolumeUsnWatermark> windowStartUsns)
    {
        if (windowStartUsns.Count == 0 || Configuration.AppBlocker.ActiveInstallWindow.ActiveUntilUtc is null)
        {
            return;
        }

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with
            {
                ActiveInstallWindow = Configuration.AppBlocker.ActiveInstallWindow with
                {
                    WindowStartUsns = windowStartUsns.ToList()
                }
            }
        };
    }

    public (bool Ended, List<VolumeUsnWatermark> StartUsns) EndInstallWindowEarly(DateTimeOffset now)
    {
        var currentWindow = Configuration.AppBlocker.ActiveInstallWindow;
        if (currentWindow.ActiveUntilUtc is null)
        {
            return (false, []);
        }

        var startUsns = currentWindow.WindowStartUsns.ToList();
        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with
            {
                ActiveInstallWindow = new InstallWindowState()
            }
        };
        CancelPendingByKey("appBlocker.installWindow", now);
        AppendAudit(now, AuditActionKind.AppliedImmediately, "Ended Install New App window");
        return (true, startUsns);
    }

    /// <summary>
    /// Adds an opt-in Developer Workspace (Decision 7). Hard-rejects drive roots, %USERPROFILE%,
    /// drop zones, AppData, Program Files, and Windows. Cooldown-protected to add/widen when restrictions are active.
    /// </summary>
    public ChangeSubmissionResult AddDeveloperWorkspace(string folderPath, string? displayName, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);

        if (string.IsNullOrWhiteSpace(folderPath) || !AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(folderPath))
        {
            return new ChangeSubmissionResult(
                false,
                null,
                "Developer Workspace folder is not allowed. Choose a dedicated project folder (not a drive root, user profile root, Downloads, Desktop, Temp, AppData, Program Files, or Windows).");
        }

        var normPath = AppGroupKeyBuilder.NormalizePath(folderPath).TrimEnd('\\');
        var existing = Configuration.AppBlocker.DeveloperWorkspaces;
        if (existing.Any(w => string.Equals(w.FolderPath, normPath, StringComparison.OrdinalIgnoreCase)))
        {
            return new ChangeSubmissionResult(true, null, "Developer Workspace is already configured.");
        }

        if (Configuration.AppBlocker.IsLocked(now))
        {
            return new ChangeSubmissionResult(
                false,
                null,
                $"Cannot add Developer Workspaces while Commitment Lock is active until {Configuration.AppBlocker.LockedUntil!.Value.ToLocalTime():g}.");
        }

        var effectiveName = string.IsNullOrWhiteSpace(displayName)
            ? Path.GetFileName(normPath)
            : displayName.Trim();
        var entry = new DeveloperWorkspaceEntry
        {
            FolderPath = normPath,
            DisplayName = string.IsNullOrWhiteSpace(effectiveName) ? normPath : effectiveName,
            AddedAtUtc = now
        };

        var appProtectionActive = Configuration.AppBlocker.EffectiveProtectionMode != AppProtectionMode.Off ||
                                  Configuration.AppBlocker.EffectiveUnsignedGuardMode != GuardEnforcementMode.Off ||
                                  Configuration.AppBlocker.EffectiveNewAppGuardEnforcementMode != GuardEnforcementMode.Off;

        if (!appProtectionActive && !Configuration.HasActiveRestrictions)
        {
            var nextList = existing.Append(entry).ToList();
            Configuration = Configuration with
            {
                AppBlocker = Configuration.AppBlocker with { DeveloperWorkspaces = nextList }
            };
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Added Developer Workspace ({normPath})");
            return new ChangeSubmissionResult(true, null, $"Added Developer Workspace: {entry.DisplayName}.");
        }

        return QueuePending(
            $"appBlocker.devWorkspace.add.{normPath.ToLowerInvariant()}",
            $"Add Developer Workspace ({normPath})",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(entry, PolicyEngineJson.Options),
            now);
    }

    public bool RemoveDeveloperWorkspace(string idOrPath, DateTimeOffset now)
    {
        var trimmed = AppGroupKeyBuilder.NormalizePath(idOrPath ?? string.Empty).TrimEnd('\\');
        var next = Configuration.AppBlocker.DeveloperWorkspaces
            .Where(w => !string.Equals(w.Id, trimmed, StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(w.FolderPath, trimmed, StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (next.Count == Configuration.AppBlocker.DeveloperWorkspaces.Count)
        {
            return false;
        }

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with { DeveloperWorkspaces = next }
        };
        AppendAudit(now, AuditActionKind.AppliedImmediately, $"Removed Developer Workspace ({trimmed})");
        return true;
    }

    /// <summary>
    /// Records initial per-volume NTFS USN watermarks without ever advancing an existing volume's watermark
    /// (even if its USN journal was deleted and recreated, so an attacker can never reset the baseline forward).
    /// Only adds a new watermark for a drive that has no watermark yet or whose NTFS VolumeSerial changed (replaced disk).
    /// </summary>
    public bool RecordVolumeWatermarks(IReadOnlyList<VolumeUsnWatermark> incoming, DateTimeOffset nowUtc)
    {
        if (incoming.Count == 0)
        {
            return false;
        }

        var existing = Configuration.AppBlocker.VolumeWatermarks.ToList();
        var changed = false;
        foreach (var wm in incoming)
        {
            if (string.IsNullOrWhiteSpace(wm.DriveLetter) || wm.UsnJournalId == 0)
            {
                continue;
            }

            var idx = existing.FindIndex(e => string.Equals(e.DriveLetter, wm.DriveLetter, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                existing.Add(wm with { CapturedAtUtc = wm.CapturedAtUtc == default ? nowUtc : wm.CapturedAtUtc });
                changed = true;
            }
            else if (existing[idx].VolumeSerial != 0 &&
                     wm.VolumeSerial != 0 &&
                     existing[idx].VolumeSerial != wm.VolumeSerial)
            {
                existing[idx] = wm with { CapturedAtUtc = wm.CapturedAtUtc == default ? nowUtc : wm.CapturedAtUtc };
                changed = true;
            }
        }

        if (!changed)
        {
            return false;
        }

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with { VolumeWatermarks = existing }
        };
        return true;
    }

    /// <summary>
    /// Registers scoped AppTrustRules auto-discovered by Scoped Installer Inheritance, Install Window USN delta close,
    /// or Strict Lockdown Auto-Learn (pre-existing verified apps ONLY).
    /// </summary>
    public int RegisterScopedAutoDiscoveredRules(
        IReadOnlyList<AppTrustRule> candidates,
        DateTimeOffset nowUtc,
        string sourceLabel,
        bool isStrictAutoLearnPreBaseline = false)
    {
        if (candidates.Count == 0)
        {
            return 0;
        }

        var sanitized = SanitizeAppTrustRules(candidates, nowUtc);
        if (sanitized.Count == 0)
        {
            return 0;
        }

        var existingRules = Configuration.AppBlocker.AppTrustRules.ToList();
        var seen = existingRules.Select(r => r.CanonicalKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var added = 0;

        foreach (var rule in sanitized)
        {
            // Never auto-discover PublisherGlobal rules; keep auto-discovered rules strictly scoped.
            if (rule.Scope == AppTrustScope.PublisherGlobal)
            {
                continue;
            }

            if (seen.Add(rule.CanonicalKey))
            {
                existingRules.Add(rule);
                added++;
            }
        }

        if (added == 0)
        {
            return 0;
        }

        var nextAutoLearn = Configuration.AppBlocker.StrictAutoLearn;
        if (isStrictAutoLearnPreBaseline && nextAutoLearn.IsActive && !nextAutoLearn.IsPromotedToFullStrict)
        {
            nextAutoLearn = nextAutoLearn with
            {
                LastNewPreBaselineAppSeenUtc = nowUtc,
                AutoPromotedRuleCount = nextAutoLearn.AutoPromotedRuleCount + added
            };
        }

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with
            {
                AppTrustRules = existingRules,
                StrictAutoLearn = nextAutoLearn
            }
        };
        AppendAudit(nowUtc, AuditActionKind.AppliedImmediately, $"Auto-registered {added} app trust rule(s) via {sourceLabel}");
        return added;
    }

    /// <summary>
    /// Advances Strict Lockdown activity-based Auto-Learn timer and evaluates automatic promotion:
    /// 48h wall-clock + >= 8h active interactive desktop time + 6h quiet period (extends up to 7-day hard cap),
    /// requiring a healthy BootHealthCircuitBreaker (Decision 8).
    /// </summary>
    public (bool Updated, bool PromotedNow) AdvanceStrictAutoLearn(
        DateTimeOffset nowUtc,
        long deltaActiveInteractiveSeconds,
        bool circuitBreakerHealthy)
    {
        var ab = Configuration.AppBlocker;
        if (ab.EffectiveProtectionMode != AppProtectionMode.StrictLockdown ||
            !ab.StrictAutoLearn.IsActive ||
            ab.StrictAutoLearn.IsPromotedToFullStrict)
        {
            return (false, false);
        }

        var started = ab.StrictAutoLearn.StartedAtUtc ?? nowUtc;
        var lastNewSeen = ab.StrictAutoLearn.LastNewPreBaselineAppSeenUtc ?? started;
        var nextActiveSeconds = ab.StrictAutoLearn.ActiveInteractiveSeconds + Math.Max(0, deltaActiveInteractiveSeconds);
        var wallElapsed = nowUtc - started;
        var quietElapsed = nowUtc - lastNewSeen;

        var meetsStandardCriteria =
            wallElapsed >= TimeSpan.FromHours(48) &&
            nextActiveSeconds >= 8 * 3600 &&
            quietElapsed >= TimeSpan.FromHours(6);
        var meetsSevenDayCap = wallElapsed >= TimeSpan.FromDays(7);
        var healthy = circuitBreakerHealthy && BootCircuitBreaker?.IsTripped != true;

        if (healthy && (meetsStandardCriteria || meetsSevenDayCap))
        {
            Configuration = Configuration with
            {
                AppBlocker = ab with
                {
                    StrictAutoLearn = ab.StrictAutoLearn with
                    {
                        IsActive = false,
                        IsPromotedToFullStrict = true,
                        StartedAtUtc = started,
                        ActiveInteractiveSeconds = nextActiveSeconds,
                        PromotedAtUtc = nowUtc
                    }
                }
            };
            AppendAudit(nowUtc, AuditActionKind.AppliedImmediately,
                meetsSevenDayCap
                    ? "Strict Lockdown Auto-Learn promoted to full lockdown (7-day cap reached)"
                    : "Strict Lockdown Auto-Learn automatically promoted to full lockdown (48h + 8h active + 6h quiet)");
            return (true, true);
        }

        if (deltaActiveInteractiveSeconds > 0 || ab.StrictAutoLearn.StartedAtUtc is null)
        {
            Configuration = Configuration with
            {
                AppBlocker = ab with
                {
                    StrictAutoLearn = ab.StrictAutoLearn with
                    {
                        StartedAtUtc = started,
                        ActiveInteractiveSeconds = nextActiveSeconds
                    }
                }
            };
            return (true, false);
        }

        return (false, false);
    }

    /// <summary>
    /// Allows the user to manually promote Strict Lockdown Auto-Learn early ("Review &amp; Lock Now").
    /// Tightening action: always immediate!
    /// </summary>
    public (bool Succeeded, string Message) PromoteStrictLockdownNow(DateTimeOffset nowUtc)
    {
        var ab = Configuration.AppBlocker;
        if (ab.EffectiveProtectionMode != AppProtectionMode.StrictLockdown)
        {
            ApplyProtectionModeImmediate(AppProtectionMode.StrictLockdown, nowUtc);
            ab = Configuration.AppBlocker;
        }

        if (ab.StrictAutoLearn.IsPromotedToFullStrict)
        {
            return (true, "Strict Lockdown is already fully locked.");
        }

        Configuration = Configuration with
        {
            AppBlocker = ab with
            {
                ProtectionMode = AppProtectionMode.StrictLockdown,
                StrictAutoLearn = ab.StrictAutoLearn with
                {
                    IsActive = false,
                    IsPromotedToFullStrict = true,
                    StartedAtUtc = ab.StrictAutoLearn.StartedAtUtc ?? nowUtc,
                    PromotedAtUtc = nowUtc
                }
            }
        };
        AppendAudit(nowUtc, AuditActionKind.AppliedImmediately, "User promoted Strict Lockdown to full enforcement immediately");
        return (true, "Strict Lockdown is now fully locked — only approved apps can run.");
    }

    /// <summary>
    /// Tracks service restarts within the first 120s of a BootSessionId.
    /// If CoreGuard.Service crashes/restarts &gt;= 3 times within 120s of OS boot, trips Softened Safe Mode
    /// (demoting ONLY Tier 6 guards to AuditLearning while keeping DNS/WFP/Hosts/Browser/Anti-Tamper 100% enforced).
    /// </summary>
    public void MarkIntentionalRestart(DateTimeOffset nowUtc)
    {
        var current = BootCircuitBreaker ?? new BootCircuitBreakerState();
        BootCircuitBreaker = current with { LastIntentionalRestartUtc = nowUtc };
    }

    public bool ConsumeIntentionalRestartIfRecent(DateTimeOffset nowUtc, TimeSpan? window = null)
    {
        var current = BootCircuitBreaker;
        if (current?.LastIntentionalRestartUtc is not { } markedAt)
        {
            return false;
        }
        var maxWindow = window ?? TimeSpan.FromSeconds(90);
        var elapsed = nowUtc - markedAt;
        if (elapsed >= TimeSpan.Zero && elapsed <= maxWindow)
        {
            BootCircuitBreaker = current with { LastIntentionalRestartUtc = null };
            return true;
        }
        return false;
    }

    public bool RecordServiceBootStart(string bootSessionId, DateTimeOffset nowUtc, long uptimeMs)
    {
        if (ConsumeIntentionalRestartIfRecent(nowUtc))
        {
            return false;
        }
        var current = BootCircuitBreaker ?? new BootCircuitBreakerState();
        if (!string.Equals(current.BootSessionId, bootSessionId, StringComparison.Ordinal))
        {
            // New OS boot session: reset per-boot crash counter cleanly (keep IsTripped if previously tripped until user re-arms).
            BootCircuitBreaker = current with
            {
                BootSessionId = bootSessionId,
                ServiceCrashCountInBootWindow = uptimeMs <= 120_000 ? 1 : 0,
                LastServiceStartUtc = nowUtc
            };
            return false;
        }

        if (uptimeMs <= 120_000)
        {
            var nextCount = current.ServiceCrashCountInBootWindow + 1;
            var shouldTrip = nextCount >= 3 && !current.IsTripped;
            BootCircuitBreaker = current with
            {
                ServiceCrashCountInBootWindow = nextCount,
                LastServiceStartUtc = nowUtc,
                IsTripped = current.IsTripped || shouldTrip,
                TrippedAtUtc = shouldTrip ? nowUtc : current.TrippedAtUtc,
                TripReason = shouldTrip
                    ? $"CoreGuard.Service restarted {nextCount} times within 120s of boot — demoted Tier 6 app guards to Learning Mode for safety."
                    : current.TripReason
            };

            if (shouldTrip)
            {
                AppendAudit(nowUtc, AuditActionKind.TamperDefended,
                    "Boot Health Circuit Breaker tripped (service crash-loop in first 120s of boot)",
                    BootCircuitBreaker.TripReason);
                return true;
            }
        }
        else
        {
            BootCircuitBreaker = current with { LastServiceStartUtc = nowUtc };
        }

        return false;
    }

    public bool TripBootCircuitBreaker(
        string bootSessionId,
        string reason,
        IEnumerable<string>? offendingProcesses,
        DateTimeOffset nowUtc)
    {
        var current = BootCircuitBreaker ?? new BootCircuitBreakerState();
        var mergedOffenders = new List<string>(current.OffendingProcesses);
        if (offendingProcesses is not null)
        {
            foreach (var proc in offendingProcesses.Where(p => !string.IsNullOrWhiteSpace(p)))
            {
                if (!mergedOffenders.Contains(proc, StringComparer.OrdinalIgnoreCase) && mergedOffenders.Count < 16)
                {
                    mergedOffenders.Add(proc.Trim());
                }
            }
        }

        var newlyTripped = !current.IsTripped;
        BootCircuitBreaker = current with
        {
            BootSessionId = string.IsNullOrWhiteSpace(bootSessionId) ? current.BootSessionId : bootSessionId,
            IsTripped = true,
            TrippedAtUtc = current.TrippedAtUtc ?? nowUtc,
            TripReason = string.IsNullOrWhiteSpace(current.TripReason) ? reason : current.TripReason,
            OffendingProcesses = mergedOffenders
        };

        if (newlyTripped)
        {
            AppendAudit(nowUtc, AuditActionKind.TamperDefended,
                "Boot Health Circuit Breaker tripped — Tier 6 app guards demoted to Learning Mode",
                reason);
        }

        return newlyTripped;
    }

    public bool RearmBootCircuitBreaker(DateTimeOffset nowUtc)
    {
        var current = BootCircuitBreaker ?? new BootCircuitBreakerState();
        if (!current.IsTripped && current.ServiceCrashCountInBootWindow == 0 && current.OffendingProcesses.Count == 0)
        {
            return false;
        }

        BootCircuitBreaker = new BootCircuitBreakerState
        {
            BootSessionId = current.BootSessionId,
            ServiceCrashCountInBootWindow = 0,
            LastServiceStartUtc = current.LastServiceStartUtc,
            IsTripped = false,
            TrippedAtUtc = null,
            TripReason = null,
            OffendingProcesses = []
        };
        AppendAudit(nowUtc, AuditActionKind.AppliedImmediately, "Re-armed Boot Health Circuit Breaker (Tier 6 app guards restored)");
        return true;
    }

    public ChangeSubmissionResult SetDemoteAdminWhileLocked(bool enabled, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        if (Configuration.Shields.DemoteAdminWhileLocked == enabled)
        {
            return new ChangeSubmissionResult(true, null, "Admin demotion setting unchanged.");
        }

        if (enabled && Cooldown.PermitDirectTightening)
        {
            Configuration = Configuration with
            {
                Shields = Configuration.Shields with { DemoteAdminWhileLocked = true }
            };
            CancelPendingByKey("shields.demoteAdmin", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Enabled Temporary Standard-User Demotion");
            return new ChangeSubmissionResult(true, null, "Temporary Standard-User Demotion enabled.");
        }

        var minDelay = Configuration.Shields.AdminPrivilegeCustomDelay is { } adminDelay
            ? CooldownSettings.Clamp(adminDelay)
            : (TimeSpan?)null;
        return QueuePending(
            "shields.demoteAdmin",
            enabled ? "Enable Temporary Standard-User Demotion" : "Disable Temporary Standard-User Demotion",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(enabled, PolicyEngineJson.Options),
            now,
            minDelay);
    }

    public ChangeSubmissionResult SetOsTamperLocks(OsTamperLockOptions next, DateTimeOffset now)
    {
        EnsureDefined(next.CommandPromptLock, nameof(next.CommandPromptLock));
        PruneExpiredPendingChanges(now);
        var current = Configuration.Shields.OsTamperLocks;
        var normalized = next with
        {
            ExemptShellAndAdminTokens = CleanStringSet(next.ExemptShellAndAdminTokens),
            CustomBlockedProcessTokens = CleanStringSet(next.CustomBlockedProcessTokens)
        };

        var isLoosening =
            (current.DisableTaskManager && !normalized.DisableTaskManager) ||
            (current.DisableRegistryTools && !normalized.DisableRegistryTools) ||
            (current.CommandPromptLock != CommandPromptLockMode.Off &&
             (normalized.CommandPromptLock == CommandPromptLockMode.Off ||
              (current.CommandPromptLock == CommandPromptLockMode.BlockAll &&
               normalized.CommandPromptLock == CommandPromptLockMode.BlockInteractiveAllowScripts))) ||
            (current.HideRunDialog && !normalized.HideRunDialog) ||
            (current.DisableControlPanelAndSettings && !normalized.DisableControlPanelAndSettings) ||
            normalized.ExemptShellAndAdminTokens.Any(t => !current.ExemptShellAndAdminTokens.Contains(t)) ||
            current.CustomBlockedProcessTokens.Any(t => !normalized.CustomBlockedProcessTokens.Contains(t));

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with
            {
                Shields = Configuration.Shields with { OsTamperLocks = normalized }
            };
            RebaseOrCancelCompositePending("shields.osTamperLocks", current, normalized, MergeOsTamperLocksDelta, Equals, now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Updated optional OS Tamper Locks");
            return new ChangeSubmissionResult(true, null, "Optional OS Tamper Locks updated immediately.");
        }

        var mergedOsLocks = MergeCompositeLoosening("shields.osTamperLocks", current, normalized, MergeOsTamperLocksDelta);
        return QueuePending(
            "shields.osTamperLocks",
            "Relax optional OS Tamper Locks (TaskMgr/Regedit/CMD)",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(mergedOsLocks, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult SetAppLockerOptions(AppLockerOptions next, DateTimeOffset now)
    {
        EnsureDefined(next.Mode, nameof(next.Mode));
        PruneExpiredPendingChanges(now);
        var current = Configuration.Shields.AppLocker;
        var normalized = next with
        {
            CustomDenyPaths = CleanStringSet(next.CustomDenyPaths),
            CustomAllowPaths = CleanStringSet(next.CustomAllowPaths),
            CustomDenyHashes = next.CustomDenyHashes?.ToList() ?? [],
            CustomAllowPublisherNames = CleanStringSet(next.CustomAllowPublisherNames)
        };

        var isLoosening =
            normalized.Mode < current.Mode ||
            (current.BlockUnmanagedBrowsers && !normalized.BlockUnmanagedBrowsers) ||
            (current.BlockAlwaysBlockedApps && !normalized.BlockAlwaysBlockedApps) ||
            (current.BlockShellsAndAdminTools && !normalized.BlockShellsAndAdminTools) ||
            (current.QuarantineUserDirectories && !normalized.QuarantineUserDirectories) ||
            current.CustomDenyPaths.Any(p => !normalized.CustomDenyPaths.Contains(p)) ||
            current.CustomDenyHashes.Any(h => !normalized.CustomDenyHashes.Contains(h)) ||
            normalized.CustomAllowPaths.Any(p => !current.CustomAllowPaths.Contains(p)) ||
            normalized.CustomAllowPublisherNames.Any(p => !current.CustomAllowPublisherNames.Contains(p));

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with
            {
                Shields = Configuration.Shields with { AppLocker = normalized }
            };
            RebaseOrCancelCompositePending("shields.appLocker", current, normalized, MergeAppLockerDelta, Equals, now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Updated AppLocker pre-launch mode ({normalized.Mode})");
            return new ChangeSubmissionResult(true, null, $"AppLocker updated ({normalized.Mode}).");
        }

        var mergedAppLocker = MergeCompositeLoosening("shields.appLocker", current, normalized, MergeAppLockerDelta);
        return QueuePending(
            "shields.appLocker",
            $"Relax AppLocker policy (mode: {mergedAppLocker.Mode})",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(mergedAppLocker, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult RequestTemporaryAdminWindow(int durationMinutes, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        if (!Configuration.Shields.DemoteAdminWhileLocked)
        {
            return new ChangeSubmissionResult(true, null, "Admin demotion is not active.");
        }

        var clamped = Math.Clamp(durationMinutes, 5, 120);
        var minDelay = Configuration.Shields.AdminPrivilegeCustomDelay is { } adminDelay
            ? CooldownSettings.Clamp(adminDelay)
            : (TimeSpan?)null;
        return QueuePending(
            "shields.tempAdminWindow",
            $"Grant {clamped}-minute temporary Administrator window",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(clamped, PolicyEngineJson.Options),
            now,
            minDelay,
            autoApplyWhenReady: true);
    }

    public ChangeSubmissionResult ProtectFolder(string folderPath, string displayName, FolderProtectionMode mode, DateTimeOffset now)
    {
        EnsureDefined(mode, nameof(mode));
        PruneExpiredPendingChanges(now);
        if (!ResourceProtectionPolicy.IsSafeProtectableFolderPath(folderPath))
        {
            throw new ArgumentException($"Unsafe system or profile root path cannot be locked: {folderPath}", nameof(folderPath));
        }

        var normalized = folderPath.Trim().Replace('/', '\\').TrimEnd('\\');
        var existing = Configuration.ResourceProtection.ProtectedFolders.FirstOrDefault(
            f => string.Equals(f.Path, normalized, StringComparison.OrdinalIgnoreCase));

        var isLoosening = existing is not null && mode < existing.Mode;
        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            var next = Configuration.ResourceProtection.ProtectedFolders
                .Where(f => !string.Equals(f.Path, normalized, StringComparison.OrdinalIgnoreCase))
                .Append(new ProtectedFolderEntry { Path = normalized, DisplayName = displayName.Trim(), Mode = mode })
                .ToList();

            Configuration = Configuration with
            {
                ResourceProtection = Configuration.ResourceProtection with { ProtectedFolders = next }
            };
            CancelPendingByKey($"resource.folder.{normalized.ToLowerInvariant()}", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Protected folder {displayName} ({mode})");
            return new ChangeSubmissionResult(true, null, $"Protected folder {displayName}.");
        }

        return QueuePending(
            $"resource.folder.{normalized.ToLowerInvariant()}",
            $"Lower folder protection mode for {displayName} to {mode}",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(new ProtectedFolderEntry { Path = normalized, DisplayName = displayName.Trim(), Mode = mode }, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult SetDailyAllowance(DailyAllowanceConfig config, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var normalized = config.Normalized();
        var current = Configuration.AppBlocker.DailyAllowance;

        var isLoosening =
            (!current.Enabled && normalized.Enabled) ||
            (normalized.Enabled &&
             (normalized.DailyBudgetMinutes > current.DailyBudgetMinutes ||
              normalized.EligibleAppIdentifiers.Any(id => !current.EligibleAppIdentifiers.Contains(id))));

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            var nextLease = normalized.Enabled
                ? Configuration.AppBlocker.ActiveAllowanceLease
                : Configuration.AppBlocker.ActiveAllowanceLease with { ActiveUntil = null };

            Configuration = Configuration with
            {
                AppBlocker = Configuration.AppBlocker with
                {
                    DailyAllowance = normalized,
                    ActiveAllowanceLease = nextLease
                }
            };
            CancelPendingByKey("appBlocker.dailyAllowance", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Tightened Daily Allowance settings");
            return new ChangeSubmissionResult(true, null, "Daily Allowance updated.");
        }

        return QueuePending(
            "appBlocker.dailyAllowance",
            $"Update Daily Allowance ({normalized.DailyBudgetMinutes}m/day)",
            PolicyChangeSeverity.Standard,
            JsonSerializer.Serialize(normalized, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult StartAllowanceBreak(int requestedMinutes, DateTimeOffset localNow)
    {
        PruneExpiredPendingChanges(localNow);

        if (Configuration.AppBlocker.IsLocked(localNow))
        {
            return new ChangeSubmissionResult(false, null, "Daily Allowance breaks are disabled while Commitment Lock is active.");
        }

        var allowance = Configuration.AppBlocker.DailyAllowance;
        if (!allowance.Enabled || allowance.EligibleAppIdentifiers.Count == 0 || allowance.DailyBudgetMinutes <= 0)
        {
            return new ChangeSubmissionResult(false, null, "Daily Allowance is not configured or has zero budget.");
        }

        var todayKey = TemporaryAllowanceLease.ComputeDayKey(localNow);
        var lease = Configuration.AppBlocker.ActiveAllowanceLease;
        if (!string.Equals(lease.DayKey, todayKey, StringComparison.Ordinal))
        {
            lease = new TemporaryAllowanceLease { DayKey = todayKey, SecondsUsedToday = 0, ActiveUntil = null };
        }

        var remaining = Math.Max(0, (allowance.DailyBudgetMinutes * 60) - lease.SecondsUsedToday);
        if (lease.IsActive(localNow) && lease.ActiveUntil is { } currentUntil)
        {
            var unusedActiveSeconds = Math.Max(0, (int)Math.Floor((currentUntil - localNow).TotalSeconds));
            remaining += unusedActiveSeconds;
            lease = lease with { SecondsUsedToday = Math.Max(0, lease.SecondsUsedToday - unusedActiveSeconds) };
        }

        if (remaining <= 0)
        {
            return new ChangeSubmissionResult(false, null, "Daily Allowance budget is exhausted for today.");
        }

        var clampedMinutes = Math.Clamp(requestedMinutes, 1, 1440);
        var grantSeconds = Math.Min(clampedMinutes * 60, remaining);
        var updatedLease = lease with
        {
            DayKey = todayKey,
            SecondsUsedToday = lease.SecondsUsedToday + grantSeconds,
            ActiveUntil = localNow.AddSeconds(grantSeconds)
        };

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with { ActiveAllowanceLease = updatedLease }
        };

        AppendAudit(localNow, AuditActionKind.AppliedImmediately, $"Started {grantSeconds / 60}m Daily Allowance break");
        return new ChangeSubmissionResult(true, null, $"Allowance break active until {updatedLease.ActiveUntil:O}.");
    }

    public bool EndAllowanceBreakEarly(DateTimeOffset now)
    {
        if (!Configuration.AppBlocker.ActiveAllowanceLease.IsActive(now))
        {
            return false;
        }

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with
            {
                ActiveAllowanceLease = Configuration.AppBlocker.ActiveAllowanceLease with { ActiveUntil = null }
            }
        };

        AppendAudit(now, AuditActionKind.AppliedImmediately, "Ended Daily Allowance break early");
        return true;
    }

    public ChangeSubmissionResult RequestUninstall(DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        if (IsUninstallAuthorized)
        {
            return new ChangeSubmissionResult(true, null, "Uninstall is already authorized.");
        }

        if (!Configuration.HasActiveRestrictions)
        {
            UninstallAuthorizedAt = now;
            AppendAudit(now, AuditActionKind.UninstallAuthorized, "Authorized uninstall (no active restrictions)");
            return new ChangeSubmissionResult(true, null, "Uninstall authorized immediately.");
        }

        return QueuePending(
            "system.uninstall",
            "Authorize CoreVeto Uninstall",
            PolicyChangeSeverity.Critical,
            "{}",
            now);
    }

    public ConfirmationResult ConfirmPendingChange(Guid changeId, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);

        if (Configuration.AppBlocker.IsLocked(now))
        {
            return new ConfirmationResult(
                false,
                null,
                $"Commitment Lock is active until {Configuration.AppBlocker.LockedUntil:O}.");
        }

        var index = PendingChanges.FindIndex(c => c.Id == changeId);
        if (index < 0)
        {
            return new ConfirmationResult(false, null, "Pending change not found.");
        }

        var pending = PendingChanges[index];
        if (!pending.IsReady(now))
        {
            return new ConfirmationResult(false, null, $"Pending change is not ready until {pending.ReadyAt:O}.");
        }

        PendingChanges.RemoveAt(index);
        ApplyPendingPayload(pending, now);
        var auditKind = pending.DeduplicationKey == "system.uninstall"
            ? AuditActionKind.UninstallAuthorized
            : AuditActionKind.ConfirmedPending;
        AppendAudit(now, auditKind, pending.Summary);
        return new ConfirmationResult(true, pending, "Pending change confirmed.");
    }

    public ConfirmationResult OverridePendingChangeWithPasscode(Guid changeId, string passcode, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);

        if (PasscodeDigest is null)
        {
            return new ConfirmationResult(false, null, "No emergency passcode is configured.");
        }

        if (PasscodeLockoutUntil is { } lockUntil && now < lockUntil)
        {
            var remainingMins = Math.Max(1, (int)Math.Ceiling((lockUntil - now).TotalMinutes));
            return new ConfirmationResult(false, null, $"Too many failed passcode attempts. Try again in {remainingMins} min.");
        }

        if (!PasscodeDigest.Verify(passcode))
        {
            FailedPasscodeAttempts++;
            if (FailedPasscodeAttempts >= 5)
            {
                PasscodeLockoutUntil = now.AddMinutes(15);
                FailedPasscodeAttempts = 0;
                AppendAudit(now, AuditActionKind.OverrideFailedInvalidPasscode, "Locked emergency passcode overrides for 15 minutes after 5 failed attempts");
                return new ConfirmationResult(false, null, "Invalid emergency passcode. Override locked for 15 minutes.");
            }

            AppendAudit(now, AuditActionKind.OverrideFailedInvalidPasscode, $"Failed override attempt for {changeId}");
            return new ConfirmationResult(false, null, "Invalid emergency passcode.");
        }

        FailedPasscodeAttempts = 0;
        PasscodeLockoutUntil = null;
        if (PasscodeDigest.Version < PasscodeDigest.CurrentVersion)
        {
            PasscodeDigest = PasscodeDigest.Create(passcode);
        }

        var index = PendingChanges.FindIndex(c => c.Id == changeId);
        if (index < 0)
        {
            return new ConfirmationResult(false, null, "Pending change not found.");
        }

        var pending = PendingChanges[index];
        PendingChanges.RemoveAt(index);
        ApplyPendingPayload(pending, now);
        var auditKind = pending.DeduplicationKey == "system.uninstall"
            ? AuditActionKind.UninstallAuthorized
            : AuditActionKind.OverriddenWithPasscode;
        AppendAudit(now, auditKind, pending.Summary);
        return new ConfirmationResult(true, pending, "Pending change overridden with emergency passcode.");
    }

    public ChangeSubmissionResult SetAccountabilitySettings(AccountabilitySettings next, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var normalized = (next ?? new AccountabilitySettings()).Normalized();

        if (normalized.HasCustodian && !CustodianCrypto.ValidatePublicKeyBase64(normalized.CustodianPublicKeyBase64, out _))
        {
            throw new ArgumentException("Custodian public key must be a valid Base64-encoded 65-byte P-256 X9.63 key.");
        }

        if (normalized.HasWitnessWebhook && !WitnessWebhookValidator.ValidateHttpsUrl(normalized.WitnessWebhookUrl, out var validUrl, out var urlErr))
        {
            throw new ArgumentException(urlErr);
        }
        else if (normalized.HasWitnessWebhook)
        {
            WitnessWebhookValidator.ValidateHttpsUrl(normalized.WitnessWebhookUrl, out var cleanedUrl, out _);
            normalized = normalized with { WitnessWebhookUrl = cleanedUrl };
        }

        var current = (Configuration.Accountability ?? new AccountabilitySettings()).Normalized();

        var isLoosening =
            (current.HasCustodian && !string.Equals(current.CustodianPublicKeyBase64, normalized.CustodianPublicKeyBase64, StringComparison.Ordinal)) ||
            (current.HasWitnessWebhook && !string.Equals(current.WitnessWebhookUrl, normalized.WitnessWebhookUrl, StringComparison.Ordinal)) ||
            (current.HasWitnessWebhook && current.WitnessNotifyOnTamper && !normalized.WitnessNotifyOnTamper) ||
            (current.HasWitnessWebhook && current.WitnessNotifyOnCooldown && !normalized.WitnessNotifyOnCooldown) ||
            (current.HasWitnessWebhook && current.WitnessNotifyOnOverride && !normalized.WitnessNotifyOnOverride) ||
            (current.HasWitnessWebhook && current.WitnessNotifyOnUninstall && !normalized.WitnessNotifyOnUninstall) ||
            normalized.CooldownReflectionSeconds < current.CooldownReflectionSeconds ||
            (current.CooldownReflectionSeconds > 0 && !current.CooldownReflectionCriticalOnly && normalized.CooldownReflectionCriticalOnly);

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with { Accountability = normalized };
            CancelPendingByKey("accountability.settings", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Updated Accountability, Alert & Unlock Pause settings");
            return new ChangeSubmissionResult(true, null, "Accountability settings applied immediately.");
        }

        return QueuePending(
            "accountability.settings",
            "Relax Accountability, Custodian, or Witness settings",
            PolicyChangeSeverity.Critical,
            JsonSerializer.Serialize(normalized, PolicyEngineJson.Options),
            now);
    }

    public ConfirmationResult OverridePendingChangeWithCustodianToken(Guid changeId, string token, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var acct = (Configuration.Accountability ?? new AccountabilitySettings()).Normalized();
        if (!acct.HasCustodian)
        {
            return new ConfirmationResult(false, null, "No offline P-256 Custodian key is enrolled.");
        }

        if (PasscodeLockoutUntil is { } lockUntil && now < lockUntil)
        {
            var remainingMins = Math.Max(1, (int)Math.Ceiling((lockUntil - now).TotalMinutes));
            return new ConfirmationResult(false, null, $"Too many failed override attempts. Try again in {remainingMins} min.");
        }

        if (!CustodianCrypto.VerifyUnlockToken(token, changeId, acct.CustodianPublicKeyBase64, now, out var verifyErr))
        {
            FailedPasscodeAttempts++;
            if (FailedPasscodeAttempts >= 5)
            {
                PasscodeLockoutUntil = now.AddMinutes(15);
                FailedPasscodeAttempts = 0;
                AppendAudit(now, AuditActionKind.OverrideFailedInvalidPasscode, "Locked overrides for 15 minutes after 5 failed attempts");
                return new ConfirmationResult(false, null, $"{verifyErr} Overrides locked for 15 minutes.");
            }

            AppendAudit(now, AuditActionKind.OverrideFailedInvalidPasscode, $"Failed Custodian override for {changeId}");
            return new ConfirmationResult(false, null, verifyErr);
        }

        FailedPasscodeAttempts = 0;
        PasscodeLockoutUntil = null;

        var index = PendingChanges.FindIndex(c => c.Id == changeId);
        if (index < 0)
        {
            return new ConfirmationResult(false, null, "Pending change not found.");
        }

        var pending = PendingChanges[index];
        PendingChanges.RemoveAt(index);
        ApplyPendingPayload(pending, now);
        var auditKind = pending.DeduplicationKey == "system.uninstall"
            ? AuditActionKind.UninstallAuthorized
            : AuditActionKind.OverriddenWithCustodian;
        AppendAudit(now, auditKind, pending.Summary);
        return new ConfirmationResult(true, pending, "Pending change overridden with offline Custodian token.");
    }

    public void RecordLocalReflectionNote(Guid changeId, string note, DateTimeOffset now)
    {
        var trimmed = (note ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return;
        }

        if (trimmed.Length > AccountabilitySettings.MaxCommitmentNoteLength)
        {
            trimmed = trimmed[..AccountabilitySettings.MaxCommitmentNoteLength];
        }

        AppendAudit(now, AuditActionKind.ReflectionNoteRecorded, $"Local reflection note saved for {changeId}", trimmed);
    }

    public bool CancelPendingChange(Guid changeId, DateTimeOffset now)
    {
        var index = PendingChanges.FindIndex(c => c.Id == changeId);
        if (index < 0)
        {
            return false;
        }

        var pending = PendingChanges[index];
        PendingChanges.RemoveAt(index);
        AppendAudit(now, AuditActionKind.CancelledPending, pending.Summary);
        return true;
    }

    /// <summary>
    /// Exports a secret-free backup payload (never includes PasscodeDigest or recovery lockbox data).
    /// </summary>
    public CoreGuardBackupPayload ExportBackup(DateTimeOffset now) => new()
    {
        SchemaVersion = CoreGuardBackupPayload.CurrentSchemaVersion,
        ExportedAt = now,
        Configuration = Configuration,
        Cooldown = Cooldown
    };

    /// <summary>
    /// Automatically applies any ready PendingChanges flagged with AutoApplyWhenReady
    /// (temporary admin windows, app/folder update windows) unless Commitment Lock is active.
    /// </summary>
    public int ApplyReadyAutoPendingChanges(DateTimeOffset now)
    {
        if (Configuration.AppBlocker.IsLocked(now))
        {
            return 0;
        }

        var readyAuto = PendingChanges
            .Where(c => c.AutoApplyWhenReady && c.IsReady(now))
            .ToList();
        if (readyAuto.Count == 0)
        {
            return 0;
        }

        foreach (var item in readyAuto)
        {
            PendingChanges.Remove(item);
            ApplyPendingPayload(item, now);
            AppendAudit(now, AuditActionKind.ConfirmedPending, $"{item.Summary} (auto-applied)");
        }

        return readyAuto.Count;
    }

    public ChangeSubmissionResult SetBlockNotificationMode(BlockNotificationMode mode, DateTimeOffset now)
    {
        Configuration = Configuration with { BlockNotificationMode = Enum.IsDefined(mode) ? mode : BlockNotificationMode.Compact };
        return new ChangeSubmissionResult(true, null, $"Block notifications set to {Configuration.BlockNotificationMode}.");
    }

    /// <summary>
    /// Imports a secret-free backup with strict cooldown asymmetry:
    /// tightening diffs apply immediately; loosening diffs queue into PendingChanges.
    /// </summary>
    public BackupImportResult ImportBackup(CoreGuardBackupPayload backup, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(backup);
        if (backup.Configuration is null || backup.Cooldown is null)
        {
            throw new ArgumentException("Backup payload is missing Configuration or Cooldown.", nameof(backup));
        }

        // Normalize nested null collections/objects before diffing so malformed backups cannot NRE.
        var tempEngine = new PolicyEngine { Configuration = backup.Configuration, Cooldown = backup.Cooldown };
        tempEngine.NormalizeAfterDeserialization();
        var incomingCfg = tempEngine.Configuration;
        var incomingCooldown = tempEngine.Cooldown;

        var applied = 0;
        var queued = 0;

        void Track(ChangeSubmissionResult res)
        {
            if (res.AppliedImmediately)
            {
                applied++;
            }
            else if (res.QueuedChange is not null)
            {
                queued++;
            }
        }

        if (incomingCooldown != Cooldown)
        {
            Track(SetCooldownSettings(
                incomingCooldown.StandardDelay,
                incomingCooldown.CriticalMinimumDelay,
                incomingCooldown.PermitDirectTightening,
                now));
        }

        var incomingDns = incomingCfg.Dns;
        var currentDns = Configuration.Dns;

        // Configure provider, allowlist, options, and custom overrides BEFORE enabling DNS / AllowlistOnly
        // so valid imported presets & allowlists are not falsely queued behind 4-hour Critical cooldowns.
        if (!incomingDns.AllowedDomains.SetEquals(currentDns.AllowedDomains))
        {
            Track(SetDnsAllowedDomains([.. incomingDns.AllowedDomains], now));
        }

        if (incomingDns.Provider != currentDns.Provider &&
            incomingDns.Provider.TryValidate(out _))
        {
            Track(SetDnsProvider(incomingDns.Provider, now));
        }

        if (incomingDns.DisableSmartMultiHomedNameResolution != currentDns.DisableSmartMultiHomedNameResolution ||
            incomingDns.CaptivePortalBypassAllowed != currentDns.CaptivePortalBypassAllowed ||
            incomingDns.AutoBindInterfaceDns != currentDns.AutoBindInterfaceDns ||
            incomingDns.EnforceSafeSearchAtDns != currentDns.EnforceSafeSearchAtDns ||
            incomingCfg.RemoteLists.Enabled != Configuration.RemoteLists.Enabled ||
            incomingDns.BlockQuicAndDohBypassIps != currentDns.BlockQuicAndDohBypassIps ||
            incomingDns.BlockVpnTunnelPorts != currentDns.BlockVpnTunnelPorts ||
            incomingDns.AllowQuicCompatibilityOptOut != currentDns.AllowQuicCompatibilityOptOut)
        {
            Track(SetDnsOptions(
                incomingDns.DisableSmartMultiHomedNameResolution,
                incomingDns.CaptivePortalBypassAllowed,
                incomingDns.AutoBindInterfaceDns,
                incomingDns.EnforceSafeSearchAtDns,
                incomingCfg.RemoteLists.Enabled,
                now,
                incomingDns.BlockQuicAndDohBypassIps,
                incomingDns.BlockVpnTunnelPorts,
                incomingDns.AllowQuicCompatibilityOptOut));
        }

        if (incomingDns.WfpPortBlockEnabled != currentDns.WfpPortBlockEnabled)
        {
            if ((incomingDns.WfpPortBlockEnabled && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
            {
                Configuration = Configuration with { Dns = Configuration.Dns with { WfpPortBlockEnabled = incomingDns.WfpPortBlockEnabled } };
                applied++;
            }
            else
            {
                Track(QueuePending(
                    "backup.dns.wfpPortBlock",
                    incomingDns.WfpPortBlockEnabled
                        ? "Enable WFP DNS/QUIC port block from backup import"
                        : "Disable WFP DNS/QUIC port block from backup import",
                    PolicyChangeSeverity.Critical,
                    JsonSerializer.Serialize(incomingDns.WfpPortBlockEnabled, PolicyEngineJson.Options),
                    now));
            }
        }

        if (!incomingDns.CustomOverrides.SequenceEqual(currentDns.CustomOverrides))
        {
            Track(SetDnsCustomOverrides(incomingDns.CustomOverrides, now));
        }

        if (!incomingDns.NetworkBlockedAppPaths.SetEquals(currentDns.NetworkBlockedAppPaths))
        {
            Track(SetNetworkBlockedApps([.. incomingDns.NetworkBlockedAppPaths], now));
        }

        if (incomingDns.Enabled != Configuration.Dns.Enabled)
        {
            Track(SetDnsEnabled(incomingDns.Enabled, now));
        }

        if (incomingDns.FirewallMode != Configuration.Dns.FirewallMode)
        {
            Track(SetFirewallMode(incomingDns.FirewallMode, now));
        }

        // Apply tightenings on RemoteLists immediately, and queue any loosenings behind Critical cooldown.
        var curRemote = Configuration.RemoteLists;
        var incRemote = incomingCfg.RemoteLists;
        var remoteTightened =
            (!curRemote.AutoSyncEnabled && incRemote.AutoSyncEnabled) ||
            incRemote.AutoSyncIntervalHours < curRemote.AutoSyncIntervalHours ||
            (!curRemote.SyncAdultFeeds && incRemote.SyncAdultFeeds) ||
            (!curRemote.SyncProxyFeeds && incRemote.SyncProxyFeeds) ||
            (!curRemote.SyncAiNsfwFeeds && incRemote.SyncAiNsfwFeeds) ||
            (!curRemote.SyncAnonViewerFeeds && incRemote.SyncAnonViewerFeeds) ||
            incRemote.SearchEngineFeedMode > curRemote.SearchEngineFeedMode ||
            (!curRemote.SyncUnmanagedProxyBrowsers && incRemote.SyncUnmanagedProxyBrowsers) ||
            (!curRemote.SyncHageziDohBypassIps && incRemote.SyncHageziDohBypassIps) ||
            (!curRemote.SyncHageziMultiPro && incRemote.SyncHageziMultiPro) ||
            (!curRemote.SyncHageziGambling && incRemote.SyncHageziGambling) ||
            (!curRemote.SyncHageziThreatIntel && incRemote.SyncHageziThreatIntel) ||
            (!curRemote.SyncOisdBig && incRemote.SyncOisdBig);
        var remoteLoosened =
            (curRemote.AutoSyncEnabled && !incRemote.AutoSyncEnabled) ||
            incRemote.AutoSyncIntervalHours > curRemote.AutoSyncIntervalHours ||
            (curRemote.SyncAdultFeeds && !incRemote.SyncAdultFeeds) ||
            (curRemote.SyncProxyFeeds && !incRemote.SyncProxyFeeds) ||
            (curRemote.SyncAiNsfwFeeds && !incRemote.SyncAiNsfwFeeds) ||
            (curRemote.SyncAnonViewerFeeds && !incRemote.SyncAnonViewerFeeds) ||
            incRemote.SearchEngineFeedMode < curRemote.SearchEngineFeedMode ||
            (curRemote.SyncUnmanagedProxyBrowsers && !incRemote.SyncUnmanagedProxyBrowsers) ||
            (curRemote.SyncHageziDohBypassIps && !incRemote.SyncHageziDohBypassIps) ||
            (curRemote.SyncHageziMultiPro && !incRemote.SyncHageziMultiPro) ||
            (curRemote.SyncHageziGambling && !incRemote.SyncHageziGambling) ||
            (curRemote.SyncHageziThreatIntel && !incRemote.SyncHageziThreatIntel) ||
            (curRemote.SyncOisdBig && !incRemote.SyncOisdBig);

        if (remoteTightened || (!remoteLoosened && incRemote != curRemote))
        {
            var tightenedRemote = curRemote with
            {
                AutoSyncEnabled = curRemote.AutoSyncEnabled || incRemote.AutoSyncEnabled,
                AutoSyncIntervalHours = Math.Min(curRemote.AutoSyncIntervalHours, Math.Max(1, incRemote.AutoSyncIntervalHours)),
                SyncAdultFeeds = curRemote.SyncAdultFeeds || incRemote.SyncAdultFeeds,
                SyncProxyFeeds = curRemote.SyncProxyFeeds || incRemote.SyncProxyFeeds,
                SyncAiNsfwFeeds = curRemote.SyncAiNsfwFeeds || incRemote.SyncAiNsfwFeeds,
                SyncAnonViewerFeeds = curRemote.SyncAnonViewerFeeds || incRemote.SyncAnonViewerFeeds,
                SearchEngineFeedMode = incRemote.SearchEngineFeedMode > curRemote.SearchEngineFeedMode ? incRemote.SearchEngineFeedMode : curRemote.SearchEngineFeedMode,
                SyncUnmanagedProxyBrowsers = curRemote.SyncUnmanagedProxyBrowsers || incRemote.SyncUnmanagedProxyBrowsers,
                SyncHageziDohBypassIps = curRemote.SyncHageziDohBypassIps || incRemote.SyncHageziDohBypassIps,
                SyncHageziMultiPro = curRemote.SyncHageziMultiPro || incRemote.SyncHageziMultiPro,
                SyncHageziGambling = curRemote.SyncHageziGambling || incRemote.SyncHageziGambling,
                SyncHageziThreatIntel = curRemote.SyncHageziThreatIntel || incRemote.SyncHageziThreatIntel,
                SyncOisdBig = curRemote.SyncOisdBig || incRemote.SyncOisdBig
            };
            if (tightenedRemote != curRemote)
            {
                if (Cooldown.PermitDirectTightening || !Configuration.HasActiveRestrictions)
                {
                    Configuration = Configuration with { RemoteLists = tightenedRemote };
                    applied++;
                }
                else if (!remoteLoosened)
                {
                    Track(QueuePending(
                        "backup.remoteLists",
                        "Update remote blocklist feed settings from backup import",
                        PolicyChangeSeverity.Standard,
                        JsonSerializer.Serialize(tightenedRemote, PolicyEngineJson.Options),
                        now));
                }
            }
        }

        if (remoteLoosened)
        {
            var targetRemote = Configuration.RemoteLists with
            {
                AutoSyncEnabled = incRemote.AutoSyncEnabled,
                AutoSyncIntervalHours = incRemote.AutoSyncIntervalHours,
                SyncAdultFeeds = incRemote.SyncAdultFeeds,
                SyncProxyFeeds = incRemote.SyncProxyFeeds,
                SyncAiNsfwFeeds = incRemote.SyncAiNsfwFeeds,
                SyncAnonViewerFeeds = incRemote.SyncAnonViewerFeeds,
                SearchEngineFeedMode = incRemote.SearchEngineFeedMode,
                SyncUnmanagedProxyBrowsers = incRemote.SyncUnmanagedProxyBrowsers,
                SyncHageziDohBypassIps = incRemote.SyncHageziDohBypassIps,
                SyncHageziMultiPro = incRemote.SyncHageziMultiPro,
                SyncHageziGambling = incRemote.SyncHageziGambling,
                SyncHageziThreatIntel = incRemote.SyncHageziThreatIntel,
                SyncOisdBig = incRemote.SyncOisdBig
            };
            if (!Configuration.HasActiveRestrictions)
            {
                Configuration = Configuration with { RemoteLists = targetRemote };
                applied++;
            }
            else
            {
                Track(QueuePending(
                    "backup.remoteLists",
                    "Relax remote blocklist feed settings from backup import",
                    PolicyChangeSeverity.Critical,
                    JsonSerializer.Serialize(targetRemote, PolicyEngineJson.Options),
                    now));
            }
        }

        if (incomingCfg.Shields.DemoteAdminWhileLocked != Configuration.Shields.DemoteAdminWhileLocked)
        {
            Track(SetDemoteAdminWhileLocked(incomingCfg.Shields.DemoteAdminWhileLocked, now));
        }

        // Sync Independent Block Sets through SEC-07 cooldown checks.
        var incomingBlockSets = (incomingCfg.AppBlocker.IndependentBlockSets ?? [])
            .Where(bs => bs is not null)
            .Select(bs => bs.Normalized())
            .ToList();
        var incomingBlockSetIds = incomingBlockSets.Select(bs => bs.Id).ToHashSet();
        foreach (var bs in incomingBlockSets)
        {
            var existing = Configuration.AppBlocker.IndependentBlockSets.FirstOrDefault(e => e.Id == bs.Id);
            if (existing is null || !existing.Equals(bs))
            {
                Track(UpsertIndependentBlockSet(bs, now));
            }
        }

        foreach (var curBs in Configuration.AppBlocker.IndependentBlockSets.ToList())
        {
            if (!incomingBlockSetIds.Contains(curBs.Id))
            {
                Track(RemoveIndependentBlockSet(curBs.Id, now));
            }
        }

        // Preserve existing per-domain import behavior for WebFilter.BlockedDomains while also
        // honoring PermitDirectTightening and HasActiveRestrictions.
        var addedDomains = incomingCfg.WebFilter.BlockedDomains
            .Where(d => !Configuration.WebFilter.BlockedDomains.Contains(d))
            .ToList();
        if (addedDomains.Count > 0)
        {
            if (Cooldown.PermitDirectTightening || !Configuration.HasActiveRestrictions)
            {
                var merged = new HashSet<string>(Configuration.WebFilter.BlockedDomains, StringComparer.OrdinalIgnoreCase);
                merged.UnionWith(addedDomains);
                Configuration = Configuration with
                {
                    WebFilter = Configuration.WebFilter with { BlockedDomains = merged }
                };
                applied++;
            }
            else
            {
                Track(QueuePending(
                    "backup.webFilter.addDomains",
                    $"Add {addedDomains.Count} blocked domain(s) from backup import",
                    PolicyChangeSeverity.Standard,
                    JsonSerializer.Serialize(addedDomains, PolicyEngineJson.Options),
                    now));
            }
        }

        var removedDomains = Configuration.WebFilter.BlockedDomains
            .Where(d => !incomingCfg.WebFilter.BlockedDomains.Contains(d))
            .ToList();
        if (removedDomains.Count > 0)
        {
            if (!Configuration.HasActiveRestrictions)
            {
                var remaining = new HashSet<string>(Configuration.WebFilter.BlockedDomains, StringComparer.OrdinalIgnoreCase);
                remaining.ExceptWith(removedDomains);
                Configuration = Configuration with
                {
                    WebFilter = Configuration.WebFilter with { BlockedDomains = remaining }
                };
                applied++;
            }
            else
            {
                Track(QueuePending(
                    "backup.webFilter.removeDomains",
                    $"Remove {removedDomains.Count} blocked domain(s) from backup import",
                    PolicyChangeSeverity.Critical,
                    JsonSerializer.Serialize(removedDomains, PolicyEngineJson.Options),
                    now));
            }
        }

        var incomingWfNoDomains = incomingCfg.WebFilter with
        {
            BlockedDomains = Configuration.WebFilter.BlockedDomains
        };
        if (incomingWfNoDomains != Configuration.WebFilter)
        {
            Track(SetWebFilter(incomingWfNoDomains, now));
        }

        if (incomingCfg.BrowserHardening != Configuration.BrowserHardening)
        {
            Track(SetBrowserHardening(incomingCfg.BrowserHardening, now));
        }

        var incomingAb = incomingCfg.AppBlocker;
        var curAb = Configuration.AppBlocker;

        foreach (var existingWs in curAb.DeveloperWorkspaces.ToList())
        {
            if (!incomingAb.DeveloperWorkspaces.Any(w => string.Equals(w.FolderPath, existingWs.FolderPath, StringComparison.OrdinalIgnoreCase)) &&
                RemoveDeveloperWorkspace(existingWs.FolderPath, now))
            {
                applied++;
            }
        }

        foreach (var incomingWs in incomingAb.DeveloperWorkspaces)
        {
            if (AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(incomingWs.FolderPath) &&
                !Configuration.AppBlocker.DeveloperWorkspaces.Any(w => string.Equals(w.FolderPath, incomingWs.FolderPath, StringComparison.OrdinalIgnoreCase)))
            {
                Track(AddDeveloperWorkspace(incomingWs.FolderPath, incomingWs.DisplayName, now));
            }
        }

        // When promoting from Off -> SmartProtection, promote BEFORE SetAppBlocker so KeepOffline applies cleanly
        // without EffectiveProtectionMode forcing a false BlockCompletely -> KeepOffline Critical cooldown.
        if (curAb.EffectiveProtectionMode == AppProtectionMode.Off &&
            incomingAb.ProtectionMode is AppProtectionMode.SmartProtection &&
            incomingAb.BlockUnsignedOrTamperedApps &&
            incomingAb.UnsignedGuardMode == GuardEnforcementMode.Enforce)
        {
            Track(SetAppProtectionMode(AppProtectionMode.SmartProtection, now));
            curAb = Configuration.AppBlocker;
        }

        if (incomingAb.NewAppGuard != curAb.NewAppGuard ||
            incomingAb.FocusModeEnabled != curAb.FocusModeEnabled ||
            incomingAb.BlockUnsignedOrTamperedApps != curAb.BlockUnsignedOrTamperedApps ||
            incomingAb.EffectiveUnsignedGuardMode != curAb.EffectiveUnsignedGuardMode ||
            incomingAb.UnsignedScope != curAb.UnsignedScope ||
            incomingAb.EffectiveNewAppGuardEnforcementMode != curAb.EffectiveNewAppGuardEnforcementMode ||
            incomingAb.LearningWindowPreset != curAb.LearningWindowPreset ||
            !incomingAb.AlwaysBlockedAppIdentifiers.SetEquals(curAb.AlwaysBlockedAppIdentifiers) ||
            !incomingAb.BlockedAppIdentifiers.SetEquals(curAb.BlockedAppIdentifiers) ||
            !incomingAb.ApprovedAppIdentifiers.SetEquals(curAb.ApprovedAppIdentifiers) ||
            !incomingAb.AppTrustRules.SequenceEqual(curAb.AppTrustRules))
        {
            // When tightening into LockCompletely from an unenforced New-App Guard state, stage incoming AppTrustRules
            // first so trusted baseline/inbox entries survive before the LockCompletely gate closes.
            if (incomingAb.NewAppGuard == NewAppGuardMode.LockCompletely &&
                curAb.NewAppGuard != NewAppGuardMode.LockCompletely &&
                curAb.EffectiveNewAppGuardEnforcementMode != GuardEnforcementMode.Enforce &&
                !incomingAb.AppTrustRules.SequenceEqual(curAb.AppTrustRules))
            {
                Track(SetAppBlocker(
                    new Ipc.AppBlockerUpdateDto(
                        curAb.NewAppGuard,
                        [.. incomingAb.AlwaysBlockedAppIdentifiers],
                        [.. incomingAb.BlockedAppIdentifiers],
                        [.. incomingAb.ApprovedAppIdentifiers],
                        incomingAb.FocusModeEnabled,
                        incomingAb.BlockUnsignedOrTamperedApps,
                        incomingAb.EffectiveUnsignedGuardMode,
                        incomingAb.UnsignedScope,
                        curAb.EffectiveNewAppGuardEnforcementMode,
                        incomingAb.LearningWindowPreset,
                        incomingAb.AppTrustRules.ToList()),
                    now));
            }

            Track(SetAppBlocker(
                new Ipc.AppBlockerUpdateDto(
                    incomingAb.NewAppGuard,
                    [.. incomingAb.AlwaysBlockedAppIdentifiers],
                    [.. incomingAb.BlockedAppIdentifiers],
                    [.. incomingAb.ApprovedAppIdentifiers],
                    incomingAb.FocusModeEnabled,
                    incomingAb.BlockUnsignedOrTamperedApps,
                    incomingAb.EffectiveUnsignedGuardMode,
                    incomingAb.UnsignedScope,
                    incomingAb.EffectiveNewAppGuardEnforcementMode,
                    incomingAb.LearningWindowPreset,
                    incomingAb.AppTrustRules.ToList()),
                now));
        }

        if (incomingAb.ProtectionMode is { } targetProtectionMode &&
            targetProtectionMode != Configuration.AppBlocker.ProtectionMode)
        {
            Track(SetAppProtectionMode(targetProtectionMode, now));
        }

        if (incomingAb.DailySchedule != curAb.DailySchedule)
        {
            Track(SetDailySchedule(incomingAb.DailySchedule, now));
        }

        if (incomingAb.DailyAllowance != curAb.DailyAllowance)
        {
            Track(SetDailyAllowance(incomingAb.DailyAllowance, now));
        }

        var effectiveIncomingUnknownBehavior = incomingAb.UnknownSignedAppBehavior
            ?? (incomingAb.EffectiveProtectionMode is AppProtectionMode.SmartProtection or AppProtectionMode.StrictLockdown
                ? UnknownSignedAppHandling.BlockCompletely
                : (UnknownSignedAppHandling?)null);
        if (effectiveIncomingUnknownBehavior is { } incomingUnknownBehavior &&
            incomingUnknownBehavior != (Configuration.AppBlocker.UnknownSignedAppBehavior ?? UnknownSignedAppHandling.BlockCompletely))
        {
            Track(SetUnknownSignedAppBehavior(incomingUnknownBehavior, now));
        }

        if (incomingAb.SmartQuarantineScope != Configuration.AppBlocker.SmartQuarantineScope)
        {
            Track(SetSmartQuarantineScope(incomingAb.SmartQuarantineScope, now));
        }

        var inSh = incomingCfg.Shields;
        var curSh = Configuration.Shields;
        if (inSh.ServiceDaclHardeningEnabled != curSh.ServiceDaclHardeningEnabled ||
            inSh.SafeModeRegistrationEnabled != curSh.SafeModeRegistrationEnabled ||
            inSh.SystemTimeAndAuthProtectionEnabled != curSh.SystemTimeAndAuthProtectionEnabled ||
            inSh.BlockShellsAndAdminToolsWhenLocked != curSh.BlockShellsAndAdminToolsWhenLocked ||
            inSh.LockEnforcementFilesImmutable != curSh.LockEnforcementFilesImmutable ||
            inSh.BlockVpnAndProxyAppsWhenLocked != curSh.BlockVpnAndProxyAppsWhenLocked ||
            inSh.ProtectSensitiveSettingsPanesWhenLocked != curSh.ProtectSensitiveSettingsPanesWhenLocked ||
            !inSh.BlockedSettingsItems.SetEquals(curSh.BlockedSettingsItems) ||
            inSh.BlockVirtualizationAndWslWhenLocked != curSh.BlockVirtualizationAndWslWhenLocked ||
            inSh.CliSelfProtectionLevel != curSh.CliSelfProtectionLevel ||
            inSh.BlockUsbBootAndDiskToolsWhenLocked != curSh.BlockUsbBootAndDiskToolsWhenLocked ||
            inSh.BlockRemovableUsbStorageWhenLocked != curSh.BlockRemovableUsbStorageWhenLocked ||
            inSh.ProtectRecoveryAndBootEntryWhenLocked != curSh.ProtectRecoveryAndBootEntryWhenLocked)
        {
            Track(SetShieldsCore(
                new Ipc.ShieldsCoreUpdateDto(
                    inSh.ServiceDaclHardeningEnabled,
                    inSh.SafeModeRegistrationEnabled,
                    inSh.SystemTimeAndAuthProtectionEnabled,
                    inSh.BlockShellsAndAdminToolsWhenLocked,
                    inSh.LockEnforcementFilesImmutable,
                    inSh.BlockVpnAndProxyAppsWhenLocked,
                    inSh.ProtectSensitiveSettingsPanesWhenLocked,
                    [.. inSh.BlockedSettingsItems],
                    inSh.BlockVirtualizationAndWslWhenLocked,
                    inSh.CliSelfProtectionLevel,
                    inSh.BlockUsbBootAndDiskToolsWhenLocked,
                    inSh.BlockRemovableUsbStorageWhenLocked,
                    inSh.ProtectRecoveryAndBootEntryWhenLocked),
                now));
        }

        var clampedAdminDelay = inSh.AdminPrivilegeCustomDelay is { } rawAdminDelay
            ? CooldownSettings.Clamp(rawAdminDelay)
            : (TimeSpan?)null;
        var nextAdminDelay = Configuration.Shields.AdminPrivilegeCustomDelay;
        if (clampedAdminDelay is { } inAdminDelay &&
            (nextAdminDelay is null || inAdminDelay > CooldownSettings.Clamp(nextAdminDelay.Value)))
        {
            nextAdminDelay = inAdminDelay;
        }

        var mergedDelays = new Dictionary<string, TimeSpan>(Configuration.Shields.SettingsRuleCustomDelays, StringComparer.OrdinalIgnoreCase);
        var settingsDelaysChanged = false;
        foreach (var (k, v) in inSh.SettingsRuleCustomDelays)
        {
            var clampedV = CooldownSettings.Clamp(v);
            if (!mergedDelays.TryGetValue(k, out var existingDelay) || clampedV > CooldownSettings.Clamp(existingDelay))
            {
                mergedDelays[k] = clampedV;
                settingsDelaysChanged = true;
            }
        }

        if (nextAdminDelay != Configuration.Shields.AdminPrivilegeCustomDelay || settingsDelaysChanged)
        {
            if (Cooldown.PermitDirectTightening || !Configuration.HasActiveRestrictions)
            {
                Configuration = Configuration with
                {
                    Shields = Configuration.Shields with
                    {
                        AdminPrivilegeCustomDelay = nextAdminDelay,
                        SettingsRuleCustomDelays = mergedDelays
                    }
                };
                applied++;
            }
            else
            {
                Track(QueuePending(
                    "backup.shields.customDelays",
                    "Apply custom cooldown delays from backup import",
                    PolicyChangeSeverity.Standard,
                    JsonSerializer.Serialize(new Ipc.BackupCustomDelaysDto(nextAdminDelay, mergedDelays), PolicyEngineJson.Options),
                    now));
            }
        }

        if (inSh.OsTamperLocks != curSh.OsTamperLocks)
        {
            Track(SetOsTamperLocks(inSh.OsTamperLocks, now));
        }

        if (inSh.AppLocker != curSh.AppLocker)
        {
            Track(SetAppLockerOptions(inSh.AppLocker, now));
        }

        foreach (var folder in incomingCfg.ResourceProtection.ProtectedFolders)
        {
            if (ResourceProtectionPolicy.IsSafeProtectableFolderPath(folder.Path))
            {
                var curFolder = Configuration.ResourceProtection.ProtectedFolders
                    .FirstOrDefault(f => string.Equals(f.Path, folder.Path, StringComparison.OrdinalIgnoreCase));
                if (curFolder is null || curFolder.Mode != folder.Mode)
                {
                    Track(ProtectFolder(folder.Path, folder.DisplayName, folder.Mode, now));
                }
            }
        }

        var incomingFolderPaths = incomingCfg.ResourceProtection.ProtectedFolders
            .Select(f => f.Path.Trim().Replace('/', '\\').TrimEnd('\\'))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var existingFolder in Configuration.ResourceProtection.ProtectedFolders.ToList())
        {
            if (!incomingFolderPaths.Contains(existingFolder.Path))
            {
                Track(UnprotectFolder(existingFolder.Path, now));
            }
        }

        foreach (var app in incomingCfg.ResourceProtection.ProtectedApps)
        {
            var curApp = Configuration.ResourceProtection.ProtectedApps
                .FirstOrDefault(a => string.Equals(a.ExecutablePath, app.ExecutablePath, StringComparison.OrdinalIgnoreCase));
            if (curApp is null || curApp.ProtectExecutableImmutable != app.ProtectExecutableImmutable)
            {
                Track(ProtectApp(app.ExecutablePath, app.DisplayName, app.ProtectExecutableImmutable, app.PinnedAuthenticodeThumbprint, now));
            }
        }

        var incomingAppPaths = incomingCfg.ResourceProtection.ProtectedApps
            .Select(a => a.ExecutablePath.Trim().Replace('/', '\\'))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var existingApp in Configuration.ResourceProtection.ProtectedApps.ToList())
        {
            if (!incomingAppPaths.Contains(existingApp.ExecutablePath))
            {
                Track(UnprotectApp(existingApp.Id, now));
            }
        }

        if (incomingCfg.BlockNotificationMode != Configuration.BlockNotificationMode)
        {
            SetBlockNotificationMode(incomingCfg.BlockNotificationMode, now);
            applied++;
        }

        return new BackupImportResult(applied, queued);
    }

    /// <summary>
    /// Detects wall-clock forward/backward tampering relative to GetTickCount64() within a boot session
    /// and shifts active cooldowns, commitment locks, temporary admin windows, and (on backward jumps) allowance leases.
    /// </summary>
    public ClockTamperEvaluation DefendClockTamper(SystemBootClockReading reading)
    {
        if (ClockAnchor is null)
        {
            ClockAnchor = new MonotonicClockAnchor(
                reading.BootSessionId,
                reading.TickCount64Milliseconds,
                reading.WallClockUtc,
                reading.WallClockUtc);
            return new ClockTamperEvaluation(false, TimeSpan.Zero, false);
        }

        var pendingOnline = ClockAnchor.PendingOnlineClockVerification;
        var highestObserved = pendingOnline
            ? ClockAnchor.HighestObservedUtc
            : (reading.WallClockUtc > ClockAnchor.HighestObservedUtc
                ? reading.WallClockUtc
                : ClockAnchor.HighestObservedUtc);

        if (!string.Equals(ClockAnchor.BootSessionId, reading.BootSessionId, StringComparison.Ordinal) ||
            reading.TickCount64Milliseconds < ClockAnchor.TickCount64Milliseconds)
        {
            var suspiciousBackward = reading.WallClockUtc < ClockAnchor.HighestObservedUtc - ClockSkewThreshold;
            var crossRebootJump = reading.WallClockUtc > ClockAnchor.HighestObservedUtc
                ? reading.WallClockUtc - ClockAnchor.HighestObservedUtc
                : TimeSpan.Zero;
            var cumulativeCrossRebootForward = ClockAnchor.UnverifiedCrossRebootForwardDrift + crossRebootJump;
            var suspiciousLargeForward =
                crossRebootJump > TimeSpan.FromMinutes(5) ||
                cumulativeCrossRebootForward > TimeSpan.FromMinutes(5);
            var nextPendingOnline = pendingOnline || suspiciousBackward || suspiciousLargeForward;
            var anchorHighWater = nextPendingOnline
                ? ClockAnchor.HighestObservedUtc
                : highestObserved;

            ClockAnchor = new MonotonicClockAnchor(
                reading.BootSessionId,
                reading.TickCount64Milliseconds,
                reading.WallClockUtc,
                anchorHighWater,
                ClockAnchor.TentativeLockedUntilShift,
                ClockAnchor.TentativePasscodeLockoutShift,
                nextPendingOnline,
                cumulativeCrossRebootForward);

            if (suspiciousBackward)
            {
                AppendAudit(
                    reading.WallClockUtc,
                    AuditActionKind.TamperAttempt,
                    "Cross-reboot backward clock jump detected",
                    $"Current {reading.WallClockUtc:O} < HighWater {ClockAnchor.HighestObservedUtc:O}");
                Stats.Record(new BlockedEventRecord(
                    Guid.NewGuid(), reading.WallClockUtc, BlockedEventKind.TamperAttempt, "SystemClock",
                    "Cross-reboot backward clock jump detected"));
            }

            return new ClockTamperEvaluation(suspiciousBackward, TimeSpan.Zero, nextPendingOnline);
        }

        var elapsedMonotonic = TimeSpan.FromMilliseconds(
            reading.TickCount64Milliseconds - ClockAnchor.TickCount64Milliseconds);
        var expectedWallUtc = ClockAnchor.WallClockUtc + elapsedMonotonic;
        var skew = reading.WallClockUtc - expectedWallUtc;

        if (skew.Duration() <= TimeSpan.FromSeconds(1))
        {
            ClockAnchor = new MonotonicClockAnchor(
                reading.BootSessionId,
                reading.TickCount64Milliseconds,
                reading.WallClockUtc,
                highestObserved,
                ClockAnchor.TentativeLockedUntilShift,
                ClockAnchor.TentativePasscodeLockoutShift,
                pendingOnline,
                ClockAnchor.UnverifiedCrossRebootForwardDrift);
            return new ClockTamperEvaluation(false, TimeSpan.Zero, pendingOnline);
        }

        if (skew.Duration() <= ClockSkewThreshold)
        {
            // Advance baseline by elapsed monotonic time without following sub-threshold wall drift
            // so repeated <=120s step jumps accumulate and cannot bypass cooldowns.
            ClockAnchor = new MonotonicClockAnchor(
                reading.BootSessionId,
                reading.TickCount64Milliseconds,
                expectedWallUtc,
                ClockAnchor.HighestObservedUtc,
                ClockAnchor.TentativeLockedUntilShift,
                ClockAnchor.TentativePasscodeLockoutShift,
                pendingOnline,
                ClockAnchor.UnverifiedCrossRebootForwardDrift);
            return new ClockTamperEvaluation(false, TimeSpan.Zero, pendingOnline);
        }

        var isForwardSkew = skew > TimeSpan.Zero;
        var tentativeLockedShift = ClockAnchor.TentativeLockedUntilShift;
        var tentativePasscodeShift = ClockAnchor.TentativePasscodeLockoutShift;

        for (var i = 0; i < PendingChanges.Count; i++)
        {
            PendingChanges[i] = isForwardSkew
                ? PendingChanges[i].ShiftTentatively(skew)
                : PendingChanges[i].ShiftBy(skew);
        }

        if (Configuration.AppBlocker.LockedUntil is { } lockedUntil)
        {
            if (isForwardSkew)
            {
                tentativeLockedShift += skew;
            }

            Configuration = Configuration with
            {
                AppBlocker = Configuration.AppBlocker with { LockedUntil = SafeShiftDateTimeOffset(lockedUntil, skew) }
            };
        }

        if (isForwardSkew && Configuration.AppBlocker.PendingNewAppApprovals.Count > 0)
        {
            var shiftedApprovals = Configuration.AppBlocker.PendingNewAppApprovals
                .Select(a => a with
                {
                    ReadyAtUtc = SafeShiftDateTimeOffset(a.ReadyAtUtc, skew),
                    TentativeForwardShift = a.TentativeForwardShift + skew
                })
                .ToList();
            Configuration = Configuration with
            {
                AppBlocker = Configuration.AppBlocker with { PendingNewAppApprovals = shiftedApprovals }
            };
        }

        if (isForwardSkew && Configuration.AppBlocker.BlockedAndQuarantinedApps.Any(HasActiveInboxCooldown))
        {
            var shiftedInbox = Configuration.AppBlocker.BlockedAndQuarantinedApps
                .Select(e => !HasActiveInboxCooldown(e)
                    ? e
                    : e with
                    {
                        ReadyToAllowAtUtc = SafeShiftDateTimeOffset(e.ReadyToAllowAtUtc, skew),
                        TentativeForwardShift = e.TentativeForwardShift + skew
                    })
                .ToList();
            Configuration = Configuration with
            {
                AppBlocker = Configuration.AppBlocker with { BlockedAndQuarantinedApps = shiftedInbox }
            };
        }

        if (skew < TimeSpan.Zero)
        {
            if (Configuration.AppBlocker.ActiveAllowanceLease.ActiveUntil is { } leaseUntil)
            {
                Configuration = Configuration with
                {
                    AppBlocker = Configuration.AppBlocker with
                    {
                        ActiveAllowanceLease = Configuration.AppBlocker.ActiveAllowanceLease with
                        {
                            ActiveUntil = SafeShiftDateTimeOffset(leaseUntil, skew)
                        }
                    }
                };
            }

            if (Configuration.Shields.TemporaryAdminWindowUntil is { } adminUntil)
            {
                Configuration = Configuration with
                {
                    Shields = Configuration.Shields with { TemporaryAdminWindowUntil = SafeShiftDateTimeOffset(adminUntil, skew) }
                };
            }

            if (Configuration.ResourceProtection.ProtectedApps.Any(a => a.UpdateWindowUntil is not null) ||
                Configuration.ResourceProtection.ProtectedFolders.Any(f => f.UpdateWindowUntil is not null))
            {
                Configuration = Configuration with
                {
                    ResourceProtection = Configuration.ResourceProtection with
                    {
                        ProtectedApps = Configuration.ResourceProtection.ProtectedApps
                            .Select(a => a.UpdateWindowUntil is { } u ? a with { UpdateWindowUntil = SafeShiftDateTimeOffset(u, skew) } : a)
                            .ToList(),
                        ProtectedFolders = Configuration.ResourceProtection.ProtectedFolders
                            .Select(f => f.UpdateWindowUntil is { } u ? f with { UpdateWindowUntil = SafeShiftDateTimeOffset(u, skew) } : f)
                            .ToList()
                    }
                };
            }
        }

        if (isForwardSkew && PasscodeLockoutUntil is { } lockoutUntil)
        {
            tentativePasscodeShift += skew;
            PasscodeLockoutUntil = SafeShiftDateTimeOffset(lockoutUntil, skew);
        }

        var nextPending = pendingOnline || isForwardSkew;
        ClockAnchor = new MonotonicClockAnchor(
            reading.BootSessionId,
            reading.TickCount64Milliseconds,
            reading.WallClockUtc,
            nextPending ? ClockAnchor.HighestObservedUtc : highestObserved,
            tentativeLockedShift,
            tentativePasscodeShift,
            nextPending,
            ClockAnchor.UnverifiedCrossRebootForwardDrift);

        AppendAudit(
            reading.WallClockUtc,
            AuditActionKind.TamperAttempt,
            "System clock manipulation detected",
            $"Skew: {skew.TotalSeconds:F0}s");
        AppendAudit(
            reading.WallClockUtc,
            AuditActionKind.TamperDefended,
            "Shifted pending cooldowns and commitment lock to neutralize clock skew",
            $"Adjusted by {skew.TotalSeconds:F0}s");
        Stats.Record(new BlockedEventRecord(
            Guid.NewGuid(), reading.WallClockUtc, BlockedEventKind.TamperAttempt, "SystemClock",
            $"Defended clock skew of {skew.TotalSeconds:F0}s"));

        // Same-boot forward jumps can come from VM suspend/resume or legitimate NTP syncs,
        // so flag online consensus verification to confirm or roll back tentative shifts cleanly.
        return new ClockTamperEvaluation(true, skew, RequiresOnlineVerification: isForwardSkew);
    }

    /// <summary>
    /// Resolves tentative forward clock shifts and cross-reboot clock jumps once trusted internet UTC consensus arrives.
    /// Returns true if confirmed wall-clock tampering ahead of real UTC was detected and neutralized.
    /// </summary>
    public bool ReconcileOnlineClockConsensus(
        DateTimeOffset localWallUtc,
        DateTimeOffset onlineUtc,
        long tick64,
        string bootSessionId)
    {
        var localAhead = localWallUtc - onlineUtc;
        var previousAnchor = ClockAnchor;
        var existingHighWater = previousAnchor?.HighestObservedUtc ?? onlineUtc;

        if (localAhead <= ClockSkewThreshold)
        {
            // Local clock matches real internet time -> any same-boot forward jump was VM sleep/resume or NTP sync.
            RollbackTentativeShifts();

            // If local clock was set BEHIND real UTC, leave existing cooldowns untouched (never advance expirations prematurely)
            // and only advance anchor high-water to verified onlineUtc.
            var newHighWater = onlineUtc > existingHighWater ? onlineUtc : existingHighWater;
            if (localWallUtc > newHighWater)
            {
                newHighWater = localWallUtc;
            }

            ClockAnchor = new MonotonicClockAnchor(bootSessionId, tick64, localWallUtc, newHighWater, PendingOnlineClockVerification: false);
            return false;
        }

        // Confirmed forward clock tamper: local clock is ahead of real UTC by `localAhead`.
        for (var i = 0; i < PendingChanges.Count; i++)
        {
            var remaining = localAhead - PendingChanges[i].TentativeForwardShift;
            PendingChanges[i] = remaining > TimeSpan.Zero
                ? PendingChanges[i].ShiftBy(remaining) with { TentativeForwardShift = TimeSpan.Zero }
                : PendingChanges[i] with { TentativeForwardShift = TimeSpan.Zero };
        }

        var nextAppBlocker = Configuration.AppBlocker;
        if (nextAppBlocker.LockedUntil is { } lockedUntil)
        {
            var remLocked = localAhead - (previousAnchor?.TentativeLockedUntilShift ?? TimeSpan.Zero);
            if (remLocked > TimeSpan.Zero)
            {
                nextAppBlocker = nextAppBlocker with { LockedUntil = SafeShiftDateTimeOffset(lockedUntil, remLocked) };
            }
        }

        if (nextAppBlocker.PendingNewAppApprovals.Count > 0)
        {
            nextAppBlocker = nextAppBlocker with
            {
                PendingNewAppApprovals = nextAppBlocker.PendingNewAppApprovals
                    .Select(a =>
                    {
                        var extra = localAhead - a.TentativeForwardShift;
                        return a with
                        {
                            ReadyAtUtc = extra > TimeSpan.Zero ? SafeShiftDateTimeOffset(a.ReadyAtUtc, extra) : a.ReadyAtUtc,
                            TentativeForwardShift = TimeSpan.Zero
                        };
                    })
                    .ToList()
            };
        }

        if (nextAppBlocker.BlockedAndQuarantinedApps.Any(HasActiveInboxCooldown))
        {
            nextAppBlocker = nextAppBlocker with
            {
                BlockedAndQuarantinedApps = nextAppBlocker.BlockedAndQuarantinedApps
                    .Select(e =>
                    {
                        if (!HasActiveInboxCooldown(e)) return e with { TentativeForwardShift = TimeSpan.Zero };
                        var extra = localAhead - e.TentativeForwardShift;
                        return e with
                        {
                            ReadyToAllowAtUtc = extra > TimeSpan.Zero ? SafeShiftDateTimeOffset(e.ReadyToAllowAtUtc, extra) : e.ReadyToAllowAtUtc,
                            TentativeForwardShift = TimeSpan.Zero
                        };
                    })
                    .ToList()
            };
        }

        // Never shift permissive windows (ActiveAllowanceLease / TemporaryAdminWindowUntil) FORWARD on tamper;
        // pull them back / expire them to prevent a duration multiplier when clock is restored.
        if (PasscodeLockoutUntil is { } lockoutUntil)
        {
            var remPasscode = localAhead - (previousAnchor?.TentativePasscodeLockoutShift ?? TimeSpan.Zero);
            if (remPasscode > TimeSpan.Zero)
            {
                PasscodeLockoutUntil = SafeShiftDateTimeOffset(lockoutUntil, remPasscode);
            }
        }

        Configuration = Configuration with
        {
            AppBlocker = nextAppBlocker
        };

        var cappedHighWater = onlineUtc > existingHighWater ? onlineUtc : existingHighWater;
        ClockAnchor = new MonotonicClockAnchor(bootSessionId, tick64, localWallUtc, cappedHighWater, PendingOnlineClockVerification: false);
        Stats.Record(new BlockedEventRecord(
            Guid.NewGuid(),
            onlineUtc,
            BlockedEventKind.TamperAttempt,
            "SystemClock",
            $"Neutralized offline clock jump of {localAhead.TotalSeconds:F0}s via online consensus."));
        return true;
    }

    /// <summary>
    /// Updates clock anchor cleanly after CoreGuard itself synchronizes the Windows clock
    /// so the authorized adjustment is never misclassified as tampering.
    /// </summary>
    public void ReconcileAuthorizedClockSync(
        DateTimeOffset beforeUtc,
        DateTimeOffset afterUtc,
        long tick64,
        string bootSessionId)
    {
        var delta = afterUtc - beforeUtc;
        if (delta < -ClockSkewThreshold)
        {
            // Pulling a fast clock back down to real UTC: translate defended deadlines into real UTC frame
            // and clear tentative forward shift flags so there is no double-shift.
            for (var i = 0; i < PendingChanges.Count; i++)
            {
                PendingChanges[i] = PendingChanges[i].ShiftBy(delta) with { TentativeForwardShift = TimeSpan.Zero };
            }

            var nextAb = Configuration.AppBlocker;
            if (nextAb.LockedUntil is { } lockedUntil)
            {
                nextAb = nextAb with { LockedUntil = SafeShiftDateTimeOffset(lockedUntil, delta) };
            }

            if (nextAb.ActiveAllowanceLease.ActiveUntil is { } leaseUntil)
            {
                nextAb = nextAb with
                {
                    ActiveAllowanceLease = nextAb.ActiveAllowanceLease with
                    {
                        ActiveUntil = SafeShiftDateTimeOffset(leaseUntil, delta)
                    }
                };
            }

            if (nextAb.PendingNewAppApprovals.Count > 0)
            {
                nextAb = nextAb with
                {
                    PendingNewAppApprovals = nextAb.PendingNewAppApprovals
                        .Select(a => a with
                        {
                            ReadyAtUtc = SafeShiftDateTimeOffset(a.ReadyAtUtc, delta),
                            TentativeForwardShift = TimeSpan.Zero
                        })
                        .ToList()
                };
            }

            if (nextAb.BlockedAndQuarantinedApps.Any(HasActiveInboxCooldown))
            {
                nextAb = nextAb with
                {
                    BlockedAndQuarantinedApps = nextAb.BlockedAndQuarantinedApps
                        .Select(e => !HasActiveInboxCooldown(e)
                            ? e with { TentativeForwardShift = TimeSpan.Zero }
                            : e with
                            {
                                ReadyToAllowAtUtc = SafeShiftDateTimeOffset(e.ReadyToAllowAtUtc, delta),
                                TentativeForwardShift = TimeSpan.Zero
                            })
                        .ToList()
                };
            }

            var nextSh = Configuration.Shields;
            if (nextSh.TemporaryAdminWindowUntil is { } adminUntil)
            {
                nextSh = nextSh with { TemporaryAdminWindowUntil = SafeShiftDateTimeOffset(adminUntil, delta) };
            }

            Configuration = Configuration with
            {
                AppBlocker = nextAb,
                Shields = nextSh,
                ResourceProtection = Configuration.ResourceProtection with
                {
                    ProtectedApps = Configuration.ResourceProtection.ProtectedApps
                        .Select(a => a.UpdateWindowUntil is { } u ? a with { UpdateWindowUntil = SafeShiftDateTimeOffset(u, delta) } : a)
                        .ToList(),
                    ProtectedFolders = Configuration.ResourceProtection.ProtectedFolders
                        .Select(f => f.UpdateWindowUntil is { } u ? f with { UpdateWindowUntil = SafeShiftDateTimeOffset(u, delta) } : f)
                        .ToList()
                }
            };

            if (PasscodeLockoutUntil is { } lockoutUntil)
            {
                PasscodeLockoutUntil = SafeShiftDateTimeOffset(lockoutUntil, delta);
            }
        }
        else
        {
            RollbackTentativeShifts();
        }

        var existingHighWater = ClockAnchor?.HighestObservedUtc ?? afterUtc;
        var nextHighWater = afterUtc > existingHighWater ? afterUtc : existingHighWater;
        ClockAnchor = new MonotonicClockAnchor(bootSessionId, tick64, afterUtc, nextHighWater, PendingOnlineClockVerification: false);
    }

    private void RollbackTentativeShifts()
    {
        for (var i = 0; i < PendingChanges.Count; i++)
        {
            PendingChanges[i] = PendingChanges[i].RollbackTentativeShift();
        }

        if (Configuration.AppBlocker.PendingNewAppApprovals.Any(a => a.TentativeForwardShift > TimeSpan.Zero))
        {
            Configuration = Configuration with
            {
                AppBlocker = Configuration.AppBlocker with
                {
                    PendingNewAppApprovals = Configuration.AppBlocker.PendingNewAppApprovals
                        .Select(a => a.TentativeForwardShift > TimeSpan.Zero
                            ? a with
                            {
                                ReadyAtUtc = SafeShiftDateTimeOffset(a.ReadyAtUtc, -a.TentativeForwardShift),
                                TentativeForwardShift = TimeSpan.Zero
                            }
                            : a)
                        .ToList()
                }
            };
        }

        if (Configuration.AppBlocker.BlockedAndQuarantinedApps.Any(e => e.TentativeForwardShift > TimeSpan.Zero))
        {
            Configuration = Configuration with
            {
                AppBlocker = Configuration.AppBlocker with
                {
                    BlockedAndQuarantinedApps = Configuration.AppBlocker.BlockedAndQuarantinedApps
                        .Select(e => e.TentativeForwardShift > TimeSpan.Zero
                            ? e with
                            {
                                ReadyToAllowAtUtc = SafeShiftDateTimeOffset(e.ReadyToAllowAtUtc, -e.TentativeForwardShift),
                                TentativeForwardShift = TimeSpan.Zero
                            }
                            : e)
                        .ToList()
                }
            };
        }

        if (ClockAnchor is null)
        {
            return;
        }

        if (ClockAnchor.TentativeLockedUntilShift > TimeSpan.Zero &&
            Configuration.AppBlocker.LockedUntil is { } lockedUntil)
        {
            Configuration = Configuration with
            {
                AppBlocker = Configuration.AppBlocker with
                {
                    LockedUntil = SafeShiftDateTimeOffset(lockedUntil, -ClockAnchor.TentativeLockedUntilShift)
                }
            };
        }

        if (ClockAnchor.TentativePasscodeLockoutShift > TimeSpan.Zero &&
            PasscodeLockoutUntil is { } lockoutUntil)
        {
            PasscodeLockoutUntil = SafeShiftDateTimeOffset(lockoutUntil, -ClockAnchor.TentativePasscodeLockoutShift);
        }
    }

    private static DateTimeOffset SafeShiftDateTimeOffset(DateTimeOffset dt, TimeSpan skew) =>
        PendingChange.SafeShift(dt, skew);

    /// Pending changes never expire automatically; retained as a no-op for API compatibility.
    public int PruneExpiredPendingChanges(DateTimeOffset now) => 0;

    private ChangeSubmissionResult QueuePending(
        string deduplicationKey,
        string summary,
        PolicyChangeSeverity severity,
        string payloadJson,
        DateTimeOffset now,
        TimeSpan? minimumDelay = null,
        bool autoApplyWhenReady = false)
    {
        var baseDelay = Cooldown.EffectiveDelay(severity);
        if (minimumDelay is { } floor && floor > baseDelay)
        {
            baseDelay = CooldownSettings.Clamp(floor);
        }

        if (Configuration.AppBlocker.LockedUntil is { } lockedUntil && lockedUntil > now)
        {
            var lockRemaining = lockedUntil - now;
            if (lockRemaining > baseDelay)
            {
                baseDelay = lockRemaining;
            }
        }

        var existingIdx = PendingChanges.FindIndex(
            c => string.Equals(c.DeduplicationKey, deduplicationKey, StringComparison.Ordinal));
        if (existingIdx >= 0)
        {
            var existing = PendingChanges[existingIdx];
            if (string.Equals(existing.PayloadJson, payloadJson, StringComparison.Ordinal))
            {
                return new ChangeSubmissionResult(false, existing, "An identical pending change is already queued.");
            }

            var candidateReadyAt = now + baseDelay;
            var nextReadyAt = existing.ReadyAt > candidateReadyAt ? existing.ReadyAt : candidateReadyAt;
            var updated = existing with
            {
                Summary = summary,
                Severity = severity,
                RequestedAt = now,
                ReadyAt = nextReadyAt,
                ExpiresAt = DateTimeOffset.MaxValue,
                PayloadJson = payloadJson,
                AutoApplyWhenReady = existing.AutoApplyWhenReady || autoApplyWhenReady
            };
            PendingChanges[existingIdx] = updated;
            AppendAudit(now, AuditActionKind.QueuedPending, summary, $"Updated pending payload; ready at {nextReadyAt:O}");
            return new ChangeSubmissionResult(false, updated, "Pending change updated (cooldown not shortened).");
        }

        if (baseDelay <= TimeSpan.Zero)
        {
            var immediate = new PendingChange
            {
                DeduplicationKey = deduplicationKey,
                Summary = summary,
                Severity = severity,
                RequestedAt = now,
                ReadyAt = now,
                ExpiresAt = DateTimeOffset.MaxValue,
                PayloadJson = payloadJson,
                AutoApplyWhenReady = autoApplyWhenReady
            };
            ApplyPendingPayload(immediate, now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, summary);
            return new ChangeSubmissionResult(true, null, "Applied immediately (0s delay).");
        }

        var readyAt = now + baseDelay;
        var pending = new PendingChange
        {
            DeduplicationKey = deduplicationKey,
            Summary = summary,
            Severity = severity,
            RequestedAt = now,
            ReadyAt = readyAt,
            ExpiresAt = DateTimeOffset.MaxValue,
            PayloadJson = payloadJson,
            AutoApplyWhenReady = autoApplyWhenReady
        };

        PendingChanges.Add(pending);
        AppendAudit(now, AuditActionKind.QueuedPending, summary, $"Ready at {readyAt:O}");
        return new ChangeSubmissionResult(false, pending, $"Queued with {baseDelay.TotalMinutes:F0}m cooldown.");
    }

    private void ApplyPendingPayload(PendingChange pending, DateTimeOffset now)
    {
        switch (pending.DeduplicationKey)
        {
            case "cooldown.settings":
                if (JsonSerializer.Deserialize<CooldownSettings>(pending.PayloadJson, PolicyEngineJson.Options) is { } nextCooldown)
                {
                    Cooldown = nextCooldown;
                }
                break;

            case "cooldown.unifiedDelay":
                if (JsonSerializer.Deserialize<Ipc.SetUnifiedCooldownDelayDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } unifiedDto)
                {
                    var rawDelay = unifiedDto.DelaySeconds.HasValue
                        ? TimeSpan.FromSeconds(unifiedDto.DelaySeconds.Value)
                        : TimeSpan.FromMinutes(unifiedDto.DelayMinutes);
                    var clamped = CooldownSettings.Clamp(rawDelay);
                    Cooldown = new CooldownSettings
                    {
                        StandardDelay = clamped,
                        CriticalMinimumDelay = clamped,
                        PermitDirectTightening = Cooldown.PermitDirectTightening
                    };
                    CancelPendingByKey("cooldown.settings", now);
                }
                break;

            case "dns.bundle":
                if (JsonSerializer.Deserialize<Ipc.SetDnsProtectionBundleDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } bundleDto)
                {
                    if (bundleDto.Enabled)
                    {
                        var modeTarget = Configuration.Dns.FirewallMode >= FirewallMode.StrictAntiBypass
                            ? Configuration.Dns.FirewallMode
                            : FirewallMode.StrictAntiBypass;
                        Configuration = Configuration with
                        {
                            Dns = Configuration.Dns with
                            {
                                Enabled = true,
                                WfpPortBlockEnabled = true,
                                BlockQuicAndDohBypassIps = true,
                                AllowQuicCompatibilityOptOut = false,
                                FirewallMode = modeTarget
                            }
                        };
                    }
                    else
                    {
                        Configuration = Configuration with
                        {
                            Dns = Configuration.Dns with
                            {
                                Enabled = false,
                                WfpPortBlockEnabled = false,
                                BlockQuicAndDohBypassIps = false,
                                AllowQuicCompatibilityOptOut = false,
                                FirewallMode = FirewallMode.Standard
                            }
                        };
                    }
                    CancelPendingByKey("dns.enabled", now);
                    CancelPendingByKey("dns.firewallMode", now);
                    CancelPendingByKey("dns.options", now);
                }
                break;

            case "passcode.set":
                if (JsonSerializer.Deserialize<PasscodeDigest>(pending.PayloadJson, PolicyEngineJson.Options) is { } nextDigest)
                {
                    PasscodeDigest = nextDigest;
                }
                break;

            case "passcode.clear":
                PasscodeDigest = null;
                break;

            case "dns.firewallMode":
                var mode = JsonSerializer.Deserialize<FirewallMode>(pending.PayloadJson, PolicyEngineJson.Options);
                Configuration = Configuration with { Dns = Configuration.Dns with { FirewallMode = mode } };
                break;

            case "dns.enabled":
                var enabled = JsonSerializer.Deserialize<bool>(pending.PayloadJson, PolicyEngineJson.Options);
                Configuration = Configuration with { Dns = Configuration.Dns with { Enabled = enabled } };
                break;

            case "dns.provider":
                if (JsonSerializer.Deserialize<DnsProvider>(pending.PayloadJson, PolicyEngineJson.Options) is { } provider)
                {
                    Configuration = Configuration with { Dns = Configuration.Dns with { Provider = provider } };
                }
                break;

            case "dns.options":
                if (JsonSerializer.Deserialize<Ipc.DnsOptionsDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } dnsOpts)
                {
                    Configuration = Configuration with
                    {
                        Dns = Configuration.Dns with
                        {
                            DisableSmartMultiHomedNameResolution = dnsOpts.DisableSmartMultiHomedNameResolution,
                            CaptivePortalBypassAllowed = dnsOpts.CaptivePortalBypassAllowed,
                            AutoBindInterfaceDns = dnsOpts.AutoBindInterfaceDns,
                            EnforceSafeSearchAtDns = dnsOpts.EnforceSafeSearchAtDns,
                            BlockQuicAndDohBypassIps = dnsOpts.BlockQuicAndDohBypassIps,
                            BlockVpnTunnelPorts = dnsOpts.BlockVpnTunnelPorts,
                            AllowQuicCompatibilityOptOut = dnsOpts.AllowQuicCompatibilityOptOut ?? Configuration.Dns.AllowQuicCompatibilityOptOut
                        },
                        RemoteLists = Configuration.RemoteLists with
                        {
                            Enabled = dnsOpts.RemoteListsEnabled
                        }
                    };
                }
                break;

            case "appBlocker.dailySchedule":
                if (JsonSerializer.Deserialize<DailyScheduleWindow>(pending.PayloadJson, PolicyEngineJson.Options) is { } sched)
                {
                    Configuration = Configuration with
                    {
                        AppBlocker = Configuration.AppBlocker with { DailySchedule = sched.Normalized() }
                    };
                }
                break;

            case "browser.hardening":
                if (JsonSerializer.Deserialize<BrowserHardeningPolicy>(pending.PayloadJson, PolicyEngineJson.Options) is { } browserPolicy)
                {
                    Configuration = Configuration with
                    {
                        BrowserHardening = browserPolicy with
                        {
                            ForcedExtensions = CleanStringSet(browserPolicy.ForcedExtensions),
                            BlockedBrowserNames = CleanStringSet(browserPolicy.BlockedBrowserNames),
                            AllowedManagedBrowsers = new HashSet<ManagedBrowserKind>(browserPolicy.AllowedManagedBrowsers)
                        }
                    };
                }
                break;

            case "web.filter":
                if (JsonSerializer.Deserialize<WebFilterPolicy>(pending.PayloadJson, PolicyEngineJson.Options) is { } webFilter)
                {
                    Configuration = Configuration with
                    {
                        WebFilter = webFilter with
                        {
                            BlockedDomains = CleanStringSet(webFilter.BlockedDomains),
                            AllowedWebPatterns = CleanStringSet(webFilter.AllowedWebPatterns),
                            BlockedKeywords = CleanStringSet(webFilter.BlockedKeywords),
                            IgnoredKeywords = CleanStringSet(webFilter.IgnoredKeywords),
                            BrainStrictTopics = ContextBrain.NormalizeBrainSet(webFilter.BrainStrictTopics, 80, 30),
                            BrainAllowedContextNotes = ContextBrain.NormalizeBrainSet(webFilter.BrainAllowedContextNotes, 100, 20),
                            TrustedScannerAppIdentifiers = CleanStringSet(webFilter.TrustedScannerAppIdentifiers),
                            ApprovedSearchEngineIds = CleanStringSet(webFilter.ApprovedSearchEngineIds),
                            EnabledCategoryPacks = new HashSet<BlocklistCategoryPack>(webFilter.EnabledCategoryPacks),
                            MixedServiceBlocks = webFilter.MixedServiceBlocks ?? []
                        }
                    };
                }
                break;

            case "appBlocker.protectionMode":
                if (JsonSerializer.Deserialize<Ipc.SetAppProtectionModeDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } modeDto)
                {
                    EnsureDefined(modeDto.Mode, nameof(modeDto.Mode));
                    ApplyProtectionModeImmediate(modeDto.Mode, now);
                }
                break;

            case "appBlocker.unknownSignedBehavior":
                if (JsonSerializer.Deserialize<Ipc.SetUnknownSignedAppBehaviorDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } unknownDto)
                {
                    EnsureDefined(unknownDto.Behavior, nameof(unknownDto.Behavior));
                    Configuration = Configuration with
                    {
                        AppBlocker = Configuration.AppBlocker with { UnknownSignedAppBehavior = unknownDto.Behavior }
                    };
                }
                break;

            case "appBlocker.smartQuarantineScope":
                if (JsonSerializer.Deserialize<Ipc.SetSmartQuarantineScopeDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } scopeDto)
                {
                    EnsureDefined(scopeDto.Scope, nameof(scopeDto.Scope));
                    Configuration = Configuration with
                    {
                        AppBlocker = Configuration.AppBlocker with { SmartQuarantineScope = scopeDto.Scope }
                    };
                }
                break;

            case "appBlocker.installWindow":
                if (JsonSerializer.Deserialize<Ipc.RequestInstallWindowDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } winDto)
                {
                    ActivateInstallWindowImmediate(winDto.DurationMinutes, now);
                }
                break;

            case var devWsKey when devWsKey.StartsWith("appBlocker.devWorkspace.add.", StringComparison.Ordinal):
                if (JsonSerializer.Deserialize<DeveloperWorkspaceEntry>(pending.PayloadJson, PolicyEngineJson.Options) is { } devWs &&
                    AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(devWs.FolderPath))
                {
                    var normWs = AppGroupKeyBuilder.NormalizePath(devWs.FolderPath).TrimEnd('\\');
                    if (!Configuration.AppBlocker.DeveloperWorkspaces.Any(w =>
                            string.Equals(w.FolderPath, normWs, StringComparison.OrdinalIgnoreCase)))
                    {
                        var nextWs = Configuration.AppBlocker.DeveloperWorkspaces
                            .Append(devWs with { FolderPath = normWs, AddedAtUtc = now })
                            .ToList();
                        Configuration = Configuration with
                        {
                            AppBlocker = Configuration.AppBlocker with { DeveloperWorkspaces = nextWs }
                        };
                    }
                }
                break;

            case "remote.communityFeeds":
                if (JsonSerializer.Deserialize<Ipc.SetRemoteCommunityFeedsDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } commDto)
                {
                    Configuration = Configuration with
                    {
                        RemoteLists = Configuration.RemoteLists with
                        {
                            SyncHageziMultiPro = commDto.SyncHageziMultiPro,
                            SyncHageziGambling = commDto.SyncHageziGambling,
                            SyncHageziThreatIntel = commDto.SyncHageziThreatIntel,
                            SyncOisdBig = commDto.SyncOisdBig
                        }
                    };
                }
                break;

            case var bsRemoveKey when bsRemoveKey.StartsWith("app.blockSet.remove:", StringComparison.Ordinal):
                if (Guid.TryParse(bsRemoveKey["app.blockSet.remove:".Length..], out var removeBsId))
                {
                    var remaining = Configuration.AppBlocker.IndependentBlockSets
                        .Where(b => b.Id != removeBsId)
                        .ToList();
                    Configuration = Configuration with
                    {
                        AppBlocker = Configuration.AppBlocker with { IndependentBlockSets = remaining }
                    };
                    BlockSetUsageStates.Remove(removeBsId);
                }
                break;

            case var bsUpsertKey when bsUpsertKey.StartsWith("app.blockSet:", StringComparison.Ordinal):
                if (JsonSerializer.Deserialize<IndependentBlockSet>(pending.PayloadJson, PolicyEngineJson.Options) is { } incomingBs)
                {
                    ApplyIndependentBlockSetDirect(incomingBs.Normalized());
                }
                break;

            case "appBlocker.rules":
                if (JsonSerializer.Deserialize<Ipc.AppBlockerUpdateDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } appDto)
                {
                    var curAbApply = Configuration.AppBlocker;
                    var appliedUnsignedMode = appDto.UnsignedGuardMode ??
                        (appDto.BlockUnsignedOrTamperedApps ? GuardEnforcementMode.Enforce : GuardEnforcementMode.Off);
                    var appliedNewAppMode = appDto.NewAppGuard == NewAppGuardMode.Off
                        ? GuardEnforcementMode.Off
                        : (appDto.NewAppGuardEnforcementMode ?? GuardEnforcementMode.Enforce);
                    var appliedNewAppGuard = appliedNewAppMode == GuardEnforcementMode.Off
                        ? NewAppGuardMode.Off
                        : appDto.NewAppGuard;
                    var appliedPreset = appDto.LearningWindowPreset ?? curAbApply.LearningWindowPreset;
                    var appliedInbox = RebaseInboxEntriesOnEnforcePromotion(
                        curAbApply.BlockedAndQuarantinedApps,
                        curAbApply.EffectiveUnsignedGuardMode,
                        appliedUnsignedMode,
                        curAbApply.EffectiveNewAppGuardEnforcementMode,
                        appliedNewAppMode,
                        curAbApply.LockedUntil,
                        now);
                    Configuration = Configuration with
                    {
                        AppBlocker = curAbApply with
                        {
                            NewAppGuard = appliedNewAppGuard,
                            BlockUnsignedOrTamperedApps = appliedUnsignedMode != GuardEnforcementMode.Off,
                            UnsignedGuardMode = appliedUnsignedMode,
                            UnsignedScope = appDto.UnsignedScope ?? curAbApply.UnsignedScope,
                            NewAppGuardEnforcementMode = appliedNewAppMode,
                            LearningWindowPreset = appliedPreset,
                            UnsignedLearningEndsUtc = ComputeLearningEndUtc(
                                curAbApply.EffectiveUnsignedGuardMode, appliedUnsignedMode, curAbApply.UnsignedLearningEndsUtc, appliedPreset, now),
                            NewAppLearningEndsUtc = ComputeLearningEndUtc(
                                curAbApply.EffectiveNewAppGuardEnforcementMode, appliedNewAppMode, curAbApply.NewAppLearningEndsUtc, appliedPreset, now),
                            AlwaysBlockedAppIdentifiers = CleanStringSet(appDto.AlwaysBlockedAppIdentifiers),
                            BlockedAppIdentifiers = CleanStringSet(appDto.BlockedAppIdentifiers),
                            ApprovedAppIdentifiers = CleanStringSet(appDto.ApprovedAppIdentifiers),
                            AppTrustRules = appDto.AppTrustRules is null
                                ? curAbApply.AppTrustRules
                                : SanitizeAppTrustRules(appDto.AppTrustRules, now),
                            BlockedAndQuarantinedApps = appliedInbox,
                            FocusModeEnabled = appDto.FocusModeEnabled
                        }
                    };
                }
                break;

            case "shields.core":
                if (JsonSerializer.Deserialize<Ipc.ShieldsCoreUpdateDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } shieldDto)
                {
                    Configuration = Configuration with
                    {
                        Shields = Configuration.Shields with
                        {
                            ServiceDaclHardeningEnabled = shieldDto.ServiceDaclHardeningEnabled,
                            SafeModeRegistrationEnabled = shieldDto.SafeModeRegistrationEnabled,
                            SystemTimeAndAuthProtectionEnabled = shieldDto.SystemTimeAndAuthProtectionEnabled,
                            BlockShellsAndAdminToolsWhenLocked = shieldDto.BlockShellsAndAdminToolsWhenLocked,
                            LockEnforcementFilesImmutable = shieldDto.LockEnforcementFilesImmutable,
                            BlockVpnAndProxyAppsWhenLocked = shieldDto.BlockVpnAndProxyAppsWhenLocked,
                            ProtectSensitiveSettingsPanesWhenLocked = shieldDto.ProtectSensitiveSettingsPanesWhenLocked,
                            BlockedSettingsItems = CleanStringSet(shieldDto.BlockedSettingsItems),
                            BlockVirtualizationAndWslWhenLocked = shieldDto.BlockVirtualizationAndWslWhenLocked,
                            BlockUsbBootAndDiskToolsWhenLocked = shieldDto.BlockUsbBootAndDiskToolsWhenLocked,
                            BlockRemovableUsbStorageWhenLocked = shieldDto.BlockRemovableUsbStorageWhenLocked,
                            ProtectRecoveryAndBootEntryWhenLocked = shieldDto.ProtectRecoveryAndBootEntryWhenLocked,
                            BlockRemoteDesktopWhenLocked = shieldDto.BlockRemoteDesktopWhenLocked,
                            BlockSshTunnelsWhenLocked = shieldDto.BlockSshTunnelsWhenLocked,
                            CliSelfProtectionLevel = shieldDto.CliSelfProtectionLevel
                        }
                    };
                }
                break;

            case "dns.customOverrides":
                if (JsonSerializer.Deserialize<List<CustomDnsOverrideRule>>(pending.PayloadJson, PolicyEngineJson.Options) is { } nextOverrides)
                {
                    Configuration = Configuration with
                    {
                        Dns = Configuration.Dns with { CustomOverrides = nextOverrides }
                    };
                }
                break;

            case "dns.allowedDomains":
                if (JsonSerializer.Deserialize<List<string>>(pending.PayloadJson, PolicyEngineJson.Options) is { } nextAllowedDomains)
                {
                    Configuration = Configuration with
                    {
                        Dns = Configuration.Dns with
                        {
                            AllowedDomains = nextAllowedDomains.ToHashSet(StringComparer.OrdinalIgnoreCase)
                        }
                    };
                }
                break;

            case "dns.networkBlockedApps":
                if (JsonSerializer.Deserialize<List<string>>(pending.PayloadJson, PolicyEngineJson.Options) is { } nextNetApps)
                {
                    Configuration = Configuration with
                    {
                        Dns = Configuration.Dns with
                        {
                            NetworkBlockedAppPaths = nextNetApps.ToHashSet(StringComparer.OrdinalIgnoreCase)
                        }
                    };
                }
                break;

            case "shields.demoteAdmin":
                var demote = JsonSerializer.Deserialize<bool>(pending.PayloadJson, PolicyEngineJson.Options);
                Configuration = Configuration with
                {
                    Shields = Configuration.Shields with { DemoteAdminWhileLocked = demote }
                };
                break;

            case "shields.osTamperLocks":
                if (JsonSerializer.Deserialize<OsTamperLockOptions>(pending.PayloadJson, PolicyEngineJson.Options) is { } osLocks)
                {
                    Configuration = Configuration with
                    {
                        Shields = Configuration.Shields with
                        {
                            OsTamperLocks = osLocks with
                            {
                                ExemptShellAndAdminTokens = CleanStringSet(osLocks.ExemptShellAndAdminTokens),
                                CustomBlockedProcessTokens = CleanStringSet(osLocks.CustomBlockedProcessTokens)
                            }
                        }
                    };
                }
                break;

            case "shields.appLocker":
                if (JsonSerializer.Deserialize<AppLockerOptions>(pending.PayloadJson, PolicyEngineJson.Options) is { } appLocker)
                {
                    Configuration = Configuration with
                    {
                        Shields = Configuration.Shields with
                        {
                            AppLocker = appLocker with
                            {
                                CustomDenyPaths = CleanStringSet(appLocker.CustomDenyPaths),
                                CustomAllowPaths = CleanStringSet(appLocker.CustomAllowPaths),
                                CustomDenyHashes = appLocker.CustomDenyHashes ?? [],
                                CustomAllowPublisherNames = CleanStringSet(appLocker.CustomAllowPublisherNames)
                            }
                        }
                    };
                }
                break;

            case "shields.tempAdminWindow":
                var minutes = JsonSerializer.Deserialize<int>(pending.PayloadJson, PolicyEngineJson.Options);
                Configuration = Configuration with
                {
                    Shields = Configuration.Shields with
                    {
                        TemporaryAdminWindowUntil = now.AddMinutes(Math.Clamp(minutes, 5, 120))
                    }
                };
                break;

            case "appBlocker.dailyAllowance":
                if (JsonSerializer.Deserialize<DailyAllowanceConfig>(pending.PayloadJson, PolicyEngineJson.Options) is { } allowance)
                {
                    var normalizedAllowance = allowance.Normalized();
                    Configuration = Configuration with
                    {
                        AppBlocker = Configuration.AppBlocker with
                        {
                            DailyAllowance = normalizedAllowance,
                            ActiveAllowanceLease = !normalizedAllowance.Enabled
                                ? Configuration.AppBlocker.ActiveAllowanceLease with { ActiveUntil = null }
                                : Configuration.AppBlocker.ActiveAllowanceLease
                        }
                    };
                }
                break;

            case "backup.remoteLists":
                if (JsonSerializer.Deserialize<RemoteBlocklistsPolicy>(pending.PayloadJson, PolicyEngineJson.Options) is { } targetRemoteLists)
                {
                    Configuration = Configuration with { RemoteLists = targetRemoteLists };
                }
                break;

            case "backup.dns.wfpPortBlock":
                var targetWfpBlock = JsonSerializer.Deserialize<bool>(pending.PayloadJson, PolicyEngineJson.Options);
                Configuration = Configuration with { Dns = Configuration.Dns with { WfpPortBlockEnabled = targetWfpBlock } };
                break;

            case "backup.webFilter.addDomains":
                if (JsonSerializer.Deserialize<List<string>>(pending.PayloadJson, PolicyEngineJson.Options) is { } toAdd)
                {
                    var expanded = new HashSet<string>(Configuration.WebFilter.BlockedDomains, StringComparer.OrdinalIgnoreCase);
                    expanded.UnionWith(toAdd);
                    Configuration = Configuration with
                    {
                        WebFilter = Configuration.WebFilter with { BlockedDomains = expanded }
                    };
                }
                break;

            case "backup.webFilter.removeDomains":
                if (JsonSerializer.Deserialize<List<string>>(pending.PayloadJson, PolicyEngineJson.Options) is { } toRemove)
                {
                    var remaining = new HashSet<string>(Configuration.WebFilter.BlockedDomains, StringComparer.OrdinalIgnoreCase);
                    remaining.ExceptWith(toRemove);
                    Configuration = Configuration with
                    {
                        WebFilter = Configuration.WebFilter with { BlockedDomains = remaining }
                    };
                }
                break;

            case "backup.shields.customDelays":
                if (JsonSerializer.Deserialize<Ipc.BackupCustomDelaysDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } customDelays)
                {
                    Configuration = Configuration with
                    {
                        Shields = Configuration.Shields with
                        {
                            AdminPrivilegeCustomDelay = customDelays.AdminPrivilegeCustomDelay is { } cd
                                ? CooldownSettings.Clamp(cd)
                                : null,
                            SettingsRuleCustomDelays = customDelays.SettingsRuleCustomDelays.ToDictionary(
                                kv => kv.Key,
                                kv => CooldownSettings.Clamp(kv.Value),
                                StringComparer.OrdinalIgnoreCase)
                        }
                    };
                }
                break;

            case "accountability.settings":
                if (JsonSerializer.Deserialize<AccountabilitySettings>(pending.PayloadJson, PolicyEngineJson.Options) is { } acctDto)
                {
                    Configuration = Configuration with { Accountability = acctDto.Normalized() };
                }
                break;

            case "system.uninstall":
                UninstallAuthorizedAt = now;
                break;

            default:
                if (pending.DeduplicationKey.StartsWith("resource.folder.remove.", StringComparison.Ordinal) &&
                    JsonSerializer.Deserialize<string>(pending.PayloadJson, PolicyEngineJson.Options) is { } removePath)
                {
                    var remaining = Configuration.ResourceProtection.ProtectedFolders
                        .Where(f => !string.Equals(f.Path, removePath, StringComparison.OrdinalIgnoreCase))
                        .ToList();
                    Configuration = Configuration with
                    {
                        ResourceProtection = Configuration.ResourceProtection with { ProtectedFolders = remaining }
                    };
                }
                else if (pending.DeduplicationKey.StartsWith("resource.folder.update.", StringComparison.Ordinal) &&
                    JsonSerializer.Deserialize<Ipc.GrantFolderUpdateWindowDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } folderWin)
                {
                    var windowEnd = now.AddMinutes(Math.Clamp(folderWin.DurationMinutes, 5, 60));
                    var updatedFolders = Configuration.ResourceProtection.ProtectedFolders
                        .Select(f => string.Equals(f.Path, folderWin.Path, StringComparison.OrdinalIgnoreCase)
                            ? f with { UpdateWindowUntil = windowEnd }
                            : f)
                        .ToList();
                    Configuration = Configuration with
                    {
                        ResourceProtection = Configuration.ResourceProtection with { ProtectedFolders = updatedFolders }
                    };
                }
                else if (pending.DeduplicationKey.StartsWith("resource.folder.", StringComparison.Ordinal) &&
                    JsonSerializer.Deserialize<ProtectedFolderEntry>(pending.PayloadJson, PolicyEngineJson.Options) is { } folder)
                {
                    var next = Configuration.ResourceProtection.ProtectedFolders
                        .Where(f => !string.Equals(f.Path, folder.Path, StringComparison.OrdinalIgnoreCase))
                        .Append(folder)
                        .ToList();
                    Configuration = Configuration with
                    {
                        ResourceProtection = Configuration.ResourceProtection with { ProtectedFolders = next }
                    };
                }
                else if (pending.DeduplicationKey.StartsWith("resource.app.remove.", StringComparison.Ordinal) &&
                    JsonSerializer.Deserialize<string>(pending.PayloadJson, PolicyEngineJson.Options) is { } removeAppId)
                {
                    var remainingApps = Configuration.ResourceProtection.ProtectedApps
                        .Where(a => !string.Equals(a.Id, removeAppId, StringComparison.OrdinalIgnoreCase))
                        .ToList();
                    Configuration = Configuration with
                    {
                        ResourceProtection = Configuration.ResourceProtection with { ProtectedApps = remainingApps }
                    };
                }
                else if (pending.DeduplicationKey.StartsWith("resource.app.update.", StringComparison.Ordinal) &&
                    JsonSerializer.Deserialize<Ipc.GrantAppUpdateWindowDto>(pending.PayloadJson, PolicyEngineJson.Options) is { } updateWin)
                {
                    var windowEnd = now.AddMinutes(Math.Clamp(updateWin.DurationMinutes, 5, 60));
                    var updatedApps = Configuration.ResourceProtection.ProtectedApps
                        .Select(a => string.Equals(a.Id, updateWin.AppId, StringComparison.OrdinalIgnoreCase)
                            ? a with { UpdateWindowUntil = windowEnd }
                            : a)
                        .ToList();
                    Configuration = Configuration with
                    {
                        ResourceProtection = Configuration.ResourceProtection with { ProtectedApps = updatedApps }
                    };
                }
                else if (pending.DeduplicationKey.StartsWith("resource.app.", StringComparison.Ordinal) &&
                    JsonSerializer.Deserialize<ProtectedAppEntry>(pending.PayloadJson, PolicyEngineJson.Options) is { } protectedApp)
                {
                    var nextApps = Configuration.ResourceProtection.ProtectedApps
                        .Where(a => !string.Equals(a.Id, protectedApp.Id, StringComparison.OrdinalIgnoreCase))
                        .Append(protectedApp)
                        .ToList();
                    Configuration = Configuration with
                    {
                        ResourceProtection = Configuration.ResourceProtection with { ProtectedApps = nextApps }
                    };
                }
                break;
        }
    }

    private void CancelPendingByKey(string deduplicationKey, DateTimeOffset now)
    {
        for (var i = PendingChanges.Count - 1; i >= 0; i--)
        {
            if (string.Equals(PendingChanges[i].DeduplicationKey, deduplicationKey, StringComparison.Ordinal))
            {
                var removed = PendingChanges[i];
                PendingChanges.RemoveAt(i);
                AppendAudit(now, AuditActionKind.CancelledPending, removed.Summary);
            }
        }
    }

    private void RebaseOrCancelCompositePending<T>(
        string deduplicationKey,
        T previousActive,
        T nextActive,
        Func<T, T, T, T> applyDeltaToPending,
        Func<T, T, bool> equalsActive,
        DateTimeOffset now)
    {
        var idx = PendingChanges.FindIndex(
            c => string.Equals(c.DeduplicationKey, deduplicationKey, StringComparison.Ordinal));
        if (idx < 0)
        {
            return;
        }

        T? pending;
        try
        {
            pending = JsonSerializer.Deserialize<T>(PendingChanges[idx].PayloadJson, PolicyEngineJson.Options);
        }
        catch
        {
            pending = default;
        }

        if (pending is null)
        {
            CancelPendingByKey(deduplicationKey, now);
            return;
        }

        var rebased = applyDeltaToPending(previousActive, nextActive, pending);
        if (equalsActive(rebased, nextActive))
        {
            CancelPendingByKey(deduplicationKey, now);
            return;
        }

        PendingChanges[idx] = PendingChanges[idx] with
        {
            PayloadJson = JsonSerializer.Serialize(rebased, PolicyEngineJson.Options)
        };
    }

    private T MergeCompositeLoosening<T>(
        string deduplicationKey,
        T currentActive,
        T incomingLoosening,
        Func<T, T, T, T> applyDeltaToPending)
    {
        var idx = PendingChanges.FindIndex(
            c => string.Equals(c.DeduplicationKey, deduplicationKey, StringComparison.Ordinal));
        if (idx < 0)
        {
            return incomingLoosening;
        }

        try
        {
            var existingPending = JsonSerializer.Deserialize<T>(PendingChanges[idx].PayloadJson, PolicyEngineJson.Options);
            return existingPending is null
                ? incomingLoosening
                : applyDeltaToPending(currentActive, incomingLoosening, existingPending);
        }
        catch
        {
            return incomingLoosening;
        }
    }

    private static TPick PickDelta<TPick>(TPick prev, TPick next, TPick pending) =>
        EqualityComparer<TPick>.Default.Equals(next, prev) ? pending : next;

    private static HashSet<T> MergeSetDelta<T>(
        IEnumerable<T> prev,
        IEnumerable<T> next,
        IEnumerable<T> pending,
        IEqualityComparer<T>? comparer = null)
    {
        var cmp = comparer ?? EqualityComparer<T>.Default;
        var prevSet = prev.ToHashSet(cmp);
        var nextSet = next.ToHashSet(cmp);
        var result = pending.ToHashSet(cmp);
        foreach (var item in prevSet)
        {
            if (!nextSet.Contains(item))
            {
                result.Remove(item);
            }
        }

        foreach (var item in nextSet)
        {
            if (!prevSet.Contains(item))
            {
                result.Add(item);
            }
        }

        return result;
    }

    private static Ipc.DnsOptionsDto MergeDnsOptionsDelta(Ipc.DnsOptionsDto prev, Ipc.DnsOptionsDto next, Ipc.DnsOptionsDto pending) =>
        new(
            PickDelta(prev.DisableSmartMultiHomedNameResolution, next.DisableSmartMultiHomedNameResolution, pending.DisableSmartMultiHomedNameResolution),
            PickDelta(prev.CaptivePortalBypassAllowed, next.CaptivePortalBypassAllowed, pending.CaptivePortalBypassAllowed),
            PickDelta(prev.AutoBindInterfaceDns, next.AutoBindInterfaceDns, pending.AutoBindInterfaceDns),
            PickDelta(prev.EnforceSafeSearchAtDns, next.EnforceSafeSearchAtDns, pending.EnforceSafeSearchAtDns),
            PickDelta(prev.RemoteListsEnabled, next.RemoteListsEnabled, pending.RemoteListsEnabled),
            PickDelta(prev.BlockQuicAndDohBypassIps, next.BlockQuicAndDohBypassIps, pending.BlockQuicAndDohBypassIps),
            PickDelta(prev.BlockVpnTunnelPorts, next.BlockVpnTunnelPorts, pending.BlockVpnTunnelPorts),
            PickDelta(prev.AllowQuicCompatibilityOptOut ?? false, next.AllowQuicCompatibilityOptOut ?? false, pending.AllowQuicCompatibilityOptOut ?? false));

    private static BrowserHardeningPolicy MergeBrowserHardeningDelta(
        BrowserHardeningPolicy prev,
        BrowserHardeningPolicy next,
        BrowserHardeningPolicy pending) =>
        pending with
        {
            ManagedBrowsersEnabled = PickDelta(prev.ManagedBrowsersEnabled, next.ManagedBrowsersEnabled, pending.ManagedBrowsersEnabled),
            DisableIncognito = PickDelta(prev.DisableIncognito, next.DisableIncognito, pending.DisableIncognito),
            DisableHistoryDeletion = PickDelta(prev.DisableHistoryDeletion, next.DisableHistoryDeletion, pending.DisableHistoryDeletion),
            DisableGuestAndProfileCreation = PickDelta(prev.DisableGuestAndProfileCreation, next.DisableGuestAndProfileCreation, pending.DisableGuestAndProfileCreation),
            DisableDeveloperTools = PickDelta(prev.DisableDeveloperTools, next.DisableDeveloperTools, pending.DisableDeveloperTools),
            TextOnlyNoImagesMode = PickDelta(prev.TextOnlyNoImagesMode, next.TextOnlyNoImagesMode, pending.TextOnlyNoImagesMode),
            ForcedExtensions = MergeSetDelta(prev.ForcedExtensions, next.ForcedExtensions, pending.ForcedExtensions, StringComparer.OrdinalIgnoreCase),
            AllowedExtensions = MergeSetDelta(prev.AllowedExtensions, next.AllowedExtensions, pending.AllowedExtensions, StringComparer.OrdinalIgnoreCase),
            ForceBrowserDoH = PickDelta(prev.ForceBrowserDoH, next.ForceBrowserDoH, pending.ForceBrowserDoH),
            BlockUnmanagedBrowsers = PickDelta(prev.BlockUnmanagedBrowsers, next.BlockUnmanagedBrowsers, pending.BlockUnmanagedBrowsers),
            AutoDetectHeuristicBrowsers = PickDelta(prev.AutoDetectHeuristicBrowsers, next.AutoDetectHeuristicBrowsers, pending.AutoDetectHeuristicBrowsers),
            BlockEmbeddedWebViewApps = PickDelta(prev.BlockEmbeddedWebViewApps, next.BlockEmbeddedWebViewApps, pending.BlockEmbeddedWebViewApps),
            BlockedBrowserNames = MergeSetDelta(prev.BlockedBrowserNames, next.BlockedBrowserNames, pending.BlockedBrowserNames, StringComparer.OrdinalIgnoreCase),
            BlockInternalBrowserEscapeRoutes = PickDelta(prev.BlockInternalBrowserEscapeRoutes, next.BlockInternalBrowserEscapeRoutes, pending.BlockInternalBrowserEscapeRoutes),
            BlockInstallerDownloads = PickDelta(prev.BlockInstallerDownloads, next.BlockInstallerDownloads, pending.BlockInstallerDownloads),
            YouTubeMode = PickDelta(prev.YouTubeMode, next.YouTubeMode, pending.YouTubeMode),
            LockSafeSearchUrlParameters = PickDelta(prev.LockSafeSearchUrlParameters, next.LockSafeSearchUrlParameters, pending.LockSafeSearchUrlParameters),
            AllowedManagedBrowsers = MergeSetDelta(prev.AllowedManagedBrowsers, next.AllowedManagedBrowsers, pending.AllowedManagedBrowsers),
            BlockUnapprovedExtensions = PickDelta(prev.BlockUnapprovedExtensions, next.BlockUnapprovedExtensions, pending.BlockUnapprovedExtensions),
            ProtectForcedExtensionSettingsOnDisk = PickDelta(prev.ProtectForcedExtensionSettingsOnDisk, next.ProtectForcedExtensionSettingsOnDisk, pending.ProtectForcedExtensionSettingsOnDisk),
            LockBrowserProxyDirect = PickDelta(prev.LockBrowserProxyDirect, next.LockBrowserProxyDirect, pending.LockBrowserProxyDirect),
            DistractionRemovalPresets = MergeSetDelta(prev.DistractionRemovalPresets, next.DistractionRemovalPresets, pending.DistractionRemovalPresets),
            MediaRules = MergeMediaRulesDelta(prev.MediaRules, next.MediaRules, pending.MediaRules),
            BlockPageStyle = PickDelta(prev.BlockPageStyle, next.BlockPageStyle, pending.BlockPageStyle),
            CompanionExtensionId = PickDelta(prev.CompanionExtensionId, next.CompanionExtensionId, pending.CompanionExtensionId),
            ForcedExtensionAddedAtUtc = next.ForcedExtensionAddedAtUtc
        };

    private static bool IsMediaActionTighterOrEqual(
        BrowserMediaRuleAction oldAction,
        BrowserMediaRuleAction newAction,
        IReadOnlyList<string> oldSelectors,
        IReadOnlyList<string> newSelectors)
    {
        if (oldAction == BrowserMediaRuleAction.BlotSelectors)
        {
            if (newAction == BrowserMediaRuleAction.BlockMedia) return true;
            if (newAction != BrowserMediaRuleAction.BlotSelectors) return false;
            var newSet = new HashSet<string>(newSelectors ?? [], StringComparer.Ordinal);
            return (oldSelectors ?? []).All(newSet.Contains);
        }

        return newAction switch
        {
            BrowserMediaRuleAction.BlockMedia => true,
            BrowserMediaRuleAction.BlockImagesOnly => oldAction == BrowserMediaRuleAction.BlockImagesOnly,
            BrowserMediaRuleAction.BlockVideoAndAudio => oldAction == BrowserMediaRuleAction.BlockVideoAndAudio,
            _ => false
        };
    }

    private static List<BrowserMediaRule> MergeMediaRulesDelta(
        List<BrowserMediaRule> prev,
        List<BrowserMediaRule> next,
        List<BrowserMediaRule> pending)
    {
        var prevById = prev.ToDictionary(r => r.Id);
        var nextById = next.ToDictionary(r => r.Id);
        var merged = new List<BrowserMediaRule>();
        var seen = new HashSet<Guid>();

        foreach (var p in pending)
        {
            seen.Add(p.Id);
            if (!prevById.TryGetValue(p.Id, out var oldRule))
            {
                // Added in pending; keep unless next explicitly modified it.
                merged.Add(nextById.TryGetValue(p.Id, out var n) ? n : p);
            }
            else if (nextById.TryGetValue(p.Id, out var n) && !oldRule.Equals(n))
            {
                merged.Add(n);
            }
            else
            {
                merged.Add(p);
            }
        }

        foreach (var n in next)
        {
            if (!seen.Contains(n.Id) && !prevById.ContainsKey(n.Id))
            {
                merged.Add(n);
            }
        }

        return merged;
    }

    private static WebFilterPolicy MergeWebFilterDelta(WebFilterPolicy prev, WebFilterPolicy next, WebFilterPolicy pending)
    {
        var prevMixed = prev.MixedServiceBlocks.GroupBy(m => m.Service).ToDictionary(g => g.Key, g => g.First().Scope);
        var nextMixed = next.MixedServiceBlocks.GroupBy(m => m.Service).ToDictionary(g => g.Key, g => g.First().Scope);
        var pendMixed = pending.MixedServiceBlocks.GroupBy(m => m.Service).ToDictionary(g => g.Key, g => g.First().Scope);
        foreach (var svc in prevMixed.Keys.Union(nextMixed.Keys))
        {
            prevMixed.TryGetValue(svc, out var ps);
            nextMixed.TryGetValue(svc, out var ns);
            if (ps != ns)
            {
                if (ns == MixedServiceScope.Off) pendMixed.Remove(svc);
                else pendMixed[svc] = ns;
            }
        }

        return pending with
        {
            BlockedDomains = MergeSetDelta(prev.BlockedDomains, next.BlockedDomains, pending.BlockedDomains, StringComparer.OrdinalIgnoreCase),
            AllowedWebPatterns = MergeSetDelta(prev.AllowedWebPatterns, next.AllowedWebPatterns, pending.AllowedWebPatterns, StringComparer.OrdinalIgnoreCase),
            BlockedKeywords = MergeSetDelta(prev.BlockedKeywords, next.BlockedKeywords, pending.BlockedKeywords, StringComparer.OrdinalIgnoreCase),
            IgnoredKeywords = MergeSetDelta(prev.IgnoredKeywords, next.IgnoredKeywords, pending.IgnoredKeywords, StringComparer.OrdinalIgnoreCase),
            ContextBrainEnabled = PickDelta(prev.ContextBrainEnabled, next.ContextBrainEnabled, pending.ContextBrainEnabled),
            BrainStrictTopics = MergeSetDelta(prev.BrainStrictTopics, next.BrainStrictTopics, pending.BrainStrictTopics, StringComparer.OrdinalIgnoreCase),
            BrainAllowedContextNotes = MergeSetDelta(prev.BrainAllowedContextNotes, next.BrainAllowedContextNotes, pending.BrainAllowedContextNotes, StringComparer.OrdinalIgnoreCase),
            AllowlistExemptsKeywords = PickDelta(prev.AllowlistExemptsKeywords, next.AllowlistExemptsKeywords, pending.AllowlistExemptsKeywords),
            AutoTrustSafeWindowsApps = PickDelta(prev.AutoTrustSafeWindowsApps, next.AutoTrustSafeWindowsApps, pending.AutoTrustSafeWindowsApps),
            ScanTypedTextFields = PickDelta(prev.ScanTypedTextFields, next.ScanTypedTextFields, pending.ScanTypedTextFields),
            TrustedScannerAppIdentifiers = MergeSetDelta(prev.TrustedScannerAppIdentifiers, next.TrustedScannerAppIdentifiers, pending.TrustedScannerAppIdentifiers, StringComparer.OrdinalIgnoreCase),
            SafeSearchEnforced = PickDelta(prev.SafeSearchEnforced, next.SafeSearchEnforced, pending.SafeSearchEnforced),
            HostsProtectionEnabled = PickDelta(prev.HostsProtectionEnabled, next.HostsProtectionEnabled, pending.HostsProtectionEnabled),
            EnabledCategoryPacks = MergeSetDelta(prev.EnabledCategoryPacks, next.EnabledCategoryPacks, pending.EnabledCategoryPacks),
            KeywordScope = PickDelta(prev.KeywordScope, next.KeywordScope, pending.KeywordScope),
            SearchEngineMode = PickDelta(prev.SearchEngineMode, next.SearchEngineMode, pending.SearchEngineMode),
            ApprovedSearchEngineIds = MergeSetDelta(prev.ApprovedSearchEngineIds, next.ApprovedSearchEngineIds, pending.ApprovedSearchEngineIds, StringComparer.OrdinalIgnoreCase),
            MixedServiceBlocks = pendMixed.Select(kv => new MixedServiceBlock(kv.Key, kv.Value)).ToList()
        };
    }

    private static Ipc.AppBlockerUpdateDto MergeAppBlockerDelta(
        Ipc.AppBlockerUpdateDto prev,
        Ipc.AppBlockerUpdateDto next,
        Ipc.AppBlockerUpdateDto pending)
    {
        var mergedRules = MergeAppTrustRulesDelta(prev.AppTrustRules, next.AppTrustRules, pending.AppTrustRules);
        return new(
            PickDelta(prev.NewAppGuard, next.NewAppGuard, pending.NewAppGuard),
            [.. MergeSetDelta(prev.AlwaysBlockedAppIdentifiers, next.AlwaysBlockedAppIdentifiers, pending.AlwaysBlockedAppIdentifiers, StringComparer.OrdinalIgnoreCase)],
            [.. MergeSetDelta(prev.BlockedAppIdentifiers, next.BlockedAppIdentifiers, pending.BlockedAppIdentifiers, StringComparer.OrdinalIgnoreCase)],
            [.. MergeSetDelta(prev.ApprovedAppIdentifiers, next.ApprovedAppIdentifiers, pending.ApprovedAppIdentifiers, StringComparer.OrdinalIgnoreCase)],
            PickDelta(prev.FocusModeEnabled, next.FocusModeEnabled, pending.FocusModeEnabled),
            PickDelta(prev.BlockUnsignedOrTamperedApps, next.BlockUnsignedOrTamperedApps, pending.BlockUnsignedOrTamperedApps),
            PickDelta(prev.UnsignedGuardMode, next.UnsignedGuardMode, pending.UnsignedGuardMode),
            PickDelta(prev.UnsignedScope, next.UnsignedScope, pending.UnsignedScope),
            PickDelta(prev.NewAppGuardEnforcementMode, next.NewAppGuardEnforcementMode, pending.NewAppGuardEnforcementMode),
            PickDelta(prev.LearningWindowPreset, next.LearningWindowPreset, pending.LearningWindowPreset),
            mergedRules);
    }

    private static List<AppTrustRule>? MergeAppTrustRulesDelta(
        IReadOnlyList<AppTrustRule>? prev,
        IReadOnlyList<AppTrustRule>? next,
        IReadOnlyList<AppTrustRule>? pending)
    {
        if (prev is null && next is null && pending is null)
        {
            return null;
        }

        var prevMap = (prev ?? []).GroupBy(r => r.CanonicalKey, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var nextMap = (next ?? []).GroupBy(r => r.CanonicalKey, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var result = (pending ?? []).GroupBy(r => r.CanonicalKey, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        foreach (var k in prevMap.Keys)
        {
            if (!nextMap.ContainsKey(k))
            {
                result.Remove(k);
            }
        }

        foreach (var (k, v) in nextMap)
        {
            if (!prevMap.TryGetValue(k, out var pv) || !Equals(pv, v))
            {
                result[k] = v;
            }
        }

        return [.. result.Values];
    }

    private static bool AreAppBlockerDtosEqual(Ipc.AppBlockerUpdateDto a, Ipc.AppBlockerUpdateDto b) =>
        a.NewAppGuard == b.NewAppGuard &&
        a.FocusModeEnabled == b.FocusModeEnabled &&
        a.BlockUnsignedOrTamperedApps == b.BlockUnsignedOrTamperedApps &&
        a.UnsignedGuardMode == b.UnsignedGuardMode &&
        a.UnsignedScope == b.UnsignedScope &&
        a.NewAppGuardEnforcementMode == b.NewAppGuardEnforcementMode &&
        a.LearningWindowPreset == b.LearningWindowPreset &&
        CleanStringSet(a.AlwaysBlockedAppIdentifiers).SetEquals(CleanStringSet(b.AlwaysBlockedAppIdentifiers)) &&
        CleanStringSet(a.BlockedAppIdentifiers).SetEquals(CleanStringSet(b.BlockedAppIdentifiers)) &&
        CleanStringSet(a.ApprovedAppIdentifiers).SetEquals(CleanStringSet(b.ApprovedAppIdentifiers)) &&
        (a.AppTrustRules ?? [])
            .Select(r => (r.CanonicalKey.ToLowerInvariant(), r.OverridesHeuristicAndWebView, r.OverridesUnsigned))
            .ToHashSet()
            .SetEquals((b.AppTrustRules ?? [])
                .Select(r => (r.CanonicalKey.ToLowerInvariant(), r.OverridesHeuristicAndWebView, r.OverridesUnsigned)));

    private static Ipc.ShieldsCoreUpdateDto MergeShieldsCoreDelta(
        Ipc.ShieldsCoreUpdateDto prev,
        Ipc.ShieldsCoreUpdateDto next,
        Ipc.ShieldsCoreUpdateDto pending) =>
        new(
            PickDelta(prev.ServiceDaclHardeningEnabled, next.ServiceDaclHardeningEnabled, pending.ServiceDaclHardeningEnabled),
            PickDelta(prev.SafeModeRegistrationEnabled, next.SafeModeRegistrationEnabled, pending.SafeModeRegistrationEnabled),
            PickDelta(prev.SystemTimeAndAuthProtectionEnabled, next.SystemTimeAndAuthProtectionEnabled, pending.SystemTimeAndAuthProtectionEnabled),
            PickDelta(prev.BlockShellsAndAdminToolsWhenLocked, next.BlockShellsAndAdminToolsWhenLocked, pending.BlockShellsAndAdminToolsWhenLocked),
            PickDelta(prev.LockEnforcementFilesImmutable, next.LockEnforcementFilesImmutable, pending.LockEnforcementFilesImmutable),
            PickDelta(prev.BlockVpnAndProxyAppsWhenLocked, next.BlockVpnAndProxyAppsWhenLocked, pending.BlockVpnAndProxyAppsWhenLocked),
            PickDelta(prev.ProtectSensitiveSettingsPanesWhenLocked, next.ProtectSensitiveSettingsPanesWhenLocked, pending.ProtectSensitiveSettingsPanesWhenLocked),
            [.. MergeSetDelta(prev.BlockedSettingsItems, next.BlockedSettingsItems, pending.BlockedSettingsItems, StringComparer.OrdinalIgnoreCase)],
            PickDelta(prev.BlockVirtualizationAndWslWhenLocked, next.BlockVirtualizationAndWslWhenLocked, pending.BlockVirtualizationAndWslWhenLocked),
            PickDelta(prev.CliSelfProtectionLevel, next.CliSelfProtectionLevel, pending.CliSelfProtectionLevel),
            PickDelta(prev.BlockUsbBootAndDiskToolsWhenLocked, next.BlockUsbBootAndDiskToolsWhenLocked, pending.BlockUsbBootAndDiskToolsWhenLocked),
            PickDelta(prev.BlockRemovableUsbStorageWhenLocked, next.BlockRemovableUsbStorageWhenLocked, pending.BlockRemovableUsbStorageWhenLocked),
            PickDelta(prev.ProtectRecoveryAndBootEntryWhenLocked, next.ProtectRecoveryAndBootEntryWhenLocked, pending.ProtectRecoveryAndBootEntryWhenLocked),
            PickDelta(prev.BlockRemoteDesktopWhenLocked, next.BlockRemoteDesktopWhenLocked, pending.BlockRemoteDesktopWhenLocked),
            PickDelta(prev.BlockSshTunnelsWhenLocked, next.BlockSshTunnelsWhenLocked, pending.BlockSshTunnelsWhenLocked));

    private static bool AreShieldsCoreDtosEqual(Ipc.ShieldsCoreUpdateDto a, Ipc.ShieldsCoreUpdateDto b) =>
        a.ServiceDaclHardeningEnabled == b.ServiceDaclHardeningEnabled &&
        a.SafeModeRegistrationEnabled == b.SafeModeRegistrationEnabled &&
        a.SystemTimeAndAuthProtectionEnabled == b.SystemTimeAndAuthProtectionEnabled &&
        a.BlockShellsAndAdminToolsWhenLocked == b.BlockShellsAndAdminToolsWhenLocked &&
        a.LockEnforcementFilesImmutable == b.LockEnforcementFilesImmutable &&
        a.BlockVpnAndProxyAppsWhenLocked == b.BlockVpnAndProxyAppsWhenLocked &&
        a.ProtectSensitiveSettingsPanesWhenLocked == b.ProtectSensitiveSettingsPanesWhenLocked &&
        a.BlockVirtualizationAndWslWhenLocked == b.BlockVirtualizationAndWslWhenLocked &&
        a.CliSelfProtectionLevel == b.CliSelfProtectionLevel &&
        a.BlockUsbBootAndDiskToolsWhenLocked == b.BlockUsbBootAndDiskToolsWhenLocked &&
        a.BlockRemovableUsbStorageWhenLocked == b.BlockRemovableUsbStorageWhenLocked &&
        a.ProtectRecoveryAndBootEntryWhenLocked == b.ProtectRecoveryAndBootEntryWhenLocked &&
        a.BlockRemoteDesktopWhenLocked == b.BlockRemoteDesktopWhenLocked &&
        a.BlockSshTunnelsWhenLocked == b.BlockSshTunnelsWhenLocked &&
        CleanStringSet(a.BlockedSettingsItems).SetEquals(CleanStringSet(b.BlockedSettingsItems));

    private static OsTamperLockOptions MergeOsTamperLocksDelta(
        OsTamperLockOptions prev,
        OsTamperLockOptions next,
        OsTamperLockOptions pending) =>
        pending with
        {
            DisableTaskManager = PickDelta(prev.DisableTaskManager, next.DisableTaskManager, pending.DisableTaskManager),
            DisableRegistryTools = PickDelta(prev.DisableRegistryTools, next.DisableRegistryTools, pending.DisableRegistryTools),
            CommandPromptLock = PickDelta(prev.CommandPromptLock, next.CommandPromptLock, pending.CommandPromptLock),
            HideRunDialog = PickDelta(prev.HideRunDialog, next.HideRunDialog, pending.HideRunDialog),
            DisableControlPanelAndSettings = PickDelta(prev.DisableControlPanelAndSettings, next.DisableControlPanelAndSettings, pending.DisableControlPanelAndSettings),
            ExemptShellAndAdminTokens = MergeSetDelta(prev.ExemptShellAndAdminTokens, next.ExemptShellAndAdminTokens, pending.ExemptShellAndAdminTokens, StringComparer.OrdinalIgnoreCase),
            CustomBlockedProcessTokens = MergeSetDelta(prev.CustomBlockedProcessTokens, next.CustomBlockedProcessTokens, pending.CustomBlockedProcessTokens, StringComparer.OrdinalIgnoreCase)
        };

    private static AppLockerOptions MergeAppLockerDelta(AppLockerOptions prev, AppLockerOptions next, AppLockerOptions pending) =>
        pending with
        {
            Mode = PickDelta(prev.Mode, next.Mode, pending.Mode),
            BlockUnmanagedBrowsers = PickDelta(prev.BlockUnmanagedBrowsers, next.BlockUnmanagedBrowsers, pending.BlockUnmanagedBrowsers),
            BlockAlwaysBlockedApps = PickDelta(prev.BlockAlwaysBlockedApps, next.BlockAlwaysBlockedApps, pending.BlockAlwaysBlockedApps),
            BlockShellsAndAdminTools = PickDelta(prev.BlockShellsAndAdminTools, next.BlockShellsAndAdminTools, pending.BlockShellsAndAdminTools),
            QuarantineUserDirectories = PickDelta(prev.QuarantineUserDirectories, next.QuarantineUserDirectories, pending.QuarantineUserDirectories),
            CustomDenyPaths = MergeSetDelta(prev.CustomDenyPaths, next.CustomDenyPaths, pending.CustomDenyPaths, StringComparer.OrdinalIgnoreCase),
            CustomAllowPaths = MergeSetDelta(prev.CustomAllowPaths, next.CustomAllowPaths, pending.CustomAllowPaths, StringComparer.OrdinalIgnoreCase),
            CustomDenyHashes = MergeSetDelta(prev.CustomDenyHashes, next.CustomDenyHashes, pending.CustomDenyHashes).ToList(),
            CustomAllowPublisherNames = MergeSetDelta(prev.CustomAllowPublisherNames, next.CustomAllowPublisherNames, pending.CustomAllowPublisherNames, StringComparer.OrdinalIgnoreCase)
        };

    internal void NormalizeAfterDeserialization()
    {
        Cooldown ??= new CooldownSettings();
        PendingChanges ??= [];
        DemotedAdminUserSids = DemotedAdminUserSids is null
            ? new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(DemotedAdminUserSids, StringComparer.OrdinalIgnoreCase);

        if (Stats is null)
        {
            Stats = new EnforcementStats();
        }
        else if (Stats.RecentBlockedEvents is null)
        {
            Stats = new EnforcementStats
            {
                TotalProcessBlocks = Stats.TotalProcessBlocks,
                TotalKeywordBlocks = Stats.TotalKeywordBlocks,
                TotalTamperBlocks = Stats.TotalTamperBlocks,
                TotalDnsBlocks = Stats.TotalDnsBlocks,
                TotalNetworkSandboxBlocks = Stats.TotalNetworkSandboxBlocks,
                RecentBlockedEvents = []
            };
        }

        AuditLog ??= [];

        var cfg = Configuration ?? new PolicyConfiguration();
        var dns = cfg.Dns ?? new DnsPolicy();
        var provider = dns.Provider ?? DnsProvider.CleanBrowsingFamily;
        dns = dns with
        {
            Provider = provider with { ServerAddresses = provider.ServerAddresses ?? [] },
            AllowedDomains = ToIgnoreCaseSet(dns.AllowedDomains),
            CustomOverrides = dns.CustomOverrides ?? [],
            NetworkBlockedAppPaths = ToIgnoreCaseSet(dns.NetworkBlockedAppPaths)
        };

        var wf = cfg.WebFilter ?? new WebFilterPolicy();
        wf = wf with
        {
            BlockedDomains = ToIgnoreCaseSet(wf.BlockedDomains),
            AllowedWebPatterns = ToIgnoreCaseSet(wf.AllowedWebPatterns),
            BlockedKeywords = ToIgnoreCaseSet(wf.BlockedKeywords),
            IgnoredKeywords = ToIgnoreCaseSet(wf.IgnoredKeywords),
            BrainStrictTopics = ContextBrain.NormalizeBrainSet(wf.BrainStrictTopics, 80, 30),
            BrainAllowedContextNotes = ContextBrain.NormalizeBrainSet(wf.BrainAllowedContextNotes, 100, 20),
            TrustedScannerAppIdentifiers = ToIgnoreCaseSet(wf.TrustedScannerAppIdentifiers),
            EnabledCategoryPacks = wf.EnabledCategoryPacks?.ToHashSet() ?? [],
            ApprovedSearchEngineIds = wf.ApprovedSearchEngineIds is null
                ? new HashSet<string>(SearchEngineCatalog.DefaultApprovedEngineIds, StringComparer.OrdinalIgnoreCase)
                : ToIgnoreCaseSet(wf.ApprovedSearchEngineIds),
            MixedServiceBlocks = wf.MixedServiceBlocks ?? []
        };

        var bh = cfg.BrowserHardening ?? new BrowserHardeningPolicy();
        var forcedSet = ToIgnoreCaseSet(bh.ForcedExtensions);
        var seededAddedAt = bh.ForcedExtensionAddedAtUtc is null
            ? new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, DateTimeOffset>(bh.ForcedExtensionAddedAtUtc, StringComparer.OrdinalIgnoreCase);
        var seedNow = DateTimeOffset.UtcNow;
        foreach (var tok in forcedSet)
        {
            if (!seededAddedAt.ContainsKey(tok))
            {
                // Grant 300s install grace when upgrading from pre-v1.9.0 states lacking per-extension timestamps.
                seededAddedAt[tok] = seedNow;
            }
        }

        bh = bh with
        {
            ForcedExtensions = forcedSet,
            ForcedExtensionAddedAtUtc = seededAddedAt,
            DistractionRemovalPresets = bh.DistractionRemovalPresets?.Where(Enum.IsDefined).ToHashSet() ?? [],
            MediaRules = (bh.MediaRules ?? []).Where(r => r is not null).Select(r => r.Normalized()).ToList(),
            BlockedBrowserNames = bh.BlockedBrowserNames is null
                ? new HashSet<string>(BrowserHardeningPolicy.DefaultUnmanagedBrowsers, StringComparer.OrdinalIgnoreCase)
                : ToIgnoreCaseSet(bh.BlockedBrowserNames),
            AllowedManagedBrowsers = bh.AllowedManagedBrowsers?.ToHashSet() ??
            [
                ManagedBrowserKind.Chrome,
                ManagedBrowserKind.Edge,
                ManagedBrowserKind.Brave,
                ManagedBrowserKind.Firefox
            ]
        };

        var ab = cfg.AppBlocker ?? new AppBlockerPolicy();
        var sched = (ab.DailySchedule ?? new DailyScheduleWindow()) with
        {
            ActiveWeekdays = ab.DailySchedule?.ActiveWeekdays?.ToHashSet() ?? [1, 2, 3, 4, 5, 6, 7]
        };
        var allow = (ab.DailyAllowance ?? new DailyAllowanceConfig()) with
        {
            EligibleAppIdentifiers = ToIgnoreCaseSet(ab.DailyAllowance?.EligibleAppIdentifiers)
        };
        var migratedUnsignedMode = ab.UnsignedGuardMode != GuardEnforcementMode.Off
            ? ab.UnsignedGuardMode
            : (ab.BlockUnsignedOrTamperedApps ? GuardEnforcementMode.Enforce : GuardEnforcementMode.Off);
        var migratedNewAppMode = ab.NewAppGuard == NewAppGuardMode.Off
            ? GuardEnforcementMode.Off
            : (ab.NewAppGuardEnforcementMode != GuardEnforcementMode.Off
                ? ab.NewAppGuardEnforcementMode
                : GuardEnforcementMode.Enforce);
        var migratedStrictAutoLearn = ab.StrictAutoLearn ?? new StrictAutoLearnState();
        var migratedProtectionMode = ab.ProtectionMode;
        if (migratedProtectionMode is null)
        {
            if (ab.NewAppGuard == NewAppGuardMode.LockCompletely && migratedNewAppMode == GuardEnforcementMode.Enforce)
            {
                migratedProtectionMode = AppProtectionMode.StrictLockdown;
                if (!migratedStrictAutoLearn.IsActive && !migratedStrictAutoLearn.IsPromotedToFullStrict)
                {
                    // Legacy v1.1.1 LockCompletely + Enforce was already locked down — preserve full enforcement.
                    migratedStrictAutoLearn = migratedStrictAutoLearn with { IsPromotedToFullStrict = true };
                }
            }
            else if (migratedNewAppMode == GuardEnforcementMode.Enforce ||
                     migratedUnsignedMode == GuardEnforcementMode.Enforce)
            {
                migratedProtectionMode = AppProtectionMode.SmartProtection;
            }
        }

        var migratedUnknownSignedBehavior = ab.UnknownSignedAppBehavior;
        if (migratedUnknownSignedBehavior is null &&
            migratedProtectionMode is AppProtectionMode.SmartProtection or AppProtectionMode.StrictLockdown)
        {
            // Decision Q6 upgrade migration: preserve "Block All Unknown Apps Completely" when upgrading from
            // prior versions that had active Smart Quarantine / Block Unsigned / Strict Lockdown without sandbox config.
            migratedUnknownSignedBehavior = UnknownSignedAppHandling.BlockCompletely;
        }

        ab = ab with
        {
            // Backward-compatible state.json migration from v1.0.6/v1.1.1 configs:
            // preserve existing active protections and promote ProtectionMode so unified v1.2.0 guards run immediately.
            ProtectionMode = migratedProtectionMode,
            UnknownSignedAppBehavior = migratedUnknownSignedBehavior,
            SmartQuarantineScope = ab.SmartQuarantineScope,
            UnsignedGuardMode = migratedUnsignedMode,
            BlockUnsignedOrTamperedApps = ab.UnsignedGuardMode != GuardEnforcementMode.Off || ab.BlockUnsignedOrTamperedApps,
            NewAppGuardEnforcementMode = migratedNewAppMode,
            AlwaysBlockedAppIdentifiers = ToIgnoreCaseSet(ab.AlwaysBlockedAppIdentifiers),
            BlockedAppIdentifiers = ToIgnoreCaseSet(ab.BlockedAppIdentifiers),
            ApprovedAppIdentifiers = ToIgnoreCaseSet(ab.ApprovedAppIdentifiers),
            AppTrustRules = SanitizeAppTrustRules(ab.AppTrustRules, DateTimeOffset.UtcNow),
            PendingNewAppApprovals = ab.PendingNewAppApprovals ?? [],
            BlockedAndQuarantinedApps = (ab.BlockedAndQuarantinedApps ?? [])
                .Select(e => e with
                {
                    HelperExecutablePaths = e.HelperExecutablePaths ?? [],
                    BlockedNetworkDestinations = e.BlockedNetworkDestinations ?? []
                })
                .ToList(),
            ActiveInstallWindow = (ab.ActiveInstallWindow ?? new InstallWindowState()) with
            {
                WindowStartUsns = ab.ActiveInstallWindow?.WindowStartUsns ?? []
            },
            DeveloperWorkspaces = (ab.DeveloperWorkspaces ?? [])
                .Where(w => w is not null && AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(w.FolderPath))
                .Select(w => w with { FolderPath = AppGroupKeyBuilder.NormalizePath(w.FolderPath).TrimEnd('\\') })
                .GroupBy(w => w.FolderPath, StringComparer.OrdinalIgnoreCase)
                .Select(g => g.First())
                .ToList(),
            StrictAutoLearn = migratedStrictAutoLearn,
            VolumeWatermarks = (ab.VolumeWatermarks ?? [])
                .Where(v => v is not null && !string.IsNullOrWhiteSpace(v.DriveLetter))
                .ToList(),
            DailySchedule = sched,
            DailyAllowance = allow,
            ActiveAllowanceLease = ab.ActiveAllowanceLease ?? new TemporaryAllowanceLease(),
            IndependentBlockSets = (ab.IndependentBlockSets ?? [])
                .Where(bs => bs is not null)
                .Select(bs => bs.Normalized())
                .ToList()
        };

        BlockSetUsageStates ??= new Dictionary<Guid, BlockSetRollingUsageState>();

        BootCircuitBreaker = (BootCircuitBreaker ?? new BootCircuitBreakerState()) with
        {
            BootSessionId = BootCircuitBreaker?.BootSessionId ?? string.Empty,
            OffendingProcesses = BootCircuitBreaker?.OffendingProcesses ?? []
        };

        var sh = cfg.Shields ?? new ShieldProtectionPolicy();
        var osLocks = sh.OsTamperLocks ?? new OsTamperLockOptions();
        osLocks = osLocks with
        {
            ExemptShellAndAdminTokens = ToIgnoreCaseSet(osLocks.ExemptShellAndAdminTokens),
            CustomBlockedProcessTokens = ToIgnoreCaseSet(osLocks.CustomBlockedProcessTokens)
        };
        var appLocker = sh.AppLocker ?? new AppLockerOptions();
        appLocker = appLocker with
        {
            CustomDenyPaths = ToIgnoreCaseSet(appLocker.CustomDenyPaths),
            CustomAllowPaths = ToIgnoreCaseSet(appLocker.CustomAllowPaths),
            CustomDenyHashes = appLocker.CustomDenyHashes ?? [],
            CustomAllowPublisherNames = ToIgnoreCaseSet(appLocker.CustomAllowPublisherNames)
        };
        sh = sh with
        {
            OsTamperLocks = osLocks,
            AppLocker = appLocker,
            BlockedSettingsItems = sh.BlockedSettingsItems is null
                ? new HashSet<string>(ShieldProtectionPolicy.DefaultBlockedSettingsItems, StringComparer.OrdinalIgnoreCase)
                : ToIgnoreCaseSet(sh.BlockedSettingsItems),
            AdminPrivilegeCustomDelay = sh.AdminPrivilegeCustomDelay is { } rawAdminDelayNorm
                ? CooldownSettings.Clamp(rawAdminDelayNorm)
                : null,
            SettingsRuleCustomDelays = sh.SettingsRuleCustomDelays is null
                ? new Dictionary<string, TimeSpan>(StringComparer.OrdinalIgnoreCase)
                : sh.SettingsRuleCustomDelays.ToDictionary(
                    kv => kv.Key,
                    kv => CooldownSettings.Clamp(kv.Value),
                    StringComparer.OrdinalIgnoreCase)
        };

        var rp = cfg.ResourceProtection ?? new ResourceProtectionPolicy();
        rp = rp with
        {
            ProtectedApps = rp.ProtectedApps ?? [],
            ProtectedFolders = rp.ProtectedFolders ?? []
        };

        var rl = cfg.RemoteLists ?? new RemoteBlocklistsPolicy();
        if (string.IsNullOrWhiteSpace(rl.BaseUrl) ||
            rl.BaseUrl.Contains("gitlab.com/blockerguy/coredpc", StringComparison.OrdinalIgnoreCase))
        {
            rl = rl with { BaseUrl = CoreGuardConstants.DefaultRemoteListsBaseUrl };
        }

        Configuration = cfg with
        {
            Dns = dns,
            WebFilter = wf,
            RemoteLists = rl,
            BrowserHardening = bh,
            AppBlocker = ab,
            Shields = sh,
            ResourceProtection = rp
        };
    }

    private static HashSet<string> ToIgnoreCaseSet(IEnumerable<string>? source) =>
        source is null
            ? new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(source, StringComparer.OrdinalIgnoreCase);

    private void AppendAudit(DateTimeOffset timestamp, AuditActionKind kind, string summary, string? details = null)
    {
        AuditLog.Add(new AuditEntry(Guid.NewGuid(), timestamp, kind, summary, details));
        if (AuditLog.Count > MaxAuditEntries)
        {
            AuditLog.RemoveRange(0, AuditLog.Count - MaxAuditEntries);
        }
    }

    public ChangeSubmissionResult SetRemoteCommunityFeeds(Ipc.SetRemoteCommunityFeedsDto dto, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var cur = Configuration.RemoteLists;
        var next = cur with
        {
            SyncHageziMultiPro = dto.SyncHageziMultiPro,
            SyncHageziGambling = dto.SyncHageziGambling,
            SyncHageziThreatIntel = dto.SyncHageziThreatIntel,
            SyncOisdBig = dto.SyncOisdBig
        };
        var isLoosening =
            (cur.SyncHageziMultiPro && !dto.SyncHageziMultiPro) ||
            (cur.SyncHageziGambling && !dto.SyncHageziGambling) ||
            (cur.SyncHageziThreatIntel && !dto.SyncHageziThreatIntel) ||
            (cur.SyncOisdBig && !dto.SyncOisdBig);

        if ((!isLoosening && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            Configuration = Configuration with { RemoteLists = next };
            CancelPendingByKey("remote.communityFeeds", now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, "Updated community DNS blocklists");
            return new ChangeSubmissionResult(true, null, "Community DNS blocklists updated.");
        }

        return QueuePending(
            "remote.communityFeeds",
            "Disable community DNS blocklist feed(s)",
            PolicyChangeSeverity.Standard,
            JsonSerializer.Serialize(dto, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult UpsertIndependentBlockSet(IndependentBlockSet incoming, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var normalized = incoming.Normalized();
        var existing = Configuration.AppBlocker.IndependentBlockSets.FirstOrDefault(b => b.Id == normalized.Id);
        var dedupKey = $"app.blockSet:{normalized.Id}";

        if (existing is null)
        {
            ApplyIndependentBlockSetDirect(normalized);
            CancelPendingByKey(dedupKey, now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Added Block Set '{normalized.Name}'");
            return new ChangeSubmissionResult(true, null, $"Block Set '{normalized.Name}' added.");
        }

        if ((normalized.HasTighterOrEqualRules(existing) && Cooldown.PermitDirectTightening) || !Configuration.HasActiveRestrictions)
        {
            ApplyIndependentBlockSetDirect(normalized);
            CancelPendingByKey(dedupKey, now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Updated Block Set '{normalized.Name}'");
            return new ChangeSubmissionResult(true, null, $"Block Set '{normalized.Name}' updated.");
        }

        var severity = existing.CooldownTier == DelayTier.Critical || normalized.CooldownTier == DelayTier.Critical
            ? PolicyChangeSeverity.Critical
            : PolicyChangeSeverity.Standard;
        return QueuePending(
            dedupKey,
            $"Relax Block Set '{existing.Name}'",
            severity,
            JsonSerializer.Serialize(normalized, PolicyEngineJson.Options),
            now);
    }

    public ChangeSubmissionResult RemoveIndependentBlockSet(Guid blockSetId, DateTimeOffset now)
    {
        PruneExpiredPendingChanges(now);
        var existing = Configuration.AppBlocker.IndependentBlockSets.FirstOrDefault(b => b.Id == blockSetId);
        if (existing is null)
        {
            return new ChangeSubmissionResult(true, null, "Block Set not found.");
        }

        var dedupKey = $"app.blockSet.remove:{blockSetId}";
        if (!existing.Enabled || !Configuration.HasActiveRestrictions)
        {
            var remaining = Configuration.AppBlocker.IndependentBlockSets.Where(b => b.Id != blockSetId).ToList();
            Configuration = Configuration with
            {
                AppBlocker = Configuration.AppBlocker with { IndependentBlockSets = remaining }
            };
            BlockSetUsageStates.Remove(blockSetId);
            CancelPendingByKey(dedupKey, now);
            AppendAudit(now, AuditActionKind.AppliedImmediately, $"Removed Block Set '{existing.Name}'");
            return new ChangeSubmissionResult(true, null, $"Block Set '{existing.Name}' removed.");
        }

        var severity = existing.CooldownTier == DelayTier.Critical
            ? PolicyChangeSeverity.Critical
            : PolicyChangeSeverity.Standard;
        return QueuePending(
            dedupKey,
            $"Remove active Block Set '{existing.Name}'",
            severity,
            JsonSerializer.Serialize(blockSetId, PolicyEngineJson.Options),
            now);
    }

    private void ApplyIndependentBlockSetDirect(IndependentBlockSet normalized)
    {
        var list = Configuration.AppBlocker.IndependentBlockSets.ToList();
        var idx = list.FindIndex(b => b.Id == normalized.Id);
        if (idx >= 0)
        {
            list[idx] = normalized;
        }
        else
        {
            list.Add(normalized);
        }

        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with { IndependentBlockSets = list }
        };
    }

    public void RecordBlockSetForegroundActivity(
        ForegroundActivityReport? report,
        IReadOnlyCollection<string> runningAppTokens,
        int deltaSeconds,
        double monotonicCursorSeconds,
        DateTimeOffset localNow,
        string bootSessionId = "")
    {
        var clampedDelta = Math.Clamp(deltaSeconds, 0, 5);
        if (clampedDelta <= 0 || Configuration.AppBlocker.IndependentBlockSets.Count == 0)
        {
            return;
        }

        var fgFresh = report is not null && (localNow.ToUniversalTime() - report.ObservedAtUtc).TotalSeconds <= 4.0
            ? report
            : null;
        var activeHost = fgFresh?.ActiveBrowserUrl is { Length: > 0 } url
            ? WebFilterPolicy.ExtractHost(url)
            : null;

        foreach (var rawBs in Configuration.AppBlocker.IndependentBlockSets)
        {
            var bs = rawBs.Normalized();
            if (!bs.IsScheduleActive(localNow) || bs.Budget.Kind == BlockSetBudgetKind.AlwaysBlock)
            {
                continue;
            }

            var matched = false;
            if (fgFresh is not null)
            {
                if (fgFresh.IsUserActive)
                {
                    if (!string.IsNullOrWhiteSpace(fgFresh.ProcessName) &&
                        MatchesBlockSetApp(fgFresh.ProcessName, bs.EffectiveApps))
                    {
                        matched = true;
                    }
                    else if (!string.IsNullOrWhiteSpace(activeHost) &&
                             MatchesBlockSetDomain(activeHost!, bs.EffectiveDomains))
                    {
                        matched = true;
                    }
                }
            }
            else if (runningAppTokens.Count > 0)
            {
                foreach (var token in runningAppTokens)
                {
                    if (MatchesBlockSetApp(token, bs.EffectiveApps))
                    {
                        matched = true;
                        break;
                    }
                }
            }

            if (!matched)
            {
                continue;
            }

            if (!BlockSetUsageStates.TryGetValue(bs.Id, out var state))
            {
                state = new BlockSetRollingUsageState();
                BlockSetUsageStates[bs.Id] = state;
            }

            state.RecordSeconds(clampedDelta, monotonicCursorSeconds, localNow, bootSessionId);
        }
    }

    public List<BlockSetRuntimeStatus> ComputeBlockSetStatuses(double monotonicCursorSeconds, DateTimeOffset localNow, string bootSessionId = "")
    {
        var result = new List<BlockSetRuntimeStatus>();
        var utcNow = localNow.ToUniversalTime();
        foreach (var rawBs in Configuration.AppBlocker.IndependentBlockSets)
        {
            var bs = rawBs.Normalized();
            var scheduleActive = bs.IsScheduleActive(localNow);
            if (BlockSetUsageStates.TryGetValue(bs.Id, out var state) && !string.IsNullOrEmpty(bootSessionId))
            {
                state.ReconcileBootSession(bootSessionId, monotonicCursorSeconds, utcNow);
            }

            if (bs.Budget.Kind == BlockSetBudgetKind.AlwaysBlock)
            {
                result.Add(new BlockSetRuntimeStatus(bs.Id, scheduleActive, scheduleActive, false, 0, null, null));
                continue;
            }

            if (bs.Budget.Kind == BlockSetBudgetKind.Daily)
            {
                var budgetSeconds = bs.Budget.AllowedMinutes * 60;
                var used = state?.DailyUsedSecondsFor(localNow) ?? 0;
                var exhausted = used >= budgetSeconds;
                var nextDayUtc = SafeLocalToUtc(localNow.ToLocalTime().Date.AddDays(1));
                int? retryIn = exhausted ? Math.Max(1, (int)Math.Ceiling((nextDayUtc - utcNow).TotalSeconds)) : 0;
                result.Add(new BlockSetRuntimeStatus(bs.Id, scheduleActive, scheduleActive && exhausted, exhausted, used, budgetSeconds, retryIn));
                continue;
            }

            var rollBudgetSeconds = bs.Budget.AllowedMinutes * 60;
            var rollUsed = state?.RollingUsedSeconds(bs.Budget.WindowMinutes, monotonicCursorSeconds) ?? 0;
            var rollExhausted = rollUsed >= rollBudgetSeconds;
            var rollRetry = state?.NextAllowanceAvailableInSeconds(bs.Budget.AllowedMinutes, bs.Budget.WindowMinutes, monotonicCursorSeconds) ?? 0;
            result.Add(new BlockSetRuntimeStatus(bs.Id, scheduleActive, scheduleActive && rollExhausted, rollExhausted, rollUsed, rollBudgetSeconds, rollRetry));
        }

        return result;
    }

    public HashSet<string> ActiveEnforcingBlockSetDomains(double monotonicCursorSeconds, DateTimeOffset localNow, string bootSessionId = "")
    {
        var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var statuses = ComputeBlockSetStatuses(monotonicCursorSeconds, localNow, bootSessionId);
        for (var i = 0; i < statuses.Count && i < Configuration.AppBlocker.IndependentBlockSets.Count; i++)
        {
            if (statuses[i].IsCurrentlyEnforcing)
            {
                foreach (var d in Configuration.AppBlocker.IndependentBlockSets[i].EffectiveDomains)
                {
                    domains.Add(d);
                }
            }
        }

        return domains;
    }

    public Dictionary<string, string> ActiveEnforcingBlockSetApps(double monotonicCursorSeconds, DateTimeOffset localNow, string bootSessionId = "")
    {
        var apps = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var statuses = ComputeBlockSetStatuses(monotonicCursorSeconds, localNow, bootSessionId);
        for (var i = 0; i < statuses.Count && i < Configuration.AppBlocker.IndependentBlockSets.Count; i++)
        {
            var status = statuses[i];
            if (!status.IsCurrentlyEnforcing)
            {
                continue;
            }

            var bs = Configuration.AppBlocker.IndependentBlockSets[i].Normalized();
            var reason = bs.Budget.Kind == BlockSetBudgetKind.AlwaysBlock
                ? $"Block Set '{bs.Name}'"
                : $"Budget Exhausted ({bs.Budget.DisplaySummary()}): '{bs.Name}'";
            foreach (var app in bs.EffectiveApps)
            {
                var token = PolicyConfiguration.CanonicalAppToken(app);
                if (!string.IsNullOrEmpty(token))
                {
                    apps.TryAdd(token, reason);
                }
            }
        }

        return apps;
    }

    private static bool MatchesBlockSetApp(string candidate, HashSet<string> apps)
    {
        var candToken = PolicyConfiguration.CanonicalAppToken(candidate);
        if (string.IsNullOrEmpty(candToken))
        {
            return false;
        }

        foreach (var app in apps)
        {
            if (string.Equals(PolicyConfiguration.CanonicalAppToken(app), candToken, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesBlockSetDomain(string host, HashSet<string> domains)
    {
        var norm = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (norm.Length == 0 || domains.Count == 0)
        {
            return false;
        }

        if (domains.Contains(norm))
        {
            return true;
        }

        var dot = norm.IndexOf('.');
        while (dot >= 0 && dot + 1 < norm.Length)
        {
            if (domains.Contains(norm[(dot + 1)..]))
            {
                return true;
            }

            dot = norm.IndexOf('.', dot + 1);
        }

        return false;
    }

    public ChangeSubmissionResult LockFrozenScreen(DateTimeOffset untilUtc, DateTimeOffset now)
    {
        var maxUntil = now.AddHours(24);
        var clamped = untilUtc > maxUntil ? maxUntil : untilUtc;
        if (clamped <= now)
        {
            return new ChangeSubmissionResult(false, null, "Frozen Screen duration must be in the future.");
        }

        var current = Configuration.AppBlocker.FrozenScreenLockedUntilUtc;
        var finalUntil = current is { } c && c > clamped ? c : clamped;
        Configuration = Configuration with
        {
            AppBlocker = Configuration.AppBlocker with
            {
                FrozenScreenLockedUntilUtc = finalUntil,
                FrozenScreenScheduleOverrideUntilUtc = null
            }
        };
        AppendAudit(now, AuditActionKind.AppliedImmediately, $"Frozen Screen locked until {finalUntil:O}");
        return new ChangeSubmissionResult(true, null, $"Frozen Screen active until {finalUntil.ToLocalTime():t}.");
    }

    public (bool IsActive, string? Reason, DateTimeOffset? LockedUntilUtc) RawFrozenScreenDemand(DateTimeOffset localNow)
    {
        var ab = Configuration.AppBlocker;
        if (ab.FrozenScreenLockedUntilUtc is { } lockedUntil && lockedUntil > localNow.ToUniversalTime())
        {
            return (true, "Frozen Screen Focus Lock", lockedUntil);
        }

        var overrideActive = ab.FrozenScreenScheduleOverrideUntilUtc is { } ov && ov > localNow.ToUniversalTime();
        if (!overrideActive)
        {
            if (ab.DailySchedule.Enabled && ab.DailySchedule.EnforcesScreenLock && ab.DailySchedule.IsActive(localNow))
            {
                return (true, "Scheduled Frozen Screen Lock", ComputeScheduleWindowEndUtc(ab.DailySchedule, localNow));
            }

            foreach (var bs in ab.IndependentBlockSets)
            {
                if (bs.Enabled && bs.Schedule is { Enabled: true, EnforcesScreenLock: true } bsSched && bsSched.IsActive(localNow))
                {
                    return (true, $"Frozen Screen: {bs.Name}", ComputeScheduleWindowEndUtc(bsSched, localNow));
                }
            }
        }

        return (false, null, null);
    }

    public ConfirmationResult UnlockFrozenScreen(string passcode, DateTimeOffset now)
    {
        if (PasscodeDigest is null)
        {
            return new ConfirmationResult(false, null, "No emergency passcode is configured.");
        }

        if (PasscodeLockoutUntil is { } lockUntil && now < lockUntil)
        {
            var remainingMins = Math.Max(1, (int)Math.Ceiling((lockUntil - now).TotalMinutes));
            return new ConfirmationResult(false, null, $"Too many failed passcode attempts. Try again in {remainingMins} min.");
        }

        if (!PasscodeDigest.Verify(passcode))
        {
            FailedPasscodeAttempts++;
            if (FailedPasscodeAttempts >= 5)
            {
                PasscodeLockoutUntil = now.AddMinutes(15);
                FailedPasscodeAttempts = 0;
                AppendAudit(now, AuditActionKind.OverrideFailedInvalidPasscode, "Locked emergency passcode overrides for 15 minutes after 5 failed attempts");
                return new ConfirmationResult(false, null, "Invalid emergency passcode. Override locked for 15 minutes.");
            }

            AppendAudit(now, AuditActionKind.OverrideFailedInvalidPasscode, "Failed Frozen Screen emergency unlock attempt");
            return new ConfirmationResult(false, null, "Invalid emergency passcode.");
        }

        FailedPasscodeAttempts = 0;
        PasscodeLockoutUntil = null;
        if (PasscodeDigest.Version < PasscodeDigest.CurrentVersion)
        {
            PasscodeDigest = PasscodeDigest.Create(passcode);
        }

        DateTimeOffset? overrideUntil = null;
        var ab = Configuration.AppBlocker;
        if (ab.DailySchedule.Enabled && ab.DailySchedule.EnforcesScreenLock && ab.DailySchedule.IsActive(now))
        {
            overrideUntil = ComputeScheduleWindowEndUtc(ab.DailySchedule, now);
        }

        foreach (var bs in ab.IndependentBlockSets)
        {
            if (bs.Enabled && bs.Schedule is { Enabled: true, EnforcesScreenLock: true } bsSched && bsSched.IsActive(now))
            {
                var bsEnd = ComputeScheduleWindowEndUtc(bsSched, now);
                if (overrideUntil is null || bsEnd > overrideUntil)
                {
                    overrideUntil = bsEnd;
                }
            }
        }

        Configuration = Configuration with
        {
            AppBlocker = ab with
            {
                FrozenScreenLockedUntilUtc = null,
                FrozenScreenScheduleOverrideUntilUtc = overrideUntil
            }
        };
        AppendAudit(now, AuditActionKind.OverriddenWithPasscode, "Unlocked Frozen Screen with emergency passcode");
        return new ConfirmationResult(true, null, "Frozen Screen unlocked.");
    }

    public static DateTimeOffset SafeLocalToUtc(DateTime localDateTime)
    {
        var unspecified = DateTime.SpecifyKind(localDateTime, DateTimeKind.Unspecified);
        var tz = TimeZoneInfo.Local;
        var guard = 0;
        while (tz.IsInvalidTime(unspecified) && guard++ < 4)
        {
            unspecified = unspecified.AddHours(1);
        }

        return new DateTimeOffset(unspecified, tz.GetUtcOffset(unspecified)).ToUniversalTime();
    }

    private static DateTimeOffset ComputeScheduleWindowEndUtc(DailyScheduleWindow schedule, DateTimeOffset localNow)
    {
        var s = schedule.Normalized();
        var local = localNow.ToLocalTime();
        var startTotal = (s.StartHour * 60) + s.StartMinute;
        var endTotal = (s.EndHour * 60) + s.EndMinute;
        if (startTotal == endTotal)
        {
            // 24-hour active schedule window ends at local midnight.
            return SafeLocalToUtc(local.Date.AddDays(1));
        }

        var endToday = new DateTime(local.Year, local.Month, local.Day, s.EndHour, s.EndMinute, 0, DateTimeKind.Unspecified);
        var curTotal = (local.Hour * 60) + local.Minute;
        var target = endTotal <= curTotal ? endToday.AddDays(1) : endToday;
        return SafeLocalToUtc(target);
    }
}
