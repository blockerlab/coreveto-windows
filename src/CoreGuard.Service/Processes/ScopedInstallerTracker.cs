using System.Collections.Concurrent;
using CoreGuard.Core.Processes;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Processes;

/// <summary>
/// Scoped Installer Inheritance tracker (Decision 5).
/// When the user approves an installer from the App Inbox:
/// - Explicitly DISABLED if the approved app is a shell, browser, archiver, downloader, or package manager.
/// - Keyed by (Pid, CreateTimeUtc) once launched, tracking the installer process tree for its lifetime + 2m grace (15m hard cap).
/// - Allows same-signer UAC/MSI handoff (+ ProductName for mega-publishers) and strict Microsoft runtime redists ONLY
///   (Visual C++, .NET Runtime, Edge WebView2, DirectX).
/// - Auto-discovers newly installed dedicated-root apps as scoped AppTrustRules (InstallFolder+SignerPin / Publisher+Product / ExactBinaryHash).
/// </summary>
public sealed class ScopedInstallerTracker(ILogger<ScopedInstallerTracker> logger)
{
    private static readonly TimeSpan ArmedLaunchWindow = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan PostExitGrace = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan HardLeaseCap = TimeSpan.FromMinutes(15);

    private sealed class ArmedInstallerApproval
    {
        public required string Id { get; init; }
        public required string DisplayName { get; init; }
        public string? ExecutablePath { get; init; }
        public string? Sha256Hash { get; init; }
        public string? SignerCn { get; init; }
        public string? ProductName { get; init; }
        public DateTimeOffset ArmedUntilUtc { get; init; }
    }

    private sealed class ActiveInstallerLease
    {
        public required string Id { get; init; }
        public required string DisplayName { get; init; }
        public required int RootPid { get; init; }
        public required long RootCreateTimeTicks { get; init; }
        public string? SignerCn { get; init; }
        public string? ProductName { get; init; }
        public DateTimeOffset StartedAtUtc { get; init; }
        public DateTimeOffset HardCapUtc { get; init; }
        public DateTimeOffset? RootExitedAtUtc { get; set; }
        public ConcurrentDictionary<(int Pid, long CreateTimeTicks), byte> TreeMembers { get; } = new();
    }

    private readonly ConcurrentDictionary<string, ArmedInstallerApproval> _armedApprovals = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<(int Pid, long CreateTimeTicks), ActiveInstallerLease> _activeLeasesByRoot = new();
    private readonly ConcurrentDictionary<(int Pid, long CreateTimeTicks), ActiveInstallerLease> _leaseByMemberPid = new();
    // Keeps recently exited tree members for up to 2m grace keyed strictly by (Pid, CreateTimeTicks) so PID reuse can never spoof!
    private readonly ConcurrentDictionary<(int Pid, long CreateTimeTicks), (ActiveInstallerLease Lease, DateTimeOffset ExpiresUtc)> _recentParentMembers = new();

    public int ActiveLeaseCount
    {
        get
        {
            PruneExpired(DateTimeOffset.UtcNow);
            return _activeLeasesByRoot.Count;
        }
    }

    /// <summary>
    /// Arms Scoped Installer Inheritance for an Inbox entry just approved by the user.
    /// Explicitly refuses shells, browsers, archivers, downloaders, and package managers.
    /// </summary>
    public bool ArmForApprovedEntry(BlockedOrQuarantinedAppEntry entry, DateTimeOffset nowUtc)
    {
        if (entry.SignatureStatus == SignatureVerificationStatus.Tampered)
        {
            return false;
        }

        if (AppGroupKeyBuilder.IsGeneralPurposeLauncher(entry.DisplayName, entry.SampleExecutablePath))
        {
            logger.LogInformation("Scoped Installer Inheritance disabled for general-purpose launcher '{Name}' ({Path}).",
                entry.DisplayName, entry.SampleExecutablePath);
            return false;
        }

        var id = Guid.NewGuid().ToString("N");
        var armed = new ArmedInstallerApproval
        {
            Id = id,
            DisplayName = entry.DisplayName,
            ExecutablePath = string.IsNullOrWhiteSpace(entry.SampleExecutablePath)
                ? null
                : AppGroupKeyBuilder.NormalizePath(entry.SampleExecutablePath),
            Sha256Hash = entry.Sha256Hash?.Trim().ToLowerInvariant(),
            SignerCn = entry.SignatureStatus == SignatureVerificationStatus.Valid
                ? AppGroupKeyBuilder.ExtractSignerCommonName(entry.SignerCn)
                : null,
            ProductName = !string.IsNullOrWhiteSpace(entry.ProductName) && !AppGroupKeyBuilder.IsGenericProductName(entry.ProductName)
                ? entry.ProductName.Trim()
                : null,
            ArmedUntilUtc = nowUtc + ArmedLaunchWindow
        };

        _armedApprovals[id] = armed;
        logger.LogInformation("Armed Scoped Installer Inheritance for '{Name}' (5m launch window, 15m hard cap).", entry.DisplayName);
        return true;
    }

    /// <summary>
    /// Decision Q7: Immediately binds an active Scoped Installer Lease directly to an ALREADY-RUNNING
    /// live signed installer PID when the user clicks "Allow Internet Access" from the Inbox.
    /// Rejects general-purpose launchers, tampered binaries, and non-installer apps.
    /// </summary>
    public bool AttachToLiveProcess(
        BlockedOrQuarantinedAppEntry entry,
        int livePid,
        long createTimeTicks,
        DateTimeOffset nowUtc)
    {
        PruneExpired(nowUtc);

        if (livePid <= 4 || createTimeTicks <= 0 || entry.SignatureStatus == SignatureVerificationStatus.Tampered)
        {
            return false;
        }

        if (!AppGroupKeyBuilder.IsLikelySignedInstaller(
                entry.SignatureStatus,
                entry.DisplayName,
                entry.SampleExecutablePath,
                entry.ProductName,
                entry.MotwZoneId))
        {
            return false;
        }

        var memberKey = (livePid, createTimeTicks);
        if (_activeLeasesByRoot.ContainsKey(memberKey) || _leaseByMemberPid.ContainsKey(memberKey))
        {
            return true;
        }

        var lease = new ActiveInstallerLease
        {
            Id = Guid.NewGuid().ToString("N"),
            DisplayName = entry.DisplayName,
            RootPid = livePid,
            RootCreateTimeTicks = createTimeTicks,
            SignerCn = entry.SignatureStatus == SignatureVerificationStatus.Valid
                ? AppGroupKeyBuilder.ExtractSignerCommonName(entry.SignerCn)
                : null,
            ProductName = !string.IsNullOrWhiteSpace(entry.ProductName) && !AppGroupKeyBuilder.IsGenericProductName(entry.ProductName)
                ? entry.ProductName.Trim()
                : null,
            StartedAtUtc = nowUtc,
            HardCapUtc = nowUtc + HardLeaseCap
        };
        lease.TreeMembers[memberKey] = 1;
        _activeLeasesByRoot[memberKey] = lease;
        _leaseByMemberPid[memberKey] = lease;

        logger.LogInformation(
            "Attached live Scoped Installer Lease '{Name}' directly to running PID={Pid} (15m hard cap).",
            lease.DisplayName, livePid);
        return true;
    }

    /// <summary>
    /// Evaluates whether a launching process either binds an armed installer lease OR belongs to an active
    /// scoped installer lease (via process tree, same-signer UAC/MSI continuity, or strict Microsoft runtime redist).
    /// </summary>
    public bool TryMatchOrBind(
        ProcessInspectionInfo proc,
        long createTimeTicks,
        int? parentPid,
        long parentCreateTimeTicks,
        DateTimeOffset nowUtc,
        out bool shouldAutoRegisterIfDedicatedApp)
    {
        shouldAutoRegisterIfDedicatedApp = false;
        PruneExpired(nowUtc);

        if (proc.EffectiveSignatureStatus == SignatureVerificationStatus.Tampered ||
            createTimeTicks <= 0)
        {
            return false;
        }

        var memberKey = (proc.ProcessId, createTimeTicks);

        // 1. Already tracked in an active lease
        if (_leaseByMemberPid.TryGetValue(memberKey, out var existingLease) && IsLeaseValid(existingLease, nowUtc))
        {
            shouldAutoRegisterIfDedicatedApp = true;
            return true;
        }

        // 2. Check if this process is the user launching an armed approved installer
        if (!_armedApprovals.IsEmpty)
        {
            var matchedArmed = FindMatchingArmedApproval(proc, nowUtc);
            if (matchedArmed is not null &&
                !AppGroupKeyBuilder.IsGeneralPurposeLauncher(proc.ProcessName, proc.ExecutablePath))
            {
                _armedApprovals.TryRemove(matchedArmed.Id, out _);
                var lease = new ActiveInstallerLease
                {
                    Id = matchedArmed.Id,
                    DisplayName = matchedArmed.DisplayName,
                    RootPid = proc.ProcessId,
                    RootCreateTimeTicks = createTimeTicks,
                    SignerCn = matchedArmed.SignerCn ?? (proc.EffectiveSignatureStatus == SignatureVerificationStatus.Valid
                        ? AppGroupKeyBuilder.ExtractSignerCommonName(proc.AuthenticodeSigner)
                        : null),
                    ProductName = matchedArmed.ProductName ?? proc.ProductName?.Trim(),
                    StartedAtUtc = nowUtc,
                    HardCapUtc = nowUtc + HardLeaseCap
                };
                lease.TreeMembers[memberKey] = 1;
                _activeLeasesByRoot[memberKey] = lease;
                _leaseByMemberPid[memberKey] = lease;
                logger.LogInformation("Bound Scoped Installer Lease '{Name}' to root PID={Pid} (15m hard cap).",
                    lease.DisplayName, proc.ProcessId);
                return false; // Root itself is already allowed by its new AppTrustRule.
            }
        }

        if (_activeLeasesByRoot.IsEmpty)
        {
            return false;
        }

        // 3. Direct descendant of an active installer lease keyed strictly by (ParentPid, ParentCreateTimeTicks)
        ActiveInstallerLease? parentLease = null;
        if (parentPid is { } ppid && parentCreateTimeTicks > 0 && parentCreateTimeTicks <= createTimeTicks)
        {
            var parentKey = (ppid, parentCreateTimeTicks);
            if (_leaseByMemberPid.TryGetValue(parentKey, out var liveParentLease) && IsLeaseValid(liveParentLease, nowUtc))
            {
                parentLease = liveParentLease;
            }
            else if (_recentParentMembers.TryGetValue(parentKey, out var recent) &&
                     recent.ExpiresUtc > nowUtc &&
                     IsLeaseValid(recent.Lease, nowUtc))
            {
                parentLease = recent.Lease;
            }
        }

        if (parentLease is not null)
        {
            // Never let a bundled browser or an internet-marked (ZoneId >= 3) general-purpose launcher
            // inherit installer child trust or auto-register!
            var isLauncher = AppGroupKeyBuilder.IsGeneralPurposeLauncher(proc.ProcessName, proc.ExecutablePath);
            if (isLauncher)
            {
                if (AppGroupKeyBuilder.IsBrowserLauncher(proc.ProcessName, proc.ExecutablePath) ||
                    proc.MotwZoneId >= 3)
                {
                    return false;
                }

                // Allow non-browser built-in script helpers (e.g. cmd.exe running a bundled non-MOTW script)
                // without adding them to TreeMembers or auto-registering them.
                shouldAutoRegisterIfDedicatedApp = false;
                return true;
            }

            parentLease.TreeMembers[memberKey] = 1;
            _leaseByMemberPid[memberKey] = parentLease;
            shouldAutoRegisterIfDedicatedApp = true;
            return true;
        }

        // 4. UAC / MSI handoff (parent is svchost/msiexec/consent/appinfo rather than direct installer PID):
        //    Allow ONLY same-signer (+ ProductName for mega-publishers) OR strict Microsoft runtime redist!
        //    NEVER allow general-purpose launchers or internet-marked (ZoneId >= 3) unrelated downloads!
        if (proc.EffectiveSignatureStatus == SignatureVerificationStatus.Valid &&
            !(proc.MotwZoneId >= 3) &&
            !AppGroupKeyBuilder.IsGeneralPurposeLauncher(proc.ProcessName, proc.ExecutablePath))
        {
            if (AppGroupKeyBuilder.IsAllowedMicrosoftRuntimeRedist(proc))
            {
                foreach (var lease in _activeLeasesByRoot.Values)
                {
                    if (IsLeaseValid(lease, nowUtc))
                    {
                        lease.TreeMembers[memberKey] = 1;
                        _leaseByMemberPid[memberKey] = lease;
                        return true;
                    }
                }
            }

            var procSignerCn = AppGroupKeyBuilder.ExtractSignerCommonName(proc.AuthenticodeSigner);
            if (!string.IsNullOrWhiteSpace(procSignerCn))
            {
                foreach (var lease in _activeLeasesByRoot.Values)
                {
                    if (!IsLeaseValid(lease, nowUtc) || string.IsNullOrWhiteSpace(lease.SignerCn))
                    {
                        continue;
                    }

                    if (!string.Equals(procSignerCn, lease.SignerCn, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (AppGroupKeyBuilder.IsMegaPublisher(procSignerCn))
                    {
                        if (string.IsNullOrWhiteSpace(lease.ProductName) ||
                            string.IsNullOrWhiteSpace(proc.ProductName) ||
                            AppGroupKeyBuilder.IsGenericProductName(proc.ProductName) ||
                            !string.Equals(proc.ProductName.Trim(), lease.ProductName, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                    }

                    if (!AppGroupKeyBuilder.IsGeneralPurposeLauncher(proc.ProcessName, proc.ExecutablePath))
                    {
                        lease.TreeMembers[memberKey] = 1;
                        _leaseByMemberPid[memberKey] = lease;
                    }

                    shouldAutoRegisterIfDedicatedApp = true;
                    return true;
                }
            }
        }

        return false;
    }

    public void RecordProcessStop(int pid, long createTimeTicks, DateTimeOffset nowUtc)
    {
        if (createTimeTicks <= 0)
        {
            return;
        }

        var key = (pid, createTimeTicks);
        if (_leaseByMemberPid.TryRemove(key, out var lease))
        {
            // Keep brief 2m parent-grace mapping strictly keyed by (Pid, CreateTimeTicks) for immediate UAC/child spawns.
            _recentParentMembers[key] = (lease, nowUtc + PostExitGrace);
            if (lease.RootPid == pid && lease.RootCreateTimeTicks == createTimeTicks && lease.RootExitedAtUtc is null)
            {
                lease.RootExitedAtUtc = nowUtc;
                logger.LogInformation("Scoped Installer root PID={Pid} ('{Name}') exited; 2m grace window active.",
                    pid, lease.DisplayName);
            }
        }
    }

    private ArmedInstallerApproval? FindMatchingArmedApproval(ProcessInspectionInfo proc, DateTimeOffset nowUtc)
    {
        var normPath = string.IsNullOrWhiteSpace(proc.ExecutablePath)
            ? null
            : AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);
        var procSigner = proc.EffectiveSignatureStatus == SignatureVerificationStatus.Valid
            ? AppGroupKeyBuilder.ExtractSignerCommonName(proc.AuthenticodeSigner)
            : null;

        foreach (var armed in _armedApprovals.Values)
        {
            if (armed.ArmedUntilUtc <= nowUtc)
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(armed.Sha256Hash) &&
                !string.IsNullOrWhiteSpace(proc.Sha256Hash))
            {
                if (string.Equals(armed.Sha256Hash, proc.Sha256Hash.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    return armed;
                }

                // Cryptographic SHA-256 mismatch: file at same path was swapped! Never fall back to path match.
                continue;
            }

            if (!string.IsNullOrWhiteSpace(armed.ExecutablePath) &&
                !string.IsNullOrWhiteSpace(normPath) &&
                string.Equals(armed.ExecutablePath, normPath, StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(armed.SignerCn) &&
                    !string.Equals(armed.SignerCn, procSigner, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                return armed;
            }

            if (!string.IsNullOrWhiteSpace(armed.SignerCn) &&
                !string.IsNullOrWhiteSpace(armed.ProductName) &&
                !string.IsNullOrWhiteSpace(procSigner) &&
                !string.IsNullOrWhiteSpace(proc.ProductName) &&
                string.Equals(armed.SignerCn, procSigner, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(armed.ProductName, proc.ProductName.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return armed;
            }
        }

        return null;
    }

    private static bool IsLeaseValid(ActiveInstallerLease lease, DateTimeOffset nowUtc)
    {
        if (nowUtc >= lease.HardCapUtc)
        {
            return false;
        }

        if (lease.RootExitedAtUtc is { } exited && nowUtc >= exited + PostExitGrace)
        {
            return false;
        }

        return true;
    }

    private void PruneExpired(DateTimeOffset nowUtc)
    {
        foreach (var kv in _armedApprovals)
        {
            if (kv.Value.ArmedUntilUtc <= nowUtc)
            {
                _armedApprovals.TryRemove(kv.Key, out _);
            }
        }

        foreach (var kv in _activeLeasesByRoot)
        {
            if (!IsLeaseValid(kv.Value, nowUtc))
            {
                if (_activeLeasesByRoot.TryRemove(kv.Key, out var expired))
                {
                    foreach (var member in expired.TreeMembers.Keys)
                    {
                        _leaseByMemberPid.TryRemove(member, out _);
                    }
                }
            }
        }

        foreach (var kv in _recentParentMembers)
        {
            if (kv.Value.ExpiresUtc <= nowUtc)
            {
                _recentParentMembers.TryRemove(kv.Key, out _);
            }
        }
    }
}
