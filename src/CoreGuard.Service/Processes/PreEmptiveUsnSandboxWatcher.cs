using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Service.Network;
using CoreGuard.Service.Security;
using CoreGuard.Service.Storage;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;

namespace CoreGuard.Service.Processes;

/// <summary>
/// Decision Q3 Scoped Pre-Emptive NTFS USN Watcher:
/// Tails fixed NTFS volume USN journals via non-blocking FSCTL_READ_USN_JOURNAL (200ms cadence).
/// - On USN_REASON_FILE_DELETE | USN_REASON_CLOSE for .exe files -> O(1) DELETE GC of Sublayer-2 WFP filters.
/// - On USN_REASON_CLOSE for newly created / overwritten / renamed / hardlinked / MOTW / Drop-Zone .exe files
///   (while SmartProtection + KeepOffline is active and outside Install Windows / Dev Workspaces / Safe Self-Updates /
///   pre-baseline / AppTrustRules) -> pre-emptively installs the 4 Sublayer-2 WFP filters BEFORE CreateProcess
///   can ever launch the binary, eliminating the first-packet network race.
/// </summary>
public sealed class PreEmptiveUsnSandboxWatcher(
    StateStore stateStore,
    NtfsUsnOriginTracker usnOriginTracker,
    ProcessOriginInspector originInspector,
    AuthenticodeVerifier authenticodeVerifier,
    WfpOfflineSandboxManager sandboxManager,
    ILogger<PreEmptiveUsnSandboxWatcher> logger)
{
    private const uint GenericRead = 0x80000000;
    private const uint FileReadAttributes = 0x0080;
    private const uint FileShareAll = 0x00000007;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileAttributeDirectory = 0x00000010;
    private const uint FsctlReadUsnJournal = 0x000900BB;
    private const int ErrorHandleEof = 38;

    // USN_REASON flags
    private const uint UsnReasonDataOverwrite = 0x00000001;
    private const uint UsnReasonDataExtend = 0x00000002;
    private const uint UsnReasonDataTruncation = 0x00000004;
    private const uint UsnReasonNamedDataOverwrite = 0x00000010;
    private const uint UsnReasonNamedDataExtend = 0x00000020;
    private const uint UsnReasonNamedDataTruncation = 0x00000040;
    private const uint UsnReasonFileCreate = 0x00000100;
    private const uint UsnReasonFileDelete = 0x00000200;
    private const uint UsnReasonRenameOldName = 0x00001000;
    private const uint UsnReasonRenameNewName = 0x00002000;
    private const uint UsnReasonHardLinkChange = 0x00010000;
    private const uint UsnReasonStreamChange = 0x00200000;
    private const uint UsnReasonClose = 0x80000000;

    private const uint WatchReasonMask =
        UsnReasonDataOverwrite | UsnReasonDataExtend | UsnReasonDataTruncation |
        UsnReasonNamedDataOverwrite | UsnReasonNamedDataExtend | UsnReasonNamedDataTruncation |
        UsnReasonFileCreate | UsnReasonFileDelete | UsnReasonRenameOldName | UsnReasonRenameNewName |
        UsnReasonHardLinkChange | UsnReasonStreamChange | UsnReasonClose;

    private sealed class VolumeWatchCursor
    {
        public required char DriveLetter { get; init; }
        public required uint VolumeSerial { get; init; }
        public required ulong JournalId { get; set; }
        public required long NextUsn { get; set; }
    }

    private readonly Dictionary<char, VolumeWatchCursor> _cursors = [];
    private volatile bool _isActive;

    public bool IsActive => _isActive;

    public async Task RunAsync(CancellationToken stoppingToken)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        // Wait briefly for initial MFT-USN tracker warmup so fixed volumes have active journals.
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            return;
        }

        RefreshMissingVolumeCursors();
        if (_cursors.Count > 0)
        {
            _isActive = true;
            logger.LogInformation("Started Scoped Pre-Emptive NTFS USN Sandbox Watcher across {Count} fixed NTFS volume(s).", _cursors.Count);
        }
        else
        {
            logger.LogDebug("PreEmptiveUsnSandboxWatcher found no active NTFS USN journals yet; will retry volume discovery periodically.");
        }

        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(200));
        var inBuf = new byte[40];
        var outBuf = new byte[64 * 1024];
        var lastDiscoveryTickMs = Environment.TickCount64;

        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                var snap = stateStore.CurrentSnapshot;
                if (snap.IsUninstallAuthorized)
                {
                    continue;
                }

                // Retry NTFS volume/USN journal discovery if NtfsUsnOriginTracker had not yet enabled journals at t=2s
                // or if a new fixed NTFS volume appeared later.
                var nowTickMs = Environment.TickCount64;
                var discoveryIntervalMs = _cursors.Count == 0 ? 5_000L : 60_000L;
                if (nowTickMs - lastDiscoveryTickMs >= discoveryIntervalMs)
                {
                    lastDiscoveryTickMs = nowTickMs;
                    var prevCount = _cursors.Count;
                    RefreshMissingVolumeCursors();
                    _isActive = _cursors.Count > 0;
                    if (_cursors.Count > prevCount)
                    {
                        logger.LogInformation("PreEmptiveUsnSandboxWatcher attached {Added} NTFS volume cursor(s) (total={Total}).",
                            _cursors.Count - prevCount, _cursors.Count);
                    }
                }

                if (_cursors.Count == 0)
                {
                    continue;
                }

                var sandboxEnabled =
                    snap.Configuration.AppBlocker.EffectiveProtectionMode == AppProtectionMode.SmartProtection &&
                    snap.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior == UnknownSignedAppHandling.KeepOffline;

                // Always drain cursors even when paused so turning SmartProtection back on doesn't replay hours of stale records,
                // and always run DELETE/RENAME GC if any sandboxed entries exist.
                var nowUtc = DateTimeOffset.UtcNow;
                var unlockedInstallWindowActive =
                    snap.Configuration.AppBlocker.ActiveInstallWindow.IsActive(nowUtc) &&
                    !snap.Configuration.AppBlocker.IsLocked(nowUtc);
                var shouldPreEmpt = sandboxEnabled &&
                                    !snap.BootCircuitBreakerTripped &&
                                    !unlockedInstallWindowActive;
                var shouldDeleteGc = sandboxManager.SandboxedAppCount > 0;
                if (!sandboxEnabled && !shouldDeleteGc)
                {
                    continue;
                }

                foreach (var cursor in _cursors.Values)
                {
                    if (stoppingToken.IsCancellationRequested)
                    {
                        break;
                    }

                    PollVolumeCursor(cursor, snap.Configuration, shouldPreEmpt, shouldDeleteGc, inBuf, outBuf);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Clean shutdown.
        }
        finally
        {
            _isActive = false;
        }
    }

    private void RefreshMissingVolumeCursors()
    {
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (drive.DriveType != DriveType.Fixed || !drive.IsReady ||
                    !drive.DriveFormat.Equals("NTFS", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var letter = char.ToUpperInvariant(drive.Name[0]);
                if (_cursors.ContainsKey(letter))
                {
                    continue;
                }

                var journal = NtfsFileIdentityHelper.TryQueryVolumeUsnJournal(letter);
                if (journal is null)
                {
                    continue;
                }

                var volSerial = TryGetVolumeSerial(letter);
                if (volSerial == 0)
                {
                    continue;
                }

                _cursors[letter] = new VolumeWatchCursor
                {
                    DriveLetter = letter,
                    VolumeSerial = volSerial,
                    JournalId = journal.Value.UsnJournalId,
                    NextUsn = journal.Value.NextUsn
                };
            }
            catch
            {
                // Skip inaccessible drives.
            }
        }
    }

    private void PollVolumeCursor(
        VolumeWatchCursor cursor,
        PolicyConfiguration config,
        bool shouldPreEmpt,
        bool shouldDeleteGc,
        byte[] inBuf,
        byte[] outBuf)
    {
        try
        {
            var volumePath = $@"\\.\{cursor.DriveLetter}:";
            using var volHandle = CreateFileW(volumePath, GenericRead, FileShareAll, nint.Zero, OpenExisting, 0, nint.Zero);
            if (volHandle is null || volHandle.IsInvalid)
            {
                return;
            }

            SafeFileHandle? rootDirHandle = null;
            try
            {
                var batches = 0;
                var candidates = new Dictionary<ulong, uint>();
                var deletedFrns = new HashSet<ulong>();
                var renamedFrns = new HashSet<ulong>();

                while (batches++ < 8)
                {
                    BinaryPrimitives.WriteInt64LittleEndian(inBuf.AsSpan(0, 8), cursor.NextUsn);
                    BinaryPrimitives.WriteUInt32LittleEndian(inBuf.AsSpan(8, 4), WatchReasonMask);
                    BinaryPrimitives.WriteUInt32LittleEndian(inBuf.AsSpan(12, 4), 1); // ReturnOnlyOnClose = 1
                    BinaryPrimitives.WriteUInt64LittleEndian(inBuf.AsSpan(16, 8), 0); // Timeout = 0 (non-blocking)
                    BinaryPrimitives.WriteUInt64LittleEndian(inBuf.AsSpan(24, 8), 0); // BytesToWaitFor = 0
                    BinaryPrimitives.WriteUInt64LittleEndian(inBuf.AsSpan(32, 8), cursor.JournalId);

                    if (!DeviceIoControl(
                            volHandle,
                            FsctlReadUsnJournal,
                            inBuf,
                            (uint)inBuf.Length,
                            outBuf,
                            (uint)outBuf.Length,
                            out var bytesReturned,
                            nint.Zero))
                    {
                        var err = Marshal.GetLastWin32Error();
                        if (err != ErrorHandleEof)
                        {
                            // If journal wrapped/reset/invalidated, re-sync live cursor cleanly without error storm.
                            // Never fast-forward past unconsumed records on transient ERROR_HANDLE_EOF (38).
                            var refreshed = NtfsFileIdentityHelper.TryQueryVolumeUsnJournal(cursor.DriveLetter);
                            if (refreshed is not null)
                            {
                                cursor.JournalId = refreshed.Value.UsnJournalId;
                                cursor.NextUsn = refreshed.Value.NextUsn;
                            }
                        }
                        break;
                    }

                    if (bytesReturned < 8)
                    {
                        break;
                    }

                    var nextUsn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(0, 8));
                    if (bytesReturned == 8)
                    {
                        // Kernel advanced past filtered/non-close records and returned updated NextUsn in bytes 0..7.
                        cursor.NextUsn = Math.Max(cursor.NextUsn, nextUsn);
                        break;
                    }
                    var offset = 8;
                    var sawRecords = false;

                    while (offset + 60 <= bytesReturned)
                    {
                        var recLen = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(offset, 4));
                        if (recLen < 60 || offset + recLen > bytesReturned)
                        {
                            break;
                        }

                        sawRecords = true;
                        var majorVer = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(offset + 4, 2));
                        if (majorVer == 2)
                        {
                            var frn = BinaryPrimitives.ReadUInt64LittleEndian(outBuf.AsSpan(offset + 8, 8));
                            var reason = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(offset + 40, 4));
                            var attrs = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(offset + 52, 4));
                            var nameLen = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(offset + 56, 2));
                            var nameOffset = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(offset + 58, 2));

                            if ((attrs & FileAttributeDirectory) == 0 &&
                                (reason & UsnReasonClose) != 0 &&
                                nameLen >= 2 &&
                                offset + nameOffset + nameLen <= bytesReturned)
                            {
                                // Classify tracked FileId DELETE / RENAME / HARDLINK-UNLINK BEFORE filtering by ".exe"
                                // so a tracked .exe renamed to .bak and deleted on the same handle (RENAME_NEW_NAME | FILE_DELETE | CLOSE)
                                // still releases all Sublayer-2 filters O(1) without leaking!
                                if (shouldDeleteGc && sandboxManager.HasTrackedFileId(cursor.VolumeSerial, frn))
                                {
                                    var trackedAction = PreEmptiveSandboxScopeEvaluator.ClassifyTrackedFileIdUsnAction(reason);
                                    if (trackedAction == TrackedFileIdUsnAction.ReleaseAllPaths)
                                    {
                                        deletedFrns.Add(frn);
                                        renamedFrns.Remove(frn);
                                        candidates.Remove(frn);
                                    }
                                    else if (trackedAction == TrackedFileIdUsnAction.PruneMissingPaths)
                                    {
                                        renamedFrns.Add(frn);
                                    }
                                }

                                if (nameLen >= 8)
                                {
                                    var fileName = Encoding.Unicode.GetString(outBuf, offset + nameOffset, nameLen);
                                    if (fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                                    {
                                        if ((reason & UsnReasonFileDelete) != 0)
                                        {
                                            if (shouldDeleteGc)
                                            {
                                                deletedFrns.Add(frn);
                                            }
                                            renamedFrns.Remove(frn);
                                            candidates.Remove(frn);
                                        }
                                        else if (shouldPreEmpt)
                                        {
                                            candidates[frn] = candidates.TryGetValue(frn, out var prev) ? prev | reason : reason;
                                        }
                                    }
                                }
                            }
                        }

                        offset += (int)recLen;
                    }

                    if (nextUsn <= cursor.NextUsn || !sawRecords)
                    {
                        cursor.NextUsn = Math.Max(cursor.NextUsn, nextUsn);
                        break;
                    }

                    cursor.NextUsn = nextUsn;
                    if (candidates.Count >= 64)
                    {
                        break;
                    }
                }

                if (deletedFrns.Count > 0)
                {
                    foreach (var frn in deletedFrns)
                    {
                        sandboxManager.ReleaseByFileId(cursor.VolumeSerial, frn, "USN file delete GC");
                    }
                }

                if (renamedFrns.Count > 0)
                {
                    foreach (var frn in renamedFrns)
                    {
                        sandboxManager.PruneMissingPathsForFileId(cursor.VolumeSerial, frn, "USN file rename GC");
                    }
                }

                if (candidates.Count == 0 || !shouldPreEmpt)
                {
                    return;
                }

                rootDirHandle = CreateFileW(
                    $@"{cursor.DriveLetter}:\",
                    FileReadAttributes,
                    FileShareAll,
                    nint.Zero,
                    OpenExisting,
                    FileFlagBackupSemantics,
                    nint.Zero);
                if (rootDirHandle is null || rootDirHandle.IsInvalid)
                {
                    return;
                }

                foreach (var (frn, reason) in candidates)
                {
                    EvaluateAndPreEmptFile(rootDirHandle, frn, reason, config);
                }
            }
            finally
            {
                rootDirHandle?.Dispose();
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "PreEmptiveUsnSandboxWatcher poll error on drive {Drive}:.", cursor.DriveLetter);
        }
    }

    private void EvaluateAndPreEmptFile(
        SafeFileHandle rootDirHandle,
        ulong fileId,
        uint usnReason,
        PolicyConfiguration config)
    {
        var path = TryResolvePathByFileId(rootDirHandle, fileId);
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(path);
        var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(norm);
        if (!File.Exists(ioPath))
        {
            return;
        }

        var fi = NtfsFileIdentityHelper.TryGetFileIdentity(norm);
        var isHardlinked = (usnReason & UsnReasonHardLinkChange) != 0 || fi is { NumberOfLinks: > 1 };

        if (!isHardlinked && !norm.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        // Anti-hardlink-bypass (Decision Q3): GetFinalPathNameByHandleW returns only ONE arbitrary link path
        // (which may be a non-.exe alias like payload.bin hardlinked to evil.exe, or a System32/Dev-Workspace link).
        // Enumerate ALL hardlinks BEFORE filtering to .exe or checking IsPathSandboxed / DevWorkspaces so no
        // external .exe hardlink alias can escape pre-emptive WFP ALE_APP_ID sandboxing!
        IReadOnlyList<string>? enumeratedLinks = null;
        if (isHardlinked)
        {
            var (ok, links) = NtfsFileIdentityHelper.TryEnumerateHardlinks(norm);
            if (ok && links.Count > 1)
            {
                enumeratedLinks = links;
            }
        }

        var candidateLinks = PreEmptiveSandboxScopeEvaluator.SelectCandidateExeLinks(
            norm,
            enumeratedLinks,
            IsOwnInstallDirectory);

        if (candidateLinks.Count == 0)
        {
            return;
        }

        // Check MOTW before applying any Developer Workspace skip so internet-downloaded (ZoneId >= 3)
        // binaries dropped into a Developer Workspace are STILL pre-emptively sandboxed!
        var primaryCandidate = candidateLinks.FirstOrDefault(ProcessPolicyEvaluator.IsHighRiskDropZonePath) ?? candidateLinks[0];
        var motw = originInspector.ReadMarkOfTheWeb(primaryCandidate, fi?.LastWriteTicks ?? 0);
        var hasMotw = motw.ZoneId >= 3;

        // Only skip as Developer Workspace when non-MOTW, non-hardlinked, AND every link resides inside an opt-in Developer Workspace.
        var allInDevWorkspace = candidateLinks.All(l =>
            ScriptAndLolBinInspector.IsPathInsideDeveloperWorkspaces(l, config.AppBlocker.DeveloperWorkspaces));
        if (allInDevWorkspace && !hasMotw && !isHardlinked)
        {
            return;
        }

        // If MOTW-tainted or hardlinked inside a Dev Workspace, keep all candidate links; otherwise filter out dev links.
        var effectiveLinks = (hasMotw || isHardlinked)
            ? candidateLinks
            : candidateLinks
                .Where(l => !ScriptAndLolBinInspector.IsPathInsideDeveloperWorkspaces(l, config.AppBlocker.DeveloperWorkspaces))
                .ToList();
        if (effectiveLinks.Count == 0)
        {
            return;
        }

        // Only skip when EVERY eligible link is already covered in Sublayer-2!
        if (effectiveLinks.All(sandboxManager.IsPathSandboxed))
        {
            return;
        }

        // Prefer a Drop-Zone link as the primary path for origin/policy checks if one exists.
        var primaryNorm = effectiveLinks.FirstOrDefault(ProcessPolicyEvaluator.IsHighRiskDropZonePath) ?? effectiveLinks[0];
        var primaryIoPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(primaryNorm);
        if (!string.Equals(primaryNorm, primaryCandidate, StringComparison.OrdinalIgnoreCase))
        {
            motw = originInspector.ReadMarkOfTheWeb(primaryNorm, fi?.LastWriteTicks ?? 0);
            hasMotw = motw.ZoneId >= 3;
        }

        // Decision Q3 Scoped Trigger Criteria:
        // Strictly scoped to (a) MOTW-tainted, (b) High-Risk Drop Zone (any link), (c) hardlinked,
        // or (d) overwrite/replacement of an existing known pre-baseline or previously tracked/approved executable.
        // Plain new-file creation (USN_REASON_DATA_EXTEND alone) in arbitrary folders is intentionally excluded.
        var inDropZone = effectiveLinks.Any(ProcessPolicyEvaluator.IsHighRiskDropZonePath);
        var isKnownPreBaselineOrTracked =
            usnOriginTracker.IsKnownPreBaselineOrTrackedFile(primaryNorm, fi) ||
            PreEmptiveSandboxScopeEvaluator.IsPathMatchedByTrackedAppRules(primaryNorm, config);

        var trigger = PreEmptiveSandboxScopeEvaluator.EvaluateTrigger(
            usnReason,
            motw.ZoneId,
            effectiveLinks,
            hasMultipleHardlinks: isHardlinked,
            isKnownPreBaselineOrTrackedExecutable: isKnownPreBaselineOrTracked,
            isUsnTrackerInitialized: usnOriginTracker.IsInitialized);

        if (trigger == PreEmptiveSandboxTrigger.None)
        {
            return;
        }

        // Skip verified pre-baseline unmodified files (never skip hardlinked or drop-zone/MOTW files).
        if (!hasMotw && !inDropZone && !isHardlinked &&
            usnOriginTracker.IsInitialized &&
            usnOriginTracker.IsPreBaselineVerified(primaryNorm, fi, motw.ZoneId))
        {
            return;
        }

        // Verify signature & check trusted allowlist / Safe Self-Update / Managed Browsers so we NEVER
        // pre-emptively sandbox Chrome/Edge/Brave/Firefox or trusted self-updating apps like Discord/Steam!
        var pfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(null, primaryNorm);
        var sig = authenticodeVerifier.VerifyFile(primaryIoPath, pfn, fi);
        if (sig.Status == SignatureVerificationStatus.IndeterminateIoError)
        {
            return;
        }

        var signerCn = sig.Status == SignatureVerificationStatus.Valid
            ? AppGroupKeyBuilder.ExtractSignerCommonName(sig.SignerSubject)
            : null;
        string? productName = null;
        try { productName = FileVersionInfo.GetVersionInfo(primaryIoPath).ProductName?.Trim(); } catch { /* ignore */ }

        var procName = Path.GetFileNameWithoutExtension(primaryNorm);
        if (sig.Status == SignatureVerificationStatus.Valid &&
            !string.IsNullOrWhiteSpace(signerCn) &&
            !isHardlinked &&
            IsAuthenticManagedBrowserBinary(procName, primaryNorm, signerCn))
        {
            return;
        }

        string? sha256 = null;
        if (config.AppBlocker.AppTrustRules.Any(r => r.Scope == AppTrustScope.ExactBinaryHash))
        {
            try
            {
                using var fs = new FileStream(primaryIoPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (fs.Length is > 0 and <= 250L * 1024 * 1024)
                {
                    sha256 = Convert.ToHexStringLower(SHA256.HashData(fs));
                }
            }
            catch
            {
                // Ignore transient file locks during hash check.
            }
        }

        var probe = new ProcessInspectionInfo(
            ProcessId: 0,
            ProcessName: procName,
            ExecutablePath: primaryNorm,
            ProductName: productName,
            AuthenticodeSigner: sig.SignerSubject,
            PackageFamilyName: pfn,
            Sha256Hash: sha256,
            SignatureStatus: sig.Status,
            MotwZoneId: motw.ZoneId,
            MotwHostUrl: motw.HostUrl,
            FileUsn: fi is { HasUsn: true } validFi ? validFi.FileUsn : null,
            VolumeUsnJournalId: fi?.VolumeUsnJournalId,
            HasExternalHardlink: isHardlinked && effectiveLinks.Count > 1,
            HardlinkPaths: effectiveLinks.Count > 1 ? effectiveLinks : null,
            HasMultipleHardlinks: isHardlinked);

        if (config.AppBlocker.AppTrustRules.Any(r => ProcessPolicyEvaluator.MatchesAppTrustRule(probe, r)))
        {
            return;
        }

        if (!isHardlinked &&
            SafeSelfUpdateEvaluator.Evaluate(probe, config, usnOriginTracker.GetKnownSignedAppSnapshot()) != SafeSelfUpdateChannel.None)
        {
            return;
        }

        _ = sandboxManager.EnsureAppSandboxed(
            primaryNorm,
            effectiveLinks.Count > 1 ? effectiveLinks : null,
            fi,
            runtimeMeta: null,
            isPreEmptive: true);
    }

    private static bool IsAuthenticManagedBrowserBinary(string procName, string normPath, string signerCn)
    {
        var token = PolicyConfiguration.CanonicalAppToken(procName);
        ManagedBrowserKind? kind = token switch
        {
            "chrome" => ManagedBrowserKind.Chrome,
            "msedge" => ManagedBrowserKind.Edge,
            "brave" => ManagedBrowserKind.Brave,
            "firefox" => ManagedBrowserKind.Firefox,
            _ => null
        };
        if (kind is null)
        {
            return false;
        }

        return ProcessPolicyEvaluator.IsAuthenticBrowserInstallPath(kind.Value, normPath) &&
               ProcessPolicyEvaluator.IsAuthenticBrowserSigner(kind.Value, signerCn);
    }

    private static bool IsOwnInstallDirectory(string normPath)
    {
        var baseDir = AppContext.BaseDirectory?.Trim().Replace('/', '\\').TrimEnd('\\');
        if (!string.IsNullOrEmpty(baseDir))
        {
            var parent = Directory.GetParent(baseDir)?.FullName?.Trim().Replace('/', '\\').TrimEnd('\\');
            if (!string.IsNullOrEmpty(parent) && normPath.StartsWith(parent + @"\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return normPath.Contains(@"\Program Files\CoreGuard\", StringComparison.OrdinalIgnoreCase) ||
               normPath.Contains(@"\Program Files (x86)\CoreGuard\", StringComparison.OrdinalIgnoreCase);
    }

    private static string? TryResolvePathByFileId(SafeFileHandle volumeDirHandle, ulong fileId)
    {
        try
        {
            var desc = new FILE_ID_DESCRIPTOR
            {
                dwSize = 24,
                Type = 0,
                FileId = unchecked((long)fileId),
                ReservedHigh = 0
            };

            using var handle = OpenFileById(
                volumeDirHandle,
                ref desc,
                FileReadAttributes,
                FileShareAll,
                nint.Zero,
                FileFlagBackupSemantics);
            if (handle is null || handle.IsInvalid)
            {
                return null;
            }

            var buf = new char[1024];
            var len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, 0);
            if (len > buf.Length && len <= 32768)
            {
                buf = new char[len];
                len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, 0);
            }

            if (len == 0 || len > buf.Length)
            {
                return null;
            }

            return AppGroupKeyBuilder.NormalizePath(new string(buf, 0, (int)len));
        }
        catch
        {
            return null;
        }
    }

    private static uint TryGetVolumeSerial(char driveLetter)
    {
        try
        {
            return GetVolumeInformationW($@"{driveLetter}:\", nint.Zero, 0, out var serial, out _, out _, nint.Zero, 0)
                ? serial
                : 0;
        }
        catch
        {
            return 0;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_ID_DESCRIPTOR
    {
        public uint dwSize;
        public int Type;
        public long FileId;
        public long ReservedHigh;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        [In] byte[] lpInBuffer,
        uint nInBufferSize,
        [Out] byte[] lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        nint lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle OpenFileById(
        SafeFileHandle hVolumeHint,
        ref FILE_ID_DESCRIPTOR lpFileId,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwFlagsAndAttributes);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeInformationW(
        string lpRootPathName,
        nint lpVolumeNameBuffer,
        uint nVolumeNameSize,
        out uint lpVolumeSerialNumber,
        out uint lpMaximumComponentLength,
        out uint lpFileSystemFlags,
        nint lpFileSystemNameBuffer,
        uint nFileSystemNameSize);
}
