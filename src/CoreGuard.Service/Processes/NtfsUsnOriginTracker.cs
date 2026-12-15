using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using CoreGuard.Core;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Service.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;

namespace CoreGuard.Service.Processes;

public sealed record PreBaselineBinaryCacheEntry(
    uint VolumeSerial,
    ulong FileId,
    string CanonicalPath,
    long FileSize,
    string Sha256Hex,
    string? SignerCn,
    string? ProductName,
    string? PackageFamilyName);

/// <summary>
/// Hybrid MFT-USN origin tracker powering day-1 Smart Protection &amp; Strict Lockdown without Auto-Learn (Decisions 1, 2, 4, 8).
/// Uses FSCTL_QUERY_USN_JOURNAL, FSCTL_ENUM_USN_DATA (MFT scan excluding High-Risk drop zones),
/// FSCTL_READ_FILE_USN_DATA, and FSCTL_READ_USN_JOURNAL (metadata-only verification + bounded Install Window delta).
/// Maintains a compact persisted PreBaselineFileIdIndex + lazy (VolumeSerial, FileId, CanonicalPath, FileSize, Sha256) cache
/// in C:\ProgramData\CoreGuard\prebaseline-index.json with SYSTEM-only ACLs.
/// </summary>
public sealed class NtfsUsnOriginTracker(
    AuthenticodeVerifier authenticodeVerifier,
    ILogger<NtfsUsnOriginTracker> logger)
{
    private const uint GenericRead = 0x80000000;
    private const uint GenericWrite = 0x40000000;
    private const uint FileReadAttributes = 0x0080;
    private const uint FileShareAll = 0x00000007;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileAttributeDirectory = 0x00000010;

    internal const uint FsctlEnumUsnData = 0x000900B3;
    internal const uint FsctlReadUsnJournal = 0x000900BB;
    internal const uint FsctlCreateUsnJournal = 0x000900E7;

    private const int ErrorHandleEof = 38;
    private const int ErrorJournalNotActive = 1179;

    // USN_REASON flags
    private const uint UsnReasonDataOverwrite = 0x00000001;
    private const uint UsnReasonDataExtend = 0x00000002;
    private const uint UsnReasonDataTruncation = 0x00000004;
    private const uint UsnReasonNamedDataOverwrite = 0x00000010;
    private const uint UsnReasonNamedDataExtend = 0x00000020;
    private const uint UsnReasonNamedDataTruncation = 0x00000040;
    private const uint UsnReasonFileCreate = 0x00000100;
    private const uint UsnReasonRenameNewName = 0x00002000;
    private const uint UsnReasonHardLinkChange = 0x00010000;
    private const uint UsnReasonStreamChange = 0x00200000;
    private const uint UsnReasonReparsePointChange = 0x00100000;
    private const uint UsnReasonClose = 0x80000000;

    private const uint DataModifyingUsnReasons =
        UsnReasonDataOverwrite | UsnReasonDataExtend | UsnReasonDataTruncation |
        UsnReasonNamedDataOverwrite | UsnReasonNamedDataExtend | UsnReasonNamedDataTruncation |
        UsnReasonFileCreate | UsnReasonRenameNewName | UsnReasonHardLinkChange |
        UsnReasonStreamChange | UsnReasonReparsePointChange;

    private static readonly HashSet<string> TrackedExecutableAndScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".com", ".scr", ".dll", ".ocx", ".cpl", ".msi", ".msp",
        ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
        ".mjs", ".cjs", ".hta", ".py", ".pyw", ".jar", ".sct", ".wsf", ".wsh"
    };

    private sealed class PersistedIndexModel
    {
        public List<VolumeUsnWatermark> Watermarks { get; set; } = [];
        public List<string> FileIdKeys { get; set; } = [];
        public List<PreBaselineBinaryCacheEntry> LazyCache { get; set; } = [];
        public List<string> KnownMsixPfns { get; set; } = [];
        public Dictionary<string, string> KnownFolderSigners { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> KnownPubProds { get; set; } = [];
    }

    private readonly object _initLock = new();
    private readonly object _persistLock = new();
    private readonly ConcurrentDictionary<char, VolumeUsnWatermark> _watermarksByDrive = new();
    private readonly ConcurrentDictionary<uint, byte> _indexedVolumeSerials = new();
    private readonly ConcurrentDictionary<(uint VolumeSerial, ulong FileId), byte> _preBaselineFileIds = new();
    private readonly ConcurrentDictionary<(uint VolumeSerial, ulong FileId), PreBaselineBinaryCacheEntry> _lazyCache = new();
    private readonly ConcurrentDictionary<(uint VolumeSerial, ulong FileId, long FileUsn), bool> _metadataOnlyCheckCache = new();

    private readonly ConcurrentDictionary<string, byte> _preBaselineMsixPfns = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _preBaselineFolderSigners = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _preBaselineSignerAndProducts = new(StringComparer.OrdinalIgnoreCase);

    private volatile bool _initialized;
    private int _dirtyCounter;

    public string IndexFilePath { get; init; } = Path.Combine(CoreGuardConstants.Paths.ProgramDataRoot, "prebaseline-index.json");
    public bool IsInitialized => _initialized;
    public int IndexedFileCount => _preBaselineFileIds.Count;

    public KnownSignedAppSnapshot GetKnownSignedAppSnapshot() =>
        new(
            PreBaselineMsixPfns: new HashSet<string>(_preBaselineMsixPfns.Keys, StringComparer.OrdinalIgnoreCase),
            PreBaselineFolderSignerCns: new Dictionary<string, string>(_preBaselineFolderSigners, StringComparer.OrdinalIgnoreCase),
            PreBaselineSignerAndProductKeys: new HashSet<string>(_preBaselineSignerAndProducts.Keys, StringComparer.OrdinalIgnoreCase));

    public IReadOnlyList<VolumeUsnWatermark> GetCurrentWatermarks() =>
        _watermarksByDrive.Values.OrderBy(w => w.DriveLetter, StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>
    /// Captures the current live NextUsn on all fixed NTFS volumes (used for Install Window start USNs).
    /// NEVER mutates the global baseline WatermarkUsn.
    /// </summary>
    public List<VolumeUsnWatermark> CaptureCurrentVolumeUsnPositions()
    {
        var list = new List<VolumeUsnWatermark>();
        if (!OperatingSystem.IsWindows())
        {
            return list;
        }

        var nowUtc = DateTimeOffset.UtcNow;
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
                var journal = QueryOrCreateUsnJournal(letter);
                if (journal is null)
                {
                    continue;
                }

                var volSerial = TryGetVolumeSerial(letter);
                list.Add(new VolumeUsnWatermark
                {
                    DriveLetter = letter.ToString(),
                    VolumeSerial = volSerial,
                    UsnJournalId = journal.Value.UsnJournalId,
                    WatermarkUsn = journal.Value.NextUsn,
                    CapturedAtUtc = nowUtc
                });
            }
            catch
            {
                // Skip inaccessible drives.
            }
        }

        return list;
    }

    /// <summary>
    /// Initializes or hydrates the Hybrid MFT-USN pre-baseline index across all fixed NTFS volumes.
    /// Returns any newly captured volume watermarks that should be persisted in PolicyEngine.
    /// </summary>
    public List<VolumeUsnWatermark> EnsureInitialized(IReadOnlyList<VolumeUsnWatermark>? persistedStateWatermarks)
    {
        if (!OperatingSystem.IsWindows())
        {
            _initialized = true;
            return [];
        }

        lock (_initLock)
        {
            if (_initialized && _watermarksByDrive.Count > 0)
            {
                return [];
            }

            TryLoadPersistedIndex();

            if (persistedStateWatermarks is not null)
            {
                foreach (var wm in persistedStateWatermarks)
                {
                    if (!string.IsNullOrWhiteSpace(wm.DriveLetter))
                    {
                        var dl = char.ToUpperInvariant(wm.DriveLetter[0]);
                        _watermarksByDrive.TryAdd(dl, wm);
                    }
                }
            }

            var newWatermarks = new List<VolumeUsnWatermark>();
            var nowUtc = DateTimeOffset.UtcNow;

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
                    var journal = QueryOrCreateUsnJournal(letter);
                    if (journal is null)
                    {
                        continue;
                    }

                    var volSerial = TryGetVolumeSerial(letter);
                    var hasExistingWatermark = _watermarksByDrive.TryGetValue(letter, out var existingWm);
                    var journalMatches =
                        hasExistingWatermark &&
                        existingWm is not null &&
                        existingWm.UsnJournalId == journal.Value.UsnJournalId &&
                        existingWm.VolumeSerial == volSerial;

                    // SECURITY: If this volume already has a persisted baseline watermark for the SAME VolumeSerial
                    // but its USN JournalId changed (journal was deleted & recreated), NEVER silently re-baseline all
                    // current on-disk files with NextUsn (which would trust post-watermark malware!). Keep the existing
                    // watermark & lazy SHA-256 cache intact so pre-baseline files fall back to exact SHA-256 verification.
                    if (hasExistingWatermark &&
                        existingWm is not null &&
                        existingWm.VolumeSerial == volSerial &&
                        existingWm.UsnJournalId != journal.Value.UsnJournalId)
                    {
                        logger.LogWarning(
                            "NTFS USN journal reset detected on drive {Drive}:\\ (stored JournalId=0x{OldId:X}, live JournalId=0x{NewId:X}). Refusing to advance baseline watermark; falling back to SHA-256 verification.",
                            letter, existingWm.UsnJournalId, journal.Value.UsnJournalId);
                        continue;
                    }

                    var alreadyIndexedForVolume = journalMatches && _indexedVolumeSerials.ContainsKey(volSerial);
                    if (!alreadyIndexedForVolume)
                    {
                        var targetWatermarkUsn = journalMatches && existingWm is not null
                            ? existingWm.WatermarkUsn
                            : journal.Value.NextUsn;

                        var wm = new VolumeUsnWatermark
                        {
                            DriveLetter = letter.ToString(),
                            VolumeSerial = volSerial,
                            UsnJournalId = journal.Value.UsnJournalId,
                            WatermarkUsn = targetWatermarkUsn,
                            CapturedAtUtc = nowUtc
                        };

                        var count = EnumerateVolumeMftPreBaseline(letter, volSerial, targetWatermarkUsn);
                        _indexedVolumeSerials[volSerial] = 1;
                        _watermarksByDrive[letter] = wm;
                        newWatermarks.Add(wm);
                        logger.LogInformation(
                            "Hybrid MFT-USN baseline indexed drive {Drive}:\\ ({Count} pre-baseline binaries/scripts, WatermarkUsn={Usn}, JournalId=0x{JournalId:X}).",
                            letter, count, targetWatermarkUsn, journal.Value.UsnJournalId);
                    }
                }
                catch (Exception ex)
                {
                    logger.LogWarning(ex, "Hybrid MFT-USN baseline initialization skipped drive {Drive}.", drive.Name);
                }
            }

            _initialized = true;
            if (newWatermarks.Count > 0)
            {
                TryPersistIndex();
            }

            return newWatermarks;
        }
    }

    /// <summary>
    /// Evaluates whether a running executable or script file is a verified pre-baseline artifact
    /// (existed before Smart Protection watermark, outside High-Risk drop zones, unmodified in data).
    /// </summary>
    public bool IsPreBaselineVerified(
        string? canonicalPath,
        NtfsFileIdentity? fileIdentity,
        int? motwZoneId)
    {
        if (!OperatingSystem.IsWindows() ||
            string.IsNullOrWhiteSpace(canonicalPath) ||
            fileIdentity is null ||
            !fileIdentity.Value.HasUsn ||
            motwZoneId >= 3)
        {
            return false;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(canonicalPath);
        if (norm.Length < 3 || !char.IsAsciiLetter(norm[0]) || norm[1] != ':' ||
            ProcessPolicyEvaluator.IsHighRiskDropZonePath(norm))
        {
            return false;
        }

        var driveLetter = char.ToUpperInvariant(norm[0]);
        if (!_watermarksByDrive.TryGetValue(driveLetter, out var wm))
        {
            return false;
        }

        var fi = fileIdentity.Value;
        if (fi.VolumeSerial != wm.VolumeSerial)
        {
            return false;
        }

        if (fi.VolumeUsnJournalId is { } liveJournalId && liveJournalId != wm.UsnJournalId)
        {
            // Journal reset -> fail closed unless lazy SHA-256 cache proves exact byte-for-byte identity.
            return VerifyAgainstLazySha256Cache(norm, fi);
        }

        var idKey = (fi.VolumeSerial, fi.FileId);
        if (!_preBaselineFileIds.ContainsKey(idKey))
        {
            return false;
        }

        // Fast path: FileUsn <= WatermarkUsn -> guaranteed zero modifications since baseline!
        if (fi.FileUsn <= wm.WatermarkUsn)
        {
            return true;
        }

        // Slow path: FileUsn > WatermarkUsn (could be AV metadata/ACL touch OR real file overwrite!).
        // 1. Check metadata-only USN journal verification for this FileId in [WatermarkUsn, FileUsn].
        var metaCacheKey = (fi.VolumeSerial, fi.FileId, fi.FileUsn);
        if (_metadataOnlyCheckCache.TryGetValue(metaCacheKey, out var cachedMetaOnly))
        {
            return cachedMetaOnly;
        }

        var metadataOnly = VerifyMetadataOnlyUsnHistory(driveLetter, wm.UsnJournalId, wm.WatermarkUsn, fi.FileId, fi.FileUsn);
        if (!metadataOnly)
        {
            // Fallback to lazy SHA-256 verification if journal wrapped or was inconclusive.
            metadataOnly = VerifyAgainstLazySha256Cache(norm, fi);
        }

        if (_metadataOnlyCheckCache.Count >= 4096)
        {
            _metadataOnlyCheckCache.Clear();
        }

        _metadataOnlyCheckCache[metaCacheKey] = metadataOnly;
        return metadataOnly;
    }

    /// <summary>
    /// Fast O(1) check used before deciding whether to apply bounded NtSuspendProcess on an unknown post-watermark binary.
    /// </summary>
    public bool IsKnownPreBaselineFastPath(string? canonicalPath, NtfsFileIdentity? fileIdentity)
    {
        if (string.IsNullOrWhiteSpace(canonicalPath) || fileIdentity is not { HasUsn: true } fi)
        {
            return false;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(canonicalPath);
        if (norm.Length < 2 || !char.IsAsciiLetter(norm[0]) || norm[1] != ':')
        {
            return false;
        }

        var drive = char.ToUpperInvariant(norm[0]);
        return _watermarksByDrive.TryGetValue(drive, out var wm) &&
               fi.VolumeSerial == wm.VolumeSerial &&
               (!fi.VolumeUsnJournalId.HasValue || fi.VolumeUsnJournalId.Value == wm.UsnJournalId) &&
               fi.FileUsn <= wm.WatermarkUsn &&
               _preBaselineFileIds.ContainsKey((fi.VolumeSerial, fi.FileId));
    }

    /// <summary>
    /// Fast O(1) membership check returning true when a file's (VolumeSerial, FileId) or dedicated
    /// install/self-update/MSIX location belongs to a known pre-baseline executable or app root,
    /// regardless of whether the file was subsequently modified after the watermark.
    /// </summary>
    public bool IsKnownPreBaselineOrTrackedFile(string? canonicalPath, NtfsFileIdentity? fileIdentity)
    {
        if (fileIdentity is { VolumeSerial: > 0 } fi &&
            _preBaselineFileIds.ContainsKey((fi.VolumeSerial, fi.FileId)))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(canonicalPath))
        {
            return false;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(canonicalPath);
        var pfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(null, norm);
        if (!string.IsNullOrWhiteSpace(pfn) && _preBaselineMsixPfns.ContainsKey(pfn))
        {
            return true;
        }

        var selfUpdateRoot = AppGroupKeyBuilder.TryGetSelfUpdateAppFolderRoot(norm);
        if (!string.IsNullOrWhiteSpace(selfUpdateRoot) && _preBaselineFolderSigners.ContainsKey(selfUpdateRoot))
        {
            return true;
        }

        var dedicatedRoot = AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(norm);
        if (!string.IsNullOrWhiteSpace(dedicatedRoot) && _preBaselineFolderSigners.ContainsKey(dedicatedRoot))
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Lazily records verified pre-baseline binary metadata (SHA-256, SignerCn, ProductName, PFN, InstallFolder)
    /// when a pre-baseline app runs, enabling Safe Self-Update &amp; journal-wrap resilience without eager startup hashing.
    /// </summary>
    public void RecordVerifiedPreBaselineLaunch(ProcessInspectionInfo proc, NtfsFileIdentity? fileIdentity)
    {
        if (string.IsNullOrWhiteSpace(proc.ExecutablePath) || fileIdentity is null)
        {
            return;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);
        if (ProcessPolicyEvaluator.IsHighRiskDropZonePath(norm))
        {
            return;
        }

        var fi = fileIdentity.Value;
        var signerCn = proc.EffectiveSignatureStatus == SignatureVerificationStatus.Valid
            ? AppGroupKeyBuilder.ExtractSignerCommonName(proc.AuthenticodeSigner)
            : null;
        var pfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(proc.PackageFamilyName, norm);
        var productName = !string.IsNullOrWhiteSpace(proc.ProductName) && !AppGroupKeyBuilder.IsGenericProductName(proc.ProductName)
            ? proc.ProductName.Trim()
            : null;

        var changed = false;
        if (proc.EffectiveSignatureStatus == SignatureVerificationStatus.Valid && !string.IsNullOrWhiteSpace(signerCn))
        {
            if (!string.IsNullOrWhiteSpace(pfn) && _preBaselineMsixPfns.TryAdd(pfn, 1))
            {
                changed = true;
            }

            var selfUpdateRoot = AppGroupKeyBuilder.TryGetSelfUpdateAppFolderRoot(norm);
            if (!string.IsNullOrWhiteSpace(selfUpdateRoot) && _preBaselineFolderSigners.TryAdd(selfUpdateRoot, signerCn))
            {
                changed = true;
            }

            if (!string.IsNullOrWhiteSpace(productName) && _preBaselineSignerAndProducts.TryAdd($"{signerCn}|{productName}", 1))
            {
                changed = true;
            }
        }

        var key = (fi.VolumeSerial, fi.FileId);
        if (!_lazyCache.ContainsKey(key) && fi.FileSize is > 0 and <= 250L * 1024 * 1024)
        {
            var sha = !string.IsNullOrWhiteSpace(proc.Sha256Hash) ? proc.Sha256Hash : TryComputeSha256(norm);
            if (!string.IsNullOrWhiteSpace(sha))
            {
                _lazyCache[key] = new PreBaselineBinaryCacheEntry(
                    fi.VolumeSerial, fi.FileId, norm, fi.FileSize, sha, signerCn, productName, pfn);
                changed = true;
            }
        }

        if (changed && Interlocked.Increment(ref _dirtyCounter) % 16 == 0)
        {
            TryPersistIndex();
        }
    }

    /// <summary>
    /// Bounded FSCTL_READ_USN_JOURNAL delta scan [WindowStartUsn, WindowEndUsn] executed when a Hardened
    /// Install New App window closes (Decision 4). Auto-registers apps installed into dedicated app roots
    /// (even if never launched during the window) while NEVER auto-trusting drop zones and NEVER advancing global WatermarkUsn.
    /// </summary>
    public List<AppTrustRule> CollectInstallWindowNewAppRules(
        IReadOnlyList<VolumeUsnWatermark> windowStartUsns,
        DateTimeOffset nowUtc)
    {
        var rules = new List<AppTrustRule>();
        if (!OperatingSystem.IsWindows() || windowStartUsns.Count == 0)
        {
            return rules;
        }

        var seenCanonicalKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sw = Stopwatch.StartNew();

        foreach (var startWm in windowStartUsns)
        {
            if (sw.Elapsed > TimeSpan.FromSeconds(8) || string.IsNullOrWhiteSpace(startWm.DriveLetter))
            {
                break;
            }

            var driveLetter = char.ToUpperInvariant(startWm.DriveLetter[0]);
            var endJournal = NtfsFileIdentityHelper.TryQueryVolumeUsnJournal(driveLetter);
            if (endJournal is null || endJournal.Value.UsnJournalId != startWm.UsnJournalId)
            {
                continue;
            }

            var windowEndUsn = endJournal.Value.NextUsn;
            if (windowEndUsn <= startWm.WatermarkUsn)
            {
                continue;
            }

            var candidateFileIds = ReadModifiedExecutableFileIdsInUsnRange(
                driveLetter,
                startWm.UsnJournalId,
                startWm.WatermarkUsn,
                windowEndUsn,
                maxRecords: 200_000,
                sw);

            if (candidateFileIds.Count == 0)
            {
                continue;
            }

            using var rootDirHandle = CreateFileW(
                $@"{driveLetter}:\",
                FileReadAttributes,
                FileShareAll,
                nint.Zero,
                OpenExisting,
                FileFlagBackupSemantics,
                nint.Zero);
            if (rootDirHandle is null || rootDirHandle.IsInvalid)
            {
                continue;
            }

            foreach (var fileId in candidateFileIds.Take(1024))
            {
                if (sw.Elapsed > TimeSpan.FromSeconds(10))
                {
                    break;
                }

                var path = TryResolvePathByFileId(rootDirHandle, fileId);
                if (string.IsNullOrWhiteSpace(path) ||
                    !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                    ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(path) ||
                    ProcessPolicyEvaluator.IsHighRiskDropZonePath(path))
                {
                    continue;
                }

                var rule = BuildScopedTrustRuleForInstalledExecutable(path, windowEndUsn, startWm.UsnJournalId, nowUtc);
                if (rule is not null && seenCanonicalKeys.Add(rule.CanonicalKey))
                {
                    rules.Add(rule);
                }
            }
        }

        return rules;
    }

    public AppTrustRule? BuildScopedTrustRuleForInstalledExecutable(
        string canonicalPath,
        long? approvedWatermarkUsn,
        ulong? volumeUsnJournalId,
        DateTimeOffset nowUtc)
    {
        var norm = AppGroupKeyBuilder.NormalizePath(canonicalPath);
        if (ProcessPolicyEvaluator.IsHighRiskDropZonePath(norm) ||
            ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(norm))
        {
            return null;
        }

        var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(norm);
        if (!File.Exists(ioPath))
        {
            return null;
        }

        var pfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(null, norm);
        var sig = authenticodeVerifier.VerifyFile(ioPath, pfn);
        if (sig.Status == SignatureVerificationStatus.Tampered)
        {
            return null;
        }

        var signerCn = sig.Status == SignatureVerificationStatus.Valid
            ? AppGroupKeyBuilder.ExtractSignerCommonName(sig.SignerSubject)
            : null;
        string? productName = null;
        string? fileDesc = null;
        try
        {
            var vi = FileVersionInfo.GetVersionInfo(ioPath);
            productName = vi.ProductName;
            fileDesc = vi.FileDescription;
        }
        catch { /* ignore */ }

        var procName = Path.GetFileNameWithoutExtension(norm);
        var probe = new ProcessInspectionInfo(
            0, procName, norm,
            FileDescription: fileDesc,
            ProductName: productName,
            AuthenticodeSigner: sig.SignerSubject,
            PackageFamilyName: pfn,
            SignatureStatus: sig.Status);
        var displayName = AppGroupKeyBuilder.ResolveFriendlyDisplayName(probe);

        // 1. MSIX Package in WindowsApps
        if (!string.IsNullOrWhiteSpace(pfn) && ProcessPolicyEvaluator.IsCanonicalWindowsAppsPath(norm))
        {
            return new AppTrustRule
            {
                Scope = AppTrustScope.MsixPackage,
                Value = pfn,
                DisplayName = displayName,
                ApprovedAtUtc = nowUtc
            };
        }

        // 2. Dedicated Install Folder (Program Files, LocalAppData\Programs, or per-game library root)
        var dedicatedRoot = AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(norm);
        if (!string.IsNullOrWhiteSpace(dedicatedRoot) && AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(dedicatedRoot))
        {
            var userWritable = AppGroupKeyBuilder.IsUserWritableInstallFolder(dedicatedRoot);
            if (sig.Status == SignatureVerificationStatus.Valid && !string.IsNullOrWhiteSpace(signerCn))
            {
                return new AppTrustRule
                {
                    Scope = AppTrustScope.InstallFolder,
                    Value = dedicatedRoot,
                    DisplayName = displayName,
                    ApprovedAtUtc = nowUtc,
                    PinnedSignerCn = signerCn,
                    ApprovedWatermarkUsn = approvedWatermarkUsn,
                    VolumeUsnJournalId = volumeUsnJournalId
                };
            }

            if (!userWritable)
            {
                // Admin-only %ProgramFiles% unsigned app -> folder + ApprovedWatermarkUsn
                return new AppTrustRule
                {
                    Scope = AppTrustScope.InstallFolder,
                    Value = dedicatedRoot,
                    DisplayName = displayName,
                    ApprovedAtUtc = nowUtc,
                    ApprovedWatermarkUsn = approvedWatermarkUsn,
                    VolumeUsnJournalId = volumeUsnJournalId
                };
            }

            // Unsigned app in user-writable dedicated folder -> ExactBinaryHash ONLY
            var sha = TryComputeSha256(norm);
            if (!string.IsNullOrWhiteSpace(sha))
            {
                return new AppTrustRule
                {
                    Scope = AppTrustScope.ExactBinaryHash,
                    Value = sha,
                    DisplayName = displayName,
                    ApprovedAtUtc = nowUtc
                };
            }
        }

        // 3. Dedicated signer-pinned LocalAppData\App or Roaming\App with valid signature -> PublisherAndProduct
        var selfUpdateRoot = AppGroupKeyBuilder.TryGetSelfUpdateAppFolderRoot(norm);
        if (!string.IsNullOrWhiteSpace(selfUpdateRoot) &&
            sig.Status == SignatureVerificationStatus.Valid &&
            !string.IsNullOrWhiteSpace(signerCn) &&
            !string.IsNullOrWhiteSpace(productName) &&
            !AppGroupKeyBuilder.IsGenericProductName(productName))
        {
            return new AppTrustRule
            {
                Scope = AppTrustScope.PublisherAndProduct,
                Value = $"{signerCn}|{productName.Trim()}",
                DisplayName = displayName,
                ApprovedAtUtc = nowUtc
            };
        }

        // Never auto-trust drop zones or arbitrary non-dedicated folders!
        return null;
    }

    public void FlushPersistedIndex() => TryPersistIndex();

    private int EnumerateVolumeMftPreBaseline(char driveLetter, uint volumeSerial, long highUsn)
    {
        var volumePath = $@"\\.\{driveLetter}:";
        using var volHandle = CreateFileW(
            volumePath,
            GenericRead,
            FileShareAll,
            nint.Zero,
            OpenExisting,
            0,
            nint.Zero);
        if (volHandle is null || volHandle.IsInvalid)
        {
            logger.LogWarning("FSCTL_ENUM_USN_DATA could not open volume {Volume} (err={Err}).", volumePath, Marshal.GetLastWin32Error());
            return 0;
        }

        var dirMap = new Dictionary<ulong, (ulong ParentFrn, string Name)>(32_768);
        var execCandidates = new List<(ulong Frn, ulong ParentFrn, string Name)>(16_384);

        var inBuf = new byte[24];
        var outBuf = new byte[64 * 1024];
        ulong nextStartFrn = 0;

        while (true)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(inBuf.AsSpan(0, 8), nextStartFrn);
            BinaryPrimitives.WriteInt64LittleEndian(inBuf.AsSpan(8, 8), 0);
            BinaryPrimitives.WriteInt64LittleEndian(inBuf.AsSpan(16, 8), highUsn);

            if (!DeviceIoControl(
                    volHandle,
                    FsctlEnumUsnData,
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
                    logger.LogDebug("FSCTL_ENUM_USN_DATA stopped on {Drive}: err={Err}.", driveLetter, err);
                }

                break;
            }

            if (bytesReturned <= 8)
            {
                break;
            }

            nextStartFrn = BinaryPrimitives.ReadUInt64LittleEndian(outBuf.AsSpan(0, 8));
            var offset = 8;
            while (offset + 60 <= bytesReturned)
            {
                var recLen = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(offset, 4));
                if (recLen < 60 || offset + recLen > bytesReturned)
                {
                    break;
                }

                var majorVer = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(offset + 4, 2));
                if (majorVer == 2)
                {
                    var frn = BinaryPrimitives.ReadUInt64LittleEndian(outBuf.AsSpan(offset + 8, 8));
                    var parentFrn = BinaryPrimitives.ReadUInt64LittleEndian(outBuf.AsSpan(offset + 16, 8));
                    var usn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(offset + 24, 8));
                    var attrs = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(offset + 52, 4));
                    var nameLen = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(offset + 56, 2));
                    var nameOffset = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(offset + 58, 2));

                    if (nameLen > 0 && offset + nameOffset + nameLen <= bytesReturned)
                    {
                        var isDir = (attrs & FileAttributeDirectory) != 0;
                        if (isDir)
                        {
                            var dirName = Encoding.Unicode.GetString(outBuf, offset + nameOffset, nameLen);
                            dirMap[frn] = (parentFrn, dirName);
                        }
                        else if (usn <= highUsn)
                        {
                            var fileName = Encoding.Unicode.GetString(outBuf, offset + nameOffset, nameLen);
                            var dot = fileName.LastIndexOf('.');
                            if (dot > 0 && TrackedExecutableAndScriptExtensions.Contains(fileName[dot..]))
                            {
                                execCandidates.Add((frn, parentFrn, fileName));
                            }
                        }
                    }
                }

                offset += (int)recLen;
            }
        }

        // Reconstruct canonical directory paths and exclude High-Risk drop zones (Downloads, Desktop, Temp, Public, writable SystemRoot).
        var dirPathCache = new Dictionary<ulong, string>(dirMap.Count);
        var drivePrefix = $"{driveLetter}:";

        string ResolveDirPath(ulong frn)
        {
            if (dirPathCache.TryGetValue(frn, out var cached))
            {
                return cached;
            }

            var stack = new Stack<string>();
            var visited = new HashSet<ulong>();
            var cur = frn;
            while (dirMap.TryGetValue(cur, out var entry) && visited.Add(cur))
            {
                stack.Push(entry.Name);
                if (entry.ParentFrn == cur)
                {
                    break;
                }

                cur = entry.ParentFrn;
                if (dirPathCache.TryGetValue(cur, out var parentCached))
                {
                    var built = parentCached;
                    while (stack.Count > 0)
                    {
                        built = built.EndsWith('\\') ? built + stack.Pop() : built + "\\" + stack.Pop();
                    }

                    dirPathCache[frn] = built;
                    return built;
                }
            }

            var sb = new StringBuilder(drivePrefix);
            while (stack.Count > 0)
            {
                sb.Append('\\').Append(stack.Pop());
            }

            var finalDir = sb.ToString();
            dirPathCache[frn] = finalDir;
            return finalDir;
        }

        var indexedCount = 0;
        foreach (var (frn, parentFrn, fileName) in execCandidates)
        {
            var dirPath = ResolveDirPath(parentFrn);
            var fullPath = dirPath.EndsWith('\\') ? dirPath + fileName : dirPath + "\\" + fileName;
            if (ProcessPolicyEvaluator.IsHighRiskDropZonePath(fullPath))
            {
                continue;
            }

            _preBaselineFileIds[(volumeSerial, frn)] = 1;
            indexedCount++;

            // Seed pre-baseline MSIX PFNs from WindowsApps directory names without opening files.
            if (ProcessPolicyEvaluator.IsCanonicalWindowsAppsPath(fullPath))
            {
                var pfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(null, fullPath);
                if (!string.IsNullOrWhiteSpace(pfn))
                {
                    _preBaselineMsixPfns[pfn] = 1;
                }
            }
        }

        return indexedCount;
    }

    /// <summary>
    /// Reads the volume USN journal between <paramref name="startUsn"/> and <paramref name="targetFileUsn"/>
    /// to verify whether <paramref name="targetFileId"/> only underwent metadata/ACL/EA/timestamp changes
    /// with ZERO data-modifying reasons.
    /// </summary>
    private bool VerifyMetadataOnlyUsnHistory(
        char driveLetter,
        ulong journalId,
        long startUsn,
        ulong targetFileId,
        long targetFileUsn)
    {
        try
        {
            var volumePath = $@"\\.\{driveLetter}:";
            using var volHandle = CreateFileW(volumePath, GenericRead, FileShareAll, nint.Zero, OpenExisting, 0, nint.Zero);
            if (volHandle is null || volHandle.IsInvalid)
            {
                return false;
            }

            var inBuf = new byte[40];
            var outBuf = new byte[64 * 1024];
            var curUsn = startUsn;
            var sawAnyRecordForFile = false;
            var reachedTargetUsn = false;
            var scannedRecords = 0;

            while (curUsn <= targetFileUsn && scannedRecords < 150_000)
            {
                BinaryPrimitives.WriteInt64LittleEndian(inBuf.AsSpan(0, 8), curUsn);
                BinaryPrimitives.WriteUInt32LittleEndian(inBuf.AsSpan(8, 4), 0xFFFFFFFF); // All reasons
                BinaryPrimitives.WriteUInt32LittleEndian(inBuf.AsSpan(12, 4), 0);         // ReturnOnlyOnClose = 0
                BinaryPrimitives.WriteUInt64LittleEndian(inBuf.AsSpan(16, 8), 0);         // Timeout = 0 (non-blocking)
                BinaryPrimitives.WriteUInt64LittleEndian(inBuf.AsSpan(24, 8), 0);         // BytesToWaitFor = 0
                BinaryPrimitives.WriteUInt64LittleEndian(inBuf.AsSpan(32, 8), journalId);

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
                    return false;
                }

                if (bytesReturned <= 8)
                {
                    break;
                }

                var nextUsn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(0, 8));
                var offset = 8;
                while (offset + 60 <= bytesReturned)
                {
                    var recLen = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(offset, 4));
                    if (recLen < 60 || offset + recLen > bytesReturned)
                    {
                        break;
                    }

                    scannedRecords++;
                    var majorVer = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(offset + 4, 2));
                    if (majorVer == 2)
                    {
                        var frn = BinaryPrimitives.ReadUInt64LittleEndian(outBuf.AsSpan(offset + 8, 8));
                        var usn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(offset + 24, 8));
                        var reason = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(offset + 40, 4));

                        if (usn >= targetFileUsn)
                        {
                            reachedTargetUsn = true;
                        }

                        if (frn == targetFileId && usn > startUsn)
                        {
                            sawAnyRecordForFile = true;
                            if ((reason & DataModifyingUsnReasons) != 0)
                            {
                                return false;
                            }
                        }
                    }

                    offset += (int)recLen;
                }

                if (nextUsn > targetFileUsn)
                {
                    reachedTargetUsn = true;
                    break;
                }

                if (nextUsn <= curUsn)
                {
                    break;
                }

                curUsn = nextUsn;
            }

            // Fail closed unless we actually scanned all the way to targetFileUsn without truncating at the record cap!
            return sawAnyRecordForFile && reachedTargetUsn;
        }
        catch
        {
            return false;
        }
    }

    private HashSet<ulong> ReadModifiedExecutableFileIdsInUsnRange(
        char driveLetter,
        ulong journalId,
        long startUsn,
        long endUsn,
        int maxRecords,
        Stopwatch budget)
    {
        var results = new HashSet<ulong>();
        try
        {
            var volumePath = $@"\\.\{driveLetter}:";
            using var volHandle = CreateFileW(volumePath, GenericRead, FileShareAll, nint.Zero, OpenExisting, 0, nint.Zero);
            if (volHandle is null || volHandle.IsInvalid)
            {
                return results;
            }

            var inBuf = new byte[40];
            var outBuf = new byte[64 * 1024];
            var curUsn = startUsn;
            var scanned = 0;

            while (curUsn < endUsn && scanned < maxRecords && budget.Elapsed < TimeSpan.FromSeconds(6))
            {
                BinaryPrimitives.WriteInt64LittleEndian(inBuf.AsSpan(0, 8), curUsn);
                BinaryPrimitives.WriteUInt32LittleEndian(inBuf.AsSpan(8, 4), DataModifyingUsnReasons | UsnReasonClose);
                BinaryPrimitives.WriteUInt32LittleEndian(inBuf.AsSpan(12, 4), 0);
                BinaryPrimitives.WriteUInt64LittleEndian(inBuf.AsSpan(16, 8), 0);
                BinaryPrimitives.WriteUInt64LittleEndian(inBuf.AsSpan(24, 8), 0);
                BinaryPrimitives.WriteUInt64LittleEndian(inBuf.AsSpan(32, 8), journalId);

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
                    break;
                }

                if (bytesReturned <= 8)
                {
                    break;
                }

                var nextUsn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(0, 8));
                var offset = 8;
                while (offset + 60 <= bytesReturned)
                {
                    var recLen = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(offset, 4));
                    if (recLen < 60 || offset + recLen > bytesReturned)
                    {
                        break;
                    }

                    scanned++;
                    var majorVer = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(offset + 4, 2));
                    if (majorVer == 2)
                    {
                        var frn = BinaryPrimitives.ReadUInt64LittleEndian(outBuf.AsSpan(offset + 8, 8));
                        var usn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(offset + 24, 8));
                        var reason = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(offset + 40, 4));
                        var attrs = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(offset + 52, 4));
                        var nameLen = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(offset + 56, 2));
                        var nameOffset = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(offset + 58, 2));

                        if (usn > endUsn)
                        {
                            return results;
                        }

                        if ((attrs & FileAttributeDirectory) == 0 &&
                            (reason & DataModifyingUsnReasons) != 0 &&
                            nameLen > 0 &&
                            offset + nameOffset + nameLen <= bytesReturned)
                        {
                            var fileName = Encoding.Unicode.GetString(outBuf, offset + nameOffset, nameLen);
                            if (fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                            {
                                results.Add(frn);
                            }
                        }
                    }

                    offset += (int)recLen;
                }

                if (nextUsn <= curUsn)
                {
                    break;
                }

                curUsn = nextUsn;
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "FSCTL_READ_USN_JOURNAL delta scan failed on drive {Drive}:.", driveLetter);
        }

        return results;
    }

    private static string? TryResolvePathByFileId(SafeFileHandle volumeDirHandle, ulong fileId)
    {
        try
        {
            var desc = new FILE_ID_DESCRIPTOR
            {
                dwSize = 24,
                Type = 0, // FileIdType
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

    private bool VerifyAgainstLazySha256Cache(string normPath, NtfsFileIdentity fi)
    {
        if (!_lazyCache.TryGetValue((fi.VolumeSerial, fi.FileId), out var cached) ||
            cached.FileSize != fi.FileSize ||
            !string.Equals(cached.CanonicalPath, normPath, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var actualSha = TryComputeSha256(normPath);
        return !string.IsNullOrWhiteSpace(actualSha) &&
               string.Equals(actualSha, cached.Sha256Hex, StringComparison.OrdinalIgnoreCase);
    }

    private static VolumeUsnJournalInfo? QueryOrCreateUsnJournal(char driveLetter)
    {
        var existing = NtfsFileIdentityHelper.TryQueryVolumeUsnJournal(driveLetter);
        if (existing is not null)
        {
            return existing;
        }

        try
        {
            var volumePath = $@"\\.\{driveLetter}:";
            using var volHandle = CreateFileW(volumePath, GenericRead | GenericWrite, FileShareAll, nint.Zero, OpenExisting, 0, nint.Zero);
            if (volHandle is null || volHandle.IsInvalid)
            {
                return null;
            }

            var createBuf = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(createBuf.AsSpan(0, 8), 32UL * 1024 * 1024);
            BinaryPrimitives.WriteUInt64LittleEndian(createBuf.AsSpan(8, 8), 4UL * 1024 * 1024);
            var dummy = Array.Empty<byte>();
            _ = DeviceIoControl(volHandle, FsctlCreateUsnJournal, createBuf, (uint)createBuf.Length, dummy, 0, out _, nint.Zero);
            return NtfsFileIdentityHelper.TryQueryVolumeUsnJournal(driveLetter);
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

    private static string? TryComputeSha256(string normPath)
    {
        try
        {
            var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(normPath, minLength: 0);
            using var fs = new FileStream(ioPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length <= 0 || fs.Length > 250L * 1024 * 1024)
            {
                return null;
            }

            return Convert.ToHexStringLower(SHA256.HashData(fs));
        }
        catch
        {
            return null;
        }
    }

    private void TryLoadPersistedIndex()
    {
        try
        {
            if (!File.Exists(IndexFilePath))
            {
                return;
            }

            var json = File.ReadAllText(IndexFilePath);
            var model = JsonSerializer.Deserialize<PersistedIndexModel>(json);
            if (model is null)
            {
                return;
            }

            foreach (var wm in model.Watermarks)
            {
                if (!string.IsNullOrWhiteSpace(wm.DriveLetter))
                {
                    _watermarksByDrive[char.ToUpperInvariant(wm.DriveLetter[0])] = wm;
                }
            }

            foreach (var keyStr in model.FileIdKeys)
            {
                var colon = keyStr.IndexOf(':');
                if (colon > 0 &&
                    uint.TryParse(keyStr.AsSpan(0, colon), System.Globalization.NumberStyles.HexNumber, null, out var volSerial) &&
                    ulong.TryParse(keyStr.AsSpan(colon + 1), System.Globalization.NumberStyles.HexNumber, null, out var fileId))
                {
                    _preBaselineFileIds[(volSerial, fileId)] = 1;
                    _indexedVolumeSerials[volSerial] = 1;
                }
            }

            foreach (var entry in model.LazyCache)
            {
                _lazyCache[(entry.VolumeSerial, entry.FileId)] = entry;
            }

            foreach (var pfn in model.KnownMsixPfns)
            {
                if (!string.IsNullOrWhiteSpace(pfn)) _preBaselineMsixPfns[pfn] = 1;
            }

            foreach (var kv in model.KnownFolderSigners)
            {
                if (!string.IsNullOrWhiteSpace(kv.Key) && !string.IsNullOrWhiteSpace(kv.Value))
                {
                    _preBaselineFolderSigners[kv.Key] = kv.Value;
                }
            }

            foreach (var pp in model.KnownPubProds)
            {
                if (!string.IsNullOrWhiteSpace(pp)) _preBaselineSignerAndProducts[pp] = 1;
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not load persisted pre-baseline index at {Path}; will rebuild from MFT.", IndexFilePath);
        }
    }

    private void TryPersistIndex()
    {
        lock (_persistLock)
        {
            var tmpPath = IndexFilePath + ".tmp";
            try
            {
                var dir = Path.GetDirectoryName(IndexFilePath);
                if (!string.IsNullOrWhiteSpace(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                var model = new PersistedIndexModel
                {
                    Watermarks = _watermarksByDrive.Values.ToList(),
                    FileIdKeys = _preBaselineFileIds.Keys.Select(k => $"{k.VolumeSerial:X8}:{k.FileId:X16}").ToList(),
                    LazyCache = _lazyCache.Values.Take(8192).ToList(),
                    KnownMsixPfns = _preBaselineMsixPfns.Keys.ToList(),
                    KnownFolderSigners = new Dictionary<string, string>(_preBaselineFolderSigners, StringComparer.OrdinalIgnoreCase),
                    KnownPubProds = _preBaselineSignerAndProducts.Keys.ToList()
                };

                var json = JsonSerializer.Serialize(model);
                File.WriteAllText(tmpPath, json, Encoding.UTF8);
                File.Move(tmpPath, IndexFilePath, overwrite: true);
                TryHardenFileAcl(IndexFilePath);
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Could not persist pre-baseline index at {Path}.", IndexFilePath);
                try
                {
                    if (File.Exists(tmpPath)) File.Delete(tmpPath);
                }
                catch { /* ignore */ }
            }
        }
    }

    private static void TryHardenFileAcl(string path)
    {
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                return;
            }

            // Only lock down exclusively to LocalSystem when actually running as LocalSystem;
            // under a non-SYSTEM admin harness, keep current owner access so atomic replace succeeds cleanly.
            var currentUser = WindowsIdentity.GetCurrent().User;
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var fi = new FileInfo(path);
            var sec = fi.GetAccessControl();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                sec.RemoveAccessRule(rule);
            }

            sec.SetAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            if (currentUser is not null && !currentUser.Equals(systemSid))
            {
                sec.AddAccessRule(new FileSystemAccessRule(currentUser, FileSystemRights.FullControl, AccessControlType.Allow));
            }

            fi.SetAccessControl(sec);
        }
        catch
        {
            // Best-effort SYSTEM ACL hardening.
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
