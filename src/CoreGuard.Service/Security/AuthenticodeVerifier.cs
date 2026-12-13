using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using CoreGuard.Core.Processes;

namespace CoreGuard.Service.Security;

public sealed record AuthenticodeCheckResult(
    SignatureVerificationStatus Status,
    string? SignerSubject,
    string? ThumbprintSha1,
    int Win32TrustError = 0,
    string? VerificationSource = null)
{
    public bool IsValidSignature => Status == SignatureVerificationStatus.Valid;
}

/// <summary>
/// Native Win32 WinVerifyTrust Authenticode, multi-catalog Windows Security Catalog, and real MSIX
/// AppxSignature.p7x + AppxBlockMap.xml verifier (cache-only URL retrieval, zero network stalls).
/// Produces a 4-state SignatureVerificationStatus (Valid, Unsigned, Tampered, IndeterminateIoError)
/// so sharing violations or PPL ACCESS_DENIED never trigger false kills.
/// </summary>
public sealed class AuthenticodeVerifier
{
    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdRevokeWholeChain = 1;
    private const uint WtdChoiceFile = 1;
    private const uint WtdChoiceCatalog = 2;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x00001000;

    // Common WinVerifyTrust / Win32 HRESULT constants
    private const int TrustENoSignature = unchecked((int)0x800B0100);
    private const int TrustESubjectFormUnknown = unchecked((int)0x800B0003);
    private const int TrustEProviderUnknown = unchecked((int)0x800B0001);
    private const int TrustEBadDigest = unchecked((int)0x80096010);
    private const int TrustEExplicitDistrust = unchecked((int)0x800B0111);
    private const int TrustESubjectNotTrusted = unchecked((int)0x800B0004);
    private const int TrustEFail = unchecked((int)0x800B010B);
    private const int TrustECounterSigner = unchecked((int)0x80096003);
    private const int CertERevoked = unchecked((int)0x800B010C);
    private const int CertERevocationFailure = unchecked((int)0x800B010E);
    private const int CertEUntrustedRoot = unchecked((int)0x800B0109);
    private const int CertEUntrustedTestRoot = unchecked((int)0x800B010D);
    private const int CertEChaining = unchecked((int)0x800B010A);
    private const int CertEMalformed = unchecked((int)0x800B0108);
    private const int CertEWrongUsage = unchecked((int)0x800B0110);
    private const int CryptESecuritySettings = unchecked((int)0x80092026);
    private const int CryptENoRevocationCheck = unchecked((int)0x80092012);
    private const int CryptERevocationOffline = unchecked((int)0x80092013);
    private const int DigSigECrypto = unchecked((int)0x800B0008);

    private const int Win32ErrorAccessDenied = 5;
    private const int Win32ErrorSharingViolation = 32;
    private const int Win32ErrorLockViolation = 33;
    private const int HResultAccessDenied = unchecked((int)0x80070005);
    private const int HResultSharingViolation = unchecked((int)0x80070020);
    private const int HResultLockViolation = unchecked((int)0x80070021);
    private const int HResultFileNotFound = unchecked((int)0x80070002);
    private const int HResultPathNotFound = unchecked((int)0x80070003);
    private const int CryptEFileError = unchecked((int)0x80092003);

    private static readonly Guid WintrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private readonly record struct VerificationCacheKey(
        uint VolumeSerial,
        ulong VolumeUsnJournalId,
        ulong FileId,
        long FileUsn,
        long LastWriteTicks,
        long FileSize,
        string Pfn,
        string FallbackPath);

    private readonly ConcurrentDictionary<VerificationCacheKey, AuthenticodeCheckResult> _cache = new();

    public AuthenticodeCheckResult VerifyFile(string executablePath, string? packageFamilyName = null) =>
        VerifyFile(executablePath, packageFamilyName, precomputedIdentity: null);

    public AuthenticodeCheckResult VerifyFile(
        string executablePath,
        string? packageFamilyName,
        NtfsFileIdentity? precomputedIdentity)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.Unknown, null, null);
        }

        try
        {
            var normalizedInput = NormalizeLongIoPath(executablePath);
            var info = new FileInfo(normalizedInput);
            if (!info.Exists)
            {
                return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, HResultFileNotFound, "FileNotFound");
            }

            var ioFullPath = NormalizeLongIoPath(info.FullName);
            var pfnKey = packageFamilyName?.Trim() ?? string.Empty;
            var fileIdentity = precomputedIdentity ?? NtfsFileIdentityHelper.TryGetFileIdentity(ioFullPath);
            var key = fileIdentity is { HasUsn: true } ntfs
                ? new VerificationCacheKey(
                    ntfs.VolumeSerial,
                    ntfs.VolumeUsnJournalId ?? 0,
                    ntfs.FileId,
                    ntfs.FileUsn,
                    0,
                    0,
                    pfnKey,
                    string.Empty)
                : fileIdentity is { } nonUsn && nonUsn.FileId != 0
                    ? new VerificationCacheKey(
                        nonUsn.VolumeSerial,
                        0,
                        nonUsn.FileId,
                        0,
                        nonUsn.LastWriteTicks,
                        nonUsn.FileSize,
                        pfnKey,
                        ioFullPath)
                    : new VerificationCacheKey(
                        0,
                        0,
                        0,
                        0,
                        info.LastWriteTimeUtc.Ticks,
                        info.Length,
                        pfnKey,
                        ioFullPath);

            if (_cache.TryGetValue(key, out var cached))
            {
                return cached;
            }

            var result = VerifyFileUncached(ioFullPath, info.FullName, packageFamilyName);

            // NEVER cache transient I/O errors so async retry re-evaluates cleanly once the lock clears.
            if (result.Status != SignatureVerificationStatus.IndeterminateIoError)
            {
                if (_cache.Count >= 8192)
                {
                    _cache.Clear();
                }

                _cache[key] = result;
            }

            return result;
        }
        catch (UnauthorizedAccessException ex)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, ex.HResult, "AccessDenied");
        }
        catch (IOException ex)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, ex.HResult, "IoError");
        }
        catch (Exception)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, 0, "UnexpectedError");
        }
    }

    private static string NormalizeLongIoPath(string path) =>
        AppGroupKeyBuilder.ToExtendedLengthIoPath(path);

    private static bool IsIoOrAccessError(int hrOrWin32) =>
        hrOrWin32 is Win32ErrorAccessDenied or Win32ErrorSharingViolation or Win32ErrorLockViolation
            or HResultAccessDenied or HResultSharingViolation or HResultLockViolation
            or HResultFileNotFound or HResultPathNotFound or CryptEFileError;

    private static bool IsOfflineRevocationMiss(int status) =>
        status is CertERevocationFailure or CryptERevocationOffline or CryptENoRevocationCheck;

    private static bool IsTamperedOrUntrustedTrustError(int status) =>
        status is TrustEBadDigest or TrustEExplicitDistrust or TrustESubjectNotTrusted or TrustEFail
            or TrustECounterSigner or CertERevoked or CertEUntrustedRoot or CertEUntrustedTestRoot
            or CertEChaining or CertEMalformed or CertEWrongUsage or CryptESecuritySettings or DigSigECrypto;

    private static AuthenticodeCheckResult VerifyFileUncached(string ioFullPath, string displayFullPath, string? packageFamilyName)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.Unknown, null, null);
        }

        // Probe file readability first with FileShare.ReadWrite | FileShare.Delete so sharing violations
        // or PPL ACCESS_DENIED are cleanly classified as IndeterminateIoError before WinVerifyTrust runs.
        try
        {
            using var probe = new FileStream(ioFullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        }
        catch (UnauthorizedAccessException ex)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, ex.HResult, "AccessDenied");
        }
        catch (IOException ex)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, ex.HResult, "SharingOrIoError");
        }

        // 1. Embedded PE Authenticode check via WinVerifyTrust.
        var peResult = VerifyEmbeddedWinVerifyTrust(ioFullPath, "PE Authenticode");
        if (peResult.Status is SignatureVerificationStatus.Valid or SignatureVerificationStatus.Tampered or SignatureVerificationStatus.IndeterminateIoError)
        {
            return peResult;
        }

        // 2. Windows Security Catalog fallback (SHA-256 catalogs first, then SHA-1).
        var sha256Cat = VerifyViaSecurityCatalog(ioFullPath, "SHA256");
        if (sha256Cat.Status is SignatureVerificationStatus.Valid or SignatureVerificationStatus.Tampered or SignatureVerificationStatus.IndeterminateIoError)
        {
            return sha256Cat;
        }

        var sha1Cat = VerifyViaSecurityCatalog(ioFullPath, null);
        if (sha1Cat.Status is SignatureVerificationStatus.Valid or SignatureVerificationStatus.Tampered or SignatureVerificationStatus.IndeterminateIoError)
        {
            return sha1Cat;
        }

        // 3. Real MSIX AppxSignature.p7x + AppxBlockMap.xml cryptographic verification
        //    (strictly inside immutable OS-volume %ProgramFiles%\WindowsApps\<pkg>\).
        var msixResult = VerifyMsixPackageSignature(displayFullPath, packageFamilyName);
        if (msixResult is not null)
        {
            return msixResult;
        }

        return new AuthenticodeCheckResult(SignatureVerificationStatus.Unsigned, null, null, TrustENoSignature, "Unsigned");
    }

    private static AuthenticodeCheckResult VerifyEmbeddedWinVerifyTrust(string ioFullPath, string sourceLabel)
    {
        var fileInfoPtr = nint.Zero;
        var data = new WINTRUST_DATA();
        var actionGuid = WintrustActionGenericVerifyV2;
        var verifiedStateOpen = false;

        try
        {
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = Marshal.StringToCoTaskMemUni(ioFullPath),
                hFile = nint.Zero,
                pgKnownSubject = nint.Zero
            };

            fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, fDeleteOld: false);

            data.cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>();
            data.dwUIChoice = WtdUiNone;
            data.fdwRevocationChecks = WtdRevokeWholeChain;
            data.dwUnionChoice = WtdChoiceFile;
            data.pFile = fileInfoPtr;
            data.dwStateAction = WtdStateActionVerify;
            data.dwProvFlags = WtdCacheOnlyUrlRetrieval;

            var status = WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
            var lastErr = Marshal.GetLastWin32Error();
            verifiedStateOpen = data.hWVTStateData != nint.Zero;

            // Offline cache-only CRL miss (not revoked): confirm chain & digest + Windows Disallowed CTL without network fetch.
            if (IsOfflineRevocationMiss(status))
            {
                if (verifiedStateOpen)
                {
                    data.dwStateAction = WtdStateActionClose;
                    WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
                    verifiedStateOpen = false;
                }

                data.hWVTStateData = nint.Zero;
                data.fdwRevocationChecks = WtdRevokeNone;
                data.dwStateAction = WtdStateActionVerify;
                data.dwProvFlags = WtdCacheOnlyUrlRetrieval;
                status = WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
                lastErr = Marshal.GetLastWin32Error();
                verifiedStateOpen = data.hWVTStateData != nint.Zero;
            }

            if (status == 0)
            {
                var (subject, thumbprint) = ExtractLeafSignerInfo(data.hWVTStateData);
                return new AuthenticodeCheckResult(
                    SignatureVerificationStatus.Valid,
                    string.IsNullOrWhiteSpace(subject) ? "<UnknownSigner>" : subject,
                    thumbprint,
                    0,
                    sourceLabel);
            }

            if (IsIoOrAccessError(status) || (status == TrustENoSignature && IsIoOrAccessError(lastErr)))
            {
                return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, status, sourceLabel);
            }

            if (status is TrustENoSignature or TrustESubjectFormUnknown or TrustEProviderUnknown)
            {
                return new AuthenticodeCheckResult(SignatureVerificationStatus.Unsigned, null, null, status, sourceLabel);
            }

            if (IsTamperedOrUntrustedTrustError(status))
            {
                var (subject, thumbprint) = ExtractLeafSignerInfo(data.hWVTStateData);
                return new AuthenticodeCheckResult(SignatureVerificationStatus.Tampered, subject, thumbprint, status, sourceLabel);
            }

            // Unknown non-zero trust error with a signature present: conservatively treat non-IO trust failure as Tampered.
            return new AuthenticodeCheckResult(SignatureVerificationStatus.Tampered, null, null, status, sourceLabel);
        }
        catch (UnauthorizedAccessException ex)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, ex.HResult, sourceLabel);
        }
        catch (IOException ex)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, ex.HResult, sourceLabel);
        }
        catch (Exception)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, 0, sourceLabel);
        }
        finally
        {
            if (verifiedStateOpen)
            {
                try
                {
                    data.dwStateAction = WtdStateActionClose;
                    WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
                }
                catch
                {
                    // Best-effort cleanup of WVT state handle.
                }
            }

            if (fileInfoPtr != nint.Zero)
            {
                var marshaled = Marshal.PtrToStructure<WINTRUST_FILE_INFO>(fileInfoPtr);
                if (marshaled.pcwszFilePath != nint.Zero)
                {
                    Marshal.FreeCoTaskMem(marshaled.pcwszFilePath);
                }

                Marshal.FreeCoTaskMem(fileInfoPtr);
            }
        }
    }

    /// <summary>
    /// Verifies an MSIX packaged executable strictly inside the immutable OS-volume %ProgramFiles%\WindowsApps\&lt;pkg&gt;\
    /// by checking:
    /// 1) Package root containment + PackageFamilyName match (when provided)
    /// 2) WinVerifyTrust cryptographic validation of AppxSignature.p7x
    /// 3) SHA-256 of AppxBlockMap.xml present inside signed AppxSignature.p7x (PKCX/PK7X) payload
    /// 4) Exact file size + every 64 KB SHA-256 block digest in AppxBlockMap.xml matching the executable on disk.
    /// </summary>
    private static AuthenticodeCheckResult? VerifyMsixPackageSignature(string executablePath, string? packageFamilyName)
    {
        var normExe = AppGroupKeyBuilder.NormalizePath(executablePath);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (string.IsNullOrWhiteSpace(programFiles))
        {
            programFiles = @"C:\Program Files";
        }

        var windowsAppsRoot = AppGroupKeyBuilder.NormalizePath(Path.Combine(programFiles, "WindowsApps")).TrimEnd('\\') + @"\";
        if (!normExe.StartsWith(windowsAppsRoot, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var relUnderWindowsApps = normExe[windowsAppsRoot.Length..];
        var firstSep = relUnderWindowsApps.IndexOf('\\');
        if (firstSep <= 0 || firstSep >= relUnderWindowsApps.Length - 1)
        {
            return null;
        }

        var packageFolderName = relUnderWindowsApps[..firstSep];
        var relExePath = relUnderWindowsApps[(firstSep + 1)..];
        var packageRoot = windowsAppsRoot + packageFolderName;

        // If GetPackageFamilyName supplied a PackageFamilyName, enforce that this package folder matches it.
        if (!string.IsNullOrWhiteSpace(packageFamilyName))
        {
            var derivedPfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(null, normExe);
            if (!string.IsNullOrWhiteSpace(derivedPfn) &&
                !string.Equals(derivedPfn, packageFamilyName.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return new AuthenticodeCheckResult(SignatureVerificationStatus.Tampered, null, null, TrustESubjectNotTrusted, "MSIX PackageFamilyName Mismatch");
            }
        }

        var p7xPath = Path.Combine(packageRoot, "AppxSignature.p7x");
        var blockMapPath = Path.Combine(packageRoot, "AppxBlockMap.xml");
        if (!File.Exists(NormalizeLongIoPath(p7xPath)) || !File.Exists(NormalizeLongIoPath(blockMapPath)))
        {
            return null;
        }

        // 1. Validate AppxSignature.p7x cryptographically via WinVerifyTrust (AppxSip).
        var p7xCheck = VerifyEmbeddedWinVerifyTrust(NormalizeLongIoPath(p7xPath), "MSIX AppxSignature.p7x");
        if (p7xCheck.Status != SignatureVerificationStatus.Valid)
        {
            return p7xCheck.Status == SignatureVerificationStatus.IndeterminateIoError
                ? p7xCheck
                : new AuthenticodeCheckResult(
                    SignatureVerificationStatus.Tampered,
                    p7xCheck.SignerSubject,
                    p7xCheck.ThumbprintSha1,
                    p7xCheck.Win32TrustError,
                    "MSIX AppxSignature.p7x Invalid");
        }

        // 2. Strictly parse PK7X/PKCX signed SpcIndirectDataContent (APPX/AXBM) and verify
        //    AppxBlockMap.xml + every 64 KB executable block using the declared SHA-256/384/512 HashMethod.
        try
        {
            var p7xBytes = File.ReadAllBytes(NormalizeLongIoPath(p7xPath));
            var blockMapBytes = File.ReadAllBytes(NormalizeLongIoPath(blockMapPath));
            using var exeStream = new FileStream(NormalizeLongIoPath(normExe), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

            var (outcome, detail) = MsixSignatureContentInspector.VerifyExecutableAgainstBlockMap(
                p7xBytes,
                blockMapBytes,
                relExePath,
                exeStream);

            return outcome switch
            {
                MsixBlockMapVerificationOutcome.Valid => new AuthenticodeCheckResult(
                    SignatureVerificationStatus.Valid,
                    p7xCheck.SignerSubject,
                    p7xCheck.ThumbprintSha1,
                    0,
                    detail),
                MsixBlockMapVerificationOutcome.FileMissingFromBlockMap => new AuthenticodeCheckResult(
                    SignatureVerificationStatus.Unsigned,
                    null,
                    null,
                    TrustENoSignature,
                    detail),
                MsixBlockMapVerificationOutcome.IoError => new AuthenticodeCheckResult(
                    SignatureVerificationStatus.IndeterminateIoError,
                    null,
                    null,
                    HResultSharingViolation,
                    detail),
                _ => new AuthenticodeCheckResult(
                    SignatureVerificationStatus.Tampered,
                    p7xCheck.SignerSubject,
                    p7xCheck.ThumbprintSha1,
                    TrustEBadDigest,
                    detail)
            };
        }
        catch (UnauthorizedAccessException ex)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, ex.HResult, "MSIX AccessDenied");
        }
        catch (IOException ex)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, ex.HResult, "MSIX IoError");
        }
        catch (Exception)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.Tampered, p7xCheck.SignerSubject, p7xCheck.ThumbprintSha1, TrustEBadDigest, "MSIX BlockMap Parse Error");
        }
    }

    private static AuthenticodeCheckResult VerifyViaSecurityCatalog(string fullPath, string? hashAlgorithm)
    {
        var hCatAdmin = nint.Zero;
        var hCatInfo = nint.Zero;
        var catInfoPtr = nint.Zero;
        var memberTagPtr = nint.Zero;
        var catFilePtr = nint.Zero;
        var hashPtr = nint.Zero;
        var data = new WINTRUST_DATA();
        var actionGuid = WintrustActionGenericVerifyV2;
        var verifiedStateOpen = false;
        var sawBrokenCatalog = false;
        var lastCatalogTrustError = 0;

        try
        {
            var acquired = !string.IsNullOrEmpty(hashAlgorithm)
                ? CryptCATAdminAcquireContext2(out hCatAdmin, nint.Zero, hashAlgorithm, nint.Zero, 0)
                : CryptCATAdminAcquireContext(out hCatAdmin, nint.Zero, 0);
            if (!acquired || hCatAdmin == nint.Zero)
            {
                return new AuthenticodeCheckResult(SignatureVerificationStatus.Unsigned, null, null);
            }

            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            uint hashSize = 0;
            if (!string.IsNullOrEmpty(hashAlgorithm))
            {
                CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fs.SafeFileHandle.DangerousGetHandle(), ref hashSize, null, 0);
            }
            else
            {
                CryptCATAdminCalcHashFromFileHandle(fs.SafeFileHandle.DangerousGetHandle(), ref hashSize, null, 0);
            }

            if (hashSize is 0 or > 128)
            {
                return new AuthenticodeCheckResult(SignatureVerificationStatus.Unsigned, null, null);
            }

            var hashBytes = new byte[hashSize];
            var hashed = !string.IsNullOrEmpty(hashAlgorithm)
                ? CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fs.SafeFileHandle.DangerousGetHandle(), ref hashSize, hashBytes, 0)
                : CryptCATAdminCalcHashFromFileHandle(fs.SafeFileHandle.DangerousGetHandle(), ref hashSize, hashBytes, 0);
            if (!hashed)
            {
                return new AuthenticodeCheckResult(SignatureVerificationStatus.Unsigned, null, null);
            }

            var memberTag = Convert.ToHexString(hashBytes);
            hashPtr = Marshal.AllocCoTaskMem((int)hashSize);
            Marshal.Copy(hashBytes, 0, hashPtr, (int)hashSize);

            var hPrevCatInfo = nint.Zero;
            while (true)
            {
                hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBytes, hashSize, 0, ref hPrevCatInfo);
                hPrevCatInfo = hCatInfo;
                if (hCatInfo == nint.Zero)
                {
                    return sawBrokenCatalog
                        ? new AuthenticodeCheckResult(SignatureVerificationStatus.Tampered, null, null, lastCatalogTrustError, "Broken Catalog")
                        : new AuthenticodeCheckResult(SignatureVerificationStatus.Unsigned, null, null);
                }

                var catalogProps = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
                if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catalogProps, 0) ||
                    string.IsNullOrWhiteSpace(catalogProps.wszCatalogFile))
                {
                    continue;
                }

                memberTagPtr = Marshal.StringToCoTaskMemUni(memberTag);
                catFilePtr = Marshal.StringToCoTaskMemUni(catalogProps.wszCatalogFile);

                var wci = new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                    dwCatalogVersion = 0,
                    pcwszCatalogFilePath = catFilePtr,
                    pcwszMemberTag = memberTagPtr,
                    pcwszMemberFilePath = nint.Zero,
                    hMemberFile = fs.SafeFileHandle.DangerousGetHandle(),
                    pbCalculatedFileHash = hashPtr,
                    cbCalculatedFileHash = hashSize,
                    pcCatalogContext = nint.Zero,
                    hCatAdmin = hCatAdmin
                };

                catInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
                Marshal.StructureToPtr(wci, catInfoPtr, fDeleteOld: false);

                data = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                    dwUIChoice = WtdUiNone,
                    fdwRevocationChecks = WtdRevokeWholeChain,
                    dwUnionChoice = WtdChoiceCatalog,
                    pFile = catInfoPtr,
                    dwStateAction = WtdStateActionVerify,
                    dwProvFlags = WtdCacheOnlyUrlRetrieval
                };

                var status = WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
                verifiedStateOpen = data.hWVTStateData != nint.Zero;

                if (IsOfflineRevocationMiss(status))
                {
                    if (verifiedStateOpen)
                    {
                        data.dwStateAction = WtdStateActionClose;
                        WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
                        verifiedStateOpen = false;
                    }

                    data.hWVTStateData = nint.Zero;
                    data.fdwRevocationChecks = WtdRevokeNone;
                    data.dwStateAction = WtdStateActionVerify;
                    data.dwProvFlags = WtdCacheOnlyUrlRetrieval;
                    status = WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
                    verifiedStateOpen = data.hWVTStateData != nint.Zero;
                }

                if (status == 0)
                {
                    var (subject, thumbprint) = ExtractLeafSignerInfo(data.hWVTStateData);
                    return new AuthenticodeCheckResult(
                        SignatureVerificationStatus.Valid,
                        string.IsNullOrWhiteSpace(subject) ? "<UnknownSigner>" : subject,
                        thumbprint,
                        0,
                        "Windows Security Catalog");
                }

                if (IsTamperedOrUntrustedTrustError(status))
                {
                    sawBrokenCatalog = true;
                    lastCatalogTrustError = status;
                }

                if (verifiedStateOpen)
                {
                    data.dwStateAction = WtdStateActionClose;
                    WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
                    verifiedStateOpen = false;
                }

                Marshal.FreeCoTaskMem(catInfoPtr);
                catInfoPtr = nint.Zero;
                Marshal.FreeCoTaskMem(memberTagPtr);
                memberTagPtr = nint.Zero;
                Marshal.FreeCoTaskMem(catFilePtr);
                catFilePtr = nint.Zero;
            }
        }
        catch (UnauthorizedAccessException ex)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, ex.HResult, "Catalog AccessDenied");
        }
        catch (IOException ex)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, ex.HResult, "Catalog IoError");
        }
        catch (Exception)
        {
            return new AuthenticodeCheckResult(SignatureVerificationStatus.IndeterminateIoError, null, null, 0, "Catalog Error");
        }
        finally
        {
            if (verifiedStateOpen)
            {
                try
                {
                    data.dwStateAction = WtdStateActionClose;
                    WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
                }
                catch
                {
                    // Best-effort cleanup of WVT state handle.
                }
            }

            if (catInfoPtr != nint.Zero) Marshal.FreeCoTaskMem(catInfoPtr);
            if (memberTagPtr != nint.Zero) Marshal.FreeCoTaskMem(memberTagPtr);
            if (catFilePtr != nint.Zero) Marshal.FreeCoTaskMem(catFilePtr);
            if (hashPtr != nint.Zero) Marshal.FreeCoTaskMem(hashPtr);
            if (hCatAdmin != nint.Zero && hCatInfo != nint.Zero)
            {
                try { CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0); } catch { /* ignore */ }
            }

            if (hCatAdmin != nint.Zero)
            {
                try { CryptCATAdminReleaseContext(hCatAdmin, 0); } catch { /* ignore */ }
            }
        }
    }

    private static (string? Subject, string? Thumbprint) ExtractLeafSignerInfo(nint stateData)
    {
        if (stateData == nint.Zero)
        {
            return (null, null);
        }

        try
        {
            var provData = WTHelperProvDataFromStateData(stateData);
            if (provData == nint.Zero)
            {
                return (null, null);
            }

            var sgnr = WTHelperGetProvSignerFromChain(provData, 0, false, 0);
            if (sgnr == nint.Zero)
            {
                return (null, null);
            }

            var provCert = WTHelperGetProvCertFromChain(sgnr, 0);
            if (provCert == nint.Zero)
            {
                return (null, null);
            }

            var certStruct = Marshal.PtrToStructure<CRYPT_PROVIDER_CERT>(provCert);
            if (certStruct.pCert == nint.Zero)
            {
                return (null, null);
            }

            var certCtx = Marshal.PtrToStructure<CERT_CONTEXT>(certStruct.pCert);
            if (certCtx.pbCertEncoded == nint.Zero || certCtx.cbCertEncoded is 0 or > 1_048_576)
            {
                return (null, null);
            }

            var rawBytes = new byte[certCtx.cbCertEncoded];
            Marshal.Copy(certCtx.pbCertEncoded, rawBytes, 0, rawBytes.Length);
            using var cert = X509CertificateLoader.LoadCertificate(rawBytes);
            return (cert.Subject, cert.Thumbprint);
        }
        catch (Exception)
        {
            return (null, null);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int WinVerifyTrust(nint hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern nint WTHelperProvDataFromStateData(nint hStateData);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern nint WTHelperGetProvSignerFromChain(
        nint pProvData,
        uint idxSigner,
        [MarshalAs(UnmanagedType.Bool)] bool fCounterSigner,
        uint idxCounterSigner);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern nint WTHelperGetProvCertFromChain(nint pSgnr, uint idxCert);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext(out nint phCatAdmin, nint pgSubsystem, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(
        out nint phCatAdmin,
        nint pgSubsystem,
        string? pwszHashAlgorithm,
        nint pStrongHashPolicy,
        uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(nint hCatAdmin, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle(
        nint hFile,
        ref uint pcbHash,
        [Out] byte[]? pbHash,
        uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        nint hCatAdmin,
        nint hFile,
        ref uint pcbHash,
        [Out] byte[]? pbHash,
        uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern nint CryptCATAdminEnumCatalogFromHash(
        nint hCatAdmin,
        [In] byte[] pbHash,
        uint cbHash,
        uint dwFlags,
        ref nint phPrevCatInfo);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(
        nint hCatAdmin,
        nint hCatInfo,
        uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(
        nint hCatInfo,
        ref CATALOG_INFO psCatInfo,
        uint dwFlags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public nint pcwszCatalogFilePath;
        public nint pcwszMemberTag;
        public nint pcwszMemberFilePath;
        public nint hMemberFile;
        public nint pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public nint pcCatalogContext;
        public nint hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public nint pcwszFilePath;
        public nint hFile;
        public nint pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public nint pPolicyCallbackData;
        public nint pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public nint pFile;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public nint pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CRYPT_PROVIDER_CERT
    {
        public uint cbStruct;
        public nint pCert;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CERT_CONTEXT
    {
        public uint dwCertEncodingType;
        public nint pbCertEncoded;
        public uint cbCertEncoded;
        public nint pCertInfo;
        public nint hCertStore;
    }
}
