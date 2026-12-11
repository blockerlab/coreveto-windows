using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace CoreGuard.Service.Security;

public sealed record AuthenticodeCheckResult(
    bool IsValidSignature,
    string? SignerSubject,
    string? ThumbprintSha1);

/// <summary>
/// Native Win32 WinVerifyTrust Authenticode verifier (cache-only URL retrieval, zero network stalls).
/// Detects unsigned or binary-tampered executables even when PE VersionInfo or SHA-256 blocklists are evaded.
/// </summary>
public sealed class AuthenticodeVerifier
{
    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdChoiceFile = 1;
    private const uint WtdChoiceCatalog = 2;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x00001000;
    private const uint WtdRevocationCheckNone = 0x00000010;

    private static readonly Guid WintrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private readonly ConcurrentDictionary<(string Path, long LastWriteTicks, long FileLength), AuthenticodeCheckResult> _cache = new();

    public AuthenticodeCheckResult VerifyFile(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return new AuthenticodeCheckResult(false, null, null);
        }

        try
        {
            var normalizedInput = NormalizeLongIoPath(executablePath);
            var info = new FileInfo(normalizedInput);
            if (!info.Exists)
            {
                return new AuthenticodeCheckResult(false, null, null);
            }

            var ioFullPath = NormalizeLongIoPath(info.FullName);
            var key = (ioFullPath, info.LastWriteTimeUtc.Ticks, info.Length);
            if (_cache.TryGetValue(key, out var cached))
            {
                return cached;
            }

            var result = VerifyFileUncached(ioFullPath);
            if (_cache.Count >= 4096)
            {
                _cache.Clear();
            }

            _cache[key] = result;
            return result;
        }
        catch (Exception)
        {
            return new AuthenticodeCheckResult(false, null, null);
        }
    }

    private static string NormalizeLongIoPath(string path) =>
        path.Length >= 255 && !path.StartsWith(@"\\?\", StringComparison.Ordinal)
            ? @"\\?\" + path
            : path;

    private static AuthenticodeCheckResult VerifyFileUncached(string fullPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new AuthenticodeCheckResult(false, null, null);
        }

        var fileInfoPtr = nint.Zero;
        var data = new WINTRUST_DATA();
        var actionGuid = WintrustActionGenericVerifyV2;
        var verifiedStateOpen = false;

        try
        {
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = Marshal.StringToCoTaskMemUni(fullPath),
                hFile = nint.Zero,
                pgKnownSubject = nint.Zero
            };

            fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, fDeleteOld: false);

            data.cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>();
            data.dwUIChoice = WtdUiNone;
            data.fdwRevocationChecks = WtdRevokeNone;
            data.dwUnionChoice = WtdChoiceFile;
            data.pFile = fileInfoPtr;
            data.dwStateAction = WtdStateActionVerify;
            data.dwProvFlags = WtdRevocationCheckNone | WtdCacheOnlyUrlRetrieval;

            var status = WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
            verifiedStateOpen = data.hWVTStateData != nint.Zero;

            if (status == 0)
            {
                var (subject, thumbprint) = ExtractLeafSignerInfo(data.hWVTStateData);
                return new AuthenticodeCheckResult(true, subject, thumbprint);
            }
        }
        catch (Exception)
        {
            return new AuthenticodeCheckResult(false, null, null);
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

        // Fall back to Windows Security Catalog verification (try Win10/11 SHA-256 catalogs first, then SHA-1).
        var sha256Result = VerifyViaSecurityCatalog(fullPath, "SHA256");
        return sha256Result.IsValidSignature ? sha256Result : VerifyViaSecurityCatalog(fullPath, null);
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

        try
        {
            var acquired = !string.IsNullOrEmpty(hashAlgorithm)
                ? CryptCATAdminAcquireContext2(out hCatAdmin, nint.Zero, hashAlgorithm, nint.Zero, 0)
                : CryptCATAdminAcquireContext(out hCatAdmin, nint.Zero, 0);
            if (!acquired || hCatAdmin == nint.Zero)
            {
                return new AuthenticodeCheckResult(false, null, null);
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
                return new AuthenticodeCheckResult(false, null, null);
            }

            var hashBytes = new byte[hashSize];
            var hashed = !string.IsNullOrEmpty(hashAlgorithm)
                ? CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fs.SafeFileHandle.DangerousGetHandle(), ref hashSize, hashBytes, 0)
                : CryptCATAdminCalcHashFromFileHandle(fs.SafeFileHandle.DangerousGetHandle(), ref hashSize, hashBytes, 0);
            if (!hashed)
            {
                return new AuthenticodeCheckResult(false, null, null);
            }

            var memberTag = Convert.ToHexString(hashBytes);
            hashPtr = Marshal.AllocCoTaskMem((int)hashSize);
            Marshal.Copy(hashBytes, 0, hashPtr, (int)hashSize);

            var hPrevCatInfo = nint.Zero;
            while (true)
            {
                hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBytes, hashSize, 0, hPrevCatInfo);
                // CryptCATAdminEnumCatalogFromHash automatically releases hPrevCatInfo when passed in.
                hPrevCatInfo = hCatInfo;
                if (hCatInfo == nint.Zero)
                {
                    return new AuthenticodeCheckResult(false, null, null);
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
                    fdwRevocationChecks = WtdRevokeNone,
                    dwUnionChoice = WtdChoiceCatalog,
                    pFile = catInfoPtr,
                    dwStateAction = WtdStateActionVerify,
                    dwProvFlags = WtdRevocationCheckNone | WtdCacheOnlyUrlRetrieval
                };

                var status = WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
                verifiedStateOpen = data.hWVTStateData != nint.Zero;
                if (status == 0)
                {
                    var (subject, thumbprint) = ExtractLeafSignerInfo(data.hWVTStateData);
                    return new AuthenticodeCheckResult(true, subject, thumbprint);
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
        catch (Exception)
        {
            return new AuthenticodeCheckResult(false, null, null);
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
        nint phPrevCatInfo);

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
