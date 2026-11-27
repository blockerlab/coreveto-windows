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
            var info = new FileInfo(executablePath);
            if (!info.Exists)
            {
                return new AuthenticodeCheckResult(false, null, null);
            }

            var key = (info.FullName, info.LastWriteTimeUtc.Ticks, info.Length);
            if (_cache.TryGetValue(key, out var cached))
            {
                return cached;
            }

            var result = VerifyFileUncached(info.FullName);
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

            if (status != 0)
            {
                return new AuthenticodeCheckResult(false, null, null);
            }

            var (subject, thumbprint) = ExtractLeafSignerInfo(data.hWVTStateData);
            return new AuthenticodeCheckResult(true, subject, thumbprint);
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
