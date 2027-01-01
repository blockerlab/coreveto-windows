using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.System.Threading;

namespace CoreGuard.Agent;

public sealed record AgentProcessTrustResult(
    int Pid,
    string ProcessName,
    string? CanonicalExecutablePath,
    bool IsCanonicalNonReparsePath,
    bool HasValidSignature,
    bool IsMicrosoftSigned,
    string? SignerThumbprint,
    string? SignerSubject);

/// <summary>
/// Cryptographically verifies target window/foreground processes in the Session Agent via canonical non-reparse
/// handle resolution + offline cache-only WinVerifyTrust / Windows Security Catalog checks so renamed/unsigned
/// binaries cannot spoof protected OS, Element-Guard, or Keyword Scanner exemptions.
/// </summary>
internal sealed class AgentProcessTrustVerifier
{
    private static readonly HashSet<string> ElementGuardWindowsShellTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer", "shellhost", "lockapp", "logonui", "credentialuibroker",
        "textinputhost", "searchhost", "startmenuexperiencehost", "shellexperiencehost"
    };

    private static readonly HashSet<string> ElementGuardCoreGuardTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "coreguard", "coreguardapp", "coreguardservice", "coreguardagent",
        "coreveto", "corevetoapp", "corevetoservice", "corevetoagent"
    };

    private static readonly Guid WintrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdChoiceFile = 1;
    private const uint WtdChoiceCatalog = 2;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x00000004;
    private const uint FileReadAttributes = 0x0080;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint VolumeNameDos = 0x0;

    private readonly record struct CacheEntry(AgentProcessTrustResult Result, long CapturedTickMs);

    private readonly ConcurrentDictionary<(int Pid, long CreateTimeTicks), CacheEntry> _cache = new();
    private readonly Lazy<(bool Signed, string? Thumbprint)> _selfIdentity;

    public AgentProcessTrustVerifier()
    {
        _selfIdentity = new Lazy<(bool, string?)>(() =>
        {
            var selfPath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(selfPath) || !File.Exists(selfPath))
            {
                return (false, null);
            }

            var (ok, _, thumb) = VerifyFileAuthenticode(selfPath);
            return (ok, thumb);
        });
    }

    public AgentProcessTrustResult VerifyProcess(int pid, string? processNameHint = null, string? pathHint = null)
    {
        if (!OperatingSystem.IsWindows() || pid <= 0)
        {
            return new AgentProcessTrustResult(pid, processNameHint ?? string.Empty, pathHint, false, false, false, null, null);
        }

        if (pid <= 4)
        {
            return new AgentProcessTrustResult(pid, processNameHint ?? "System", null, true, true, true, null, "Microsoft Windows");
        }

        try
        {
            using var procHandle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                (uint)pid);
            if (procHandle.IsInvalid)
            {
                return new AgentProcessTrustResult(pid, processNameHint ?? string.Empty, pathHint, false, false, false, null, null);
            }

            long createTimeTicks = 0;
            if (GetProcessTimes(procHandle, out var creationFt, out _, out _, out _))
            {
                createTimeTicks = creationFt;
            }

            var cacheKey = (pid, createTimeTicks);
            var nowTick = Environment.TickCount64;
            if (createTimeTicks > 0 &&
                _cache.TryGetValue(cacheKey, out var cached) &&
                nowTick - cached.CapturedTickMs < 60_000)
            {
                return cached.Result;
            }

            var rawPath = pathHint;
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                Span<char> buffer = stackalloc char[1024];
                uint len = (uint)buffer.Length;
                if (PInvoke.QueryFullProcessImageName(procHandle, 0, buffer, ref len) && len > 0)
                {
                    rawPath = new string(buffer[..(int)len]);
                }
            }

            var procName = !string.IsNullOrWhiteSpace(processNameHint)
                ? processNameHint
                : (string.IsNullOrWhiteSpace(rawPath) ? string.Empty : Path.GetFileNameWithoutExtension(rawPath));

            if (string.IsNullOrWhiteSpace(rawPath) || !IsCanonicalNonReparseFile(rawPath, out var canonicalPath))
            {
                return new AgentProcessTrustResult(pid, procName, rawPath, false, false, false, null, null);
            }

            var (sigValid, subject, thumbprint) = VerifyFileAuthenticode(canonicalPath);
            var isMicrosoft = sigValid && !string.IsNullOrWhiteSpace(subject) && IsMicrosoftSubject(subject);
            var result = new AgentProcessTrustResult(
                pid,
                procName,
                canonicalPath,
                true,
                sigValid,
                isMicrosoft,
                thumbprint,
                subject);

            if (createTimeTicks > 0)
            {
                if (_cache.Count >= 256)
                {
                    _cache.Clear();
                }

                _cache[cacheKey] = new CacheEntry(result, nowTick);
            }

            return result;
        }
        catch
        {
            return new AgentProcessTrustResult(pid, processNameHint ?? string.Empty, pathHint, false, false, false, null, null);
        }
    }

    public bool IsAuthenticElementGuardExempt(int pid, string? processName, string? executablePath = null)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return false;
        }

        var token = PolicyConfiguration.CanonicalAppToken(processName);
        if (string.IsNullOrEmpty(token))
        {
            return false;
        }

        if (!ElementGuardCoreGuardTokens.Contains(token) && !ElementGuardWindowsShellTokens.Contains(token))
        {
            return false;
        }

        var trust = VerifyProcess(pid, processName, executablePath);
        if (!trust.IsCanonicalNonReparsePath || string.IsNullOrWhiteSpace(trust.CanonicalExecutablePath))
        {
            return false;
        }

        if (ElementGuardCoreGuardTokens.Contains(token))
        {
            return IsAuthenticCoreGuardProcess(trust);
        }

        return trust.HasValidSignature &&
               trust.IsMicrosoftSigned &&
               IsSafeWindowsShellHostPath(trust.CanonicalExecutablePath);
    }

    public bool IsAuthenticProtectedWindowOwner(int pid)
    {
        if (pid <= 4)
        {
            return pid > 0;
        }

        var trust = VerifyProcess(pid);
        if (string.IsNullOrWhiteSpace(trust.ProcessName) || !PolicyConfiguration.IsProtectedFromBlocking(trust.ProcessName))
        {
            return false;
        }

        if (!trust.IsCanonicalNonReparsePath || string.IsNullOrWhiteSpace(trust.CanonicalExecutablePath))
        {
            return false;
        }

        var token = PolicyConfiguration.CanonicalAppToken(trust.ProcessName);
        if (ElementGuardCoreGuardTokens.Contains(token) && IsAuthenticCoreGuardProcess(trust))
        {
            return true;
        }

        return trust.HasValidSignature &&
               trust.IsMicrosoftSigned &&
               ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(trust.CanonicalExecutablePath);
    }

    private static readonly HashSet<string> DefaultDeveloperToolProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "antigravity", "code", "code - insiders", "cursor", "devenv",
        "rider64", "idea64", "pycharm64", "webstorm64", "clion64", "goland64",
        "windsurf", "zed", "windowsterminal", "wt", "powershell", "pwsh"
    };

    public bool IsScannerExemptProcess(int pid, string processName, string? executablePath, WebFilterPolicy webFilter)
    {
        var trust = VerifyProcess(pid, processName, executablePath);
        var effectivePath = trust.CanonicalExecutablePath ?? executablePath;

        if (IsAuthenticProtectedWindowOwner(pid))
        {
            return true;
        }

        var normalizedName = (processName ?? string.Empty).Trim();
        if (normalizedName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            normalizedName = normalizedName[..^4];
        }
        if (DefaultDeveloperToolProcessNames.Contains(normalizedName) &&
            trust.HasValidSignature &&
            trust.IsCanonicalNonReparsePath)
        {
            return true;
        }

        return WebFilterPolicy.IsTrustedScannerProcess(
            normalizedName,
            effectivePath,
            webFilter,
            hasValidSignature: trust.HasValidSignature,
            isMicrosoftSigned: trust.IsMicrosoftSigned,
            isCanonicalNonReparsePath: trust.IsCanonicalNonReparsePath);
    }

    private bool IsAuthenticCoreGuardProcess(AgentProcessTrustResult trust)
    {
        if (!trust.IsCanonicalNonReparsePath || string.IsNullOrWhiteSpace(trust.CanonicalExecutablePath))
        {
            return false;
        }

        var canon = AppGroupKeyBuilder.NormalizePath(trust.CanonicalExecutablePath);
        var installRootMatched = false;
        var baseDir = AppContext.BaseDirectory?.Trim().Replace('/', '\\').TrimEnd('\\');
        if (!string.IsNullOrEmpty(baseDir))
        {
            var parentDir = Path.GetDirectoryName(baseDir)?.TrimEnd('\\');
            if (canon.StartsWith(baseDir + @"\", StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrEmpty(parentDir) && canon.StartsWith(parentDir + @"\", StringComparison.OrdinalIgnoreCase)))
            {
                installRootMatched = true;
            }
        }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles) &&
            (canon.StartsWith(programFiles.TrimEnd('\\') + @"\CoreGuard\", StringComparison.OrdinalIgnoreCase) ||
             canon.StartsWith(programFiles.TrimEnd('\\') + @"\CoreVeto\", StringComparison.OrdinalIgnoreCase)))
        {
            installRootMatched = true;
        }

        if (!installRootMatched)
        {
            return false;
        }

        var (selfSigned, selfThumbprint) = _selfIdentity.Value;
        if (selfSigned)
        {
            return trust.HasValidSignature &&
                   !string.IsNullOrWhiteSpace(selfThumbprint) &&
                   string.Equals(trust.SignerThumbprint, selfThumbprint, StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    private static bool IsSafeWindowsShellHostPath(string canonicalPath)
    {
        var norm = canonicalPath.Trim().Replace('/', '\\');
        var winRoot = (Environment.GetEnvironmentVariable("SystemRoot")
            ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows)
            ?? @"C:\Windows").TrimEnd('\\');
        var isTemp = norm.StartsWith($@"{winRoot}\Temp\", StringComparison.OrdinalIgnoreCase) ||
                     norm.StartsWith($@"{winRoot}\Tasks\", StringComparison.OrdinalIgnoreCase) ||
                     norm.StartsWith($@"{winRoot}\Tracing\", StringComparison.OrdinalIgnoreCase) ||
                     norm.StartsWith($@"{winRoot}\Debug\", StringComparison.OrdinalIgnoreCase);
        if (isTemp)
        {
            return false;
        }

        return norm.StartsWith($@"{winRoot}\System32\", StringComparison.OrdinalIgnoreCase) ||
               norm.StartsWith($@"{winRoot}\SystemApps\", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(norm, $@"{winRoot}\explorer.exe", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsMicrosoftSubject(string subject) =>
        subject.Contains("O=Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
        subject.Contains("CN=Microsoft Windows", StringComparison.OrdinalIgnoreCase) ||
        subject.Contains("CN=Microsoft Corporation", StringComparison.OrdinalIgnoreCase);

    private static bool IsCanonicalNonReparseFile(string rawPath, out string canonicalPath)
    {
        canonicalPath = rawPath;
        try
        {
            if (string.IsNullOrWhiteSpace(rawPath) || rawPath.Contains("..", StringComparison.Ordinal))
            {
                return false;
            }

            var full = Path.GetFullPath(rawPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var root = Path.GetPathRoot(full);
            if (string.IsNullOrEmpty(root))
            {
                return false;
            }

            var current = full;
            var rootLen = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Length;
            while (!string.IsNullOrEmpty(current) && current.Length > rootLen)
            {
                if (File.Exists(current) || Directory.Exists(current))
                {
                    if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    {
                        return false;
                    }
                }

                current = Path.GetDirectoryName(current) ?? string.Empty;
            }

            using var handle = CreateFileW(
                full,
                FileReadAttributes,
                7,
                nint.Zero,
                3,
                FileFlagOpenReparsePoint,
                nint.Zero);
            if (handle.IsInvalid)
            {
                return false;
            }

            if (!GetFileInformationByHandle(handle, out var handleInfo) ||
                (handleInfo.dwFileAttributes & 0x0400u) != 0)
            {
                return false;
            }

            var buf = new char[1024];
            var len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, VolumeNameDos);
            if (len == 0 || len >= buf.Length)
            {
                return false;
            }

            var finalPath = new string(buf, 0, (int)len);
            if (finalPath.StartsWith(@"\\?\", StringComparison.Ordinal))
            {
                finalPath = finalPath[4..];
            }

            finalPath = finalPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (!string.Equals(finalPath, full, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            canonicalPath = finalPath;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static (bool IsValid, string? Subject, string? Thumbprint) VerifyFileAuthenticode(string filePath)
    {
        var embedded = VerifyEmbeddedWinVerifyTrust(filePath);
        if (embedded.IsValid)
        {
            return embedded;
        }

        var sha256Cat = VerifyViaCatalog(filePath, "SHA256");
        if (sha256Cat.IsValid)
        {
            return sha256Cat;
        }

        return VerifyViaCatalog(filePath, null);
    }

    private static (bool IsValid, string? Subject, string? Thumbprint) VerifyEmbeddedWinVerifyTrust(string filePath)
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
                pcwszFilePath = Marshal.StringToCoTaskMemUni(filePath),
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
            data.dwProvFlags = WtdCacheOnlyUrlRetrieval;

            var status = WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
            verifiedStateOpen = data.hWVTStateData != nint.Zero;
            if (status == 0)
            {
                var (subject, thumbprint) = ExtractLeafSignerInfo(data.hWVTStateData);
                return (true, subject, thumbprint);
            }

            return (false, null, null);
        }
        catch
        {
            return (false, null, null);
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
                catch { }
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

    private static (bool IsValid, string? Subject, string? Thumbprint) VerifyViaCatalog(string filePath, string? hashAlgorithm)
    {
        nint hCatAdmin = nint.Zero;
        nint hCatInfo = nint.Zero;
        nint catInfoPtr = nint.Zero;
        nint memberTagPtr = nint.Zero;
        nint catFilePtr = nint.Zero;
        nint hashPtr = nint.Zero;
        var verifiedStateOpen = false;
        var actionGuid = WintrustActionGenericVerifyV2;
        var data = new WINTRUST_DATA();

        try
        {
            if (!CryptCATAdminAcquireContext2(out hCatAdmin, nint.Zero, hashAlgorithm, nint.Zero, 0) || hCatAdmin == nint.Zero)
            {
                return (false, null, null);
            }

            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            uint hashLen = 0;
            CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fs.SafeFileHandle.DangerousGetHandle(), ref hashLen, null, 0);
            if (hashLen is 0 or > 128)
            {
                return (false, null, null);
            }

            var hashBytes = new byte[hashLen];
            if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fs.SafeFileHandle.DangerousGetHandle(), ref hashLen, hashBytes, 0))
            {
                return (false, null, null);
            }

            hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBytes, hashLen, 0, ref hCatInfo);
            if (hCatInfo == nint.Zero)
            {
                return (false, null, null);
            }

            var catInfo = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
            if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0) || string.IsNullOrWhiteSpace(catInfo.wszCatalogFile))
            {
                return (false, null, null);
            }

            var memberTag = Convert.ToHexString(hashBytes);
            memberTagPtr = Marshal.StringToCoTaskMemUni(memberTag);
            catFilePtr = Marshal.StringToCoTaskMemUni(catInfo.wszCatalogFile);
            hashPtr = Marshal.AllocCoTaskMem(hashBytes.Length);
            Marshal.Copy(hashBytes, 0, hashPtr, hashBytes.Length);

            var wci = new WINTRUST_CATALOG_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                dwCatalogVersion = 0,
                pcwszCatalogFilePath = catFilePtr,
                pcwszMemberTag = memberTagPtr,
                pcwszMemberFilePath = Marshal.StringToCoTaskMemUni(filePath),
                hMemberFile = nint.Zero,
                pbCalculatedFileHash = hashPtr,
                cbCalculatedFileHash = (uint)hashBytes.Length,
                pcCatalogContext = nint.Zero,
                hCatAdmin = hCatAdmin
            };

            catInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
            Marshal.StructureToPtr(wci, catInfoPtr, fDeleteOld: false);

            data.cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>();
            data.dwUIChoice = WtdUiNone;
            data.fdwRevocationChecks = WtdRevokeNone;
            data.dwUnionChoice = WtdChoiceCatalog;
            data.pFile = catInfoPtr;
            data.dwStateAction = WtdStateActionVerify;
            data.dwProvFlags = WtdCacheOnlyUrlRetrieval;

            var status = WinVerifyTrust(new nint(-1), ref actionGuid, ref data);
            verifiedStateOpen = data.hWVTStateData != nint.Zero;
            if (status == 0)
            {
                var (subject, thumbprint) = ExtractLeafSignerInfo(data.hWVTStateData);
                return (true, subject, thumbprint);
            }

            return (false, null, null);
        }
        catch
        {
            return (false, null, null);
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
                catch { }
            }

            if (catInfoPtr != nint.Zero)
            {
                var marshaled = Marshal.PtrToStructure<WINTRUST_CATALOG_INFO>(catInfoPtr);
                if (marshaled.pcwszMemberFilePath != nint.Zero)
                {
                    Marshal.FreeCoTaskMem(marshaled.pcwszMemberFilePath);
                }

                Marshal.FreeCoTaskMem(catInfoPtr);
            }

            if (memberTagPtr != nint.Zero) Marshal.FreeCoTaskMem(memberTagPtr);
            if (catFilePtr != nint.Zero) Marshal.FreeCoTaskMem(catFilePtr);
            if (hashPtr != nint.Zero) Marshal.FreeCoTaskMem(hashPtr);
            if (hCatAdmin != nint.Zero && hCatInfo != nint.Zero)
            {
                try { CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0); } catch { }
            }

            if (hCatAdmin != nint.Zero)
            {
                try { CryptCATAdminReleaseContext(hCatAdmin, 0); } catch { }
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
            if (provData == nint.Zero) return (null, null);
            var sgnr = WTHelperGetProvSignerFromChain(provData, 0, false, 0);
            if (sgnr == nint.Zero) return (null, null);
            var provCert = WTHelperGetProvCertFromChain(sgnr, 0);
            if (provCert == nint.Zero) return (null, null);

            var certStruct = Marshal.PtrToStructure<CRYPT_PROVIDER_CERT>(provCert);
            if (certStruct.pCert == nint.Zero) return (null, null);
            var certCtx = Marshal.PtrToStructure<CERT_CONTEXT>(certStruct.pCert);
            if (certCtx.pbCertEncoded == nint.Zero || certCtx.cbCertEncoded is 0 or > 1_048_576) return (null, null);

            var rawBytes = new byte[certCtx.cbCertEncoded];
            Marshal.Copy(certCtx.pbCertEncoded, rawBytes, 0, rawBytes.Length);
            using var cert = X509CertificateLoader.LoadCertificate(rawBytes);
            return (cert.Subject, cert.Thumbprint);
        }
        catch
        {
            return (null, null);
        }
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

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTimeRaw
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint dwFileAttributes;
        public FileTimeRaw ftCreationTime;
        public FileTimeRaw ftLastAccessTime;
        public FileTimeRaw ftLastWriteTime;
        public uint dwVolumeSerialNumber;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint nNumberOfLinks;
        public uint nFileIndexHigh;
        public uint nFileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle hFile,
        out ByHandleFileInformation lpFileInformation);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(
        SafeFileHandle hProcess,
        out long lpCreationTime,
        out long lpExitTime,
        out long lpKernelTime,
        out long lpUserTime);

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
    private static extern bool CryptCATAdminReleaseCatalogContext(nint hCatAdmin, nint hCatInfo, uint dwFlags);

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
