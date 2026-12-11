using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Service.Security;
using Microsoft.Extensions.Logging;
using Windows.Win32;
using Windows.Win32.System.Threading;

namespace CoreGuard.Service.Processes;

public sealed record PendingNewAppCandidate(string Token, string DisplayName, string ExecutablePath);

/// <summary>
/// Scans running Windows processes (via real-time ETW triggers and a 1s sweep), inspects PE VersionInfo metadata,
/// Authenticode signatures, and loaded browser/WebView modules to defeat renamed/edited-.exe bypasses,
/// exempts CoreGuard.Service's own helper children, and terminates disallowed process trees.
/// </summary>
public sealed class WindowsProcessEnforcer(
    ILogger<WindowsProcessEnforcer> logger,
    AuthenticodeVerifier authenticodeVerifier,
    ProcessArtifactInspector artifactInspector)
{
    private sealed record CachedVersionInfo(
        string? FileDescription,
        string? ProductName,
        string? OriginalFilename,
        string? CompanyName);

    private static readonly ConcurrentDictionary<int, byte> ServiceOwnedChildPids = new();
    private static readonly ConcurrentDictionary<(string Path, DateTime LastWriteUtc), CachedVersionInfo> VersionInfoCache = new();
    private static readonly ConcurrentDictionary<(string Path, DateTime LastWriteUtc, long Length), string> Sha256Cache = new();
    private const long MaxHashableFileBytes = 250L * 1024 * 1024;
    private const int ErrorInsufficientBuffer = 122;
    private const int MaxCommandLineReadBytes = 32_768;

    public static void RegisterServiceOwnedPid(int pid) => ServiceOwnedChildPids[pid] = 1;
    public static void UnregisterServiceOwnedPid(int pid) => ServiceOwnedChildPids.TryRemove(pid, out _);

    public List<BlockedEventRecord> EnforceOnce(
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens = null) =>
        EnforceOnce(config, localNow, remoteUnmanagedBrowserTokens, out _);

    public List<BlockedEventRecord> EnforceOnce(
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        out List<PendingNewAppCandidate> pendingNewAppCandidates)
    {
        var events = new List<BlockedEventRecord>();
        pendingNewAppCandidates = [];
        var currentPid = Environment.ProcessId;

        Process[] processes;
        try
        {
            processes = Process.GetProcesses();
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Process.GetProcesses failed.");
            return events;
        }

        foreach (var proc in processes)
        {
            using (proc)
            {
                if (proc.Id == currentPid || proc.Id <= 4 ||
                    ServiceOwnedChildPids.ContainsKey(proc.Id) ||
                    IsServiceChildProcess(proc.Id, currentPid))
                {
                    continue;
                }

                EvaluateAndEnforceProcess(
                    proc,
                    config,
                    localNow,
                    remoteUnmanagedBrowserTokens,
                    events,
                    pendingNewAppCandidates);
            }
        }

        return events;
    }

    public List<BlockedEventRecord> EnforceSinglePid(
        int pid,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        out List<PendingNewAppCandidate> pendingNewAppCandidates)
    {
        var events = new List<BlockedEventRecord>();
        pendingNewAppCandidates = [];
        var currentPid = Environment.ProcessId;
        if (pid <= 4 || pid == currentPid || ServiceOwnedChildPids.ContainsKey(pid) || IsServiceChildProcess(pid, currentPid))
        {
            return events;
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            EvaluateAndEnforceProcess(
                proc,
                config,
                localNow,
                remoteUnmanagedBrowserTokens,
                events,
                pendingNewAppCandidates);
        }
        catch (Exception)
        {
            // Short-lived process exited before evaluation.
        }

        return events;
    }

    private void EvaluateAndEnforceProcess(
        Process proc,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        List<BlockedEventRecord> events,
        List<PendingNewAppCandidate> pendingNewAppCandidates)
    {
        var info = InspectProcess(proc, config);
        if (info is null)
        {
            return;
        }

        var decision = ProcessPolicyEvaluator.Evaluate(info, config, localNow, remoteUnmanagedBrowserTokens);
        if (!decision.ShouldTerminate)
        {
            return;
        }

        if (decision.ShouldQueuePendingApproval)
        {
            var token = PolicyConfiguration.CanonicalAppToken(info.ProcessName);
            if (!string.IsNullOrEmpty(token))
            {
                pendingNewAppCandidates.Add(new PendingNewAppCandidate(
                    token,
                    info.ProcessName,
                    info.ExecutablePath ?? info.ProcessName));
            }
        }

        try
        {
            proc.Kill(entireProcessTree: true);
            var record = new BlockedEventRecord(
                Guid.NewGuid(),
                localNow,
                decision.EventKind,
                info.ProcessName,
                decision.Reason ?? "Terminated by CoreGuard Process Enforcer.");
            events.Add(record);
            logger.LogInformation("Terminated process tree PID={Pid} ({Name}): {Reason}",
                proc.Id, info.ProcessName, record.Reason);
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not terminate PID={Pid} ({Name}).", proc.Id, info.ProcessName);
        }
    }

    private ProcessInspectionInfo? InspectProcess(Process proc, PolicyConfiguration config)
    {
        string name;
        try
        {
            name = proc.ProcessName;
        }
        catch (Exception)
        {
            return null;
        }

        string? exePath = null;
        string? fileDesc = null;
        string? productName = null;
        string? origFile = null;
        string? company = null;
        bool? authenticodeValid = null;
        string? authenticodeSigner = null;
        string? authenticodeThumbprint = null;
        string? packageFamilyName = null;
        var hasBrowserEngine = false;
        var hasWebView2 = false;
        string? sha256Hash = null;
        string? commandLine = null;

        var isWow64 = Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess;
        try
        {
            exePath = TryQueryProcessImagePath(proc.Id);
        }
        catch (Exception)
        {
            // Protected or exiting process.
        }

        if (string.IsNullOrEmpty(exePath) && !isWow64)
        {
            try
            {
                exePath = proc.MainModule?.FileName;
            }
            catch (Exception)
            {
                // Protected/exiting process where MainModule is inaccessible.
            }
        }

        if (!string.IsNullOrWhiteSpace(exePath))
        {
            exePath = TryResolveFinalPath(exePath);
        }

        var ioPath = ToLongFileIoPath(exePath);
        DateTime lastWrite = default;
        var fileExists = false;
        if (!string.IsNullOrEmpty(ioPath))
        {
            try
            {
                fileExists = File.Exists(ioPath);
                if (fileExists)
                {
                    lastWrite = File.GetLastWriteTimeUtc(ioPath);
                }
            }
            catch (Exception)
            {
                fileExists = false;
            }
        }

        if (fileExists && exePath is not null && ioPath is not null)
        {
            try
            {
                var cacheKey = (exePath, lastWrite);
                if (!VersionInfoCache.TryGetValue(cacheKey, out var cached))
                {
                    if (VersionInfoCache.Count > 4096)
                    {
                        VersionInfoCache.Clear();
                    }

                    var vi = FileVersionInfo.GetVersionInfo(ioPath);
                    cached = new CachedVersionInfo(vi.FileDescription, vi.ProductName, vi.OriginalFilename, vi.CompanyName);
                    VersionInfoCache[cacheKey] = cached;
                }

                fileDesc = cached.FileDescription;
                productName = cached.ProductName;
                origFile = cached.OriginalFilename;
                company = cached.CompanyName;
            }
            catch (Exception)
            {
                // Ignore version info read errors.
            }
        }

        var isNonTempWindows = !string.IsNullOrEmpty(exePath) && IsNonTempWindowsBinary(exePath);

        if (ShouldInspectCommandLine(name, origFile, config))
        {
            try
            {
                commandLine = TryReadProcessCommandLine(proc.Id);
            }
            catch (Exception)
            {
                // Protected/exiting process where PEB memory cannot be read.
            }
        }

        if (fileExists && exePath is not null && ioPath is not null)
        {
            if (!isNonTempWindows &&
                (config.BrowserHardening.BlockEmbeddedWebViewApps ||
                 (config.BrowserHardening.BlockUnmanagedBrowsers && config.BrowserHardening.AutoDetectHeuristicBrowsers)))
            {
                try
                {
                    var artifacts = artifactInspector.InspectRuntimeArtifacts(proc, exePath);
                    packageFamilyName = artifacts.PackageFamilyName;
                    hasBrowserEngine = artifacts.HasEmbeddedBrowserEngine;
                    hasWebView2 = artifacts.HasWebView2Engine;
                }
                catch (Exception)
                {
                    // Ignore artifact inspection errors.
                }
            }

            var hasSigRule = NeedsSignatureRule(config);
            var needsSignatureCheck =
                hasSigRule ||
                (!isNonTempWindows &&
                 (config.AppBlocker.BlockUnsignedOrTamperedApps ||
                  config.AppBlocker.NewAppGuard != NewAppGuardMode.Off ||
                  config.BrowserHardening.BlockUnmanagedBrowsers ||
                  config.BrowserHardening.AutoDetectHeuristicBrowsers ||
                  config.BrowserHardening.BlockEmbeddedWebViewApps));
            if (needsSignatureCheck)
            {
                try
                {
                    var sig = authenticodeVerifier.VerifyFile(ioPath);
                    authenticodeValid = sig.IsValidSignature;
                    authenticodeSigner = sig.SignerSubject;
                    authenticodeThumbprint = sig.ThumbprintSha1;
                }
                catch (Exception)
                {
                    // Ignore signature check errors.
                }
            }

            if (!isNonTempWindows && ProcessPolicyEvaluator.NeedsSha256Hashing(config))
            {
                try
                {
                    sha256Hash = TryComputeCachedSha256(ioPath, exePath, lastWrite);
                }
                catch (Exception)
                {
                    // Ignore hashing errors.
                }
            }
        }

        return new ProcessInspectionInfo(
            proc.Id,
            name,
            exePath,
            fileDesc,
            productName,
            origFile,
            company,
            authenticodeValid,
            authenticodeSigner,
            authenticodeThumbprint,
            packageFamilyName,
            hasBrowserEngine,
            hasWebView2,
            sha256Hash,
            commandLine);
    }

    private static bool NeedsSignatureRule(PolicyConfiguration config)
    {
        static bool HasSigRule(IEnumerable<string> items) =>
            items.Any(s =>
                s.StartsWith("signer:", StringComparison.OrdinalIgnoreCase) ||
                s.StartsWith("thumbprint:", StringComparison.OrdinalIgnoreCase) ||
                (s.StartsWith("auto:", StringComparison.OrdinalIgnoreCase) &&
                 s.Contains("signer=", StringComparison.OrdinalIgnoreCase)));

        return HasSigRule(config.AppBlocker.AlwaysBlockedAppIdentifiers) ||
               HasSigRule(config.AppBlocker.BlockedAppIdentifiers) ||
               HasSigRule(config.AppBlocker.ApprovedAppIdentifiers) ||
               HasSigRule(config.Shields.OsTamperLocks.ExemptShellAndAdminTokens) ||
               HasSigRule(config.Shields.OsTamperLocks.CustomBlockedProcessTokens);
    }

    private static string? TryComputeCachedSha256(string ioPath, string exePath, DateTime lastWriteUtc)
    {
        try
        {
            var length = new FileInfo(ioPath).Length;
            if (length <= 0 || length > MaxHashableFileBytes)
            {
                return null;
            }

            var key = (exePath, lastWriteUtc, length);
            if (Sha256Cache.TryGetValue(key, out var cached))
            {
                return cached;
            }

            using var stream = new FileStream(ioPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var hash = SHA256.HashData(stream);
            var hex = Convert.ToHexStringLower(hash);
            if (Sha256Cache.Count > 2048)
            {
                Sha256Cache.Clear();
            }

            Sha256Cache[key] = hex;
            return hex;
        }
        catch
        {
            return null;
        }
    }

    private static string? ToLongFileIoPath(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return null;
        }

        if (exePath.Length < 255 || exePath.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return exePath;
        }

        return @"\\?\" + exePath;
    }

    private static string GetNormalizedWindowsRoot()
    {
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir))
        {
            winDir = @"C:\Windows";
        }

        return winDir.Trim().Replace('/', '\\').TrimEnd('\\') + '\\';
    }

    private static bool IsNonTempWindowsBinary(string exePath)
    {
        var norm = exePath.Trim().Replace('/', '\\');
        var winRoot = GetNormalizedWindowsRoot();
        if (!norm.StartsWith(winRoot, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var rel = norm[winRoot.Length..];
        return !rel.StartsWith(@"Temp\", StringComparison.OrdinalIgnoreCase) &&
               !rel.StartsWith(@"Tasks\", StringComparison.OrdinalIgnoreCase) &&
               !rel.StartsWith(@"Tracing\", StringComparison.OrdinalIgnoreCase) &&
               !rel.StartsWith(@"Debug\", StringComparison.OrdinalIgnoreCase) &&
               !rel.StartsWith(@"System32\Tasks\", StringComparison.OrdinalIgnoreCase) &&
               !rel.StartsWith(@"System32\spool\drivers\color\", StringComparison.OrdinalIgnoreCase) &&
               !rel.StartsWith(@"Registration\CRMLog\", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsWindowsInboxStoreOrProgramFilesMicrosoft(string exePath)
    {
        var norm = exePath.Trim().Replace('/', '\\');
        var pf = (Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) is { Length: > 0 } p ? p : @"C:\Program Files")
            .Trim().Replace('/', '\\').TrimEnd('\\') + '\\';
        var pf86 = (Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) is { Length: > 0 } p86 ? p86 : @"C:\Program Files (x86)")
            .Trim().Replace('/', '\\').TrimEnd('\\') + '\\';

        return norm.StartsWith(pf + @"WindowsApps\", StringComparison.OrdinalIgnoreCase) ||
               norm.StartsWith(pf + @"Microsoft\", StringComparison.OrdinalIgnoreCase) ||
               norm.StartsWith(pf86 + @"Microsoft\", StringComparison.OrdinalIgnoreCase);
    }

    private static readonly HashSet<string> CommandLineInspectTargets = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "pwsh", "wt", "windowsterminal", "shutdown",
        "bcdedit", "reagentc", "w32tm", "tzutil", "reg", "sc", "net", "net1",
        "takeown", "icacls", "netsh", "control", "rundll32", "powershell_ise",
        "wmic", "fltmc", "pnputil",
        "cscript", "wscript", "mshta", "python", "python3", "py", "node", "ruby", "bash", "wsl",
        "schtasks", "wevtutil", "diskpart"
    };

    private static bool ShouldInspectCommandLine(
        string processName,
        string? originalFilename,
        PolicyConfiguration config)
    {
        if (!config.HasActiveRestrictions)
        {
            return false;
        }

        if (CommandLineInspectTargets.Contains(processName))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(originalFilename))
        {
            var origStem = Path.GetFileNameWithoutExtension(originalFilename.Trim());
            if (!string.IsNullOrEmpty(origStem) && CommandLineInspectTargets.Contains(origStem))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsServiceChildProcess(int pid, int servicePid)
    {
        try
        {
            using var handle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                (uint)pid);
            if (handle is null || handle.IsInvalid)
            {
                return false;
            }

            if (NtQueryInformationProcess(handle.DangerousGetHandle(), 0, out var pbi, Marshal.SizeOf<ProcessBasicInfo>(), out _) == 0)
            {
                return pbi.InheritedFromUniqueProcessId == (nuint)(uint)servicePid;
            }
        }
        catch
        {
            // Ignore errors querying parent PID.
        }

        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInfo
    {
        public nint ExitStatus;
        public nint PebBaseAddress;
        public nuint AffinityMask;
        public int BasePriority;
        public nuint UniqueProcessId;
        public nuint InheritedFromUniqueProcessId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public nint Buffer;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        nint processHandle,
        int processInformationClass,
        out ProcessBasicInfo processInformation,
        int processInformationLength,
        out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(
        nint hProcess,
        nint lpBaseAddress,
        [Out] byte[] lpBuffer,
        nint nSize,
        out nint lpNumberOfBytesRead);

    private static string? TryReadProcessCommandLine(int pid)
    {
        try
        {
            using var handle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_ACCESS_RIGHTS.PROCESS_VM_READ,
                false,
                (uint)pid);
            if (handle is null || handle.IsInvalid)
            {
                return null;
            }

            if (NtQueryInformationProcess(handle.DangerousGetHandle(), 0, out var pbi, Marshal.SizeOf<ProcessBasicInfo>(), out _) != 0 ||
                pbi.PebBaseAddress == 0)
            {
                return null;
            }

            var ptrSize = nint.Size;
            var procParamsOffset = ptrSize == 8 ? 0x20 : 0x10;
            var ptrBuf = new byte[ptrSize];
            if (!ReadProcessMemory(handle.DangerousGetHandle(), pbi.PebBaseAddress + procParamsOffset, ptrBuf, ptrSize, out _))
            {
                return null;
            }

            var procParamsAddr = ptrSize == 8 ? (nint)BitConverter.ToInt64(ptrBuf, 0) : (nint)BitConverter.ToInt32(ptrBuf, 0);
            if (procParamsAddr == 0)
            {
                return null;
            }

            var cmdLineOffset = ptrSize == 8 ? 0x70 : 0x40;
            var usSize = Marshal.SizeOf<UnicodeString>();
            var usBuf = new byte[usSize];
            if (!ReadProcessMemory(handle.DangerousGetHandle(), procParamsAddr + cmdLineOffset, usBuf, usSize, out _))
            {
                return null;
            }

            var length = BitConverter.ToUInt16(usBuf, 0);
            if (length == 0)
            {
                return null;
            }

            var bufferPtr = ptrSize == 8 ? (nint)BitConverter.ToInt64(usBuf, 8) : (nint)BitConverter.ToInt32(usBuf, 4);
            if (bufferPtr == 0)
            {
                return null;
            }

            var readBytes = Math.Min((int)length, MaxCommandLineReadBytes);
            var cmdBytes = new byte[readBytes];
            if (!ReadProcessMemory(handle.DangerousGetHandle(), bufferPtr, cmdBytes, readBytes, out _))
            {
                return null;
            }

            return System.Text.Encoding.Unicode.GetString(cmdBytes).TrimEnd('\0');
        }
        catch
        {
            return null;
        }
    }

    private static string? TryQueryProcessImagePath(int pid)
    {
        try
        {
            using var handle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                (uint)pid);

            if (handle is null || handle.IsInvalid)
            {
                return null;
            }

            var capacity = 1024;
            while (capacity <= 32768)
            {
                var rented = System.Buffers.ArrayPool<char>.Shared.Rent(capacity);
                try
                {
                    uint length = (uint)rented.Length;
                    if (PInvoke.QueryFullProcessImageName(handle, 0, rented, ref length) && length > 0)
                    {
                        return new string(rented, 0, (int)length);
                    }

                    if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer)
                    {
                        return null;
                    }

                    capacity *= 2;
                }
                finally
                {
                    System.Buffers.ArrayPool<char>.Shared.Return(rented);
                }
            }
        }
        catch
        {
            // Fall back to Process.MainModule on non-Windows or inaccessible PIDs.
        }

        return null;
    }

    private const uint FileReadAttributesFlag = 0x0080;
    private const uint FileFlagBackupSemanticsFlag = 0x02000000;
    private const uint OpenExistingDisposition = 3;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        Microsoft.Win32.SafeHandles.SafeFileHandle hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    private static string TryResolveFinalPath(string rawPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            return rawPath;
        }

        try
        {
            var openPath = ToLongFileIoPath(rawPath) ?? rawPath;
            using var handle = CreateFileW(
                openPath,
                FileReadAttributesFlag,
                0x00000007, // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
                nint.Zero,
                OpenExistingDisposition,
                FileFlagBackupSemanticsFlag,
                nint.Zero);

            if (handle is null || handle.IsInvalid)
            {
                return rawPath;
            }

            var buf = new char[1024];
            var len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, 0);
            if (len > buf.Length)
            {
                buf = new char[len];
                len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, 0);
            }

            if (len > 0 && len <= buf.Length)
            {
                var finalPath = new string(buf, 0, (int)len);
                if (finalPath.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                {
                    return @"\\" + finalPath[8..];
                }

                if (finalPath.StartsWith(@"\\?\", StringComparison.Ordinal))
                {
                    return finalPath[4..];
                }

                return finalPath;
            }
        }
        catch
        {
            // Fall back to queried process path if file handle is inaccessible.
        }

        return rawPath;
    }
}
