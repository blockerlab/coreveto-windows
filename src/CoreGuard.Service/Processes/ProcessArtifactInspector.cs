using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using CoreGuard.Core.Processes;
using CoreGuard.Service.Security;
using Windows.Win32;
using Windows.Win32.System.Threading;

namespace CoreGuard.Service.Processes;

public sealed record ProcessRuntimeArtifacts(
    string? PackageFamilyName,
    bool HasEmbeddedBrowserEngine,
    bool HasWebView2Engine,
    string? SuspiciousSideloadDllPath = null,
    string? SuspiciousSideloadReason = null);

public sealed record StaticPreResumeArtifacts(
    bool HasEmbeddedBrowserEngine,
    bool HasWebView2Engine,
    string? SuspiciousSideloadDllPath = null,
    string? SuspiciousSideloadReason = null);

/// <summary>
/// Inspects loaded DLL modules and MSIX/UWP package identity for running processes so disguised browsers
/// (libcef.dll / xul.dll / chrome_elf.dll), embedded WebView2 containers, and post-watermark side-by-side
/// non-System32 DLL sideloads cannot evade detection.
/// </summary>
public sealed class ProcessArtifactInspector(
    AuthenticodeVerifier authenticodeVerifier,
    NtfsUsnOriginTracker usnOriginTracker,
    ProcessOriginInspector originInspector)
{
    private sealed record CachedArtifacts(ProcessRuntimeArtifacts Artifacts, long CapturedTickMs, bool CheckedDllSideloads);

    private const uint ListModulesAll = 0x03;
    private const int MaxDropZoneStaticDllScans = 64;
    private const int MaxImportDescriptors = 128;

    private static readonly HashSet<string> BrowserEngineModules = new(StringComparer.OrdinalIgnoreCase)
    {
        "libcef.dll",
        "chrome_elf.dll",
        "msedge_elf.dll",
        "brave_elf.dll",
        "xul.dll",
        "mozglue.dll"
    };

    private static readonly HashSet<string> WebView2Modules = new(StringComparer.OrdinalIgnoreCase)
    {
        "webview2loader.dll",
        "embeddedbrowserwebview.dll"
    };

    private static bool HasElectronBundleArtifacts(string exeDir)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(exeDir))
            {
                return false;
            }

            var ioDir = AppGroupKeyBuilder.ToExtendedLengthIoPath(exeDir);
            var appAsar = Path.Combine(ioDir, "resources", "app.asar");
            var appAsarUnpacked = Path.Combine(ioDir, "resources", "app.asar.unpacked");
            if (File.Exists(appAsar) || Directory.Exists(appAsarUnpacked))
            {
                return true;
            }

            return File.Exists(Path.Combine(ioDir, "v8_context_snapshot.bin")) &&
                   File.Exists(Path.Combine(ioDir, "ffmpeg.dll"));
        }
        catch
        {
            return false;
        }
    }

    private readonly ConcurrentDictionary<(int Pid, long StartTicks), CachedArtifacts> _cache = new();
    private readonly ConcurrentDictionary<(string ExePath, long ExeWriteTicks), HashSet<string>> _peImportCache = new();

    /// <summary>
    /// Decision Q2 Hybrid Pre-Resume Static DLL Sideload &amp; Browser/WebView2 Gate:
    /// Runs BEFORE NtResumeProcess while the newly launched process is suspended.
    /// Inspects PE static imports, PE delay-load imports, Windows system-DLL hijack names present in exeDir,
    /// and (in High-Risk Drop Zones) all side-by-side DLLs, evaluating every candidate with StaticDllSideloadGate.
    /// </summary>
    public StaticPreResumeArtifacts InspectStaticPreResumeArtifacts(
        string? executablePath,
        DateTime exeLastWriteUtc,
        bool isHostSigned,
        string? hostSignerCn,
        IReadOnlyList<DeveloperWorkspaceEntry>? developerWorkspaces = null)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(executablePath))
        {
            return new StaticPreResumeArtifacts(false, false);
        }

        var normExe = AppGroupKeyBuilder.NormalizePath(executablePath);
        if (ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(normExe))
        {
            return new StaticPreResumeArtifacts(false, false);
        }

        var exeDir = Path.GetDirectoryName(normExe);
        if (string.IsNullOrWhiteSpace(exeDir))
        {
            return new StaticPreResumeArtifacts(false, false);
        }

        // Only cache the parsed PE import table by (ExePath, ExeWriteTicks) — never cache side-by-side DLL
        // verdicts by directory LastWriteTime, because in-place NTFS DLL overwrites do NOT update directory mtime!
        // Side-by-side DLL Authenticode/MOTW checks are already cached per-DLL by (VolumeSerial, FileId, FileUsn).
        return RunStaticPreResumeScan(normExe, exeDir, exeLastWriteUtc, isHostSigned, hostSignerCn, developerWorkspaces);
    }

    private StaticPreResumeArtifacts RunStaticPreResumeScan(
        string normExe,
        string exeDir,
        DateTime exeLastWriteUtc,
        bool isHostSigned,
        string? hostSignerCn,
        IReadOnlyList<DeveloperWorkspaceEntry>? developerWorkspaces)
    {
        var hasBrowserEngine = false;
        var hasWebView2 = false;
        string? suspiciousDll = null;
        string? suspiciousReason = null;

        var hostInDevWs = ScriptAndLolBinInspector.IsPathInsideDeveloperWorkspaces(normExe, developerWorkspaces);
        var hostCtx = StaticDllSideloadGate.BuildHostContext(
            normExe,
            hostSignerCn,
            exeLastWriteUtc == default ? null : exeLastWriteUtc,
            isHostSigned,
            hostInDevWs,
            usnOriginTracker.IsInitialized);

        // 1. Parse PE static + delay-load import DLL names from the executable (cached soundly by ExePath + ExeWriteTicks).
        HashSet<string> importedDllNames;
        var importCacheKey = (normExe, exeLastWriteUtc.Ticks);
        if (exeLastWriteUtc != default && _peImportCache.TryGetValue(importCacheKey, out var cachedImports))
        {
            importedDllNames = cachedImports;
        }
        else
        {
            importedDllNames = ExtractPeImportedDllNames(normExe);
            if (exeLastWriteUtc != default)
            {
                if (_peImportCache.Count >= 2048)
                {
                    _peImportCache.Clear();
                }

                _peImportCache[importCacheKey] = importedDllNames;
            }
        }

        foreach (var imp in importedDllNames)
        {
            var normalizedImp = StaticDllSideloadGate.NormalizePeImportFileName(imp) ?? imp;
            if (BrowserEngineModules.Contains(normalizedImp))
            {
                hasBrowserEngine = true;
            }
            else if (WebView2Modules.Contains(normalizedImp))
            {
                hasWebView2 = true;
            }
        }

        // 2. Collect concrete side-by-side candidate DLL paths in exeDir with deterministic priority tiers:
        //    Tier 0 = Windows system-DLL hijack names, Tier 1 = direct PE static/delay-load imports,
        //    Tier 2 = other side-by-side DLLs (so decoy DLLs in drop-zone subfolders can never push PE imports past the cap).
        var candidatePaths = new List<(int Priority, int Order, string Path)>(32);
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryQueueSideBySide(string fileName, int priority)
        {
            if (string.IsNullOrWhiteSpace(fileName) || !seenNames.Add(fileName))
            {
                return;
            }

            try
            {
                var full = Path.Combine(exeDir, fileName);
                var ioFull = AppGroupKeyBuilder.ToExtendedLengthIoPath(full);
                if (File.Exists(ioFull))
                {
                    if (BrowserEngineModules.Contains(fileName))
                    {
                        hasBrowserEngine = true;
                    }
                    else if (WebView2Modules.Contains(fileName))
                    {
                        hasWebView2 = true;
                    }

                    var effectivePriority = StaticDllSideloadGate.SystemDllHijackNames.Contains(fileName) ? 0 : priority;
                    candidatePaths.Add((effectivePriority, candidatePaths.Count, AppGroupKeyBuilder.NormalizePath(full)));
                }
            }
            catch
            {
                // Ignore invalid path characters in malformed PE import entries.
            }
        }

        // In shared root drop zones (Downloads\, Desktop\, %TEMP%\, Public\), unrelated stray DLLs coexist
        // alongside benign installers; check PE-imported/delay-imported DLLs + system-DLL hijack names pre-resume
        // (leaving dynamic LoadLibrary of unimported DLLs to the runtime K32EnumProcessModulesEx check).
        // Inside dedicated folders or drop-zone subfolders (e.g. Downloads\ExtractedApp\), scan all side-by-side DLLs too.
        var isSharedRootDropZone = StaticDllSideloadGate.IsSharedRootDropZoneDirectory(exeDir);

        // Always check any PE-imported or delay-imported DLL that exists side-by-side in exeDir FIRST (Tier 1)
        // (including extensionless imports like "version" -> "version.dll", matching LdrpLoadDll).
        foreach (var imp in importedDllNames)
        {
            if (StaticDllSideloadGate.NormalizePeImportFileName(imp) is { } normalizedImp)
            {
                TryQueueSideBySide(normalizedImp, priority: 1);
            }
        }

        if (!isSharedRootDropZone)
        {
            if (HasElectronBundleArtifacts(exeDir))
            {
                hasBrowserEngine = true;
            }

            // Check browser/WebView2 DLLs beside executable in dedicated folders / drop-zone subfolders.
            foreach (var mod in BrowserEngineModules) TryQueueSideBySide(mod, priority: 2);
            foreach (var mod in WebView2Modules) TryQueueSideBySide(mod, priority: 2);
        }

        // Enumerate exeDir for Windows system-DLL hijack names (catches transitive hijacks like version.dll/dbghelp.dll/dxgi.dll),
        // AND in non-shared High-Risk Drop Zone subfolders enumerate ALL side-by-side DLLs/DRVs (up to cap).
        try
        {
            var ioDir = AppGroupKeyBuilder.ToExtendedLengthIoPath(exeDir);
            if (Directory.Exists(ioDir))
            {
                var scanned = 0;
                foreach (var entry in Directory.EnumerateFiles(ioDir))
                {
                    var fileName = Path.GetFileName(entry);
                    if (string.IsNullOrWhiteSpace(fileName))
                    {
                        continue;
                    }

                    var isDllOrDrv = fileName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                                     fileName.EndsWith(".drv", StringComparison.OrdinalIgnoreCase);
                    if (!isDllOrDrv)
                    {
                        continue;
                    }

                    if (!isSharedRootDropZone)
                    {
                        if (BrowserEngineModules.Contains(fileName))
                        {
                            hasBrowserEngine = true;
                        }
                        else if (WebView2Modules.Contains(fileName))
                        {
                            hasWebView2 = true;
                        }
                    }

                    if (StaticDllSideloadGate.SystemDllHijackNames.Contains(fileName))
                    {
                        if (seenNames.Add(fileName))
                        {
                            candidatePaths.Add((0, candidatePaths.Count, AppGroupKeyBuilder.NormalizePath(Path.Combine(exeDir, fileName))));
                        }
                    }
                    else if (hostCtx.HostInHighRiskDropZone && !isSharedRootDropZone && scanned < MaxDropZoneStaticDllScans)
                    {
                        scanned++;
                        if (seenNames.Add(fileName))
                        {
                            candidatePaths.Add((2, candidatePaths.Count, AppGroupKeyBuilder.NormalizePath(Path.Combine(exeDir, fileName))));
                        }
                    }
                }
            }
        }
        catch
        {
            // Ignore unreadable directory.
        }

        // 3. Evaluate side-by-side candidates via StaticDllSideloadGate (Tier 0 hijack names -> Tier 1 PE imports -> Tier 2 other).
        candidatePaths.Sort(static (a, b) =>
        {
            var pCmp = a.Priority.CompareTo(b.Priority);
            return pCmp != 0 ? pCmp : a.Order.CompareTo(b.Order);
        });

        var evalCount = 0;
        foreach (var (_, _, dllPath) in candidatePaths)
        {
            if (evalCount++ >= 80)
            {
                break;
            }

            var verdict = EvaluateDllCandidateAgainstGate(dllPath, hostCtx, developerWorkspaces);
            if (verdict.ShouldBlock)
            {
                suspiciousDll = dllPath;
                suspiciousReason = verdict.Reason;
                break;
            }
        }

        return new StaticPreResumeArtifacts(hasBrowserEngine, hasWebView2, suspiciousDll, suspiciousReason);
    }

    private static HashSet<string> ExtractPeImportedDllNames(string normExePath)
    {
        try
        {
            var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(normExePath);
            using var fs = new FileStream(ioPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return StaticDllSideloadGate.ExtractPeImportedDllNames(fs, MaxImportDescriptors);
        }
        catch
        {
            // Non-PE, truncated, or locked file — fall back cleanly to directory scan.
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }
    }

    private DllSideloadVerdict EvaluateDllCandidateAgainstGate(
        string dllPath,
        StaticDllHostContext hostCtx,
        IReadOnlyList<DeveloperWorkspaceEntry>? developerWorkspaces)
    {
        var ioDll = AppGroupKeyBuilder.ToExtendedLengthIoPath(dllPath);
        var fi = NtfsFileIdentityHelper.TryGetFileIdentity(dllPath);
        var motw = originInspector.ReadMarkOfTheWeb(dllPath, fi?.LastWriteTicks ?? 0);
        var sig = authenticodeVerifier.VerifyFile(ioDll, null, fi);
        DateTime? dllWriteUtc = null;
        if (fi is { LastWriteTicks: > 0 } validFi)
        {
            dllWriteUtc = new DateTime(validFi.LastWriteTicks, DateTimeKind.Utc);
        }
        else
        {
            try { dllWriteUtc = File.GetLastWriteTimeUtc(ioDll); } catch { /* ignore */ }
        }

        var isPreBaseline = fi is not null && usnOriginTracker.IsPreBaselineVerified(dllPath, fi, motw.ZoneId);
        var dllInDevWs = ScriptAndLolBinInspector.IsPathInsideDeveloperWorkspaces(dllPath, developerWorkspaces);

        var candidate = new DllSideloadCandidate(
            FullPath: dllPath,
            SignatureStatus: sig.Status,
            SignerCn: sig.SignerSubject,
            MotwZoneId: motw.ZoneId,
            LastWriteUtc: dllWriteUtc,
            IsPreBaselineVerified: isPreBaseline,
            IsInDeveloperWorkspace: dllInDevWs);

        return StaticDllSideloadGate.EvaluateCandidate(candidate, hostCtx);
    }

    public ProcessRuntimeArtifacts InspectRuntimeArtifacts(
        Process proc,
        string? executablePath,
        bool checkDllSideloads = false,
        IReadOnlyList<DeveloperWorkspaceEntry>? developerWorkspaces = null,
        string? hostSignerCn = null,
        DateTime? hostLastWriteUtc = null,
        bool isHostSigned = false)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new ProcessRuntimeArtifacts(null, false, false);
        }

        long startTicks = 0;
        try
        {
            startTicks = proc.StartTime.ToUniversalTime().Ticks;
        }
        catch (Exception)
        {
            // Process may restrict StartTime or be exiting.
        }

        var nowMs = Environment.TickCount64;
        var key = (proc.Id, startTicks);
        if (_cache.TryGetValue(key, out var cached) &&
            (!checkDllSideloads || cached.CheckedDllSideloads))
        {
            var ttlMs = cached.Artifacts.HasEmbeddedBrowserEngine ||
                        cached.Artifacts.HasWebView2Engine ||
                        !string.IsNullOrWhiteSpace(cached.Artifacts.SuspiciousSideloadDllPath)
                ? 120_000
                : 30_000;
            if (nowMs - cached.CapturedTickMs < ttlMs)
            {
                return cached.Artifacts;
            }
        }

        var artifacts = ReadUncached(proc.Id, executablePath, checkDllSideloads, developerWorkspaces, hostSignerCn, hostLastWriteUtc, isHostSigned);
        if (_cache.Count >= 2048)
        {
            _cache.Clear();
        }

        _cache[key] = new CachedArtifacts(artifacts, nowMs, checkDllSideloads);
        return artifacts;
    }

    private unsafe ProcessRuntimeArtifacts ReadUncached(
        int pid,
        string? executablePath,
        bool checkDllSideloads,
        IReadOnlyList<DeveloperWorkspaceEntry>? developerWorkspaces,
        string? hostSignerCn,
        DateTime? hostLastWriteUtc,
        bool isHostSigned)
    {
        string? packageFamily = null;
        var hasBrowserEngine = false;
        var hasWebView2 = false;
        string? suspiciousSideloadDll = null;
        string? suspiciousSideloadReason = null;
        var exeDir = !string.IsNullOrWhiteSpace(executablePath)
            ? Path.GetDirectoryName(AppGroupKeyBuilder.NormalizePath(executablePath))
            : null;
        var hostInDevWorkspace = ScriptAndLolBinInspector.IsPathInsideDeveloperWorkspaces(executablePath, developerWorkspaces);
        StaticDllHostContext? hostCtx = !string.IsNullOrWhiteSpace(executablePath)
            ? StaticDllSideloadGate.BuildHostContext(
                executablePath,
                hostSignerCn,
                hostLastWriteUtc,
                isHostSigned || !string.IsNullOrWhiteSpace(hostSignerCn),
                hostInDevWorkspace,
                usnOriginTracker.IsInitialized)
            : null;

        try
        {
            using var handle = PInvoke.OpenProcess_SafeHandle(
                PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_ACCESS_RIGHTS.PROCESS_VM_READ,
                false,
                (uint)pid);

            var queryHandle = handle;
            Microsoft.Win32.SafeHandles.SafeFileHandle? fallbackHandle = null;
            try
            {
                if (queryHandle is null || queryHandle.IsInvalid)
                {
                    fallbackHandle = PInvoke.OpenProcess_SafeHandle(
                        PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
                        false,
                        (uint)pid);
                    queryHandle = fallbackHandle;
                }

                if (queryHandle is null || queryHandle.IsInvalid)
                {
                    return new ProcessRuntimeArtifacts(null, false, false);
                }

                var rawHandle = queryHandle.DangerousGetHandle();
                packageFamily = TryReadPackageFamilyName(rawHandle);

                // Only attempt module enumeration when VM_READ was granted.
                if (fallbackHandle is null)
                {
                    var initialCap = 256;
                    var stackModules = new nint[initialCap];
                    nint[]? heapModules = null;
                    var activeModules = stackModules;
                    fixed (nint* pModsInitial = activeModules)
                    {
                        if (K32EnumProcessModulesEx(
                            rawHandle,
                            (nint)pModsInitial,
                            (uint)(activeModules.Length * nint.Size),
                            out var bytesNeeded,
                            ListModulesAll))
                        {
                            var neededCount = (int)(bytesNeeded / (uint)nint.Size);
                            if (neededCount > activeModules.Length)
                            {
                                var targetCount = Math.Min(neededCount, 4096);
                                heapModules = new nint[targetCount];
                                fixed (nint* pModsExpanded = heapModules)
                                {
                                    if (K32EnumProcessModulesEx(
                                        rawHandle,
                                        (nint)pModsExpanded,
                                        (uint)(heapModules.Length * nint.Size),
                                        out var expandedNeeded,
                                        ListModulesAll))
                                    {
                                        activeModules = heapModules;
                                        bytesNeeded = expandedNeeded;
                                    }
                                }
                            }

                            var count = Math.Min(activeModules.Length, (int)(bytesNeeded / (uint)nint.Size));
                            Span<char> nameBuf = stackalloc char[260];
                            Span<char> pathBuf = stackalloc char[1024];
                            var sideloadChecksDone = 0;
                            for (var i = 0; i < count; i++)
                            {
                                fixed (char* pName = nameBuf)
                                {
                                    var len = K32GetModuleBaseNameW(rawHandle, activeModules[i], pName, (uint)nameBuf.Length);
                                    if (len > 0)
                                    {
                                        var modName = new string(nameBuf[..(int)len]);
                                        if (BrowserEngineModules.Contains(modName))
                                        {
                                            hasBrowserEngine = true;
                                        }
                                        else if (WebView2Modules.Contains(modName))
                                        {
                                            hasWebView2 = true;
                                        }

                                        // Post-watermark side-by-side non-System32 DLL sideload check (Decision 7).
                                        // Even inside Developer Workspaces, tampered or internet-marked (ZoneId >= 3) DLLs are checked!
                                        if (checkDllSideloads &&
                                            suspiciousSideloadDll is null &&
                                            sideloadChecksDone < 24 &&
                                            modName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                                        {
                                            fixed (char* pPath = pathBuf)
                                            {
                                                var pathLen = K32GetModuleFileNameExW(rawHandle, activeModules[i], pPath, (uint)pathBuf.Length);
                                                if (pathLen > 0)
                                                {
                                                    var modPath = AppGroupKeyBuilder.NormalizePath(new string(pathBuf[..(int)pathLen]));
                                                    if (!ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(modPath) &&
                                                        IsSideBySideOrDropZoneDll(modPath, exeDir))
                                                    {
                                                        sideloadChecksDone++;
                                                        if (hostCtx is not null)
                                                        {
                                                            var verdict = EvaluateDllCandidateAgainstGate(modPath, hostCtx, developerWorkspaces);
                                                            if (verdict.ShouldBlock)
                                                            {
                                                                suspiciousSideloadDll = modPath;
                                                                suspiciousSideloadReason = verdict.Reason;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                if (hasBrowserEngine && hasWebView2 && (!checkDllSideloads || suspiciousSideloadDll is not null))
                                {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            finally
            {
                fallbackHandle?.Dispose();
            }
        }
        catch (Exception)
        {
            // Exiting or protected process.
        }

        // Fast static check beside executable directory for side-by-side CEF/WebView2 DLLs if VM_READ was blocked.
        if (!hasBrowserEngine && !string.IsNullOrWhiteSpace(executablePath))
        {
            try
            {
                var dir = Path.GetDirectoryName(executablePath);
                if (!string.IsNullOrEmpty(dir))
                {
                    if (!StaticDllSideloadGate.IsSharedRootDropZoneDirectory(dir) &&
                        HasElectronBundleArtifacts(dir))
                    {
                        hasBrowserEngine = true;
                    }
                    if (File.Exists(Path.Combine(dir, "libcef.dll")) ||
                        File.Exists(Path.Combine(dir, "chrome_elf.dll")) ||
                        File.Exists(Path.Combine(dir, "xul.dll")))
                    {
                        hasBrowserEngine = true;
                    }
                    if (File.Exists(Path.Combine(dir, "WebView2Loader.dll")))
                    {
                        hasWebView2 = true;
                    }
                }
            }
            catch (Exception)
            {
                // Ignore invalid path.
            }
        }

        return new ProcessRuntimeArtifacts(packageFamily, hasBrowserEngine, hasWebView2, suspiciousSideloadDll, suspiciousSideloadReason);
    }

    private static bool IsSideBySideOrDropZoneDll(string modPath, string? exeDir)
    {
        if (ProcessPolicyEvaluator.IsHighRiskDropZonePath(modPath))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(exeDir))
        {
            return false;
        }

        var modDir = Path.GetDirectoryName(modPath);
        return !string.IsNullOrWhiteSpace(modDir) &&
               string.Equals(modDir.TrimEnd('\\'), exeDir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
    }

    private static unsafe string? TryReadPackageFamilyName(nint processHandle)
    {
        try
        {
            Span<char> buf = stackalloc char[128];
            uint len = (uint)buf.Length;
            fixed (char* pBuf = buf)
            {
                var rc = GetPackageFamilyName(processHandle, ref len, pBuf);
                if (rc == 0 && len > 1)
                {
                    // Returned length includes null terminator.
                    var strLen = (int)Math.Min(len - 1, (uint)buf.Length);
                    return new string(buf[..strLen]);
                }
            }
        }
        catch
        {
            // Windows <8 or non-packaged Win32 process.
        }

        return null;
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern unsafe bool K32EnumProcessModulesEx(
        nint hProcess,
        nint lphModule,
        uint cb,
        out uint lpcbNeeded,
        uint dwFilterFlag);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern unsafe uint K32GetModuleBaseNameW(
        nint hProcess,
        nint hModule,
        char* lpBaseName,
        uint nSize);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern unsafe uint K32GetModuleFileNameExW(
        nint hProcess,
        nint hModule,
        char* lpFilename,
        uint nSize);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern unsafe int GetPackageFamilyName(
        nint hProcess,
        ref uint packageFamilyNameLength,
        char* packageFamilyName);
}
