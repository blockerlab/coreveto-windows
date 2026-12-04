using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.System.Threading;

namespace CoreGuard.Service.Processes;

public sealed record ProcessRuntimeArtifacts(
    string? PackageFamilyName,
    bool HasEmbeddedBrowserEngine,
    bool HasWebView2Engine);

/// <summary>
/// Inspects loaded DLL modules and MSIX/UWP package identity for running processes so disguised browsers
/// (libcef.dll / xul.dll / chrome_elf.dll) and embedded WebView2 containers cannot evade PE-string renaming.
/// </summary>
public sealed class ProcessArtifactInspector
{
    private sealed record CachedArtifacts(ProcessRuntimeArtifacts Artifacts, long CapturedTickMs);

    private const uint ListModulesAll = 0x03;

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

    private readonly ConcurrentDictionary<(int Pid, long StartTicks), CachedArtifacts> _cache = new();

    public ProcessRuntimeArtifacts InspectRuntimeArtifacts(Process proc, string? executablePath)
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
        if (_cache.TryGetValue(key, out var cached))
        {
            var ttlMs = cached.Artifacts.HasEmbeddedBrowserEngine || cached.Artifacts.HasWebView2Engine
                ? 120_000
                : 1_500;
            if (nowMs - cached.CapturedTickMs < ttlMs)
            {
                return cached.Artifacts;
            }
        }

        var artifacts = ReadUncached(proc.Id, executablePath);
        if (_cache.Count >= 2048)
        {
            _cache.Clear();
        }

        _cache[key] = new CachedArtifacts(artifacts, nowMs);
        return artifacts;
    }

    private static unsafe ProcessRuntimeArtifacts ReadUncached(int pid, string? executablePath)
    {
        string? packageFamily = null;
        var hasBrowserEngine = false;
        var hasWebView2 = false;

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
                                    }
                                }

                                if (hasBrowserEngine && hasWebView2)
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

        return new ProcessRuntimeArtifacts(packageFamily, hasBrowserEngine, hasWebView2);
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
    private static extern unsafe int GetPackageFamilyName(
        nint hProcess,
        ref uint packageFamilyNameLength,
        char* packageFamilyName);
}
