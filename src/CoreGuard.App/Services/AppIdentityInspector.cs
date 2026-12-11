using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;

namespace CoreGuard.App.Services;

public sealed record RunningAppOption(
    string ProcessName,
    string ExecutablePath,
    string DisplayLabel)
{
    public override string ToString() => DisplayLabel;
}

public sealed record AppPickerEntry(
    string DisplayName,
    string ProcessName,
    string ExecutablePath,
    string SecondaryInfo,
    string Category,
    int InstanceCount = 1);

public sealed record AppExecutableIdentity(
    string ProcessName,
    string ExecutablePath,
    string? ProductName,
    string? OriginalFileName,
    string? SignerCommonName,
    string? SignerSubject,
    string? ThumbprintSha1,
    string? Sha256Hash);

public enum AppIdentityRuleMode
{
    AutoSmartIdentity,
    PublisherSignature,
    ExactSha256Hash,
    InstallFolderPath,
    AppNameAndMetadata
}

/// <summary>
/// Inspects local executables, Start Menu / Registry installed applications, and running user processes
/// so App Blocker rules can use smart multi-identity matching or pin Authenticode Publisher, SHA-256 hash,
/// install folder path, or PE metadata instead of weak .exe names.
/// </summary>
public static class AppIdentityInspector
{
    private static readonly HashSet<string> SelfAndSystemSkip = new(StringComparer.OrdinalIgnoreCase)
    {
        "idle", "system", "registry", "smss", "csrss", "wininit", "services", "lsass",
        "svchost", "fontdrvhost", "dwm", "conhost", "coreguard.service", "coreguard.agent", "coreguard.app"
    };

    private static readonly HashSet<string> NonAppExecutableSkip = new(StringComparer.OrdinalIgnoreCase)
    {
        "msiexec", "cmd", "powershell", "pwsh", "conhost", "wscript", "cscript", "rundll32", "regsvr32"
    };

    public static List<AppPickerEntry> ListActiveWindows()
    {
        var results = new List<AppPickerEntry>();
        var seenHwnds = new HashSet<nint>();
        var selfPid = Environment.ProcessId;

        EnumWindows((hwnd, _) =>
        {
            if (hwnd == 0 || !seenHwnds.Add(hwnd) || !IsWindowVisible(hwnd))
            {
                return true;
            }

            GetWindowThreadProcessId(hwnd, out var pid);
            if (pid <= 4 || pid == selfPid)
            {
                return true;
            }

            var title = ReadWindowTitle(hwnd);
            if (string.IsNullOrWhiteSpace(title))
            {
                return true;
            }

            var procId = (int)pid;
            var procName = TryGetProcessName(procId);
            if (string.Equals(procName, "ApplicationFrameHost", StringComparison.OrdinalIgnoreCase))
            {
                var childPid = ResolveUwpChildProcessId(hwnd, pid);
                if (childPid > 4 && childPid != selfPid)
                {
                    procId = (int)childPid;
                    procName = TryGetProcessName(procId);
                }
            }

            if (IsCoreGuardProcess(procName) || SelfAndSystemSkip.Contains(procName))
            {
                return true;
            }

            var exePath = TryResolveProcessExecutablePath(procId);
            if (string.IsNullOrWhiteSpace(exePath))
            {
                return true;
            }

            var resolvedProcName = Path.GetFileNameWithoutExtension(exePath);
            results.Add(new AppPickerEntry(
                DisplayName: title.Trim(),
                ProcessName: resolvedProcName,
                ExecutablePath: exePath,
                SecondaryInfo: $"{resolvedProcName}.exe — {exePath}",
                Category: "Window",
                InstanceCount: 1));
            return true;
        }, 0);

        return results
            .OrderBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static List<AppPickerEntry> ListRunningProcessesDetailed(bool includeDeveloperTools)
    {
        var byPath = new Dictionary<string, (string ProcName, string? Title, int Count)>(StringComparer.OrdinalIgnoreCase);
        var selfPid = Environment.ProcessId;

        foreach (var proc in Process.GetProcesses())
        {
            using (proc)
            {
                try
                {
                    if (proc.Id <= 4 || proc.Id == selfPid)
                    {
                        continue;
                    }

                    var procName = proc.ProcessName;
                    if (IsCoreGuardProcess(procName) ||
                        (!includeDeveloperTools && SelfAndSystemSkip.Contains(procName)) ||
                        (includeDeveloperTools && procName is "idle" or "system" or "registry" or "smss" or "csrss"))
                    {
                        continue;
                    }

                    var exePath = TryResolveProcessExecutablePath(proc.Id, proc);
                    if (string.IsNullOrWhiteSpace(exePath))
                    {
                        continue;
                    }

                    var title = string.IsNullOrWhiteSpace(proc.MainWindowTitle) ? null : proc.MainWindowTitle.Trim();
                    if (byPath.TryGetValue(exePath, out var existing))
                    {
                        byPath[exePath] = (existing.ProcName, existing.Title ?? title, existing.Count + 1);
                    }
                    else
                    {
                        byPath[exePath] = (Path.GetFileNameWithoutExtension(exePath), title, 1);
                    }
                }
                catch
                {
                    // Skip protected/exited processes.
                }
            }
        }

        var list = new List<AppPickerEntry>(byPath.Count);
        foreach (var (exePath, info) in byPath)
        {
            var countLabel = info.Count > 1 ? $" ({info.Count} processes)" : string.Empty;
            var primary = !string.IsNullOrWhiteSpace(info.Title)
                ? $"{info.ProcName}.exe — {info.Title}"
                : $"{info.ProcName}.exe{countLabel}";
            list.Add(new AppPickerEntry(
                DisplayName: primary,
                ProcessName: info.ProcName,
                ExecutablePath: exePath,
                SecondaryInfo: $"{info.ProcName}.exe{countLabel} — {exePath}",
                Category: "Process",
                InstanceCount: info.Count));
        }

        return list.OrderBy(r => r.ProcessName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static List<AppPickerEntry> ListInstalledAppsDetailed()
    {
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var installed = new List<RunningAppOption>();
        CollectStartMenuApps(seenPaths, installed);
        CollectUninstallRegistryApps(seenPaths, installed);

        return installed
            .Select(a => new AppPickerEntry(
                DisplayName: a.DisplayLabel.StartsWith("[Installed] ", StringComparison.Ordinal)
                    ? a.DisplayLabel["[Installed] ".Length..]
                    : a.DisplayLabel,
                ProcessName: a.ProcessName,
                ExecutablePath: a.ExecutablePath,
                SecondaryInfo: $"{a.ProcessName}.exe — {a.ExecutablePath}",
                Category: "Installed",
                InstanceCount: 1))
            .OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static bool IsCoreGuardProcess(string? procName) =>
        !string.IsNullOrWhiteSpace(procName) &&
        procName.StartsWith("coreguard", StringComparison.OrdinalIgnoreCase);

    private static string TryGetProcessName(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return proc.ProcessName;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string? TryResolveProcessExecutablePath(int pid, Process? existingProc = null)
    {
        const uint processQueryLimitedInfo = 0x1000;
        var hProc = OpenProcess(processQueryLimitedInfo, false, (uint)pid);
        if (hProc != 0)
        {
            try
            {
                var buffer = new char[1024];
                var len = (uint)buffer.Length;
                if (QueryFullProcessImageNameW(hProc, 0, buffer, ref len) && len > 0)
                {
                    var raw = new string(buffer, 0, (int)len);
                    var normalized = NormalizePathSafe(raw);
                    if (!string.IsNullOrWhiteSpace(normalized))
                    {
                        return normalized;
                    }
                }
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        try
        {
            if (existingProc is not null)
            {
                return NormalizePathSafe(existingProc.MainModule?.FileName ?? string.Empty);
            }

            using var proc = Process.GetProcessById(pid);
            return NormalizePathSafe(proc.MainModule?.FileName ?? string.Empty);
        }
        catch
        {
            return null;
        }
    }

    private static uint ResolveUwpChildProcessId(nint frameHwnd, uint hostPid)
    {
        uint resolved = 0;
        EnumChildWindows(frameHwnd, (child, _) =>
        {
            GetWindowThreadProcessId(child, out var childPid);
            if (childPid != 0 && childPid != hostPid)
            {
                resolved = childPid;
                return false;
            }
            return true;
        }, 0);
        return resolved;
    }

    private static string ReadWindowTitle(nint hwnd)
    {
        var buf = new char[512];
        var len = GetWindowTextW(hwnd, buf, buf.Length);
        return len > 0 ? new string(buf, 0, len) : string.Empty;
    }

    private delegate bool EnumWindowsProc(nint hWnd, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumChildWindows(nint hwndParent, EnumWindowsProc lpEnumFunc, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(nint hWnd);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern uint GetWindowThreadProcessId(nint hwnd, out uint lpdwProcessId);

    [DllImport("user32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextW(nint hwnd, [Out] char[] lpString, int nMaxCount);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern nint OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(nint hProcess, uint dwFlags, [Out] char[] lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);

    public static List<RunningAppOption> ListInstalledAndRunningApps()
    {
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var running = new List<RunningAppOption>();
        foreach (var app in ListRunningUserApps())
        {
            var normalizedPath = NormalizePathSafe(app.ExecutablePath);
            if (normalizedPath is null || !seenPaths.Add(normalizedPath))
            {
                continue;
            }

            var label = app.DisplayLabel.StartsWith("[Running] ", StringComparison.Ordinal)
                ? app.DisplayLabel
                : $"[Running] {app.DisplayLabel}";
            running.Add(app with { ExecutablePath = normalizedPath, DisplayLabel = label });
        }

        var installed = new List<RunningAppOption>();
        CollectStartMenuApps(seenPaths, installed);
        CollectUninstallRegistryApps(seenPaths, installed);

        var combined = new List<RunningAppOption>(running.Count + installed.Count);
        combined.AddRange(running.OrderBy(a => a.DisplayLabel, StringComparer.OrdinalIgnoreCase));
        combined.AddRange(installed.OrderBy(a => a.DisplayLabel, StringComparer.OrdinalIgnoreCase));
        return combined;
    }

    public static List<RunningAppOption> ListRunningUserApps()
    {
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<RunningAppOption>();
        foreach (var proc in Process.GetProcesses())
        {
            using (proc)
            {
                try
                {
                    if (proc.Id <= 4 || SelfAndSystemSkip.Contains(proc.ProcessName))
                    {
                        continue;
                    }

                    var exePath = proc.MainModule?.FileName;
                    if (string.IsNullOrWhiteSpace(exePath) || !seenPaths.Add(exePath))
                    {
                        continue;
                    }

                    var title = string.IsNullOrWhiteSpace(proc.MainWindowTitle)
                        ? proc.ProcessName
                        : $"{proc.ProcessName} — {proc.MainWindowTitle}";
                    list.Add(new RunningAppOption(proc.ProcessName, exePath, title));
                }
                catch
                {
                    // Skip elevated/protected system processes inaccessible to standard session UI.
                }
            }
        }

        return list.OrderBy(a => a.ProcessName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static AppExecutableIdentity? InspectExecutable(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return null;
        }

        var fullPath = Path.GetFullPath(executablePath);
        var procName = Path.GetFileNameWithoutExtension(fullPath);

        string? productName = null;
        string? originalFile = null;
        try
        {
            var vi = FileVersionInfo.GetVersionInfo(fullPath);
            productName = string.IsNullOrWhiteSpace(vi.ProductName) ? null : vi.ProductName.Trim();
            originalFile = string.IsNullOrWhiteSpace(vi.OriginalFilename) ? null : vi.OriginalFilename.Trim();
        }
        catch
        {
            // Ignore unreadable VersionInfo.
        }

        string? sha256 = null;
        try
        {
            var len = new FileInfo(fullPath).Length;
            if (len is > 0 and <= 250L * 1024 * 1024)
            {
                using var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                sha256 = Convert.ToHexStringLower(SHA256.HashData(stream));
            }
        }
        catch
        {
            // Ignore locked binary hash errors.
        }

        string? signerSubject = null;
        string? signerCn = null;
        string? thumbprint = null;
        try
        {
#pragma warning disable SYSLIB0057 // CreateFromSignedFile is the lightweight Authenticode cert reader on Windows.
            using var cert = X509Certificate.CreateFromSignedFile(fullPath);
#pragma warning restore SYSLIB0057
            signerSubject = cert.Subject;
            thumbprint = cert.GetCertHashString();
            signerCn = ExtractCommonName(signerSubject);
        }
        catch
        {
            // Unsigned executable.
        }

        return new AppExecutableIdentity(
            procName,
            fullPath,
            productName,
            originalFile,
            signerCn,
            signerSubject,
            thumbprint,
            sha256);
    }

    public static string BuildRuleToken(AppExecutableIdentity identity, AppIdentityRuleMode mode) => mode switch
    {
        AppIdentityRuleMode.AutoSmartIdentity => BuildAutoSmartToken(identity),
        AppIdentityRuleMode.PublisherSignature => !string.IsNullOrWhiteSpace(identity.SignerCommonName)
            ? $"signer:{identity.SignerCommonName}"
            : (!string.IsNullOrWhiteSpace(identity.Sha256Hash) ? $"sha256:{identity.Sha256Hash}" : identity.ProcessName),
        AppIdentityRuleMode.ExactSha256Hash => !string.IsNullOrWhiteSpace(identity.Sha256Hash)
            ? $"sha256:{identity.Sha256Hash}"
            : identity.ProcessName,
        AppIdentityRuleMode.InstallFolderPath => $"path:{Path.GetDirectoryName(identity.ExecutablePath)?.TrimEnd('\\')}\\*",
        _ => !string.IsNullOrWhiteSpace(identity.OriginalFileName)
            ? Path.GetFileNameWithoutExtension(identity.OriginalFileName)
            : identity.ProcessName
    };

    private static string BuildAutoSmartToken(AppExecutableIdentity identity)
    {
        var parts = new List<string>(5);
        if (!string.IsNullOrWhiteSpace(identity.SignerCommonName))
        {
            var signer = SanitizeAutoPart(identity.SignerCommonName);
            if (!string.IsNullOrEmpty(signer))
            {
                parts.Add($"signer={signer}");
            }
        }

        if (!string.IsNullOrWhiteSpace(identity.ProductName))
        {
            var prod = SanitizeAutoPart(identity.ProductName);
            if (!string.IsNullOrEmpty(prod))
            {
                parts.Add($"product={prod}");
            }
        }

        if (!string.IsNullOrWhiteSpace(identity.Sha256Hash))
        {
            parts.Add($"sha256={identity.Sha256Hash.Trim()}");
        }

        var dir = Path.GetDirectoryName(identity.ExecutablePath)?.TrimEnd('\\');
        if (!string.IsNullOrWhiteSpace(dir))
        {
            if (CoreGuard.Core.Processes.ProcessPolicyEvaluator.IsSharedOrBroadDirectory(dir))
            {
                var safeFull = SanitizeAutoPart(identity.ExecutablePath);
                if (!string.IsNullOrEmpty(safeFull))
                {
                    parts.Add($"path={safeFull}");
                }
            }
            else
            {
                var safeDir = SanitizeAutoPart(dir);
                if (!string.IsNullOrEmpty(safeDir))
                {
                    parts.Add($"path={safeDir}\\*");
                }
            }
        }

        var rawName = !string.IsNullOrWhiteSpace(identity.OriginalFileName)
            ? Path.GetFileNameWithoutExtension(identity.OriginalFileName)
            : identity.ProcessName;
        var safeName = SanitizeAutoPart(rawName);
        if (!string.IsNullOrEmpty(safeName))
        {
            parts.Add($"name={safeName}");
        }

        return parts.Count > 0 ? "auto:" + string.Join('|', parts) : identity.ProcessName;
    }

    private static string SanitizeAutoPart(string? value) =>
        string.IsNullOrWhiteSpace(value)
            ? string.Empty
            : value.Trim().Replace("|", string.Empty, StringComparison.Ordinal);

    private static void CollectStartMenuApps(HashSet<string> seenPaths, List<RunningAppOption> installed)
    {
        var roots = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu), "Programs"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "Programs")
        };

        var shellType = Type.GetTypeFromProgID("WScript.Shell");
        object? shellObj = null;
        try
        {
            if (shellType is null)
            {
                return;
            }

            shellObj = Activator.CreateInstance(shellType);
            if (shellObj is null || shellType is null)
            {
                return;
            }

            foreach (var root in roots)
            {
                if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
                {
                    continue;
                }

                foreach (var lnkPath in EnumerateFilesBounded(root, "*.lnk", maxDepth: 3))
                {
                    object? shortcut = null;
                    try
                    {
                        shortcut = shellType.InvokeMember(
                            "CreateShortcut",
                            BindingFlags.InvokeMethod,
                            null,
                            shellObj,
                            [lnkPath]);
                        if (shortcut is null)
                        {
                            continue;
                        }

                        var targetObj = shortcut.GetType().InvokeMember(
                            "TargetPath",
                            BindingFlags.GetProperty,
                            null,
                            shortcut,
                            null);
                        var targetPath = targetObj as string;
                        var displayName = Path.GetFileNameWithoutExtension(lnkPath);
                        TryAddInstalledCandidate(targetPath, displayName, seenPaths, installed);
                    }
                    catch
                    {
                        // Skip unreadable or broken shortcuts.
                    }
                    finally
                    {
                        if (shortcut is not null && Marshal.IsComObject(shortcut))
                        {
                            Marshal.FinalReleaseComObject(shortcut);
                        }
                    }
                }
            }
        }
        catch
        {
            // Ignore COM WScript.Shell initialization failure.
        }
        finally
        {
            if (shellObj is not null && Marshal.IsComObject(shellObj))
            {
                Marshal.FinalReleaseComObject(shellObj);
            }
        }
    }

    private static IEnumerable<string> EnumerateFilesBounded(string dir, string pattern, int maxDepth, int currentDepth = 0)
    {
        if (currentDepth > maxDepth)
        {
            yield break;
        }

        string[] files;
        try
        {
            files = Directory.GetFiles(dir, pattern);
        }
        catch
        {
            yield break;
        }

        foreach (var f in files)
        {
            yield return f;
        }

        if (currentDepth == maxDepth)
        {
            yield break;
        }

        string[] subdirs;
        try
        {
            subdirs = Directory.GetDirectories(dir);
        }
        catch
        {
            yield break;
        }

        foreach (var sub in subdirs)
        {
            foreach (var f in EnumerateFilesBounded(sub, pattern, maxDepth, currentDepth + 1))
            {
                yield return f;
            }
        }
    }

    private static void CollectUninstallRegistryApps(HashSet<string> seenPaths, List<RunningAppOption> installed)
    {
        const string uninstallSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        (RegistryHive Hive, RegistryView View)[] locations =
        [
            (RegistryHive.LocalMachine, RegistryView.Registry64),
            (RegistryHive.LocalMachine, RegistryView.Registry32),
            (RegistryHive.CurrentUser, RegistryView.Default)
        ];

        foreach (var (hive, view) in locations)
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                using var root = baseKey.OpenSubKey(uninstallSubKey, writable: false);
                if (root is null)
                {
                    continue;
                }

                foreach (var subName in root.GetSubKeyNames())
                {
                    try
                    {
                        using var sub = root.OpenSubKey(subName, writable: false);
                        var displayName = sub?.GetValue("DisplayName") as string;
                        if (string.IsNullOrWhiteSpace(displayName))
                        {
                            continue;
                        }

                        var iconRaw = sub?.GetValue("DisplayIcon") as string;
                        var exeCandidate = CleanExecutablePath(iconRaw);
                        if (exeCandidate is not null &&
                            TryAddInstalledCandidate(exeCandidate, displayName.Trim(), seenPaths, installed))
                        {
                            continue;
                        }

                        var installLocation = (sub?.GetValue("InstallLocation") as string)?.Trim().Trim('"');
                        if (!string.IsNullOrWhiteSpace(installLocation) && Directory.Exists(installLocation))
                        {
                            var found = FindPrimaryExeInFolder(installLocation, displayName.Trim());
                            if (found is not null)
                            {
                                TryAddInstalledCandidate(found, displayName.Trim(), seenPaths, installed);
                            }
                        }
                    }
                    catch
                    {
                        // Skip restricted uninstall subkeys.
                    }
                }
            }
            catch
            {
                // Skip inaccessible registry views.
            }
        }
    }

    private static string? CleanExecutablePath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim();
        if (trimmed.StartsWith('"'))
        {
            var closeQuote = trimmed.IndexOf('"', 1);
            if (closeQuote > 1)
            {
                trimmed = trimmed[1..closeQuote];
            }
        }
        else
        {
            var commaIdx = trimmed.LastIndexOf(',');
            if (commaIdx > 0)
            {
                trimmed = trimmed[..commaIdx];
            }
        }

        trimmed = Environment.ExpandEnvironmentVariables(trimmed.Trim().Trim('"'));
        return trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? trimmed : null;
    }

    private static string? FindPrimaryExeInFolder(string folder, string displayName)
    {
        try
        {
            var candidates = Directory.GetFiles(folder, "*.exe", SearchOption.TopDirectoryOnly)
                .Where(f =>
                {
                    var name = Path.GetFileNameWithoutExtension(f);
                    return !ShouldSkipAppName(name);
                })
                .ToList();
            if (candidates.Count == 0)
            {
                return null;
            }

            if (candidates.Count == 1)
            {
                return candidates[0];
            }

            var compactDisplay = new string(displayName.Where(char.IsLetterOrDigit).ToArray());
            var matched = candidates.FirstOrDefault(c =>
            {
                var compactExe = new string(Path.GetFileNameWithoutExtension(c).Where(char.IsLetterOrDigit).ToArray());
                return compactExe.Length >= 3 &&
                       compactDisplay.Contains(compactExe, StringComparison.OrdinalIgnoreCase);
            });
            return matched;
        }
        catch
        {
            return null;
        }
    }

    private static bool TryAddInstalledCandidate(
        string? rawPath,
        string? displayName,
        HashSet<string> seenPaths,
        List<RunningAppOption> installed)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return false;
        }

        var normalized = NormalizePathSafe(Environment.ExpandEnvironmentVariables(rawPath));
        if (normalized is null ||
            !normalized.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            !File.Exists(normalized))
        {
            return false;
        }

        var procName = Path.GetFileNameWithoutExtension(normalized);
        if (ShouldSkipAppName(procName) || !seenPaths.Add(normalized))
        {
            return false;
        }

        var cleanTitle = string.IsNullOrWhiteSpace(displayName) ? procName : displayName.Trim();
        installed.Add(new RunningAppOption(procName, normalized, $"[Installed] {cleanTitle} ({procName}.exe)"));
        return true;
    }

    private static bool ShouldSkipAppName(string procName) =>
        string.IsNullOrWhiteSpace(procName) ||
        SelfAndSystemSkip.Contains(procName) ||
        NonAppExecutableSkip.Contains(procName) ||
        procName.StartsWith("coreguard", StringComparison.OrdinalIgnoreCase) ||
        procName.StartsWith("unins", StringComparison.OrdinalIgnoreCase) ||
        procName.Contains("uninstall", StringComparison.OrdinalIgnoreCase);

    private static string? NormalizePathSafe(string rawPath)
    {
        try
        {
            return Path.GetFullPath(rawPath.Trim().Trim('"'));
        }
        catch
        {
            return null;
        }
    }

    private static string? ExtractCommonName(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject))
        {
            return null;
        }

        foreach (var part in subject.Split(','))
        {
            var trimmed = part.Trim();
            if (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                return trimmed[3..].Trim().Trim('"');
            }
        }

        return subject;
    }
}
