using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using CoreGuard.Core.Browsers;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace CoreGuard.Service.Browsers;

/// <summary>
/// Multi-profile Chromium (Chrome/Edge/Brave) and Firefox forced-extension integrity watchdog.
/// Scopes profile scans strictly to the owner SID of running browser processes, verifies
/// non-reparse paths against symlink/junction escapes, and enforces 60s launch / 300s install / 10s termination grace.
/// </summary>
public sealed class BrowserExtensionWatchdogService(ILogger<BrowserExtensionWatchdogService> logger)
{
    private const int MaxProfilesPerBrowser = 16;
    private const uint TokenQuery = 0x0008;
    private const int TokenUser = 1;

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(nint processHandle, uint desiredAccess, out nint tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(nint tokenHandle, int tokenInformationClass, nint tokenInformation, int tokenInformationLength, out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(nint hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_USER
    {
        public nint Sid;
        public uint Attributes;
    }

    private sealed record BrowserSpec(
        ManagedBrowserKind Kind,
        string KindKey,
        string DisplayName,
        string ProcessName,
        string RelativeProfileRoot,
        bool IsFirefox);

    private static readonly BrowserSpec[] Specs =
    [
        new(ManagedBrowserKind.Chrome, "chrome", "Google Chrome", "chrome", @"AppData\Local\Google\Chrome\User Data", false),
        new(ManagedBrowserKind.Edge, "edge", "Microsoft Edge", "msedge", @"AppData\Local\Microsoft\Edge\User Data", false),
        new(ManagedBrowserKind.Brave, "brave", "Brave Browser", "brave", @"AppData\Local\BraveSoftware\Brave-Browser\User Data", false),
        new(ManagedBrowserKind.Firefox, "firefox", "Mozilla Firefox", "firefox", @"AppData\Roaming\Mozilla\Firefox\Profiles", true)
    ];

    private static readonly HashSet<string> SkippedSystemSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-20"
    };

    private readonly BrowserExtensionWatchdogTracker _tracker = new();
    private readonly object _sync = new();

    public BrowserExtensionWatchdogResult Sweep(PolicyConfiguration config, DateTimeOffset nowUtc)
    {
        var bh = config.BrowserHardening;
        if (!bh.ManagedBrowsersEnabled || !bh.ProtectForcedExtensionSettingsOnDisk || bh.ForcedExtensions.Count == 0)
        {
            lock (_sync)
            {
                _tracker.Reset();
            }

            return new BrowserExtensionWatchdogResult([], new HashSet<string>(StringComparer.OrdinalIgnoreCase), []);
        }

        if (!OperatingSystem.IsWindows())
        {
            return new BrowserExtensionWatchdogResult([], new HashSet<string>(StringComparer.OrdinalIgnoreCase), []);
        }

        var activeByKindAndSid = new Dictionary<(string KindKey, string Sid), DateTimeOffset>();
        var earliestStartByKind = new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase);
        foreach (var spec in Specs)
        {
            foreach (var (sid, started) in TryGetRunningBrowserOwners(spec.ProcessName))
            {
                var key = (spec.KindKey, sid);
                if (!activeByKindAndSid.TryGetValue(key, out var cur) || started < cur)
                {
                    activeByKindAndSid[key] = started;
                }

                if (!earliestStartByKind.TryGetValue(spec.KindKey, out var curKind) || started < curKind)
                {
                    earliestStartByKind[spec.KindKey] = started;
                }
            }
        }

        if (activeByKindAndSid.Count == 0)
        {
            lock (_sync)
            {
                _tracker.Reset();
            }

            return new BrowserExtensionWatchdogResult([], new HashSet<string>(StringComparer.OrdinalIgnoreCase), []);
        }

        var profileRootsBySid = EnumerateInteractiveUserProfileRootsBySid();
        var violations = new List<BrowserExtensionViolation>();
        var extensionAddedAtById = new Dictionary<string, DateTimeOffset?>(StringComparer.OrdinalIgnoreCase);

        foreach (var spec in Specs)
        {
            var runningSids = activeByKindAndSid.Keys
                .Where(k => string.Equals(k.KindKey, spec.KindKey, StringComparison.OrdinalIgnoreCase))
                .Select(k => k.Sid)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (runningSids.Count == 0)
            {
                continue;
            }

            var expected = BrowserExtensionWatchdogEvaluator.ResolveExpectedExtensions(bh, spec.Kind);
            if (expected.Count == 0)
            {
                continue;
            }

            foreach (var ext in expected)
            {
                if (!extensionAddedAtById.TryGetValue(ext.ExtensionId, out var cur) ||
                    (ext.AddedAtUtc is not null && (cur is null || ext.AddedAtUtc < cur)))
                {
                    extensionAddedAtById[ext.ExtensionId] = ext.AddedAtUtc;
                }
            }

            foreach (var sid in runningSids)
            {
                if (!profileRootsBySid.TryGetValue(sid, out var userRoot))
                {
                    continue;
                }

                var browserRoot = Path.Combine(userRoot, spec.RelativeProfileRoot);
                if (!Directory.Exists(browserRoot) || !IsSafeNonReparsePath(browserRoot, userRoot))
                {
                    continue;
                }

                if (spec.IsFirefox)
                {
                    InspectFirefoxRoot(spec, sid, browserRoot, expected, violations);
                }
                else
                {
                    InspectChromiumRoot(spec, sid, browserRoot, expected, violations);
                }
            }
        }

        lock (_sync)
        {
            return _tracker.Evaluate(violations, earliestStartByKind, extensionAddedAtById, nowUtc);
        }
    }

    public int TerminateBrowsers(IReadOnlySet<string> browserKinds)
    {
        if (browserKinds.Count == 0 || !OperatingSystem.IsWindows())
        {
            return 0;
        }

        var terminated = 0;
        foreach (var spec in Specs)
        {
            if (!browserKinds.Contains(spec.KindKey))
            {
                continue;
            }

            try
            {
                foreach (var proc in Process.GetProcessesByName(spec.ProcessName))
                {
                    using (proc)
                    {
                        try
                        {
                            proc.Kill(entireProcessTree: true);
                            terminated++;
                        }
                        catch (Exception ex)
                        {
                            logger.LogDebug(ex, "Could not terminate tampered browser {Proc} PID={Pid}.", spec.ProcessName, proc.Id);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Failed enumerating processes for {Proc}.", spec.ProcessName);
            }
        }

        return terminated;
    }

    private void InspectChromiumRoot(
        BrowserSpec spec,
        string ownerSid,
        string userDataDir,
        IReadOnlyList<ExpectedForcedExtension> expected,
        List<BrowserExtensionViolation> violations)
    {
        foreach (var profileDir in DiscoverChromiumProfiles(userDataDir))
        {
            if (!IsSafeNonReparsePath(profileDir, userDataDir))
            {
                continue;
            }

            var profileLabel = $"{ownerSid}:{Path.GetFileName(profileDir)}";
            var prefsPath = Path.Combine(profileDir, "Preferences");
            var securePrefsPath = Path.Combine(profileDir, "Secure Preferences");
            if (!File.Exists(prefsPath) && !File.Exists(securePrefsPath))
            {
                continue;
            }

            var prefsJson = IsSafeNonReparsePath(prefsPath, profileDir) ? TryReadText(prefsPath) : null;
            var securePrefsJson = IsSafeNonReparsePath(securePrefsPath, profileDir) ? TryReadText(securePrefsPath) : null;
            var extensionsDir = Path.Combine(profileDir, "Extensions");

            var found = BrowserExtensionWatchdogEvaluator.InspectChromiumMergedPreferences(
                spec.KindKey,
                spec.DisplayName,
                profileLabel,
                prefsJson,
                securePrefsJson,
                expected,
                extId => IsSafeNonReparsePath(extensionsDir, profileDir) && HasValidChromiumManifest(extensionsDir, extId));
            violations.AddRange(found);
        }
    }

    private void InspectFirefoxRoot(
        BrowserSpec spec,
        string ownerSid,
        string profilesRoot,
        IReadOnlyList<ExpectedForcedExtension> expected,
        List<BrowserExtensionViolation> violations)
    {
        IEnumerable<string> profileDirs;
        try
        {
            profileDirs = Directory.EnumerateDirectories(profilesRoot)
                .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
                .Take(MaxProfilesPerBrowser)
                .ToArray();
        }
        catch
        {
            return;
        }

        foreach (var profileDir in profileDirs)
        {
            if (!IsSafeNonReparsePath(profileDir, profilesRoot))
            {
                continue;
            }

            var extJsonPath = Path.Combine(profileDir, "extensions.json");
            if (!File.Exists(extJsonPath) || !IsSafeNonReparsePath(extJsonPath, profileDir))
            {
                continue;
            }

            var extJson = TryReadText(extJsonPath);
            if (string.IsNullOrWhiteSpace(extJson))
            {
                continue;
            }

            var profileLabel = $"{ownerSid}:{Path.GetFileName(profileDir)}";
            var found = BrowserExtensionWatchdogEvaluator.InspectFirefoxExtensionsJson(
                spec.KindKey,
                spec.DisplayName,
                profileLabel,
                extJson,
                expected);
            violations.AddRange(found);
        }
    }

    private static IReadOnlyList<string> DiscoverChromiumProfiles(string userDataDir)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var localStatePath = Path.Combine(userDataDir, "Local State");
        var localStateJson = TryReadText(localStatePath);
        if (!string.IsNullOrWhiteSpace(localStateJson))
        {
            try
            {
                using var doc = JsonDocument.Parse(localStateJson);
                if (doc.RootElement.TryGetProperty("profile", out var profileElem) &&
                    profileElem.TryGetProperty("info_cache", out var cacheElem) &&
                    cacheElem.ValueKind == JsonValueKind.Object)
                {
                    foreach (var prop in cacheElem.EnumerateObject())
                    {
                        var profName = prop.Name?.Trim() ?? string.Empty;
                        if (profName.Length > 0 &&
                            profName != "." &&
                            profName != ".." &&
                            !profName.Contains("..", StringComparison.Ordinal) &&
                            !profName.Contains(Path.DirectorySeparatorChar) &&
                            !profName.Contains(Path.AltDirectorySeparatorChar))
                        {
                            names.Add(profName);
                        }
                    }
                }
            }
            catch
            {
                // Ignore malformed Local State.
            }
        }

        try
        {
            foreach (var dir in Directory.EnumerateDirectories(userDataDir))
            {
                var name = Path.GetFileName(dir);
                if (string.Equals(name, "Default", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase))
                {
                    names.Add(name);
                }
            }
        }
        catch
        {
            // Ignore enumeration errors.
        }

        return names
            .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
            .Take(MaxProfilesPerBrowser)
            .Select(n => Path.Combine(userDataDir, n))
            .Where(Directory.Exists)
            .ToList();
    }

    private static bool HasValidChromiumManifest(string extensionsDir, string extensionId)
    {
        var extPath = Path.Combine(extensionsDir, extensionId);
        if (!Directory.Exists(extPath) || !IsSafeNonReparsePath(extPath, extensionsDir))
        {
            return false;
        }

        try
        {
            foreach (var versionDir in Directory.EnumerateDirectories(extPath))
            {
                if (!IsSafeNonReparsePath(versionDir, extPath))
                {
                    continue;
                }

                var manifestPath = Path.Combine(versionDir, "manifest.json");
                if (!File.Exists(manifestPath) || !IsSafeNonReparsePath(manifestPath, versionDir))
                {
                    continue;
                }

                var text = TryReadText(manifestPath);
                if (!string.IsNullOrWhiteSpace(text) && text.Contains("\"manifest_version\"", StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }
        catch
        {
            return false;
        }

        return false;
    }

    private static bool IsSafeNonReparsePath(string path, string expectedRoot)
    {
        try
        {
            var fullRoot = Path.GetFullPath(expectedRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var fullPath = Path.GetFullPath(path);
            if (!fullPath.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar), fullRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (File.Exists(fullPath) || Directory.Exists(fullPath))
            {
                var attrs = File.GetAttributes(fullPath);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    return false;
                }
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static Dictionary<string, string> EnumerateInteractiveUserProfileRootsBySid()
    {
        var roots = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var profileListKey = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
                writable: false);
            if (profileListKey is null)
            {
                return roots;
            }

            foreach (var sid in profileListKey.GetSubKeyNames())
            {
                if (SkippedSystemSids.Contains(sid) || !sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                using var userKey = profileListKey.OpenSubKey(sid, writable: false);
                var path = userKey?.GetValue("ProfileImagePath") as string;
                if (!string.IsNullOrWhiteSpace(path))
                {
                    var expanded = Environment.ExpandEnvironmentVariables(path);
                    if (Directory.Exists(expanded))
                    {
                        roots[sid] = expanded;
                    }
                }
            }
        }
        catch
        {
            // Registry read failure on restricted host.
        }

        return roots;
    }

    private static List<(string Sid, DateTimeOffset StartedUtc)> TryGetRunningBrowserOwners(string processName)
    {
        var result = new List<(string Sid, DateTimeOffset StartedUtc)>();
        try
        {
            foreach (var proc in Process.GetProcessesByName(processName))
            {
                using (proc)
                {
                    try
                    {
                        var sid = TryGetProcessOwnerSid(proc);
                        if (string.IsNullOrWhiteSpace(sid))
                        {
                            continue;
                        }

                        var started = new DateTimeOffset(proc.StartTime.ToUniversalTime(), TimeSpan.Zero);
                        result.Add((sid, started));
                    }
                    catch
                    {
                        // Ignore inaccessible process start times or tokens.
                    }
                }
            }
        }
        catch
        {
            // Ignore enumeration failure.
        }

        return result;
    }

    private static string? TryGetProcessOwnerSid(Process proc)
    {
        nint hToken = nint.Zero;
        nint buf = nint.Zero;
        try
        {
            if (!OpenProcessToken(proc.Handle, TokenQuery, out hToken))
            {
                return null;
            }

            GetTokenInformation(hToken, TokenUser, nint.Zero, 0, out var len);
            if (len <= 0)
            {
                return null;
            }

            buf = Marshal.AllocHGlobal(len);
            if (!GetTokenInformation(hToken, TokenUser, buf, len, out _))
            {
                return null;
            }

            var tu = Marshal.PtrToStructure<TOKEN_USER>(buf);
            if (tu.Sid == nint.Zero)
            {
                return null;
            }

            return new SecurityIdentifier(tu.Sid).Value;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (buf != nint.Zero) Marshal.FreeHGlobal(buf);
            if (hToken != nint.Zero) CloseHandle(hToken);
        }
    }

    private static string? TryReadText(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var sr = new StreamReader(fs);
            return sr.ReadToEnd();
        }
        catch
        {
            return null;
        }
    }
}
