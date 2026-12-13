using System.Diagnostics;
using System.Security.Cryptography;
using System.Xml.Linq;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using CoreGuard.Service.Platform;
using CoreGuard.Service.Security;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Processes;

/// <summary>
/// Elevated LocalSystem Machine Baseline Builder running inside CoreGuard.Service.
/// Inventories Session 0 Windows services, running/elevated helpers, MSIX packages under WindowsApps,
/// %ProgramFiles% / %ProgramFiles(x86)% dedicated app roots, and Scheduled Tasks into deterministic
/// grouped AppTrustRule candidates (msix:, folder:, pubprod:, binary:) so users can review a clean
/// machine baseline before switching Smart Quarantine / Block Unsigned to Enforce.
/// </summary>
public sealed class SystemMachineBaselineBuilder(
    AuthenticodeVerifier authenticodeVerifier,
    ILogger<SystemMachineBaselineBuilder> logger)
{
    public SystemBaselineScanResultDto ScanBaseline(PolicyConfiguration currentConfig, CancellationToken cancellationToken)
    {
        var byGroupKey = new Dictionary<string, BaselineAppCandidate>(StringComparer.OrdinalIgnoreCase);
        var existingTrustKeys = currentConfig.AppBlocker.AppTrustRules
            .Select(r => r.CanonicalKey)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var servicesScanned = 0;
        var msixScanned = 0;
        var programFilesScanned = 0;
        var scheduledTasksScanned = 0;

        if (!OperatingSystem.IsWindows())
        {
            return new SystemBaselineScanResultDto([], 0, 0, 0, 0, DateTimeOffset.UtcNow);
        }

        void TryAddExecutable(string? rawExePath, string sourceCategory, string? explicitPfn = null)
        {
            if (cancellationToken.IsCancellationRequested || string.IsNullOrWhiteSpace(rawExePath))
            {
                return;
            }

            var exePath = ExtractExecutablePathFromCommand(rawExePath);
            if (string.IsNullOrWhiteSpace(exePath))
            {
                return;
            }

            exePath = AppGroupKeyBuilder.NormalizePath(exePath);
            if (!exePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            // Skip authentic %SystemRoot% binaries and CoreGuard's own binaries (already unconditionally exempt at Tier 0).
            if (ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(exePath) ||
                exePath.Contains(@"\Program Files\CoreGuard\", StringComparison.OrdinalIgnoreCase) ||
                exePath.Contains(@"\Program Files (x86)\CoreGuard\", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(exePath);
            if (!File.Exists(ioPath))
            {
                return;
            }

            var pfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(explicitPfn, exePath);
            // Skip Microsoft inbox Store packages already unconditionally exempt at Tier 0.
            if (!string.IsNullOrWhiteSpace(pfn) &&
                (pfn.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase) ||
                 pfn.StartsWith("MicrosoftWindows.", StringComparison.OrdinalIgnoreCase) ||
                 pfn.StartsWith("MicrosoftCorporationII.", StringComparison.OrdinalIgnoreCase)) &&
                (pfn.EndsWith("_8wekyb3d8bbwe", StringComparison.OrdinalIgnoreCase) ||
                 pfn.EndsWith("_cw5n1h2txyewy", StringComparison.OrdinalIgnoreCase) ||
                 pfn.EndsWith("_p2npbhjsxmrez", StringComparison.OrdinalIgnoreCase) ||
                 pfn.EndsWith("_kzf8qxf38zg5c", StringComparison.OrdinalIgnoreCase)))
            {
                return;
            }

            string? productName = null;
            string? fileDesc = null;
            try
            {
                var vi = FileVersionInfo.GetVersionInfo(ioPath);
                productName = vi.ProductName;
                fileDesc = vi.FileDescription;
            }
            catch
            {
                // Ignore inaccessible version info.
            }

            var sig = authenticodeVerifier.VerifyFile(exePath, pfn);
            if (sig.Status == SignatureVerificationStatus.Tampered)
            {
                // Never recommend trusting a cryptographically tampered, revoked, or untrusted-signature binary.
                return;
            }

            var signerCn = AppGroupKeyBuilder.ExtractSignerCommonName(sig.SignerSubject);
            var procName = Path.GetFileNameWithoutExtension(exePath);

            var probeInfo = new ProcessInspectionInfo(
                ProcessId: 0,
                ProcessName: procName,
                ExecutablePath: exePath,
                FileDescription: fileDesc,
                ProductName: productName,
                AuthenticodeSigner: sig.SignerSubject,
                AuthenticodeThumbprint: sig.ThumbprintSha1,
                PackageFamilyName: pfn,
                SignatureStatus: sig.Status);

            var groupKey = AppGroupKeyBuilder.ComputeGroupKey(probeInfo);
            var folderCandidateUserWritableUnsigned =
                groupKey.StartsWith("folder:", StringComparison.OrdinalIgnoreCase) &&
                sig.Status != SignatureVerificationStatus.Valid &&
                AppGroupKeyBuilder.IsUserWritableInstallFolder(groupKey["folder:".Length..]);

            if (groupKey.StartsWith("binary:", StringComparison.OrdinalIgnoreCase) || folderCandidateUserWritableUnsigned)
            {
                var computedSha256 = TryComputeSha256(exePath);
                if (!string.IsNullOrWhiteSpace(computedSha256))
                {
                    probeInfo = probeInfo with { Sha256Hash = computedSha256 };
                    groupKey = folderCandidateUserWritableUnsigned
                        ? $"binary:{computedSha256}"
                        : AppGroupKeyBuilder.ComputeGroupKey(probeInfo);
                }
            }

            if (byGroupKey.ContainsKey(groupKey))
            {
                return;
            }

            var derived = DeriveSuggestedTrustRule(groupKey, probeInfo, signerCn, pfn);
            if (derived is null)
            {
                return;
            }

            var (scope, value) = derived.Value;
            var canonicalKey = new AppTrustRule
            {
                Scope = scope,
                Value = value,
                DisplayName = procName,
                PinnedSignerCn = scope == AppTrustScope.InstallFolder && sig.Status == SignatureVerificationStatus.Valid ? signerCn : null
            }.CanonicalKey;

            var alreadyTrusted = existingTrustKeys.Contains(canonicalKey) ||
                currentConfig.AppBlocker.AppTrustRules.Any(r => ProcessPolicyEvaluator.MatchesAppTrustRule(probeInfo, r)) ||
                currentConfig.AppBlocker.ApprovedAppIdentifiers.Any(a =>
                    a.Contains(exePath, StringComparison.OrdinalIgnoreCase));

            var displayName = AppGroupKeyBuilder.ResolveFriendlyDisplayName(probeInfo);
            byGroupKey[groupKey] = new BaselineAppCandidate
            {
                GroupKey = groupKey,
                SuggestedScope = scope,
                Value = value,
                DisplayName = displayName,
                SourceCategory = sourceCategory,
                SampleExecutablePath = exePath,
                SignerCn = signerCn,
                ProductName = productName?.Trim(),
                PackageFamilyName = pfn,
                SignatureStatus = sig.Status,
                AlreadyTrusted = alreadyTrusted
            };
        }

        // 1. Session 0 Windows Services (HKLM\SYSTEM\CurrentControlSet\Services\*)
        try
        {
            using var servicesKey = NativeRegistry.LocalMachine().OpenSubKey(@"SYSTEM\CurrentControlSet\Services", writable: false);
            if (servicesKey is not null)
            {
                foreach (var svcName in servicesKey.GetSubKeyNames())
                {
                    if (cancellationToken.IsCancellationRequested) break;
                    try
                    {
                        using var sub = servicesKey.OpenSubKey(svcName, writable: false);
                        var imagePath = sub?.GetValue("ImagePath")?.ToString();
                        if (!string.IsNullOrWhiteSpace(imagePath))
                        {
                            servicesScanned++;
                            TryAddExecutable(imagePath, "Windows Service");
                        }
                    }
                    catch
                    {
                        // Skip restricted service keys.
                    }
                }
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Baseline scan: Windows Services registry scan failed.");
        }

        // 2. Running / Elevated Processes across all sessions
        try
        {
            foreach (var proc in Process.GetProcesses())
            {
                using (proc)
                {
                    if (cancellationToken.IsCancellationRequested || proc.Id <= 4 || proc.Id == Environment.ProcessId)
                    {
                        continue;
                    }

                    try
                    {
                        var path = WindowsProcessEnforcer.TryQueryProcessImagePath(proc.Id) ?? proc.MainModule?.FileName;
                        if (!string.IsNullOrWhiteSpace(path))
                        {
                            TryAddExecutable(path, "Running Process");
                        }
                    }
                    catch
                    {
                        // Skip PPL / exiting processes.
                    }
                }
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Baseline scan: running process scan failed.");
        }

        // 3. Installed third-party MSIX Packages under %ProgramFiles%\WindowsApps
        try
        {
            var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var windowsApps = Path.Combine(string.IsNullOrWhiteSpace(pf) ? @"C:\Program Files" : pf, "WindowsApps");
            if (Directory.Exists(windowsApps))
            {
                foreach (var pkgDir in Directory.EnumerateDirectories(windowsApps))
                {
                    if (cancellationToken.IsCancellationRequested) break;
                    var folderName = Path.GetFileName(pkgDir);
                    if (string.IsNullOrWhiteSpace(folderName) ||
                        folderName.Equals("Deleted", StringComparison.OrdinalIgnoreCase) ||
                        folderName.Equals("Merged", StringComparison.OrdinalIgnoreCase) ||
                        folderName.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase) ||
                        folderName.StartsWith("MicrosoftWindows.", StringComparison.OrdinalIgnoreCase) ||
                        folderName.StartsWith("MicrosoftCorporationII.", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    msixScanned++;
                    try
                    {
                        var sampleExe = Directory.EnumerateFiles(pkgDir, "*.exe", SearchOption.TopDirectoryOnly).FirstOrDefault() ??
                                        Directory.EnumerateDirectories(pkgDir)
                                            .Take(6)
                                            .SelectMany(d => SafeEnumerateExes(d))
                                            .FirstOrDefault();
                        if (!string.IsNullOrWhiteSpace(sampleExe))
                        {
                            TryAddExecutable(sampleExe, "MSIX Package");
                        }
                    }
                    catch
                    {
                        // Skip restricted package directories.
                    }
                }
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Baseline scan: WindowsApps scan failed.");
        }

        // 4. Dedicated app roots in %ProgramFiles% and %ProgramFiles(x86)%
        var pfRoots = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
        }
        .Where(p => !string.IsNullOrWhiteSpace(p))
        .Distinct(StringComparer.OrdinalIgnoreCase);

        foreach (var root in pfRoots)
        {
            if (cancellationToken.IsCancellationRequested || !Directory.Exists(root)) continue;
            try
            {
                foreach (var appDir in Directory.EnumerateDirectories(root))
                {
                    if (cancellationToken.IsCancellationRequested) break;
                    var dirName = Path.GetFileName(appDir);
                    if (string.IsNullOrWhiteSpace(dirName) ||
                        dirName.Equals("Common Files", StringComparison.OrdinalIgnoreCase) ||
                        dirName.Equals("WindowsApps", StringComparison.OrdinalIgnoreCase) ||
                        dirName.Equals("ModifiableWindowsApps", StringComparison.OrdinalIgnoreCase) ||
                        dirName.Equals("CoreGuard", StringComparison.OrdinalIgnoreCase) ||
                        dirName.Equals("Windows Defender", StringComparison.OrdinalIgnoreCase) ||
                        dirName.Equals("WindowsPowerShell", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    programFilesScanned++;
                    var directExe = SafeEnumerateExes(appDir).FirstOrDefault();
                    if (!string.IsNullOrWhiteSpace(directExe))
                    {
                        TryAddExecutable(directExe, "Program Files");
                    }

                    // Also inspect 2nd-level vendor folders (e.g. Program Files\JetBrains\Rider\bin\*.exe)
                    foreach (var subDir in SafeEnumerateSubDirs(appDir).Take(12))
                    {
                        var subExe = SafeEnumerateExes(subDir).FirstOrDefault() ??
                                     SafeEnumerateSubDirs(subDir).Take(4).SelectMany(SafeEnumerateExes).FirstOrDefault();
                        if (!string.IsNullOrWhiteSpace(subExe))
                        {
                            TryAddExecutable(subExe, "Program Files");
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "Baseline scan: Program Files scan failed for {Root}.", root);
            }
        }

        // 5. Scheduled Tasks (%SystemRoot%\System32\Tasks XML definitions)
        try
        {
            var tasksDir = Path.Combine(Environment.SystemDirectory, "Tasks");
            if (Directory.Exists(tasksDir))
            {
                foreach (var taskFile in SafeEnumerateFilesRecursive(tasksDir, maxFiles: 300))
                {
                    if (cancellationToken.IsCancellationRequested) break;
                    scheduledTasksScanned++;
                    try
                    {
                        var doc = XDocument.Load(taskFile);
                        foreach (var cmdEl in doc.Descendants().Where(e => e.Name.LocalName.Equals("Command", StringComparison.OrdinalIgnoreCase)))
                        {
                            var cmd = cmdEl.Value?.Trim();
                            if (!string.IsNullOrWhiteSpace(cmd))
                            {
                                TryAddExecutable(cmd, "Scheduled Task");
                            }
                        }
                    }
                    catch
                    {
                        // Ignore unreadable or non-XML task files.
                    }
                }
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Baseline scan: Scheduled Tasks scan failed.");
        }

        var sorted = byGroupKey.Values
            .OrderBy(c => c.AlreadyTrusted)
            .ThenBy(c => c.SourceCategory, StringComparer.OrdinalIgnoreCase)
            .ThenBy(c => c.DisplayName, StringComparer.OrdinalIgnoreCase)
            .Take(256)
            .ToList();

        return new SystemBaselineScanResultDto(
            Candidates: sorted,
            ServicesScanned: servicesScanned,
            MsixScanned: msixScanned,
            ProgramFilesScanned: programFilesScanned,
            ScheduledTasksScanned: scheduledTasksScanned,
            ScannedAtUtc: DateTimeOffset.UtcNow);
    }

    private static (AppTrustScope Scope, string Value)? DeriveSuggestedTrustRule(
        string groupKey,
        ProcessInspectionInfo info,
        string? signerCn,
        string? pfn)
    {
        if (groupKey.StartsWith("msix:", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(pfn))
        {
            return (AppTrustScope.MsixPackage, pfn);
        }

        if (groupKey.StartsWith("folder:", StringComparison.OrdinalIgnoreCase))
        {
            var folder = groupKey["folder:".Length..];
            if (AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(folder) &&
                !(info.EffectiveSignatureStatus != SignatureVerificationStatus.Valid &&
                  AppGroupKeyBuilder.IsUserWritableInstallFolder(folder)))
            {
                return (AppTrustScope.InstallFolder, folder);
            }
        }

        if (groupKey.StartsWith("pubprod:", StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(signerCn) &&
            !string.IsNullOrWhiteSpace(info.ProductName))
        {
            return (AppTrustScope.PublisherAndProduct, $"{signerCn}|{info.ProductName.Trim()}");
        }

        if (!string.IsNullOrWhiteSpace(info.Sha256Hash) &&
            AppGroupKeyBuilder.IsValidExactBinaryHashValue(info.Sha256Hash))
        {
            return (AppTrustScope.ExactBinaryHash, info.Sha256Hash.Trim().ToLowerInvariant());
        }

        // Never fall back to binary:path: — fail closed when cryptographic identity cannot be computed.
        return null;
    }

    private static string? TryComputeSha256(string exePath)
    {
        try
        {
            var ioPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(exePath, minLength: 0);
            using var fs = new FileStream(ioPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length > 256L * 1024 * 1024)
            {
                return null;
            }

            using var sha = SHA256.Create();
            return Convert.ToHexString(sha.ComputeHash(fs)).ToLowerInvariant();
        }
        catch
        {
            return null;
        }
    }

    private static string? ExtractExecutablePathFromCommand(string raw)
    {
        var expanded = Environment.ExpandEnvironmentVariables(raw.Trim());
        if (string.IsNullOrWhiteSpace(expanded))
        {
            return null;
        }

        if (expanded.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            expanded = expanded[4..];
        }
        else if (expanded.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
        {
            var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            expanded = Path.Combine(string.IsNullOrWhiteSpace(winDir) ? @"C:\Windows" : winDir, expanded[@"\SystemRoot\".Length..]);
        }

        if (expanded.StartsWith('"'))
        {
            var endQuote = expanded.IndexOf('"', 1);
            if (endQuote > 1)
            {
                return expanded[1..endQuote];
            }
        }

        var exeIdx = expanded.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIdx > 0)
        {
            return expanded[..(exeIdx + 4)].Trim('"');
        }

        return null;
    }

    private static IEnumerable<string> SafeEnumerateExes(string dir)
    {
        try
        {
            return Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly).Take(16).ToList();
        }
        catch
        {
            return [];
        }
    }

    private static IEnumerable<string> SafeEnumerateSubDirs(string dir)
    {
        try
        {
            return Directory.EnumerateDirectories(dir).Take(24).ToList();
        }
        catch
        {
            return [];
        }
    }

    private static IEnumerable<string> SafeEnumerateFilesRecursive(string root, int maxFiles)
    {
        var results = new List<string>();
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0 && results.Count < maxFiles)
        {
            var dir = stack.Pop();
            try
            {
                foreach (var file in Directory.EnumerateFiles(dir))
                {
                    results.Add(file);
                    if (results.Count >= maxFiles) break;
                }

                foreach (var sub in Directory.EnumerateDirectories(dir))
                {
                    // Skip built-in Microsoft\Windows task definitions to stay focused on third-party/user tasks.
                    if (sub.EndsWith(@"\Tasks\Microsoft", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    stack.Push(sub);
                }
            }
            catch
            {
                // Skip restricted task folders.
            }
        }

        return results;
    }
}
