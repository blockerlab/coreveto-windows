using System.Diagnostics;
using System.Xml.Linq;
using CoreGuard.Core;
using CoreGuard.Core.Models;
using CoreGuard.Core.Security;
using CoreGuard.Service.Platform;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace CoreGuard.Service.Security;

/// <summary>
/// Enterprise kernel pre-launch AppLocker manager for Windows 10/11 Enterprise, Education, and IoT Enterprise.
/// Gracefully skips Home and Pro editions (local GPO AppLocker is not enforced by AppIDSvc on Home/Pro;
/// WindowsProcessEnforcer handles enforcement on those editions) and preserves existing non-CoreGuard rules.
/// </summary>
public sealed class WindowsAppLockerManager(ILogger<WindowsAppLockerManager> logger)
{
    private const string CurrentVersionKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private static readonly TimeSpan FailureWarnInterval = TimeSpan.FromMinutes(10);
    private string? _lastAppliedXml;
    private bool? _editionSupported;
    private DateTimeOffset _lastFailureWarnUtc = DateTimeOffset.MinValue;

    public string EditionId { get; private set; } = string.Empty;
    public bool LastEnforceSucceeded { get; private set; }

    public void InvalidateCache() => _lastAppliedXml = null;

    public bool IsEditionSupported()
    {
        if (_editionSupported is { } cached)
        {
            return cached;
        }

        try
        {
            using var key = NativeRegistry.LocalMachine().OpenSubKey(CurrentVersionKey, writable: false);
            var editionId = (key?.GetValue("EditionID") as string ?? string.Empty).Trim();
            EditionId = editionId;
            // Local/GPO AppLocker enforcement requires Enterprise, Education, IoTEnterprise, or Windows Server SKUs
            // (Windows 10/11 Home & Pro ignore local GPO AppLocker).
            _editionSupported = !string.IsNullOrEmpty(editionId) &&
                                (editionId.Contains("Enterprise", StringComparison.OrdinalIgnoreCase) ||
                                 editionId.Contains("Education", StringComparison.OrdinalIgnoreCase) ||
                                 editionId.StartsWith("Server", StringComparison.OrdinalIgnoreCase));
            return _editionSupported.Value;
        }
        catch (Exception)
        {
            _editionSupported = false;
            return false;
        }
    }

    public void Reconcile(PolicyConfiguration config, bool isUninstallAuthorized)
    {
        if (!IsEditionSupported())
        {
            LastEnforceSucceeded = false;
            return;
        }

        var effectiveConfig = isUninstallAuthorized
            ? config with { Shields = config.Shields with { AppLocker = new AppLockerOptions() } }
            : config;

        var desiredXml = AppLockerPolicyBuilder.BuildXml(
            effectiveConfig,
            includeProgramFilesX86: Environment.Is64BitOperatingSystem);
        if (string.Equals(desiredXml, _lastAppliedXml, StringComparison.Ordinal))
        {
            return;
        }

        try
        {
            var mergedXml = MergeWithExistingLocalPolicy(desiredXml, isDisabling: !effectiveConfig.Shields.AppLocker.IsEnabled);
            if (mergedXml is null)
            {
                _lastAppliedXml = desiredXml;
                LastEnforceSucceeded = effectiveConfig.Shields.AppLocker.IsEnabled &&
                                       effectiveConfig.Shields.AppLocker.Mode == AppLockerEnforcementMode.Enforce;
                return;
            }

            EnsureAppIdServiceRunning();
            Directory.CreateDirectory(CoreGuardConstants.Paths.ProgramDataRoot);
            var policyFile = Path.Combine(CoreGuardConstants.Paths.ProgramDataRoot, "applocker-policy.xml");
            File.WriteAllText(policyFile, mergedXml);
            try
            {
                var (ok, _, stderr) = RunPowerShell($"Set-AppLockerPolicy -XmlPolicy '{policyFile}'");
                if (!ok)
                {
                    LastEnforceSucceeded = false;
                    throw new InvalidOperationException($"Set-AppLockerPolicy failed: {stderr.Trim()}");
                }

                _lastAppliedXml = desiredXml;
                LastEnforceSucceeded = effectiveConfig.Shields.AppLocker.IsEnabled &&
                                       effectiveConfig.Shields.AppLocker.Mode == AppLockerEnforcementMode.Enforce;
                logger.LogInformation("Reconciled Windows AppLocker policy (Mode={Mode}).",
                    effectiveConfig.Shields.AppLocker.Mode);
            }
            finally
            {
                if (File.Exists(policyFile))
                {
                    File.Delete(policyFile);
                }
            }
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or System.ComponentModel.Win32Exception)
        {
            LastEnforceSucceeded = false;
            logger.LogDebug(ex, "AppLocker PowerShell tooling unavailable on non-Windows host.");
        }
        catch (Exception ex)
        {
            LastEnforceSucceeded = false;
            var now = DateTimeOffset.UtcNow;
            if (now - _lastFailureWarnUtc >= FailureWarnInterval)
            {
                _lastFailureWarnUtc = now;
                logger.LogWarning(ex, "Failed to apply AppLocker policy; falling back to WindowsProcessEnforcer (next warning in 10m).");
            }
            else
            {
                logger.LogDebug(ex, "AppLocker policy apply still failing; using WindowsProcessEnforcer fallback.");
            }
        }
    }

    private static string? MergeWithExistingLocalPolicy(string coreGuardXml, bool isDisabling)
    {
        var (ok, existingRaw, stderr) = RunPowerShell("Get-AppLockerPolicy -Local -Xml");
        if (!ok)
        {
            throw new InvalidOperationException($"Get-AppLockerPolicy failed (aborting merge to protect existing rules): {stderr.Trim()}");
        }

        var incomingDoc = XDocument.Parse(coreGuardXml);

        if (string.IsNullOrWhiteSpace(existingRaw) || !existingRaw.Contains("<AppLockerPolicy", StringComparison.Ordinal))
        {
            return isDisabling ? null : incomingDoc.ToString();
        }

        var existingDoc = XDocument.Parse(existingRaw);
        var existingRoot = existingDoc.Root!;
        var incomingRoot = incomingDoc.Root!;

        // Remove any previous CoreGuard-owned rules before inserting current rules.
        var removedCount = 0;
        foreach (var el in existingRoot.Descendants()
                     .Where(e => ((string?)e.Attribute("Name"))?.StartsWith(AppLockerPolicyBuilder.RuleNamePrefix, StringComparison.Ordinal) == true)
                     .ToList())
        {
            el.Remove();
            removedCount++;
        }

        if (isDisabling)
        {
            if (removedCount == 0)
            {
                // Avoid touching existing non-CoreGuard enterprise policies when CoreGuard has no rules to remove.
                return null;
            }

            // CRITICAL SAFETY: Never leave an empty RuleCollection with EnforcementMode="EnforceRules",
            // which causes Windows AppLocker to default-deny ALL non-admin executable launches!
            foreach (var coll in existingRoot.Elements("RuleCollection").ToList())
            {
                if (!coll.HasElements)
                {
                    coll.SetAttributeValue("EnforcementMode", "NotConfigured");
                }
            }

            return existingDoc.ToString();
        }

        foreach (var inColl in incomingRoot.Elements("RuleCollection"))
        {
            var type = (string?)inColl.Attribute("Type");
            var mode = (string?)inColl.Attribute("EnforcementMode");
            var targetColl = existingRoot.Elements("RuleCollection")
                .FirstOrDefault(c => string.Equals((string?)c.Attribute("Type"), type, StringComparison.OrdinalIgnoreCase));

            if (targetColl is null)
            {
                existingRoot.Add(new XElement(inColl));
            }
            else
            {
                var collHasNonCoreGuardAllow = targetColl.Elements()
                    .Any(e => string.Equals((string?)e.Attribute("Action"), "Allow", StringComparison.OrdinalIgnoreCase));

                if (!string.IsNullOrEmpty(mode) &&
                    (string.Equals(mode, "EnforceRules", StringComparison.OrdinalIgnoreCase) || !collHasNonCoreGuardAllow))
                {
                    targetColl.SetAttributeValue("EnforcementMode", mode);
                }

                foreach (var rule in inColl.Elements())
                {
                    // Do not inject a blanket Allow * rule if enterprise allowlist rules already exist in this RuleCollection.
                    if (collHasNonCoreGuardAllow &&
                        ((string?)rule.Attribute("Name"))?.Contains("Blocklist Mode", StringComparison.OrdinalIgnoreCase) == true)
                    {
                        continue;
                    }

                    targetColl.Add(new XElement(rule));
                }
            }
        }

        return existingDoc.ToString();
    }

    private static void EnsureAppIdServiceRunning()
    {
        var scExe = Path.Combine(Environment.SystemDirectory, "sc.exe");
        RunProcess(scExe, "config AppIDSvc start= auto");
        RunProcess(scExe, "start AppIDSvc");
    }

    private static (bool Success, string Stdout, string Stderr) RunPowerShell(string script)
    {
        var psExe = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = psExe,
            Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script}\"",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        });
        if (proc is null)
        {
            return (false, string.Empty, "Failed to launch powershell.exe.");
        }

        // Drain both stdout and stderr concurrently to prevent pipe buffer deadlocks.
        CoreGuard.Service.Processes.WindowsProcessEnforcer.RegisterServiceOwnedPid(proc.Id);
        try
        {
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();

            if (!proc.WaitForExit(15_000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
                return (false, string.Empty, "PowerShell AppLocker command timed out after 15s.");
            }

            Task.WaitAll([stdoutTask, stderrTask], millisecondsTimeout: 2_000);
            var stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : string.Empty;
            var stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : string.Empty;
            return (proc.ExitCode == 0, stdout, stderr);
        }
        finally
        {
            CoreGuard.Service.Processes.WindowsProcessEnforcer.UnregisterServiceOwnedPid(proc.Id);
        }
    }

    private static void RunProcess(string file, string args)
    {
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = file,
            Arguments = args,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        });
        if (proc is null) return;
        CoreGuard.Service.Processes.WindowsProcessEnforcer.RegisterServiceOwnedPid(proc.Id);
        try
        {
            var o = proc.StandardOutput.ReadToEndAsync();
            var e = proc.StandardError.ReadToEndAsync();
            proc.WaitForExit(5000);
            Task.WaitAll([o, e], millisecondsTimeout: 1000);
        }
        finally
        {
            CoreGuard.Service.Processes.WindowsProcessEnforcer.UnregisterServiceOwnedPid(proc.Id);
        }
    }
}
