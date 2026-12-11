using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using CoreGuard.Core;
using Microsoft.Win32;

namespace CoreGuard.Service.Security;

/// <summary>
/// Executed out-of-process as NT AUTHORITY\SYSTEM from the hardened staging directory
/// (`CoreGuard.Service.exe --apply-staged-update ...`) to atomically swap verified
/// Service/Agent/App directories without disabling Watchdog, recovery, or Service DACL hardening.
/// </summary>
public static class StagedUpdateApplier
{
    private const string InnoUninstallKeyPath =
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{8E7B42A1-4D9C-4E12-9B3C-6F1C9D4A2E71}_is1";
    private const string UpdateInProgressMutexName = @"Global\CoreGuardStagedUpdateInProgress";

    public static int Run(string[] args)
    {
        var updatesRoot = GetUpdatesRootPath();
        Directory.CreateDirectory(updatesRoot);
        ApplySystemOnlyDirectoryAcl(updatesRoot);
        var logPath = Path.Combine(updatesRoot, "last-update.log");

        void Log(string line)
        {
            var msg = $"[{DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm:ss}Z] {line}{Environment.NewLine}";
            try
            {
                File.AppendAllText(logPath, msg);
            }
            catch
            {
                // Ignore logging write errors during swap.
            }
        }

        try
        {
            if (!OperatingSystem.IsWindows())
            {
                Log("Refused: non-Windows platform.");
                return 2;
            }

            using var identity = WindowsIdentity.GetCurrent();
            if (identity.User is null || !identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid))
            {
                Log($"Refused: caller is '{identity.Name}', must be NT AUTHORITY\\SYSTEM.");
                return 3;
            }

            if (!TryGetArg(args, "--source", out var sourceArg) ||
                !TryGetArg(args, "--target", out var targetArg) ||
                !TryGetArg(args, "--version", out var versionArg))
            {
                Log("Refused: missing required --source, --target, or --version argument.");
                return 2;
            }

            var dataRoot = GetCoreGuardDataRootPath();
            var stageRoot = Path.Combine(updatesRoot, "stage");
            EnsureNoReparsePoint(dataRoot);
            EnsureNoReparsePoint(updatesRoot);
            EnsureNoReparsePoint(stageRoot);

            var stageRootPrefix = Path.GetFullPath(stageRoot)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var sourceFull = Path.GetFullPath(sourceArg)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (!sourceFull.StartsWith(stageRootPrefix, StringComparison.OrdinalIgnoreCase) ||
                !Directory.Exists(sourceFull))
            {
                Log($"Refused: source '{sourceFull}' is not inside '{stageRootPrefix}'.");
                return 4;
            }

            EnsureNoReparsePoint(sourceFull);
            var targetFull = Path.GetFullPath(targetArg)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (!Directory.Exists(targetFull))
            {
                Log($"Refused: target '{targetFull}' does not exist.");
                return 5;
            }

            EnsureNoReparsePoint(targetFull);
            if (!ValidateServiceInstallRootMatches(targetFull))
            {
                Log($"Refused: target '{targetFull}' does not match CoreGuardService ImagePath.");
                return 6;
            }

            var backupRoot = Path.Combine(targetFull, ".__cgbackup-" + DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss"));
            foreach (var staleDir in Directory.EnumerateDirectories(targetFull, ".__cgbackup-*"))
            {
                try { Directory.Delete(staleDir, recursive: true); } catch { /* Best-effort stale backup cleanup */ }
            }

            Directory.CreateDirectory(backupRoot);
            ApplySystemOnlyDirectoryAcl(backupRoot);

            Mutex? updateMutex = null;
            try
            {
                updateMutex = new Mutex(initiallyOwned: true, UpdateInProgressMutexName, out _);
            }
            catch
            {
                // Best-effort cross-process watchdog suppression mutex.
            }

            Log($"Starting atomic staged update to v{versionArg}: '{sourceFull}' -> '{targetFull}'.");

            // 1. Pre-copy verified components into staging folders inside targetFull BEFORE stopping the service
            //    so directory ACLs inherit targetFull (SYSTEM:F, Admins:RX, Users:RX) and final swap takes milliseconds.
            var stagedPairs = new List<(string Name, string NewTempDir, string LiveDir, string BackupDir)>();
            foreach (var dirName in new[] { "Service", "Agent", "App" })
            {
                var srcSub = Path.Combine(sourceFull, dirName);
                var liveSub = Path.Combine(targetFull, dirName);
                var newTempSub = Path.Combine(targetFull, $"{dirName}.__cgupdate");
                var backupSub = Path.Combine(backupRoot, dirName);

                if (Directory.Exists(newTempSub))
                {
                    Directory.Delete(newTempSub, recursive: true);
                }

                CopyDirectoryPreservingTargetInheritance(srcSub, newTempSub);
                stagedPairs.Add((dirName, newTempSub, liveSub, backupSub));
            }

            // 2. Disable crash-recovery restart & stop CoreGuardService cleanly via SCM as SYSTEM
            //    (so a lingering force-kill cannot trigger SCM restart/1000 mid-swap).
            var failureActionsSuspended = false;
            void EnsureFailureActionsRestored()
            {
                if (failureActionsSuspended)
                {
                    RunScCommand($"failure {CoreGuardConstants.ServiceName} reset= 86400 actions= restart/1000/restart/1000/restart/5000");
                    failureActionsSuspended = false;
                }
            }

            if (RunScCommand($"failure {CoreGuardConstants.ServiceName} reset= 0 actions= \"\""))
            {
                failureActionsSuspended = true;
            }

            StopServiceAndWait(CoreGuardConstants.ServiceName, TimeSpan.FromSeconds(15), Log);
            WaitForProcessExit("CoreGuard.Service", excludePid: Environment.ProcessId, TimeSpan.FromSeconds(25), Log);

            // Ensure Session 1 UI / Agent release all DLL locks inside App\ and Agent\.
            KillOtherProcesses("CoreGuard.Agent", Log);
            KillOtherProcesses("CoreGuard.App", Log);
            WaitForProcessExit("CoreGuard.Agent", excludePid: Environment.ProcessId, TimeSpan.FromSeconds(8), Log);
            WaitForProcessExit("CoreGuard.App", excludePid: Environment.ProcessId, TimeSpan.FromSeconds(8), Log);

            // 3. Swap directories with full transactional rollback.
            var movedLiveToBackup = new List<(string Name, string LiveDir, string BackupDir, string NewTempDir)>();
            try
            {
                foreach (var (name, newTempDir, liveDir, backupDir) in stagedPairs)
                {
                    if (Directory.Exists(liveDir))
                    {
                        MoveDirectoryWithRetries(liveDir, backupDir);
                        movedLiveToBackup.Add((name, liveDir, backupDir, newTempDir));
                    }
                    else
                    {
                        movedLiveToBackup.Add((name, liveDir, string.Empty, newTempDir));
                    }

                    MoveDirectoryWithRetries(newTempDir, liveDir);
                }

                var srcLicense = Path.Combine(sourceFull, "LICENSE");
                if (File.Exists(srcLicense))
                {
                    File.Copy(srcLicense, Path.Combine(targetFull, "LICENSE"), overwrite: true);
                }

                UpdateInnoUninstallVersionIfPresent(versionArg, Log);

                // 4. Restore SCM crash recovery & restart CoreGuardService (new binary!) while Service DACL stays locked.
                EnsureFailureActionsRestored();
                if (!StartServiceAndWait(CoreGuardConstants.ServiceName, TimeSpan.FromSeconds(25), Log))
                {
                    throw new InvalidOperationException("Updated CoreGuardService failed to reach Running state within 25s.");
                }

                Log($"Update to v{versionArg} succeeded and CoreGuardService is Running.");
                try { Directory.Delete(backupRoot, recursive: true); } catch { /* Best effort cleanup */ }
                return 0;
            }
            catch (Exception swapEx)
            {
                Log($"SWAP FAILED, rolling back: {swapEx}");
                StopServiceAndWait(CoreGuardConstants.ServiceName, TimeSpan.FromSeconds(15), Log);
                WaitForProcessExit("CoreGuard.Service", excludePid: Environment.ProcessId, TimeSpan.FromSeconds(10), Log);

                foreach (var (_, liveDir, backupDir, _) in movedLiveToBackup.AsEnumerable().Reverse())
                {
                    try
                    {
                        if (Directory.Exists(liveDir))
                        {
                            Directory.Delete(liveDir, recursive: true);
                        }
                        if (!string.IsNullOrEmpty(backupDir) && Directory.Exists(backupDir))
                        {
                            MoveDirectoryWithRetries(backupDir, liveDir);
                        }
                    }
                    catch (Exception rbEx)
                    {
                        Log($"Rollback error on {liveDir}: {rbEx.Message}");
                    }
                }

                EnsureFailureActionsRestored();
                StartServiceAndWait(CoreGuardConstants.ServiceName, TimeSpan.FromSeconds(15), Log);
                return 1;
            }
            finally
            {
                EnsureFailureActionsRestored();
                foreach (var (_, newTempDir, _, _) in stagedPairs)
                {
                    try { if (Directory.Exists(newTempDir)) Directory.Delete(newTempDir, recursive: true); } catch { }
                }

                try { updateMutex?.ReleaseMutex(); } catch { }
                updateMutex?.Dispose();
            }
        }
        catch (Exception ex)
        {
            Log($"FATAL update error: {ex}");
            return 1;
        }
    }

    public static string GetCoreGuardDataRootPath() =>
        CoreGuardConstants.Paths.ProgramDataRoot;

    public static string GetUpdatesRootPath() =>
        Path.Combine(GetCoreGuardDataRootPath(), "updates");

    public static void EnsureNoReparsePoint(string path)
    {
        if (!Directory.Exists(path) && !File.Exists(path))
        {
            return;
        }

        var attrs = File.GetAttributes(path);
        if ((attrs & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidOperationException($"Refused reparse point / symlink at '{path}'.");
        }
    }

    public static void ApplySystemOnlyDirectoryAcl(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var info = new DirectoryInfo(path);
        var sec = info.GetAccessControl();
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (FileSystemAccessRule existing in sec.GetAccessRules(true, false, typeof(SecurityIdentifier)))
        {
            sec.RemoveAccessRule(existing);
        }

        sec.AddAccessRule(new FileSystemAccessRule(
            systemSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        info.SetAccessControl(sec);
    }

    private static bool ValidateServiceInstallRootMatches(string targetFull)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{CoreGuardConstants.ServiceName}");
            var imagePath = key?.GetValue("ImagePath") as string;
            if (!string.IsNullOrWhiteSpace(imagePath))
            {
                var trimmed = imagePath.Trim().Trim('"');
                var expectedExe = Path.Combine(targetFull, "Service", "CoreGuard.Service.exe");
                if (string.Equals(Path.GetFullPath(trimmed), Path.GetFullPath(expectedExe), StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }
        catch
        {
            // Fallback below.
        }

        return File.Exists(Path.Combine(targetFull, "Service", "CoreGuard.Service.exe"));
    }

    private static void CopyDirectoryPreservingTargetInheritance(string sourceDir, string destDir)
    {
        EnsureNoReparsePoint(sourceDir);
        Directory.CreateDirectory(destDir);

        foreach (var file in Directory.GetFiles(sourceDir))
        {
            EnsureNoReparsePoint(file);
            var destFile = Path.Combine(destDir, Path.GetFileName(file));
            File.Copy(file, destFile, overwrite: true);
        }

        foreach (var sub in Directory.GetDirectories(sourceDir))
        {
            EnsureNoReparsePoint(sub);
            var destSub = Path.Combine(destDir, Path.GetFileName(sub));
            CopyDirectoryPreservingTargetInheritance(sub, destSub);
        }
    }

    private static void MoveDirectoryWithRetries(string src, string dst)
    {
        var sameRoot = string.Equals(
            Path.GetPathRoot(Path.GetFullPath(src)),
            Path.GetPathRoot(Path.GetFullPath(dst)),
            StringComparison.OrdinalIgnoreCase);

        if (!sameRoot)
        {
            CopyDirectoryPreservingTargetInheritance(src, dst);
            Directory.Delete(src, recursive: true);
            return;
        }

        Exception? last = null;
        for (var i = 0; i < 15; i++)
        {
            try
            {
                Directory.Move(src, dst);
                return;
            }
            catch (IOException ex) when (i == 0 && !Directory.Exists(dst))
            {
                last = ex;
                Thread.Sleep(250);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                last = ex;
                Thread.Sleep(250);
            }
        }

        try
        {
            CopyDirectoryPreservingTargetInheritance(src, dst);
            Directory.Delete(src, recursive: true);
            return;
        }
        catch
        {
            // Fall through and throw original move failure if cross-volume copy also failed.
        }

        throw last ?? new IOException($"Failed to move '{src}' to '{dst}'.");
    }

    public static int EnsureServiceRunning()
    {
        if (!OperatingSystem.IsWindows())
        {
            return 0;
        }

        if (Mutex.TryOpenExisting(UpdateInProgressMutexName, out var activeUpdateMutex))
        {
            activeUpdateMutex.Dispose();
            return 0;
        }

        for (var attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                using var sc = new ServiceController(CoreGuardConstants.ServiceName);
                ServiceControllerStatus status;
                try
                {
                    status = sc.Status;
                }
                catch (InvalidOperationException) when (attempt == 0)
                {
                    if (TryRegisterSelfService())
                    {
                        continue;
                    }

                    return 1;
                }

                if (sc.StartType == ServiceStartMode.Disabled)
                {
                    RunScCommand($"config {CoreGuardConstants.ServiceName} start= auto");
                    sc.Refresh();
                }

                switch (status)
                {
                    case ServiceControllerStatus.Running:
                        return 0;

                    case ServiceControllerStatus.StartPending:
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                        if (sc.Status == ServiceControllerStatus.Running)
                        {
                            return 0;
                        }
                        break;

                    case ServiceControllerStatus.Paused:
                    case ServiceControllerStatus.PausePending:
                        if (status == ServiceControllerStatus.PausePending)
                        {
                            sc.WaitForStatus(ServiceControllerStatus.Paused, TimeSpan.FromSeconds(10));
                        }
                        sc.Continue();
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                        if (sc.Status == ServiceControllerStatus.Running)
                        {
                            return 0;
                        }
                        break;

                    case ServiceControllerStatus.StopPending:
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15));
                        StartServiceRecoveringDisabled(sc);
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                        if (sc.Status == ServiceControllerStatus.Running)
                        {
                            return 0;
                        }
                        break;

                    default:
                        StartServiceRecoveringDisabled(sc);
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                        if (sc.Status == ServiceControllerStatus.Running)
                        {
                            return 0;
                        }
                        break;
                }
            }
            catch (Exception ex) when (ex is System.ServiceProcess.TimeoutException or InvalidOperationException)
            {
                // Retry once after transient SCM / cold-start delay.
            }
            catch
            {
                return 1;
            }

            if (attempt == 0)
            {
                Thread.Sleep(1000);
            }
        }

        return 1;
    }

    private static void StartServiceRecoveringDisabled(ServiceController sc)
    {
        try
        {
            sc.Start();
        }
        catch (InvalidOperationException ex) when (ex.InnerException is System.ComponentModel.Win32Exception { NativeErrorCode: 1058 })
        {
            RunScCommand($"config {CoreGuardConstants.ServiceName} start= auto");
            sc.Refresh();
            sc.Start();
        }
    }

    private static bool TryRegisterSelfService()
    {
        var exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath) ||
            !File.Exists(exePath) ||
            !string.Equals(Path.GetFileName(exePath), "CoreGuard.Service.exe", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var scPath = Path.Combine(Environment.SystemDirectory, "sc.exe");
        var createExit = RunScCommand(
            scPath,
            $"create {CoreGuardConstants.ServiceName} binPath= \"\\\"{exePath}\\\"\" start= auto DisplayName= \"CoreGuard Protection Service\"");
        RunScCommand(
            scPath,
            $"failure {CoreGuardConstants.ServiceName} reset= 86400 actions= restart/1000/restart/1000/restart/5000");
        return createExit == 0;
    }

    private static bool RunScCommand(string arguments) =>
        RunScCommand(Path.Combine(Environment.SystemDirectory, "sc.exe"), arguments) == 0;

    private static int RunScCommand(string scPath, string arguments)
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = scPath,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            });
            proc?.WaitForExit(10000);
            return proc?.ExitCode ?? -1;
        }
        catch
        {
            return -1;
        }
    }

    private static void StopServiceAndWait(string serviceName, TimeSpan timeout, Action<string> log)
    {
        try
        {
            using var sc = new ServiceController(serviceName);
            var status = sc.Status;
            if (status == ServiceControllerStatus.Stopped)
            {
                log($"Service '{serviceName}' is already Stopped.");
                return;
            }

            if (status != ServiceControllerStatus.StopPending)
            {
                sc.Stop();
            }

            sc.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
            log($"ServiceController stopped '{serviceName}' cleanly.");
        }
        catch (InvalidOperationException ex)
        {
            log($"ServiceController stop warning for '{serviceName}': {ex.Message}");
        }
        catch (Exception ex)
        {
            log($"ServiceController stop error for '{serviceName}': {ex.Message}");
        }
    }

    private static bool StartServiceAndWait(string serviceName, TimeSpan timeout, Action<string> log)
    {
        var deadline = DateTime.UtcNow + timeout;
        Exception? lastEx = null;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                using var sc = new ServiceController(serviceName);
                var status = sc.Status;
                if (status == ServiceControllerStatus.Running)
                {
                    return true;
                }

                if (status == ServiceControllerStatus.Paused)
                {
                    sc.Continue();
                }
                else if (status != ServiceControllerStatus.StartPending)
                {
                    sc.Start();
                }

                var remaining = deadline - DateTime.UtcNow;
                if (remaining > TimeSpan.Zero)
                {
                    sc.WaitForStatus(ServiceControllerStatus.Running, remaining);
                }

                sc.Refresh();
                if (sc.Status == ServiceControllerStatus.Running)
                {
                    return true;
                }
            }
            catch (Exception ex)
            {
                lastEx = ex;
            }

            Thread.Sleep(350);
        }

        if (lastEx is not null)
        {
            log($"ServiceController start failed for '{serviceName}': {lastEx.Message}");
        }
        return false;
    }

    private static void KillOtherProcesses(string processName, Action<string> log)
    {
        foreach (var proc in Process.GetProcessesByName(processName))
        {
            try
            {
                if (proc.Id != Environment.ProcessId)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch (Exception ex)
            {
                log($"Kill {processName} (PID={proc.Id}): {ex.Message}");
            }
            finally
            {
                proc.Dispose();
            }
        }
    }

    private static void WaitForProcessExit(string processName, int excludePid, TimeSpan timeout, Action<string> log)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            var active = Process.GetProcessesByName(processName).Where(p => p.Id != excludePid).ToList();
            if (active.Count == 0)
            {
                return;
            }

            foreach (var p in active)
            {
                p.Dispose();
            }

            Thread.Sleep(300);
        }

        // Last resort kill any lingering process excluding current updater PID.
        foreach (var proc in Process.GetProcessesByName(processName))
        {
            try
            {
                if (proc.Id != excludePid)
                {
                    log($"Force-terminating lingering {processName} PID={proc.Id}.");
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(3000);
                }
            }
            catch { }
            finally { proc.Dispose(); }
        }
    }

    private static void UpdateInnoUninstallVersionIfPresent(string newVersion, Action<string> log)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                using var sub = hklm.OpenSubKey(InnoUninstallKeyPath, writable: true);
                if (sub is not null)
                {
                    sub.SetValue("DisplayVersion", newVersion, RegistryValueKind.String);
                    sub.SetValue("DisplayName", $"CoreGuard version {newVersion}", RegistryValueKind.String);
                    log($"Updated Inno uninstall DisplayVersion to {newVersion} ({view}).");
                }
            }
            catch (Exception ex)
            {
                log($"Uninstall registry version update warning ({view}): {ex.Message}");
            }
        }
    }

    private static bool TryGetArg(string[] args, string flag, out string value)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.Ordinal))
            {
                value = args[i + 1];
                return !string.IsNullOrWhiteSpace(value);
            }
        }

        value = string.Empty;
        return false;
    }
}
