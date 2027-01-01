using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using CoreGuard.Core;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.System.Threading;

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
    private const uint FileReadAttributes = 0x0080;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint VolumeNameDos = 0x0;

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

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var mutexSecurity = new MutexSecurity();
            mutexSecurity.SetOwner(systemSid);
            mutexSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            mutexSecurity.AddAccessRule(new MutexAccessRule(systemSid, MutexRights.FullControl, AccessControlType.Allow));

            Mutex? updateMutex = null;
            var mutexOwned = false;
            FileStream? lockFileStream = null;
            var lockFilePath = Path.Combine(updatesRoot, ".staged-update.lock");
            try
            {
                updateMutex = MutexAcl.Create(
                    initiallyOwned: false,
                    UpdateInProgressMutexName,
                    out _,
                    mutexSecurity);
                var existingOwner = updateMutex.GetAccessControl().GetOwner(typeof(SecurityIdentifier));
                if (existingOwner is not null && !existingOwner.Equals(systemSid))
                {
                    Log($"Warning: ignoring non-SYSTEM squatted mutex owner '{existingOwner}'; relying on SYSTEM update lock file.");
                    updateMutex.Dispose();
                    updateMutex = null;
                }
                else
                {
                    mutexOwned = updateMutex.WaitOne(0);
                    if (!mutexOwned)
                    {
                        Log("Refused: another SYSTEM staged update is already in progress.");
                        return 7;
                    }
                }
            }
            catch (AbandonedMutexException)
            {
                mutexOwned = true;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException)
            {
                Log($"Warning: SYSTEM mutex unavailable ({ex.Message}); relying on exclusive SYSTEM lock file.");
                updateMutex?.Dispose();
                updateMutex = null;
            }

            try
            {
                EnsureNoReparsePoint(lockFilePath);
                lockFileStream = new FileStream(lockFilePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException)
            {
                Log("Refused: another SYSTEM staged update holds the exclusive update lock.");
                if (mutexOwned)
                {
                    try { updateMutex?.ReleaseMutex(); } catch { }
                }
                updateMutex?.Dispose();
                return 7;
            }

            Log($"Starting atomic staged update to v{versionArg}: '{sourceFull}' -> '{targetFull}'.");

            // 1. Pre-copy verified components into staging folders inside targetFull BEFORE stopping the service
            //    so directory ACLs inherit targetFull (SYSTEM:F, Admins:RX, Users:RX) and final swap takes milliseconds.
            var componentDirs = new List<string> { "Service", "Agent", "App" };
            if (Directory.Exists(Path.Combine(sourceFull, "dotnet-runtime")))
            {
                componentDirs.Add("dotnet-runtime");
            }
            var stagedPairs = new List<(string Name, string NewTempDir, string LiveDir, string BackupDir)>();
            foreach (var dirName in componentDirs)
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
            var activeUiSessions = CaptureInteractiveSessionIds("CoreGuard.App", Log);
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
                var updatedAppExe = Path.Combine(targetFull, "App", "CoreGuard.App.exe");
                if (activeUiSessions.Count > 0 && File.Exists(updatedAppExe))
                {
                    try
                    {
                        EnsureNoReparsePoint(updatedAppExe);
                        foreach (var sessionId in activeUiSessions)
                        {
                            TryLaunchInteractiveAppInSession(sessionId, updatedAppExe, Log);
                        }
                    }
                    catch (Exception relaunchEx)
                    {
                        Log($"Non-fatal UI relaunch warning: {relaunchEx.Message}");
                    }
                }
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

                if (mutexOwned)
                {
                    try { updateMutex?.ReleaseMutex(); } catch { }
                }
                updateMutex?.Dispose();
                if (lockFileStream is not null)
                {
                    try { lockFileStream.Dispose(); } catch { }
                    try { File.Delete(lockFilePath); } catch { }
                }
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
        if (string.IsNullOrWhiteSpace(path) || path.Contains("..", StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"Refused invalid or traversal path '{path}'.");
        }

        var full = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root))
        {
            throw new InvalidOperationException($"Refused unrooted path '{path}'.");
        }

        var current = full;
        var rootLen = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Length;
        while (!string.IsNullOrEmpty(current) && current.Length > rootLen)
        {
            if (Directory.Exists(current) || File.Exists(current))
            {
                var attrs = File.GetAttributes(current);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    throw new InvalidOperationException($"Refused reparse point / symlink at '{current}'.");
                }
            }

            current = Path.GetDirectoryName(current) ?? string.Empty;
        }

        if (OperatingSystem.IsWindows() && (Directory.Exists(full) || File.Exists(full)))
        {
            var isDir = Directory.Exists(full);
            var flags = (isDir ? FileFlagBackupSemantics : 0) | FileFlagOpenReparsePoint;
            using var handle = CreateFileW(
                full,
                FileReadAttributes,
                7,
                nint.Zero,
                3,
                flags,
                nint.Zero);
            if (handle.IsInvalid)
            {
                throw new InvalidOperationException($"Failed to verify non-reparse handle for '{full}' (Win32={Marshal.GetLastWin32Error()}).");
            }

            if (!GetFileInformationByHandle(handle, out var handleInfo) ||
                (handleInfo.dwFileAttributes & 0x0400u) != 0)
            {
                throw new InvalidOperationException($"Refused reparse point / symlink handle at '{full}'.");
            }

            var buf = new char[1024];
            var len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, VolumeNameDos);
            if (len == 0 || len >= buf.Length)
            {
                throw new InvalidOperationException($"Failed to resolve canonical path for '{full}'.");
            }

            var finalPath = new string(buf, 0, (int)len);
            if (finalPath.StartsWith(@"\\?\", StringComparison.Ordinal))
            {
                finalPath = finalPath[4..];
            }

            finalPath = finalPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (!string.Equals(finalPath, full, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"Refused redirected path '{full}' -> '{finalPath}'.");
            }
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
        sec.SetOwner(systemSid);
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
                return string.Equals(Path.GetFullPath(trimmed), Path.GetFullPath(expectedExe), StringComparison.OrdinalIgnoreCase);
            }
        }
        catch
        {
            // Registry unavailable; fail closed unless contained inside Program Files.
        }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (string.IsNullOrWhiteSpace(programFiles))
        {
            return false;
        }

        var pfPrefix = Path.GetFullPath(programFiles)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var normTarget = Path.GetFullPath(targetFull);
        return normTarget.StartsWith(pfPrefix, StringComparison.OrdinalIgnoreCase) &&
               File.Exists(Path.Combine(normTarget, "Service", "CoreGuard.Service.exe"));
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

    private static bool IsSystemUpdateInProgress()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        try
        {
            if (MutexAcl.TryOpenExisting(
                    UpdateInProgressMutexName,
                    MutexRights.ReadPermissions | MutexRights.Synchronize,
                    out var activeUpdateMutex) &&
                activeUpdateMutex is not null)
            {
                using (activeUpdateMutex)
                {
                    var owner = activeUpdateMutex.GetAccessControl().GetOwner(typeof(SecurityIdentifier));
                    if (owner is not null && owner.Equals(systemSid))
                    {
                        try
                        {
                            if (!activeUpdateMutex.WaitOne(0))
                            {
                                return true;
                            }

                            try { activeUpdateMutex.ReleaseMutex(); } catch { }
                        }
                        catch (AbandonedMutexException)
                        {
                            try { activeUpdateMutex.ReleaseMutex(); } catch { }
                        }
                    }
                }
            }
        }
        catch
        {
            // Fall through to SYSTEM-only lock file check.
        }

        var lockPath = Path.Combine(GetUpdatesRootPath(), ".staged-update.lock");
        if (!File.Exists(lockPath))
        {
            return false;
        }

        try
        {
            EnsureNoReparsePoint(lockPath);
            using var probe = new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            return false;
        }
        catch (IOException)
        {
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static int EnsureServiceRunning()
    {
        if (!OperatingSystem.IsWindows())
        {
            return 0;
        }

        if (IsSystemUpdateInProgress())
        {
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
            $"create {CoreGuardConstants.ServiceName} binPath= \"\\\"{exePath}\\\"\" start= auto DisplayName= \"CoreVeto Protection Service\"");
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

    private static List<uint> CaptureInteractiveSessionIds(string processName, Action<string> log)
    {
        var sessions = new HashSet<uint>();
        foreach (var proc in Process.GetProcessesByName(processName))
        {
            try
            {
                if (proc.Id != Environment.ProcessId && proc.SessionId > 0)
                {
                    sessions.Add((uint)proc.SessionId);
                }
            }
            catch (Exception ex)
            {
                log($"Capture session for {processName} (PID={proc.Id}): {ex.Message}");
            }
            finally
            {
                proc.Dispose();
            }
        }

        return sessions.ToList();
    }

    private static unsafe void TryLaunchInteractiveAppInSession(uint sessionId, string appExePath, Action<string> log)
    {
        if (sessionId == 0 || sessionId == uint.MaxValue)
        {
            return;
        }

        HANDLE userToken = default;
        HANDLE primaryToken = default;
        void* envBlock = null;

        try
        {
            if (!PInvoke.WTSQueryUserToken(sessionId, &userToken))
            {
                log($"UI relaunch skipped: WTSQueryUserToken failed for session {sessionId} (Win32={Marshal.GetLastWin32Error()}).");
                return;
            }

            if (!PInvoke.DuplicateTokenEx(
                    userToken,
                    TOKEN_ACCESS_MASK.TOKEN_ALL_ACCESS,
                    null,
                    SECURITY_IMPERSONATION_LEVEL.SecurityImpersonation,
                    TOKEN_TYPE.TokenPrimary,
                    &primaryToken))
            {
                log($"UI relaunch skipped: DuplicateTokenEx failed for session {sessionId} (Win32={Marshal.GetLastWin32Error()}).");
                return;
            }

            PInvoke.CreateEnvironmentBlock(&envBlock, primaryToken, false);

            var workingDir = Path.GetDirectoryName(appExePath) ?? AppContext.BaseDirectory;
            fixed (char* pDesktop = @"winsta0\default")
            fixed (char* pApp = appExePath)
            fixed (char* pWorkDir = workingDir)
            {
                var startup = new STARTUPINFOW
                {
                    cb = (uint)sizeof(STARTUPINFOW),
                    lpDesktop = new PWSTR(pDesktop)
                };

                PROCESS_INFORMATION procInfo = default;
                var flags = PROCESS_CREATION_FLAGS.CREATE_UNICODE_ENVIRONMENT;

                if (PInvoke.CreateProcessAsUser(
                        primaryToken,
                        new PCWSTR(pApp),
                        default(PWSTR),
                        null,
                        null,
                        false,
                        flags,
                        envBlock,
                        new PCWSTR(pWorkDir),
                        &startup,
                        &procInfo))
                {
                    PInvoke.CloseHandle(procInfo.hThread);
                    PInvoke.CloseHandle(procInfo.hProcess);
                    log($"Relaunched CoreGuard.App (PID={procInfo.dwProcessId}) in interactive Session {sessionId}.");
                }
                else
                {
                    log($"UI relaunch failed: CreateProcessAsUser failed for session {sessionId} (Win32={Marshal.GetLastWin32Error()}).");
                }
            }
        }
        finally
        {
            if (envBlock is not null)
            {
                PInvoke.DestroyEnvironmentBlock(envBlock);
            }

            if (!primaryToken.IsNull)
            {
                PInvoke.CloseHandle(primaryToken);
            }

            if (!userToken.IsNull)
            {
                PInvoke.CloseHandle(userToken);
            }
        }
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
                    sub.SetValue("DisplayName", $"CoreVeto version {newVersion}", RegistryValueKind.String);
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
