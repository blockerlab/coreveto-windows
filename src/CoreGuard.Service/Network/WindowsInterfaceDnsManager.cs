using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using CoreGuard.Core;
using CoreGuard.Core.Models;
using CoreGuard.Service.Platform;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

/// <summary>
/// Windows equivalent of macOS NetworkSetupManager.swift.
/// Snapshots original static/DHCP per-interface IPv4/IPv6 DNS settings in ProgramData before
/// pointing active IPv4 &amp; IPv6 adapters (including VPN/Tunnel adapters) to CoreGuard's
/// LocalDnsServer (127.0.0.1 and ::1) using immutable numeric InterfaceIndex values,
/// heals tampering, and restores every modified interface (even if currently Down) on disable/uninstall.
/// </summary>
public sealed class WindowsInterfaceDnsManager(ILogger<WindowsInterfaceDnsManager> logger)
{
    private sealed record NicInfo(
        string Id,
        string Description,
        int V4Index,
        int V6Index,
        bool IsUp,
        bool HasLoopbackV4,
        bool HasLoopbackV6);

    private sealed class SavedNicDnsEntry
    {
        public string Id { get; set; } = string.Empty;
        public int V4Index { get; set; }
        public int V6Index { get; set; }
        public List<string> OriginalV4StaticServers { get; set; } = [];
        public List<string> OriginalV6StaticServers { get; set; } = [];
        public bool ModifiedV4 { get; set; }
        public bool ModifiedV6 { get; set; }
    }

    private bool? _lastBoundState;
    private Dictionary<string, SavedNicDnsEntry>? _backups;

    private static string BackupFilePath =>
        Path.Combine(CoreGuardConstants.Paths.ProgramDataRoot, "interface-dns-backup.json");

    public void InvalidateCache() => _lastBoundState = null;

    public void Reconcile(
        DnsPolicy dnsPolicy,
        bool captivePortalGraceActive,
        bool isUninstallAuthorized,
        bool ipv4DnsActive = true,
        bool ipv6DnsActive = true)
    {
        var wantLoopbackV4 = dnsPolicy.Enabled &&
                             dnsPolicy.AutoBindInterfaceDns &&
                             ipv4DnsActive &&
                             !captivePortalGraceActive &&
                             !isUninstallAuthorized;

        var wantLoopbackV6 = dnsPolicy.Enabled &&
                             dnsPolicy.AutoBindInterfaceDns &&
                             ipv6DnsActive &&
                             !captivePortalGraceActive &&
                             !isUninstallAuthorized;

        var allInterfaces = GetCandidateInterfaces();
        if (allInterfaces.Count == 0 && !isUninstallAuthorized)
        {
            return;
        }

        LoadBackupsIfNeeded();
        var wantAnyLoopback = wantLoopbackV4 || wantLoopbackV6;

        // If we are NOT binding loopback and we never bound loopback (no backup entries & no loopback DNS), skip netsh.
        if (!wantAnyLoopback && _lastBoundState is null or false && (_backups?.Count ?? 0) == 0)
        {
            var anyStillPointingToLoopback = allInterfaces.Any(n => n.HasLoopbackV4 || n.HasLoopbackV6);
            if (!anyStillPointingToLoopback)
            {
                _lastBoundState = false;
                return;
            }
        }

        try
        {
            var allSucceeded = true;
            var changedCount = 0;
            var backupsDirty = false;
            var byId = allInterfaces.ToDictionary(n => n.Id, StringComparer.OrdinalIgnoreCase);

            foreach (var nic in allInterfaces)
            {
                if (nic.V4Index > 0)
                {
                    if (wantLoopbackV4 && nic.IsUp && !nic.HasLoopbackV4)
                    {
                        EnsureBackupCaptured(nic, ref backupsDirty);
                        if (RunNetsh($"interface ipv4 set dnsservers name={nic.V4Index} source=static address=127.0.0.1 validate=no"))
                        {
                            MarkModified(nic, v4: true, v6: false, ref backupsDirty);
                            changedCount++;
                        }
                        else
                        {
                            allSucceeded = false;
                        }
                    }
                    else if (!wantLoopbackV4 && (nic.HasLoopbackV4 || HasModifiedV4Backup(nic.Id)))
                    {
                        var ok = RestoreIpv4Dns(nic.Id, nic.V4Index, ref backupsDirty);
                        allSucceeded &= ok;
                        if (ok) changedCount++;
                    }
                }

                if (nic.V6Index > 0)
                {
                    if (wantLoopbackV6 && nic.IsUp && !nic.HasLoopbackV6)
                    {
                        EnsureBackupCaptured(nic, ref backupsDirty);
                        if (RunNetsh($"interface ipv6 set dnsservers name={nic.V6Index} source=static address=::1 validate=no"))
                        {
                            MarkModified(nic, v4: false, v6: true, ref backupsDirty);
                            changedCount++;
                        }
                        else
                        {
                            allSucceeded = false;
                        }
                    }
                    else if (!wantLoopbackV6 && (nic.HasLoopbackV6 || HasModifiedV6Backup(nic.Id)))
                    {
                        var ok = RestoreIpv6Dns(nic.Id, nic.V6Index, ref backupsDirty);
                        allSucceeded &= ok;
                        if (ok) changedCount++;
                    }
                }
            }

            // Restore any remaining snapshot entries (e.g. adapters not present in current enumeration).
            if (_backups is { Count: > 0 })
            {
                foreach (var entry in _backups.Values.ToList())
                {
                    if (byId.ContainsKey(entry.Id))
                    {
                        continue;
                    }

                    if (!wantLoopbackV4 && entry.ModifiedV4 && entry.V4Index > 0)
                    {
                        var ok = RestoreIpv4Dns(entry.Id, entry.V4Index, ref backupsDirty);
                        allSucceeded &= ok;
                        if (ok) changedCount++;
                    }

                    if (!wantLoopbackV6 && entry.ModifiedV6 && entry.V6Index > 0)
                    {
                        var ok = RestoreIpv6Dns(entry.Id, entry.V6Index, ref backupsDirty);
                        allSucceeded &= ok;
                        if (ok) changedCount++;
                    }
                }
            }

            if (isUninstallAuthorized && _backups is { Count: 0 } && File.Exists(BackupFilePath))
            {
                try { File.Delete(BackupFilePath); } catch { /* ignore */ }
            }
            else if (backupsDirty)
            {
                SaveBackups();
            }

            if (allSucceeded)
            {
                _lastBoundState = wantAnyLoopback;
                if (changedCount > 0)
                {
                    logger.LogInformation(
                        wantAnyLoopback
                            ? "Bound {Count} network adapter DNS config(s) to CoreGuard loopback (v4={V4}, v6={V6})."
                            : "Restored original DNS on {Count} network adapter config(s).",
                        changedCount, wantLoopbackV4, wantLoopbackV6);
                }
            }
            else
            {
                logger.LogWarning("One or more netsh DNS updates returned a non-zero exit code; will retry on next reconcile.");
            }
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or System.ComponentModel.Win32Exception)
        {
            logger.LogDebug(ex, "netsh interface DNS binding unavailable on non-Windows host.");
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to update Windows interface DNS servers.");
        }
    }

    private void LoadBackupsIfNeeded()
    {
        if (_backups is not null)
        {
            return;
        }

        try
        {
            if (File.Exists(BackupFilePath))
            {
                var json = File.ReadAllText(BackupFilePath);
                var list = JsonSerializer.Deserialize<List<SavedNicDnsEntry>>(json) ?? [];
                _backups = list.Where(e => !string.IsNullOrWhiteSpace(e.Id))
                    .ToDictionary(e => e.Id, StringComparer.OrdinalIgnoreCase);
                return;
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not load interface DNS backup file.");
        }

        _backups = new Dictionary<string, SavedNicDnsEntry>(StringComparer.OrdinalIgnoreCase);
    }

    private void SaveBackups()
    {
        try
        {
            Directory.CreateDirectory(CoreGuardConstants.Paths.ProgramDataRoot);
            var list = _backups?.Values.Where(v => v.ModifiedV4 || v.ModifiedV6).ToList() ?? [];
            var json = JsonSerializer.Serialize(list);
            File.WriteAllText(BackupFilePath, json);
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not persist interface DNS backup file.");
        }
    }

    private void EnsureBackupCaptured(NicInfo nic, ref bool dirty)
    {
        _backups ??= new Dictionary<string, SavedNicDnsEntry>(StringComparer.OrdinalIgnoreCase);
        if (_backups.ContainsKey(nic.Id))
        {
            return;
        }

        var entry = new SavedNicDnsEntry
        {
            Id = nic.Id,
            V4Index = nic.V4Index,
            V6Index = nic.V6Index,
            OriginalV4StaticServers = ReadConfiguredStaticServers(isV6: false, nic.Id),
            OriginalV6StaticServers = ReadConfiguredStaticServers(isV6: true, nic.Id)
        };
        _backups[nic.Id] = entry;
        dirty = true;
    }

    private void MarkModified(NicInfo nic, bool v4, bool v6, ref bool dirty)
    {
        if (_backups is null || !_backups.TryGetValue(nic.Id, out var entry))
        {
            return;
        }

        if (v4 && !entry.ModifiedV4)
        {
            entry.ModifiedV4 = true;
            entry.V4Index = nic.V4Index;
            dirty = true;
        }

        if (v6 && !entry.ModifiedV6)
        {
            entry.ModifiedV6 = true;
            entry.V6Index = nic.V6Index;
            dirty = true;
        }
    }

    private bool HasModifiedV4Backup(string id) =>
        _backups is not null && _backups.TryGetValue(id, out var e) && e.ModifiedV4;

    private bool HasModifiedV6Backup(string id) =>
        _backups is not null && _backups.TryGetValue(id, out var e) && e.ModifiedV6;

    private bool RestoreIpv4Dns(string id, int v4Index, ref bool dirty)
    {
        List<string>? originalServers = null;
        if (_backups is not null && _backups.TryGetValue(id, out var entry) && entry.OriginalV4StaticServers.Count > 0)
        {
            originalServers = entry.OriginalV4StaticServers;
        }

        var ok = RestoreServersWithNetsh("ipv4", v4Index, originalServers);
        if (ok && _backups is not null && _backups.TryGetValue(id, out var e))
        {
            e.ModifiedV4 = false;
            if (!e.ModifiedV6) _backups.Remove(id);
            dirty = true;
        }

        return ok;
    }

    private bool RestoreIpv6Dns(string id, int v6Index, ref bool dirty)
    {
        List<string>? originalServers = null;
        if (_backups is not null && _backups.TryGetValue(id, out var entry) && entry.OriginalV6StaticServers.Count > 0)
        {
            originalServers = entry.OriginalV6StaticServers;
        }

        var ok = RestoreServersWithNetsh("ipv6", v6Index, originalServers);
        if (ok && _backups is not null && _backups.TryGetValue(id, out var e))
        {
            e.ModifiedV6 = false;
            if (!e.ModifiedV4) _backups.Remove(id);
            dirty = true;
        }

        return ok;
    }

    private bool RestoreServersWithNetsh(string family, int index, List<string>? staticServers)
    {
        if (staticServers is not { Count: > 0 })
        {
            return RunNetsh($"interface {family} set dnsservers name={index} source=dhcp");
        }

        if (!RunNetsh($"interface {family} set dnsservers name={index} source=static address={staticServers[0]} validate=no"))
        {
            return false;
        }

        for (var i = 1; i < staticServers.Count; i++)
        {
            RunNetsh($"interface {family} add dnsservers name={index} address={staticServers[i]} index={i + 1} validate=no");
        }

        return true;
    }

    private static List<string> ReadConfiguredStaticServers(bool isV6, string nicId)
    {
        var list = new List<string>();
        try
        {
            var subPath = isV6
                ? $@"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{nicId}"
                : $@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{nicId}";
            using var key = NativeRegistry.LocalMachine().OpenSubKey(subPath, writable: false);
            var raw = key?.GetValue("NameServer") as string;
            if (string.IsNullOrWhiteSpace(raw))
            {
                return list;
            }

            foreach (var part in raw.Split([' ', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!IPAddress.TryParse(part, out var ip)) continue;
                if (IPAddress.IsLoopback(ip) || IsWindowsSiteLocalDns(ip)) continue;
                list.Add(ip.ToString());
            }
        }
        catch
        {
            // Registry read failure: fall back to DHCP restore.
        }

        return list;
    }

    private static bool IsWindowsSiteLocalDns(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetworkV6 &&
        address.ToString().StartsWith("fec0:0:0:ffff::", StringComparison.OrdinalIgnoreCase);

    private static List<NicInfo> GetCandidateInterfaces()
    {
        var list = new List<NicInfo>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                // Skip OS tunneling transition pseudo-adapters (Teredo/6to4/ISATAP) while keeping active VPN/WireGuard tunnels.
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel &&
                    (nic.Description.Contains("Teredo", StringComparison.OrdinalIgnoreCase) ||
                     nic.Description.Contains("6to4", StringComparison.OrdinalIgnoreCase) ||
                     nic.Description.Contains("ISATAP", StringComparison.OrdinalIgnoreCase) ||
                     nic.Description.Contains("Loopback", StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                IPInterfaceProperties props;
                try
                {
                    props = nic.GetIPProperties();
                }
                catch (Exception)
                {
                    continue;
                }

                var v4 = 0;
                if (nic.Supports(NetworkInterfaceComponent.IPv4))
                {
                    try { v4 = props.GetIPv4Properties()?.Index ?? 0; }
                    catch (NetworkInformationException) { v4 = 0; }
                }

                var v6 = 0;
                if (nic.Supports(NetworkInterfaceComponent.IPv6) && Socket.OSSupportsIPv6)
                {
                    try { v6 = props.GetIPv6Properties()?.Index ?? 0; }
                    catch (NetworkInformationException) { v6 = 0; }
                }

                if (v4 <= 0 && v6 <= 0)
                {
                    continue;
                }

                var v4Servers = props.DnsAddresses.Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToList();
                var v6Servers = props.DnsAddresses
                    .Where(a => a.AddressFamily == AddressFamily.InterNetworkV6 && !IsWindowsSiteLocalDns(a))
                    .ToList();

                var hasLoopbackV4 = v4Servers.Count == 1 && v4Servers[0].Equals(IPAddress.Loopback);
                var hasLoopbackV6 = v6Servers.Count == 1 && v6Servers[0].Equals(IPAddress.IPv6Loopback);

                list.Add(new NicInfo(
                    nic.Id,
                    nic.Description,
                    v4,
                    v6,
                    nic.OperationalStatus == OperationalStatus.Up,
                    hasLoopbackV4,
                    hasLoopbackV6));
            }
        }
        catch (Exception)
        {
            // Interface enumeration error; skip this tick.
        }

        return list;
    }

    private bool RunNetsh(string arguments)
    {
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "netsh.exe"),
            Arguments = arguments,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        });
        if (proc is null)
        {
            return false;
        }

        CoreGuard.Service.Processes.WindowsProcessEnforcer.RegisterServiceOwnedPid(proc.Id);
        try
        {
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(5000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
                logger.LogWarning("netsh {Args} timed out.", arguments);
                return false;
            }

            Task.WaitAll([stdoutTask, stderrTask], millisecondsTimeout: 1000);
            if (proc.ExitCode != 0)
            {
                logger.LogDebug("netsh {Args} exited with {Code}: {Err}",
                    arguments, proc.ExitCode, stderrTask.IsCompletedSuccessfully ? stderrTask.Result.Trim() : string.Empty);
                return false;
            }

            return true;
        }
        finally
        {
            CoreGuard.Service.Processes.WindowsProcessEnforcer.UnregisterServiceOwnedPid(proc.Id);
        }
    }
}
