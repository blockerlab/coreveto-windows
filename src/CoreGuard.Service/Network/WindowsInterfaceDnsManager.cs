using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

/// <summary>
/// Windows equivalent of macOS NetworkSetupManager.swift.
/// Points active IPv4 &amp; IPv6 network interfaces to CoreGuard's LocalDnsServer (127.0.0.1 and ::1)
/// using immutable numeric InterfaceIndex values (100% locale-independent), verifies actual adapter DNS
/// on every reconcile (healing DHCP renewals or manual tampering), only binds protocols whose loopback
/// socket is actively listening, and restores DHCP DNS when disabled, during captive portal grace, or on uninstall.
/// </summary>
public sealed class WindowsInterfaceDnsManager(ILogger<WindowsInterfaceDnsManager> logger)
{
    private sealed record ActiveNicInfo(int V4Index, int V6Index, bool HasLoopbackV4, bool HasLoopbackV6);

    private bool? _lastBoundState;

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

        var activeInterfaces = GetActiveInterfaces();
        if (activeInterfaces.Count == 0)
        {
            return;
        }

        var wantAnyLoopback = wantLoopbackV4 || wantLoopbackV6;

        // If we are NOT binding loopback and we never bound loopback (or already restored), skip netsh.
        if (!wantAnyLoopback && _lastBoundState is null or false)
        {
            var anyStillPointingToLoopback = activeInterfaces.Any(n => n.HasLoopbackV4 || n.HasLoopbackV6);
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

            foreach (var nic in activeInterfaces)
            {
                if (nic.V4Index > 0)
                {
                    if (wantLoopbackV4 && !nic.HasLoopbackV4)
                    {
                        allSucceeded &= RunNetsh($"interface ipv4 set dnsservers name={nic.V4Index} source=static address=127.0.0.1 validate=no");
                        changedCount++;
                    }
                    else if (!wantLoopbackV4 && (nic.HasLoopbackV4 || _lastBoundState == true))
                    {
                        allSucceeded &= RunNetsh($"interface ipv4 set dnsservers name={nic.V4Index} source=dhcp");
                        changedCount++;
                    }
                }

                if (nic.V6Index > 0)
                {
                    if (wantLoopbackV6 && !nic.HasLoopbackV6)
                    {
                        allSucceeded &= RunNetsh($"interface ipv6 set dnsservers name={nic.V6Index} source=static address=::1 validate=no");
                        changedCount++;
                    }
                    else if (!wantLoopbackV6 && (nic.HasLoopbackV6 || _lastBoundState == true))
                    {
                        allSucceeded &= RunNetsh($"interface ipv6 set dnsservers name={nic.V6Index} source=dhcp");
                        changedCount++;
                    }
                }
            }

            if (allSucceeded)
            {
                _lastBoundState = wantAnyLoopback;
                if (changedCount > 0)
                {
                    logger.LogInformation(
                        wantAnyLoopback
                            ? "Bound {Count} network adapter DNS config(s) to CoreGuard loopback (v4={V4}, v6={V6})."
                            : "Restored DHCP DNS on {Count} network adapter config(s).",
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

    private static List<ActiveNicInfo> GetActiveInterfaces()
    {
        var list = new List<ActiveNicInfo>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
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
                var v6Servers = props.DnsAddresses.Where(a => a.AddressFamily == AddressFamily.InterNetworkV6).ToList();

                var hasLoopbackV4 = v4Servers.Count == 1 && v4Servers[0].Equals(IPAddress.Loopback);
                var hasLoopbackV6 = v6Servers.Count == 1 && v6Servers[0].Equals(IPAddress.IPv6Loopback);

                list.Add(new ActiveNicInfo(v4, v6, hasLoopbackV4, hasLoopbackV6));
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
