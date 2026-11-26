using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using CoreGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

/// <summary>
/// Windows equivalent of macOS NetworkSetupManager.swift.
/// Points active IPv4 &amp; IPv6 physical/VPN network interfaces to CoreGuard's LocalDnsServer
/// (127.0.0.1 and ::1) using immutable numeric InterfaceIndex values (100% locale-independent),
/// and automatically restores DHCP DNS when disabled, if LocalDnsServer failed to bind,
/// during captive portal grace, or on uninstall.
/// </summary>
public sealed class WindowsInterfaceDnsManager(ILogger<WindowsInterfaceDnsManager> logger)
{
    private string? _lastAppliedStateKey;

    public void InvalidateCache() => _lastAppliedStateKey = null;

    public void Reconcile(
        DnsPolicy dnsPolicy,
        bool captivePortalGraceActive,
        bool isUninstallAuthorized,
        bool localDnsActive = true)
    {
        var shouldBindLoopback = dnsPolicy.Enabled &&
                                 dnsPolicy.AutoBindInterfaceDns &&
                                 localDnsActive &&
                                 !captivePortalGraceActive &&
                                 !isUninstallAuthorized;

        var activeInterfaces = GetActiveInterfaceIndices();
        var stateKey = $"{shouldBindLoopback}|{string.Join(',', activeInterfaces.Select(i => $"{i.V4Index}:{i.V6Index}"))}";
        if (string.Equals(stateKey, _lastAppliedStateKey, StringComparison.Ordinal))
        {
            return;
        }

        if (activeInterfaces.Count == 0)
        {
            return;
        }

        try
        {
            var allSucceeded = true;
            foreach (var nic in activeInterfaces)
            {
                if (shouldBindLoopback)
                {
                    if (nic.V4Index > 0)
                    {
                        allSucceeded &= RunNetsh($"interface ipv4 set dnsservers name={nic.V4Index} source=static address=127.0.0.1 validate=no");
                    }

                    if (nic.V6Index > 0)
                    {
                        allSucceeded &= RunNetsh($"interface ipv6 set dnsservers name={nic.V6Index} source=static address=::1 validate=no");
                    }
                }
                else
                {
                    if (nic.V4Index > 0)
                    {
                        allSucceeded &= RunNetsh($"interface ipv4 set dnsservers name={nic.V4Index} source=dhcp");
                    }

                    if (nic.V6Index > 0)
                    {
                        allSucceeded &= RunNetsh($"interface ipv6 set dnsservers name={nic.V6Index} source=dhcp");
                    }
                }
            }

            if (allSucceeded)
            {
                _lastAppliedStateKey = stateKey;
                logger.LogInformation(
                    shouldBindLoopback
                        ? "Bound {Count} active network interface(s) to CoreGuard loopback DNS (127.0.0.1 / ::1)."
                        : "Restored DHCP DNS on {Count} active network interface(s).",
                    activeInterfaces.Count);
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

    private static List<(int V4Index, int V6Index)> GetActiveInterfaceIndices()
    {
        var list = new List<(int, int)>();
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

                if (v4 > 0 || v6 > 0)
                {
                    list.Add((v4, v6));
                }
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
            FileName = "netsh.exe",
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
}
