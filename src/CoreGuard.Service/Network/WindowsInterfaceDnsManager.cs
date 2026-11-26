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
/// and automatically restores DHCP DNS when disabled, during captive portal grace, or on uninstall.
/// </summary>
public sealed class WindowsInterfaceDnsManager(ILogger<WindowsInterfaceDnsManager> logger)
{
    private string? _lastAppliedStateKey;

    public void Reconcile(DnsPolicy dnsPolicy, bool captivePortalGraceActive, bool isUninstallAuthorized)
    {
        var shouldBindLoopback = dnsPolicy.Enabled &&
                                 dnsPolicy.AutoBindInterfaceDns &&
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
            foreach (var nic in activeInterfaces)
            {
                if (shouldBindLoopback)
                {
                    if (nic.V4Index > 0)
                    {
                        RunNetsh($"interface ipv4 set dnsservers name={nic.V4Index} source=static address=127.0.0.1 validate=no");
                    }

                    if (nic.V6Index > 0)
                    {
                        RunNetsh($"interface ipv6 set dnsservers name={nic.V6Index} source=static address=::1 validate=no");
                    }
                }
                else
                {
                    if (nic.V4Index > 0)
                    {
                        RunNetsh($"interface ipv4 set dnsservers name={nic.V4Index} source=dhcp");
                    }

                    if (nic.V6Index > 0)
                    {
                        RunNetsh($"interface ipv6 set dnsservers name={nic.V6Index} source=dhcp");
                    }
                }
            }

            _lastAppliedStateKey = stateKey;
            logger.LogInformation(
                shouldBindLoopback
                    ? "Bound {Count} active network interface(s) to CoreGuard loopback DNS (127.0.0.1 / ::1)."
                    : "Restored DHCP DNS on {Count} active network interface(s).",
                activeInterfaces.Count);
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

                var props = nic.GetIPProperties();
                var v4 = nic.Supports(NetworkInterfaceComponent.IPv4)
                    ? props.GetIPv4Properties()?.Index ?? 0
                    : 0;
                var v6 = nic.Supports(NetworkInterfaceComponent.IPv6) && Socket.OSSupportsIPv6
                    ? props.GetIPv6Properties()?.Index ?? 0
                    : 0;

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

    private static void RunNetsh(string arguments)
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
        proc?.WaitForExit(5000);
    }
}
