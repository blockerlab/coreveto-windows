using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using CoreGuard.Core.Ipc;
using CoreGuard.Core.Security;
using CoreGuard.Service.Platform;

namespace CoreGuard.Service.Security;

/// <summary>
/// Read-only inspector for hardware, firmware, and safe Windows recovery readiness.
/// Never modifies BCD, WinRE, or UEFI variables so OS updates and BitLocker never break.
/// </summary>
public sealed partial class HardwareSecurityAuditor
{
    private const string SecureBootStateKey = @"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
    private const string TpmWmiKey = @"SYSTEM\CurrentControlSet\Services\TPM\WMI";
    private const string TpmServiceKey = @"SYSTEM\CurrentControlSet\Services\TPM";
    private const string BitLockerBootStatusKey = @"SYSTEM\CurrentControlSet\Control\BitLocker\Status";
    private const string UsbStoragePolicyKey =
        @"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";

    private readonly object _cacheLock = new();
    private string _cachedBitLockerStatus = "Checking...";
    private DateTimeOffset _lastBitLockerProbeUtc = DateTimeOffset.MinValue;

    [GeneratedRegex(@"InstallState\s+state\s*=\s*""(?<state>\d+)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WinReStateRegex();

    public HardwareSecurityAuditDto Inspect()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new HardwareSecurityAuditDto(
                SecureBootStatus: "Windows only",
                TpmStatus: "Windows only",
                BitLockerStatus: "Windows only",
                SafeBootRegistered: false,
                WinReStatus: "Windows only",
                UsbStorageLockActive: false,
                Summary: "Hardware security audit runs on Windows hosts.");
        }

        var secureBoot = ReadSecureBootStatus();
        var tpm = ReadTpmStatus();
        var bitLocker = ReadBitLockerStatus();
        var safeBoot = ReadSafeBootRegistered();
        var winRe = ReadWinReStatus();
        var usbLock = ReadUsbStorageLockActive();

        var summary =
            $"Secure Boot: {secureBoot} | TPM: {tpm} | BitLocker: {bitLocker} | Safe Mode Shield: {(safeBoot ? "Registered" : "Not Registered")} | WinRE: {winRe} | USB Storage Lock: {(usbLock ? "Active" : "Off")}";

        return new HardwareSecurityAuditDto(
            SecureBootStatus: secureBoot,
            TpmStatus: tpm,
            BitLockerStatus: bitLocker,
            SafeBootRegistered: safeBoot,
            WinReStatus: winRe,
            UsbStorageLockActive: usbLock,
            Summary: summary);
    }

    [SupportedOSPlatform("windows")]
    private static string ReadSecureBootStatus()
    {
        try
        {
            using var key = NativeRegistry.LocalMachine().OpenSubKey(SecureBootStateKey, writable: false);
            var val = key?.GetValue("UEFISecureBootEnabled");
            if (val is int i)
            {
                return i == 1 ? "Enabled (UEFI)" : "Disabled (UEFI)";
            }

            return "Legacy BIOS / Not Exposed";
        }
        catch
        {
            return "Unknown";
        }
    }

    [SupportedOSPlatform("windows")]
    private static string ReadTpmStatus()
    {
        try
        {
            using var wmiKey = NativeRegistry.LocalMachine().OpenSubKey(TpmWmiKey, writable: false);
            if (wmiKey is not null && wmiKey.ValueCount > 0)
            {
                return "Present / Ready";
            }

            using var svcKey = NativeRegistry.LocalMachine().OpenSubKey(TpmServiceKey, writable: false);
            return svcKey is not null ? "TPM Service Registered" : "Not Detected";
        }
        catch
        {
            return "Unknown";
        }
    }

    [SupportedOSPlatform("windows")]
    private string ReadBitLockerStatus()
    {
        lock (_cacheLock)
        {
            var now = DateTimeOffset.UtcNow;
            if (now - _lastBitLockerProbeUtc < TimeSpan.FromSeconds(60) &&
                !string.Equals(_cachedBitLockerStatus, "Checking...", StringComparison.Ordinal))
            {
                return _cachedBitLockerStatus;
            }

            var status = ProbeBitLockerViaManageBde();
            if (status is null)
            {
                try
                {
                    using var key = NativeRegistry.LocalMachine().OpenSubKey(BitLockerBootStatusKey, writable: false);
                    var val = key?.GetValue("Bootable");
                    status = val is int i && i == 1 ? "Configured (See manage-bde)" : "Not Active / Unknown";
                }
                catch
                {
                    status = "Not Active / Unknown";
                }
            }

            _cachedBitLockerStatus = status;
            _lastBitLockerProbeUtc = now;
            return status;
        }
    }

    [SupportedOSPlatform("windows")]
    private static string? ProbeBitLockerViaManageBde()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "manage-bde.exe"),
                Arguments = "-status C:",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return null;
            }

            if (!proc.WaitForExit(1500))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return null;
            }

            var output = proc.StandardOutput.ReadToEnd();
            if (string.IsNullOrWhiteSpace(output))
            {
                return null;
            }

            if (output.Contains("Protection On", StringComparison.OrdinalIgnoreCase) ||
                output.Contains("Fully Encrypted", StringComparison.OrdinalIgnoreCase))
            {
                return "Enabled (Protection On)";
            }

            if (output.Contains("Protection Off", StringComparison.OrdinalIgnoreCase) ||
                output.Contains("Fully Decrypted", StringComparison.OrdinalIgnoreCase))
            {
                return "Disabled (Recommend enabling in Windows Security)";
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool ReadSafeBootRegistered()
    {
        try
        {
            using var min = NativeRegistry.LocalMachine().OpenSubKey(ServiceHardeningDefinitions.SafeBootMinimalKeyPath, writable: false);
            using var net = NativeRegistry.LocalMachine().OpenSubKey(ServiceHardeningDefinitions.SafeBootNetworkKeyPath, writable: false);
            return min is not null && net is not null;
        }
        catch
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static string ReadWinReStatus()
    {
        try
        {
            var reagentXml = Path.Combine(Environment.SystemDirectory, "Recovery", "ReAgent.xml");
            if (!File.Exists(reagentXml))
            {
                return "Not Configured / Unavailable";
            }

            var text = File.ReadAllText(reagentXml);
            var m = WinReStateRegex().Match(text);
            if (m.Success && m.Groups["state"].Value == "1")
            {
                return "Enabled (Protected via Safe Recovery Guard)";
            }

            return "Disabled / Staged";
        }
        catch
        {
            return "Unknown";
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool ReadUsbStorageLockActive()
    {
        try
        {
            using var key = NativeRegistry.LocalMachine().OpenSubKey(UsbStoragePolicyKey, writable: false);
            return key?.GetValue("Deny_Write") is int w && w == 1;
        }
        catch
        {
            return false;
        }
    }
}
