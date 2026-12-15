using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Reflection.PortableExecutable;
using System.Text;

namespace CoreGuard.Core.Processes;

public sealed record StaticDllHostContext(
    string ExecutablePath,
    string? HostSignerCn,
    DateTime? HostLastWriteUtc,
    bool HostInHighRiskDropZone,
    bool HostInDedicatedInstallFolder,
    bool HostInDeveloperWorkspace,
    bool IsHostSigned,
    bool UsnTrackerInitialized = true);

public sealed record DllSideloadCandidate(
    string FullPath,
    SignatureVerificationStatus SignatureStatus,
    string? SignerCn = null,
    int? MotwZoneId = null,
    DateTime? LastWriteUtc = null,
    bool IsPreBaselineVerified = false,
    bool IsInDeveloperWorkspace = false);

public sealed record DllSideloadVerdict(
    bool ShouldBlock,
    string? Reason = null);

/// <summary>
/// Pure deterministic Decision Q2 hybrid static + runtime DLL sideload gate.
/// Process-Kills on:
/// 1) ANY tampered DLL anywhere (even inside Dedicated Install Folders or Developer Workspaces);
/// 2) ANY unsigned or foreign-signed DLL matching a Windows system-DLL search-order hijack name
///    (version.dll, dbghelp.dll, dxgi.dll, winhttp.dll, amsi.dll, etc.);
/// 3) ANY unsigned, MOTW-tainted (ZoneId >= 3), newer-than-exe, or foreign-signed DLL inside
///    High-Risk Drop Zones (Downloads / Desktop / Temp / Public / writable SystemRoot);
/// while cleanly allowing co-installed non-system OSS DLLs inside Dedicated Install Folders.
/// </summary>
public static class StaticDllSideloadGate
{
    public static readonly TimeSpan DropZoneNewerTolerance = TimeSpan.FromSeconds(5);

    public static readonly HashSet<string> SystemDllHijackNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "version.dll", "dbghelp.dll", "dbgcore.dll", "dxgi.dll", "d3d11.dll", "d3d12.dll", "d3d9.dll",
        "dwrite.dll", "d2d1.dll", "dcomp.dll", "dwmapi.dll", "uxtheme.dll", "winmm.dll", "winhttp.dll",
        "wininet.dll", "ws2_32.dll", "wsock32.dll", "cryptbase.dll", "cryptsp.dll", "crypt32.dll",
        "bcrypt.dll", "ncrypt.dll", "netapi32.dll", "iphlpapi.dll", "dnsapi.dll", "secur32.dll",
        "sspicli.dll", "samcli.dll", "profapi.dll", "userenv.dll", "propsys.dll", "shlwapi.dll",
        "shell32.dll", "shcore.dll", "comctl32.dll", "comdlg32.dll", "ole32.dll", "oleaut32.dll",
        "rpcrt4.dll", "advapi32.dll", "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll",
        "gdi32.dll", "gdiplus.dll", "msi.dll", "msimg32.dll", "mpr.dll", "wtsapi32.dll", "winsta.dll",
        "winspool.drv", "powrprof.dll", "setupapi.dll", "cfgmgr32.dll", "hid.dll", "wintrust.dll",
        "imagehlp.dll", "psapi.dll", "pdh.dll", "wevtapi.dll", "urlmon.dll", "iertutil.dll",
        "esent.dll", "dhcpcsvc.dll", "fwpuclnt.dll", "nlaapi.dll", "rasapi32.dll", "sensapi.dll",
        "credui.dll", "vaultcli.dll", "dpapi.dll", "amsi.dll", "mpclient.dll", "textshaping.dll",
        "usp10.dll", "imm32.dll", "avrt.dll", "mmdevapi.dll", "audioses.dll", "dinput8.dll",
        "xinput1_3.dll", "xinput1_4.dll", "xinput9_1_0.dll", "opengl32.dll", "glu32.dll", "dsound.dll",
        "msacm32.dll", "msvfw32.dll", "avifil32.dll", "cabinet.dll", "faultrep.dll", "wer.dll",
        "twinapi.appcore.dll", "apphelp.dll", "cscapi.dll", "edputil.dll", "cldapi.dll", "fltlib.dll",
        "srclient.dll", "vssapi.dll", "virtdisk.dll", "wbemcomn.dll", "fastprox.dll", "wlanapi.dll",
        "bluetoothapis.dll", "spoolss.dll", "printui.dll"
    };

    public static bool IsSystemDllHijackName(string? fileNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(fileNameOrPath))
        {
            return false;
        }

        var fileName = AppGroupKeyBuilder.ExtractWindowsFileName(fileNameOrPath);
        return !string.IsNullOrWhiteSpace(fileName) && SystemDllHijackNames.Contains(fileName);
    }

    /// <summary>
    /// Normalizes a PE static or delay-load import descriptor DLL name to a safe side-by-side filename.
    /// Matches Windows PE loader (LdrpLoadDll) behavior by appending ".dll" when an import name omits its
    /// extension (e.g. "version" -> "version.dll"), while rejecting path separators or traversal segments.
    /// </summary>
    public static string? NormalizePeImportFileName(string? rawImportName)
    {
        if (string.IsNullOrWhiteSpace(rawImportName))
        {
            return null;
        }

        var trimmed = rawImportName.Trim();
        if (trimmed.Length == 0 ||
            trimmed.Length > 255 ||
            trimmed.Contains('\\') ||
            trimmed.Contains('/') ||
            trimmed.Contains(':') ||
            trimmed.Contains("..", StringComparison.Ordinal))
        {
            return null;
        }

        var dotIdx = trimmed.LastIndexOf('.');
        if (dotIdx < 0)
        {
            return trimmed + ".dll";
        }

        if (dotIdx == 0 || dotIdx == trimmed.Length - 1)
        {
            return null;
        }

        if (trimmed.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
            trimmed.EndsWith(".drv", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed;
        }

        return null;
    }

    /// <summary>
    /// Returns true when <paramref name="directoryPath"/> is a shared root High-Risk Drop Zone
    /// (e.g. C:\Users\Alice\Downloads, Desktop, AppData\Local\Temp, C:\Users\Public, C:\Windows\Temp)
    /// where unrelated files from different downloads/installers coexist side-by-side, as opposed to
    /// a dedicated subfolder (e.g. Downloads\ExtractedApp\) or a dedicated install directory.
    /// In shared root drop zones, pre-resume static scanning inspects PE imports + system-DLL hijack names
    /// without false-killing unrelated apps over stray unimported DLLs (runtime loaded-module checks still apply).
    /// </summary>
    public static bool IsSharedRootDropZoneDirectory(string? directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return false;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(directoryPath).TrimEnd('\\');
        if (norm.Length < 4 || !char.IsAsciiLetter(norm[0]) || norm[1] != ':' || norm[2] != '\\')
        {
            return false;
        }

        var rest = norm[2..]; // starts with '\'
        if (rest.Equals(@"\Windows\Temp", StringComparison.OrdinalIgnoreCase) ||
            rest.Equals(@"\Temp", StringComparison.OrdinalIgnoreCase) ||
            rest.Equals(@"\Users\Public", StringComparison.OrdinalIgnoreCase) ||
            rest.Equals(@"\Users\Public\Downloads", StringComparison.OrdinalIgnoreCase) ||
            rest.Equals(@"\Users\Public\Desktop", StringComparison.OrdinalIgnoreCase) ||
            rest.Equals(@"\Users\Public\Documents", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (rest.StartsWith(@"\Users\", StringComparison.OrdinalIgnoreCase))
        {
            var afterUsers = rest[7..];
            var slash = afterUsers.IndexOf('\\');
            if (slash > 0 && slash < afterUsers.Length - 1)
            {
                var sub = afterUsers[(slash + 1)..];
                if (sub.Equals("Downloads", StringComparison.OrdinalIgnoreCase) ||
                    sub.Equals("Desktop", StringComparison.OrdinalIgnoreCase) ||
                    sub.Equals(@"AppData\Local\Temp", StringComparison.OrdinalIgnoreCase) ||
                    sub.Equals(@"AppData\Local\Microsoft\Windows\INetCache", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static StaticDllHostContext BuildHostContext(
        string executablePath,
        string? hostSignerCn,
        DateTime? hostLastWriteUtc,
        bool isHostSigned,
        bool hostInDeveloperWorkspace,
        bool usnTrackerInitialized = true)
    {
        var norm = AppGroupKeyBuilder.NormalizePath(executablePath);
        var inDropZone = ProcessPolicyEvaluator.IsHighRiskDropZonePath(norm);
        var inDedicatedInstallFolder = !inDropZone &&
            (!string.IsNullOrWhiteSpace(AppGroupKeyBuilder.TryGetDedicatedInstallFolderRoot(norm)) ||
             !string.IsNullOrWhiteSpace(AppGroupKeyBuilder.TryGetSelfUpdateAppFolderRoot(norm)) ||
             ProcessPolicyEvaluator.IsCanonicalWindowsAppsPath(norm));

        return new StaticDllHostContext(
            ExecutablePath: norm,
            HostSignerCn: string.IsNullOrWhiteSpace(hostSignerCn) ? null : hostSignerCn.Trim(),
            HostLastWriteUtc: hostLastWriteUtc,
            HostInHighRiskDropZone: inDropZone,
            HostInDedicatedInstallFolder: inDedicatedInstallFolder,
            HostInDeveloperWorkspace: hostInDeveloperWorkspace,
            IsHostSigned: isHostSigned,
            UsnTrackerInitialized: usnTrackerInitialized);
    }

    public static DllSideloadVerdict EvaluateCandidate(
        DllSideloadCandidate dll,
        StaticDllHostContext host)
    {
        if (string.IsNullOrWhiteSpace(dll.FullPath))
        {
            return new DllSideloadVerdict(false);
        }

        var normDll = AppGroupKeyBuilder.NormalizePath(dll.FullPath);
        if (ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(normDll))
        {
            return new DllSideloadVerdict(false);
        }

        var fileName = AppGroupKeyBuilder.ExtractWindowsFileName(normDll);
        var hostName = AppGroupKeyBuilder.ExtractWindowsFileName(host.ExecutablePath);
        var dllSigner = dll.SignatureStatus == SignatureVerificationStatus.Valid
            ? AppGroupKeyBuilder.ExtractSignerCommonName(dll.SignerCn)
            : null;
        var isMicrosoftSigned = dll.SignatureStatus == SignatureVerificationStatus.Valid &&
                                ProcessPolicyEvaluator.IsMicrosoftSigner(dllSigner);
        var matchesHostSigner = dll.SignatureStatus == SignatureVerificationStatus.Valid &&
                                !string.IsNullOrWhiteSpace(host.HostSignerCn) &&
                                !string.IsNullOrWhiteSpace(dllSigner) &&
                                string.Equals(dllSigner, host.HostSignerCn, StringComparison.OrdinalIgnoreCase);

        // Rule 1: Tampered DLLs are ALWAYS killed everywhere (including Dedicated Install Folders & Dev Workspaces).
        if (dll.SignatureStatus == SignatureVerificationStatus.Tampered)
        {
            return new DllSideloadVerdict(
                true,
                $"Blocked tampered side-by-side DLL '{fileName}' beside {hostName}.");
        }

        var inDropZone = host.HostInHighRiskDropZone || ProcessPolicyEvaluator.IsHighRiskDropZonePath(normDll);
        var hasMotw = dll.MotwZoneId >= 3;
        var isSystemHijackName = SystemDllHijackNames.Contains(fileName);

        // Rule 2: Windows System-DLL search-order hijack names (version.dll, dbghelp.dll, dxgi.dll, etc.).
        // Block ANY unsigned or foreign-signed DLL matching a Windows system-DLL hijack name.
        // In High-Risk Drop Zones, require genuine Microsoft signature strictly.
        if (isSystemHijackName)
        {
            var allowSystemName = inDropZone
                ? isMicrosoftSigned
                : (isMicrosoftSigned || matchesHostSigner);

            if (!allowSystemName)
            {
                var sigDesc = dll.SignatureStatus == SignatureVerificationStatus.Valid
                    ? $"foreign-signed ('{dllSigner ?? "unknown"}')"
                    : "unsigned";
                return new DllSideloadVerdict(
                    true,
                    $"Blocked {sigDesc} Windows system-DLL hijack '{fileName}' beside {hostName}.");
            }
        }

        // Rule 3: High-Risk Drop Zones (Downloads / Desktop / Temp / Public / writable SystemRoot).
        // Kill on ANY unsigned, unknown-signature, MOTW-tainted, newer-than-exe, or foreign-signed side-by-side DLL
        // (only sparing IndeterminateIoError so transient antivirus locks don't cause false kills).
        if (inDropZone)
        {
            if (dll.SignatureStatus == SignatureVerificationStatus.IndeterminateIoError)
            {
                return new DllSideloadVerdict(false);
            }

            if (dll.SignatureStatus is SignatureVerificationStatus.Unsigned or SignatureVerificationStatus.Unknown)
            {
                return new DllSideloadVerdict(
                    true,
                    $"Blocked unsigned/unverified side-by-side DLL '{fileName}' in High-Risk Drop Zone beside {hostName}.");
            }

            var trustedPublisher = isMicrosoftSigned || matchesHostSigner;
            if (!trustedPublisher)
            {
                if (hasMotw)
                {
                    return new DllSideloadVerdict(
                        true,
                        $"Blocked internet-downloaded (MOTW) side-by-side DLL '{fileName}' in Drop Zone beside {hostName}.");
                }

                if (dll.LastWriteUtc is { } dllWrite &&
                    host.HostLastWriteUtc is { } hostWrite &&
                    dllWrite > hostWrite + DropZoneNewerTolerance)
                {
                    return new DllSideloadVerdict(
                        true,
                        $"Blocked newer-than-executable side-by-side DLL '{fileName}' in Drop Zone beside {hostName}.");
                }

                if (dll.SignatureStatus == SignatureVerificationStatus.Valid)
                {
                    return new DllSideloadVerdict(
                        true,
                        $"Blocked foreign-signed side-by-side DLL '{fileName}' ('{dllSigner ?? "unknown"}') in Drop Zone beside {hostName}.");
                }
            }

            return new DllSideloadVerdict(false);
        }

        // Rule 4: Internet-marked (MOTW ZoneId >= 3) unsigned or foreign-signed DLLs are ALWAYS blocked everywhere
        // (even inside Dedicated Install Folders or Developer Workspaces).
        if (hasMotw && !isMicrosoftSigned && !matchesHostSigner)
        {
            if (dll.SignatureStatus is SignatureVerificationStatus.Unsigned or SignatureVerificationStatus.Valid)
            {
                return new DllSideloadVerdict(
                    true,
                    $"Blocked internet-downloaded (MOTW) side-by-side DLL '{fileName}' beside {hostName}.");
            }
        }

        // Rule 5: Dedicated Install Folders (Program Files, LocalAppData\Programs, per-game roots, WindowsApps) —
        // allow co-installed non-system OSS DLLs (sqlite3.dll, libssl, Qt, etc.) once tampered/system-hijack/MOTW checks pass.
        if (host.HostInDedicatedInstallFolder)
        {
            return new DllSideloadVerdict(false);
        }

        // Rule 6: Opt-in Developer Workspaces — allow non-MOTW, non-tampered, non-system-hijack local build DLLs.
        if (host.HostInDeveloperWorkspace || dll.IsInDeveloperWorkspace)
        {
            return new DllSideloadVerdict(false);
        }

        // Rule 7: Other arbitrary folders outside Dedicated Install Folders & Dev Workspaces:
        // preserve pre-baseline & same-signer exemptions, while blocking post-watermark unsigned DLLs beside signed hosts.
        if (!host.UsnTrackerInitialized || dll.IsPreBaselineVerified)
        {
            return new DllSideloadVerdict(false);
        }

        if (isMicrosoftSigned || matchesHostSigner)
        {
            return new DllSideloadVerdict(false);
        }

        if (dll.SignatureStatus == SignatureVerificationStatus.Unsigned && host.IsHostSigned)
        {
            return new DllSideloadVerdict(
                true,
                $"Blocked post-baseline unsigned side-by-side DLL '{fileName}' loaded by signed executable {hostName}.");
        }

        return new DllSideloadVerdict(false);
    }

    /// <summary>
    /// Zero-section-allocation PE static and delay-load import DLL extractor matching Windows loader semantics:
    /// - Uses PE section-header RVA-to-file-offset arithmetic to read ONLY the import tables and short ASCII names
    ///   directly from <paramref name="peStream"/> (avoiding multi-megabyte PEReader.GetSectionData().GetContent() copies).
    /// - Ignores ImportTableDirectory.Size == 0 / truncated sizes (matching Windows LdrpProcessStaticImports, which
    ///   walks IMAGE_IMPORT_DESCRIPTOR records from RelativeVirtualAddress until the all-zero null terminator).
    /// </summary>
    public static HashSet<string> ExtractPeImportedDllNames(
        Stream peStream,
        int maxImportDescriptors = 128,
        int maxDelayImportDescriptors = 64)
    {
        var imports = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (peStream is null || !peStream.CanRead || !peStream.CanSeek)
        {
            return imports;
        }

        try
        {
            var streamLen = peStream.Length;
            if (streamLen < 64)
            {
                return imports;
            }

            peStream.Position = 0;
            using var pe = new PEReader(peStream, PEStreamOptions.LeaveOpen);
            var peHeader = pe.PEHeaders.PEHeader;
            if (peHeader is null)
            {
                return imports;
            }

            var sections = pe.PEHeaders.SectionHeaders;
            if (sections.IsDefaultOrEmpty)
            {
                return imports;
            }

            var nameBuf = new byte[260];

            // 1. Standard Import Directory Table (IMAGE_IMPORT_DESCRIPTOR = 20 bytes; Name RVA at offset 12).
            // Windows loader ignores ImportTableDirectory.Size and scans from RVA until an all-zero descriptor.
            var importDir = peHeader.ImportTableDirectory;
            if (importDir.RelativeVirtualAddress > 0 &&
                TryMapRvaToFileOffset(sections, (uint)importDir.RelativeVirtualAddress, streamLen, out var impOff, out var impAvail) &&
                impAvail >= 20)
            {
                var maxCount = (int)Math.Min(maxImportDescriptors, impAvail / 20);
                var tableBuf = new byte[maxCount * 20];
                var read = ReadExactAt(peStream, impOff, tableBuf);
                var count = read / 20;
                for (var i = 0; i < count; i++)
                {
                    var off = i * 20;
                    var origFirstThunk = BinaryPrimitives.ReadUInt32LittleEndian(tableBuf.AsSpan(off, 4));
                    var nameRva = BinaryPrimitives.ReadUInt32LittleEndian(tableBuf.AsSpan(off + 12, 4));
                    var firstThunk = BinaryPrimitives.ReadUInt32LittleEndian(tableBuf.AsSpan(off + 16, 4));
                    if (origFirstThunk == 0 && nameRva == 0 && firstThunk == 0)
                    {
                        break;
                    }

                    if (nameRva > 0 &&
                        TryReadPeAsciiStringAtRva(peStream, sections, streamLen, nameRva, nameBuf) is { Length: > 0 } dllName)
                    {
                        imports.Add(dllName);
                    }
                }
            }

            // 2. Delay-Load Import Table (ImgDelayDescr = 32 bytes; grAttrs at offset 0, rvaDLLName at offset 4).
            var delayDir = peHeader.DelayImportTableDirectory;
            if (delayDir.RelativeVirtualAddress > 0 &&
                TryMapRvaToFileOffset(sections, (uint)delayDir.RelativeVirtualAddress, streamLen, out var delayOff, out var delayAvail) &&
                delayAvail >= 32)
            {
                var maxCount = (int)Math.Min(maxDelayImportDescriptors, delayAvail / 32);
                var tableBuf = new byte[maxCount * 32];
                var read = ReadExactAt(peStream, delayOff, tableBuf);
                var count = read / 32;
                for (var i = 0; i < count; i++)
                {
                    var off = i * 32;
                    var attrs = BinaryPrimitives.ReadUInt32LittleEndian(tableBuf.AsSpan(off, 4));
                    var nameRva = BinaryPrimitives.ReadUInt32LittleEndian(tableBuf.AsSpan(off + 4, 4));
                    if (attrs == 0 && nameRva == 0)
                    {
                        break;
                    }

                    // Bit 0 (dlattrRva = 1) indicates RVA-based descriptor (standard on modern x64/ARM64/x86 Windows).
                    // Legacy VC6 x86 PE32 delay-load descriptors store a 32-bit VA (ImageBase + RVA) when bit 0 == 0.
                    uint? resolvedNameRva = null;
                    if ((attrs & 1) != 0 && nameRva > 0)
                    {
                        resolvedNameRva = nameRva;
                    }
                    else if ((attrs & 1) == 0 &&
                             peHeader.Magic == PEMagic.PE32 &&
                             nameRva > peHeader.ImageBase &&
                             nameRva - peHeader.ImageBase <= uint.MaxValue)
                    {
                        resolvedNameRva = (uint)(nameRva - peHeader.ImageBase);
                    }

                    if (resolvedNameRva is { } rva &&
                        TryReadPeAsciiStringAtRva(peStream, sections, streamLen, rva, nameBuf) is { Length: > 0 } dllName)
                    {
                        imports.Add(dllName);
                    }
                }
            }
        }
        catch
        {
            // Non-PE, truncated, or unreadable stream — fall back cleanly to directory scan.
        }

        return imports;
    }

    private static bool TryMapRvaToFileOffset(
        ImmutableArray<SectionHeader> sections,
        uint rva,
        long streamLength,
        out long fileOffset,
        out long availableRawBytes)
    {
        for (var i = 0; i < sections.Length; i++)
        {
            var sec = sections[i];
            var secVa = unchecked((uint)sec.VirtualAddress);
            var rawSize = unchecked((uint)sec.SizeOfRawData);
            var virtSize = unchecked((uint)sec.VirtualSize);
            var spanSize = Math.Max(rawSize, virtSize);
            if (spanSize == 0 || rva < secVa)
            {
                continue;
            }

            var delta = (ulong)rva - secVa;
            if (delta < spanSize)
            {
                if (delta >= rawSize)
                {
                    fileOffset = 0;
                    availableRawBytes = 0;
                    return false;
                }

                var rawPtr = unchecked((uint)sec.PointerToRawData);
                var offset = (long)rawPtr + (long)delta;
                if (offset < 0 || offset >= streamLength)
                {
                    fileOffset = 0;
                    availableRawBytes = 0;
                    return false;
                }

                var remainingInSection = (long)rawSize - (long)delta;
                var remainingInFile = streamLength - offset;
                fileOffset = offset;
                availableRawBytes = Math.Min(remainingInSection, remainingInFile);
                return availableRawBytes > 0;
            }
        }

        fileOffset = 0;
        availableRawBytes = 0;
        return false;
    }

    private static string? TryReadPeAsciiStringAtRva(
        Stream stream,
        ImmutableArray<SectionHeader> sections,
        long streamLength,
        uint rva,
        byte[] scratchBuf)
    {
        if (!TryMapRvaToFileOffset(sections, rva, streamLength, out var fileOffset, out var available))
        {
            return null;
        }

        var toRead = (int)Math.Min(scratchBuf.Length, available);
        if (toRead <= 0)
        {
            return null;
        }

        var read = ReadExactAt(stream, fileOffset, scratchBuf.AsSpan(0, toRead));
        if (read <= 0)
        {
            return null;
        }

        var end = 0;
        while (end < read && scratchBuf[end] != 0)
        {
            if (scratchBuf[end] < 0x20 || scratchBuf[end] > 0x7E)
            {
                return null;
            }

            end++;
        }

        return end > 0 ? Encoding.ASCII.GetString(scratchBuf, 0, end).Trim() : null;
    }

    private static int ReadExactAt(Stream stream, long offset, Span<byte> buffer)
    {
        stream.Position = offset;
        var total = 0;
        while (total < buffer.Length)
        {
            var n = stream.Read(buffer[total..]);
            if (n <= 0)
            {
                break;
            }

            total += n;
        }

        return total;
    }
}
