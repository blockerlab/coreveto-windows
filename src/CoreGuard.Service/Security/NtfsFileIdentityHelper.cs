using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using CoreGuard.Core.Processes;
using Microsoft.Win32.SafeHandles;

namespace CoreGuard.Service.Security;

public readonly record struct NtfsFileIdentity(
    uint VolumeSerial,
    ulong FileId,
    long FileUsn,
    uint NumberOfLinks,
    long FileSize,
    long LastWriteTicks,
    bool HasUsn,
    ulong? VolumeUsnJournalId);

public readonly record struct VolumeUsnJournalInfo(
    ulong UsnJournalId,
    long FirstUsn,
    long NextUsn,
    long LowestValidUsn,
    long MaxUsn);

/// <summary>
/// Native Win32 NTFS file identity, FileUsn (FSCTL_READ_FILE_USN_DATA), Volume USN journal query
/// (FSCTL_QUERY_USN_JOURNAL), and hardlink enumeration (FindFirstFileNameW/FindNextFileNameW).
/// Provides tamper-resistant (VolumeSerial, FileId, FileUsn) cache keys immune to SetFileTime stomping
/// and detects cross-folder hardlinks so InstallFolder rules cannot be bypassed via hardlinks.
/// </summary>
public static class NtfsFileIdentityHelper
{
    private const uint GenericRead = 0x80000000;
    private const uint FileReadAttributes = 0x0080;
    private const uint FileShareAll = 0x00000007;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;

    internal const uint FsctlReadFileUsnData = 0x000900EB;
    internal const uint FsctlQueryUsnJournal = 0x000900F4;

    private const int ErrorMoreData = 234;
    private const int ErrorHandleEof = 38;
    private const int MaxHardlinksEnumerated = 64;

    private static readonly nint InvalidHandleValue = new(-1);
    private static readonly ConcurrentDictionary<char, (ulong JournalId, long TickMs)> VolumeJournalIdCache = new();

    public static NtfsFileIdentity? TryGetFileIdentity(string filePath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(filePath))
        {
            return null;
        }

        try
        {
            var openPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(filePath);
            using var handle = CreateFileW(
                openPath,
                FileReadAttributes,
                FileShareAll,
                nint.Zero,
                OpenExisting,
                FileFlagBackupSemantics,
                nint.Zero);
            if (handle is null || handle.IsInvalid)
            {
                return null;
            }

            var driveLetter = ExtractDriveLetter(AppGroupKeyBuilder.NormalizePath(filePath));
            return TryGetFileIdentity(handle, driveLetter);
        }
        catch
        {
            return null;
        }
    }

    public static NtfsFileIdentity? TryGetFileIdentity(SafeFileHandle handle, char? driveLetter = null)
    {
        if (!OperatingSystem.IsWindows() || handle is null || handle.IsInvalid)
        {
            return null;
        }

        try
        {
            if (!GetFileInformationByHandle(handle, out var info))
            {
                return null;
            }

            var fileId = ((ulong)info.nFileIndexHigh << 32) | info.nFileIndexLow;
            var fileSize = ((long)info.nFileSizeHigh << 32) | info.nFileSizeLow;
            var lastWriteFileTime = ((long)info.ftLastWriteTime.dwHighDateTime << 32) | (uint)info.ftLastWriteTime.dwLowDateTime;
            var lastWriteTicks = DateTime.FromFileTimeUtc(lastWriteFileTime).Ticks;

            var hasUsn = TryReadFileUsnFromHandle(handle, out var fileUsn);
            ulong? journalId = null;
            if (hasUsn && driveLetter is { } dl)
            {
                journalId = TryGetCachedVolumeUsnJournalId(dl);
            }

            return new NtfsFileIdentity(
                VolumeSerial: info.dwVolumeSerialNumber,
                FileId: fileId,
                FileUsn: fileUsn,
                NumberOfLinks: info.nNumberOfLinks,
                FileSize: fileSize,
                LastWriteTicks: lastWriteTicks,
                HasUsn: hasUsn,
                VolumeUsnJournalId: journalId);
        }
        catch
        {
            return null;
        }
    }

    public static bool TryReadFileUsnFromHandle(SafeFileHandle handle, out long fileUsn)
    {
        fileUsn = 0;
        if (!OperatingSystem.IsWindows() || handle is null || handle.IsInvalid)
        {
            return false;
        }

        try
        {
            // USN_RECORD_V2 header is 60 bytes + filename (up to ~520 bytes); 1024 bytes safely fits V2 & V3.
            var outBuf = new byte[1024];
            if (!DeviceIoControl(
                    handle,
                    FsctlReadFileUsnData,
                    nint.Zero,
                    0,
                    outBuf,
                    (uint)outBuf.Length,
                    out var bytesReturned,
                    nint.Zero))
            {
                return false;
            }

            return TryParseUsnFromRecordBuffer(outBuf.AsSpan(0, (int)bytesReturned), out fileUsn);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Parses the USN field from a raw USN_RECORD_V2 (MajorVersion == 2, offset 24)
    /// or USN_RECORD_V3 (MajorVersion == 3, offset 40) buffer.
    /// </summary>
    public static bool TryParseUsnFromRecordBuffer(ReadOnlySpan<byte> buffer, out long usn)
    {
        usn = 0;
        if (buffer.Length < 32)
        {
            return false;
        }

        var recordLen = BinaryPrimitives.ReadUInt32LittleEndian(buffer[..4]);
        var majorVersion = BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(4, 2));
        if (recordLen < 32 || recordLen > buffer.Length)
        {
            // Some FSCTL_READ_FILE_USN_DATA buffers return exact bytesReturned; check minimal offset bounds.
        }

        if (majorVersion == 2 && buffer.Length >= 32)
        {
            usn = BinaryPrimitives.ReadInt64LittleEndian(buffer.Slice(24, 8));
            return true;
        }

        if (majorVersion == 3 && buffer.Length >= 48)
        {
            usn = BinaryPrimitives.ReadInt64LittleEndian(buffer.Slice(40, 8));
            return true;
        }

        return false;
    }

    public static VolumeUsnJournalInfo? TryQueryVolumeUsnJournal(char driveLetter)
    {
        if (!OperatingSystem.IsWindows() || !char.IsAsciiLetter(driveLetter))
        {
            return null;
        }

        try
        {
            var volumePath = $@"\\.\{char.ToUpperInvariant(driveLetter)}:";
            using var volHandle = CreateFileW(
                volumePath,
                GenericRead,
                FileShareAll,
                nint.Zero,
                OpenExisting,
                0,
                nint.Zero);
            if (volHandle is null || volHandle.IsInvalid)
            {
                return null;
            }

            var outBuf = new byte[128];
            if (!DeviceIoControl(
                    volHandle,
                    FsctlQueryUsnJournal,
                    nint.Zero,
                    0,
                    outBuf,
                    (uint)outBuf.Length,
                    out var bytesReturned,
                    nint.Zero) || bytesReturned < 40)
            {
                return null;
            }

            var journalId = BinaryPrimitives.ReadUInt64LittleEndian(outBuf.AsSpan(0, 8));
            var firstUsn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(8, 8));
            var nextUsn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(16, 8));
            var lowestValidUsn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(24, 8));
            var maxUsn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(32, 8));

            VolumeJournalIdCache[char.ToUpperInvariant(driveLetter)] = (journalId, Environment.TickCount64);
            return new VolumeUsnJournalInfo(journalId, firstUsn, nextUsn, lowestValidUsn, maxUsn);
        }
        catch
        {
            return null;
        }
    }

    public static ulong? TryGetCachedVolumeUsnJournalId(char driveLetter)
    {
        var upper = char.ToUpperInvariant(driveLetter);
        var nowTick = Environment.TickCount64;
        if (VolumeJournalIdCache.TryGetValue(upper, out var cached) && nowTick - cached.TickMs < 60_000)
        {
            return cached.JournalId;
        }

        var info = TryQueryVolumeUsnJournal(upper);
        return info?.UsnJournalId;
    }

    /// <summary>
    /// Enumerates all NTFS hardlink paths for <paramref name="canonicalPath"/> via FindFirstFileNameW/FindNextFileNameW.
    /// Returns (Succeeded: false) if enumeration fails or exceeds <see cref="MaxHardlinksEnumerated"/> so callers fail closed.
    /// </summary>
    public static (bool Succeeded, List<string> Hardlinks) TryEnumerateHardlinks(string canonicalPath)
    {
        var links = new List<string>();
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(canonicalPath))
        {
            return (false, links);
        }

        var norm = AppGroupKeyBuilder.NormalizePath(canonicalPath);
        if (norm.Length < 3 || !char.IsAsciiLetter(norm[0]) || norm[1] != ':')
        {
            return (false, links);
        }

        var drivePrefix = norm[..2]; // e.g. "C:"
        var openPath = AppGroupKeyBuilder.ToExtendedLengthIoPath(norm);
        var findHandle = InvalidHandleValue;
        try
        {
            var buf = new char[1024];
            uint len = (uint)buf.Length;
            findHandle = FindFirstFileNameW(openPath, 0, ref len, buf);
            if (findHandle == InvalidHandleValue && Marshal.GetLastWin32Error() == ErrorMoreData && len > buf.Length && len <= 32768)
            {
                buf = new char[len];
                findHandle = FindFirstFileNameW(openPath, 0, ref len, buf);
            }

            if (findHandle == InvalidHandleValue)
            {
                return (false, links);
            }

            while (true)
            {
                var relPath = ExtractNullTerminated(buf, len);
                if (!string.IsNullOrWhiteSpace(relPath))
                {
                    var fullLink = relPath.StartsWith('\\')
                        ? drivePrefix + relPath
                        : drivePrefix + "\\" + relPath;
                    links.Add(AppGroupKeyBuilder.NormalizePath(fullLink));
                }

                if (links.Count > MaxHardlinksEnumerated)
                {
                    return (false, links);
                }

                len = (uint)buf.Length;
                if (!FindNextFileNameW(findHandle, ref len, buf))
                {
                    var err = Marshal.GetLastWin32Error();
                    if (err == ErrorMoreData && len > buf.Length && len <= 32768)
                    {
                        buf = new char[len];
                        if (FindNextFileNameW(findHandle, ref len, buf))
                        {
                            continue;
                        }

                        err = Marshal.GetLastWin32Error();
                    }

                    if (err == ErrorHandleEof)
                    {
                        return (true, links);
                    }

                    return (false, links);
                }
            }
        }
        catch
        {
            return (false, links);
        }
        finally
        {
            if (findHandle != InvalidHandleValue && findHandle != nint.Zero)
            {
                try { FindClose(findHandle); } catch { /* ignore */ }
            }
        }
    }

    private static string ExtractNullTerminated(char[] buf, uint reportedLen)
    {
        var maxIdx = (int)Math.Min(reportedLen, (uint)buf.Length);
        var nul = Array.IndexOf(buf, '\0', 0, maxIdx);
        var actualLen = nul >= 0 ? nul : maxIdx;
        return actualLen > 0 ? new string(buf, 0, actualLen) : string.Empty;
    }

    private static char? ExtractDriveLetter(string normalizedPath) =>
        normalizedPath.Length >= 2 && char.IsAsciiLetter(normalizedPath[0]) && normalizedPath[1] == ':'
            ? char.ToUpperInvariant(normalizedPath[0])
            : null;

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint dwFileAttributes;
        public FILETIME ftCreationTime;
        public FILETIME ftLastAccessTime;
        public FILETIME ftLastWriteTime;
        public uint dwVolumeSerialNumber;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint nNumberOfLinks;
        public uint nFileIndexHigh;
        public uint nFileIndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle hFile,
        out BY_HANDLE_FILE_INFORMATION lpFileInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        nint lpInBuffer,
        uint nInBufferSize,
        [Out] byte[] lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        nint lpOverlapped);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint FindFirstFileNameW(
        string lpFileName,
        uint dwFlags,
        ref uint stringLength,
        [Out] char[] linkName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindNextFileNameW(
        nint hFindStream,
        ref uint stringLength,
        [Out] char[] linkName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindClose(nint hFindFile);
}
