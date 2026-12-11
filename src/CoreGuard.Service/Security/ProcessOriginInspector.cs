using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text;
using CoreGuard.Core.Processes;
using Microsoft.Win32.SafeHandles;

namespace CoreGuard.Service.Security;

public sealed record MotwInfo(int? ZoneId, string? HostUrl);

/// <summary>
/// Reads Mark-of-the-Web (:Zone.Identifier NTFS Alternate Data Stream) and Win32 volume drive types
/// (DRIVE_REMOVABLE, DRIVE_REMOTE, fixed OS volume) using native kernel32 APIs so \\?\ long paths,
/// missing ADS streams, USB drives, and UNC shares are handled cleanly without throwing.
/// </summary>
public sealed class ProcessOriginInspector
{
    private const uint GenericRead = 0x80000000;
    private const uint FileShareAll = 0x00000007;
    private const uint OpenExisting = 3;
    private const uint FileAttributeNormal = 0x80;

    private const uint DriveRemovable = 2;
    private const uint DriveFixed = 3;
    private const uint DriveRemote = 4;
    private const uint DriveCdRom = 5;

    private const int MaxZoneIdentifierBytes = 4096;

    private static readonly char OsDriveLetter = ResolveOsDriveLetter();

    private readonly ConcurrentDictionary<(string Path, long LastWriteTicks), MotwInfo> _motwCache = new();
    private readonly ConcurrentDictionary<string, (ProcessDriveKind Kind, long TickMs)> _driveCache = new(StringComparer.OrdinalIgnoreCase);

    private static char ResolveOsDriveLetter()
    {
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (winDir.Length >= 2 && winDir[1] == ':' && char.IsAsciiLetter(winDir[0]))
        {
            return char.ToUpperInvariant(winDir[0]);
        }

        return 'C';
    }

    public MotwInfo ReadMarkOfTheWeb(string? executablePath, long lastWriteTicks = 0)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(executablePath))
        {
            return new MotwInfo(null, null);
        }

        var normalized = AppGroupKeyBuilder.NormalizePath(executablePath);
        var key = (normalized, lastWriteTicks);
        if (_motwCache.TryGetValue(key, out var cached))
        {
            return cached;
        }

        var info = ReadMarkOfTheWebUncached(normalized);
        if (_motwCache.Count >= 4096)
        {
            _motwCache.Clear();
        }

        _motwCache[key] = info;
        return info;
    }

    public ProcessDriveKind ResolveDriveKind(string? resolvedFinalPath)
    {
        if (string.IsNullOrWhiteSpace(resolvedFinalPath))
        {
            return ProcessDriveKind.Unknown;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(resolvedFinalPath);
        if (norm.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return ProcessDriveKind.Remote;
        }

        if (norm.Length < 3 || !char.IsAsciiLetter(norm[0]) || norm[1] != ':')
        {
            return ProcessDriveKind.Unknown;
        }

        var root = $"{char.ToUpperInvariant(norm[0])}:\\";
        var nowMs = Environment.TickCount64;
        if (_driveCache.TryGetValue(root, out var cached) && nowMs - cached.TickMs < 10_000)
        {
            return cached.Kind;
        }

        ProcessDriveKind kind;
        if (!OperatingSystem.IsWindows())
        {
            kind = char.ToUpperInvariant(norm[0]) == OsDriveLetter
                ? ProcessDriveKind.FixedOsVolume
                : ProcessDriveKind.FixedNonOsVolume;
        }
        else
        {
            var rawType = GetDriveTypeW(root);
            kind = rawType switch
            {
                DriveRemovable or DriveCdRom => ProcessDriveKind.Removable,
                DriveRemote => ProcessDriveKind.Remote,
                DriveFixed => char.ToUpperInvariant(norm[0]) == OsDriveLetter
                    ? ProcessDriveKind.FixedOsVolume
                    : ProcessDriveKind.FixedNonOsVolume,
                _ => ProcessDriveKind.Unknown
            };
        }

        _driveCache[root] = (kind, nowMs);
        return kind;
    }

    private static MotwInfo ReadMarkOfTheWebUncached(string normalizedPath)
    {
        try
        {
            var adsPath = BuildZoneIdentifierAdsPath(normalizedPath);
            using var handle = CreateFileW(
                adsPath,
                GenericRead,
                FileShareAll,
                nint.Zero,
                OpenExisting,
                FileAttributeNormal,
                nint.Zero);

            if (handle is null || handle.IsInvalid)
            {
                return new MotwInfo(null, null);
            }

            using var fs = new FileStream(handle, FileAccess.Read, bufferSize: 1024, isAsync: false);
            var buf = new byte[MaxZoneIdentifierBytes];
            var totalRead = 0;
            while (totalRead < buf.Length)
            {
                var n = fs.Read(buf, totalRead, buf.Length - totalRead);
                if (n <= 0)
                {
                    break;
                }

                totalRead += n;
            }

            if (totalRead == 0)
            {
                return new MotwInfo(null, null);
            }

            string text;
            if (totalRead >= 2 && buf[0] == 0xFF && buf[1] == 0xFE)
            {
                text = Encoding.Unicode.GetString(buf, 2, totalRead - 2);
            }
            else if (totalRead >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF)
            {
                text = Encoding.UTF8.GetString(buf, 3, totalRead - 3);
            }
            else
            {
                text = Encoding.UTF8.GetString(buf, 0, totalRead);
            }

            return ParseZoneIdentifierText(text);
        }
        catch
        {
            // Missing ADS, non-NTFS volume (FAT32/exFAT), or transient I/O — never throw.
            return new MotwInfo(null, null);
        }
    }

    public static MotwInfo ParseZoneIdentifierText(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return new MotwInfo(null, null);
        }

        int? zoneId = null;
        string? hostUrl = null;

        using var reader = new StringReader(text);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed[0] is ';' or '#' or '[')
            {
                continue;
            }

            var eq = trimmed.IndexOf('=');
            if (eq <= 0 || eq >= trimmed.Length - 1)
            {
                continue;
            }

            var key = trimmed[..eq].Trim();
            var value = trimmed[(eq + 1)..].Trim();
            if (key.Equals("ZoneId", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(value, out var parsedZone))
            {
                zoneId = parsedZone;
            }
            else if (key.Equals("HostUrl", StringComparison.OrdinalIgnoreCase) &&
                     !string.IsNullOrWhiteSpace(value))
            {
                hostUrl = value.Length > 256 ? value[..256] : value;
            }
        }

        return new MotwInfo(zoneId, hostUrl);
    }

    private static string BuildZoneIdentifierAdsPath(string normalizedPath)
    {
        var basePath = normalizedPath;
        if (basePath.StartsWith(@"\\", StringComparison.Ordinal) &&
            !basePath.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            basePath = @"\\?\UNC\" + basePath[2..];
        }
        else if (!basePath.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            basePath = @"\\?\" + basePath;
        }

        return basePath + ":Zone.Identifier";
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

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern uint GetDriveTypeW(string lpRootPathName);
}
