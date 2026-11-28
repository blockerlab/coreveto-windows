using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CoreGuard.App.Services;

public sealed record RunningAppOption(
    string ProcessName,
    string ExecutablePath,
    string DisplayLabel)
{
    public override string ToString() => DisplayLabel;
}

public sealed record AppExecutableIdentity(
    string ProcessName,
    string ExecutablePath,
    string? ProductName,
    string? OriginalFileName,
    string? SignerCommonName,
    string? SignerSubject,
    string? ThumbprintSha1,
    string? Sha256Hash);

public enum AppIdentityRuleMode
{
    PublisherSignature,
    ExactSha256Hash,
    InstallFolderPath,
    AppNameAndMetadata
}

/// <summary>
/// Inspects local executables and running user processes so App Blocker rules can pin
/// Authenticode Publisher, SHA-256 hash, install folder path, or PE metadata instead of weak .exe names.
/// </summary>
public static class AppIdentityInspector
{
    private static readonly HashSet<string> SelfAndSystemSkip = new(StringComparer.OrdinalIgnoreCase)
    {
        "idle", "system", "registry", "smss", "csrss", "wininit", "services", "lsass",
        "svchost", "fontdrvhost", "dwm", "conhost", "coreguard.service", "coreguard.agent", "coreguard.app"
    };

    public static List<RunningAppOption> ListRunningUserApps()
    {
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<RunningAppOption>();
        foreach (var proc in Process.GetProcesses())
        {
            using (proc)
            {
                try
                {
                    if (proc.Id <= 4 || SelfAndSystemSkip.Contains(proc.ProcessName))
                    {
                        continue;
                    }

                    var exePath = proc.MainModule?.FileName;
                    if (string.IsNullOrWhiteSpace(exePath) || !seenPaths.Add(exePath))
                    {
                        continue;
                    }

                    var title = string.IsNullOrWhiteSpace(proc.MainWindowTitle)
                        ? proc.ProcessName
                        : $"{proc.ProcessName} — {proc.MainWindowTitle}";
                    list.Add(new RunningAppOption(proc.ProcessName, exePath, title));
                }
                catch
                {
                    // Skip elevated/protected system processes inaccessible to standard session UI.
                }
            }
        }

        return list.OrderBy(a => a.ProcessName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static AppExecutableIdentity? InspectExecutable(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return null;
        }

        var fullPath = Path.GetFullPath(executablePath);
        var procName = Path.GetFileNameWithoutExtension(fullPath);

        string? productName = null;
        string? originalFile = null;
        try
        {
            var vi = FileVersionInfo.GetVersionInfo(fullPath);
            productName = string.IsNullOrWhiteSpace(vi.ProductName) ? null : vi.ProductName.Trim();
            originalFile = string.IsNullOrWhiteSpace(vi.OriginalFilename) ? null : vi.OriginalFilename.Trim();
        }
        catch
        {
            // Ignore unreadable VersionInfo.
        }

        string? sha256 = null;
        try
        {
            var len = new FileInfo(fullPath).Length;
            if (len is > 0 and <= 250L * 1024 * 1024)
            {
                using var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                sha256 = Convert.ToHexStringLower(SHA256.HashData(stream));
            }
        }
        catch
        {
            // Ignore locked binary hash errors.
        }

        string? signerSubject = null;
        string? signerCn = null;
        string? thumbprint = null;
        try
        {
#pragma warning disable SYSLIB0057 // CreateFromSignedFile is the lightweight Authenticode cert reader on Windows.
            using var cert = X509Certificate.CreateFromSignedFile(fullPath);
#pragma warning restore SYSLIB0057
            signerSubject = cert.Subject;
            thumbprint = cert.GetCertHashString();
            signerCn = ExtractCommonName(signerSubject);
        }
        catch
        {
            // Unsigned executable.
        }

        return new AppExecutableIdentity(
            procName,
            fullPath,
            productName,
            originalFile,
            signerCn,
            signerSubject,
            thumbprint,
            sha256);
    }

    public static string BuildRuleToken(AppExecutableIdentity identity, AppIdentityRuleMode mode) => mode switch
    {
        AppIdentityRuleMode.PublisherSignature => !string.IsNullOrWhiteSpace(identity.SignerCommonName)
            ? $"signer:{identity.SignerCommonName}"
            : (!string.IsNullOrWhiteSpace(identity.Sha256Hash) ? $"sha256:{identity.Sha256Hash}" : identity.ProcessName),
        AppIdentityRuleMode.ExactSha256Hash => !string.IsNullOrWhiteSpace(identity.Sha256Hash)
            ? $"sha256:{identity.Sha256Hash}"
            : identity.ProcessName,
        AppIdentityRuleMode.InstallFolderPath => $"path:{Path.GetDirectoryName(identity.ExecutablePath)?.TrimEnd('\\')}\\*",
        _ => !string.IsNullOrWhiteSpace(identity.OriginalFileName)
            ? Path.GetFileNameWithoutExtension(identity.OriginalFileName)
            : identity.ProcessName
    };

    private static string? ExtractCommonName(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject))
        {
            return null;
        }

        foreach (var part in subject.Split(','))
        {
            var trimmed = part.Trim();
            if (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                return trimmed[3..].Trim().Trim('"');
            }
        }

        return subject;
    }
}
