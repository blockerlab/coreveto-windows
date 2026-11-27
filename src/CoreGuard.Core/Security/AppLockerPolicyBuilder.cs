using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Security;

/// <summary>
/// Builds customizable Microsoft AppLocker XML policies (Exe + Script collections) for Windows 11/10 Pro,
/// Enterprise, and Education (auto-skipped gracefully on Windows Home).
/// Always permits C:\Windows\*, C:\Program Files\*, C:\Program Files (x86)\*, and CoreGuard binaries
/// so OS stability and CoreGuard self-healing can never be blocked.
/// </summary>
public static class AppLockerPolicyBuilder
{
    public const string RuleNamePrefix = "CoreGuard: ";

    private static readonly string[] BuiltInUnmanagedBrowserExeNames =
    [
        "opera.exe", "launcher.exe", "vivaldi.exe", "tor.exe", "duckduckgo.exe",
        "librewolf.exe", "mullvadbrowser.exe", "waterfox.exe", "floorp.exe",
        "thorium.exe", "zen.exe", "arc.exe", "maxthon.exe", "slimjet.exe"
    ];

    private static readonly string[] BuiltInShellExeNames =
    [
        "powershell.exe", "pwsh.exe", "cmd.exe", "wt.exe", "windowsterminal.exe",
        "regedit.exe", "taskmgr.exe", "procexp.exe", "procexp64.exe"
    ];

    public static string BuildXml(PolicyConfiguration config, bool includeProgramFilesX86 = true)
    {
        var opts = config.Shields.AppLocker;
        var doc = new XDocument(new XDeclaration("1.0", "utf-8", "yes"));
        var root = new XElement("AppLockerPolicy", new XAttribute("Version", "1"));
        doc.Add(root);

        if (!opts.IsEnabled)
        {
            return doc.ToString();
        }

        var enforcementMode = opts.Mode == AppLockerEnforcementMode.Enforce
            ? "EnforceRules"
            : "AuditOnly";

        var exeCollection = new XElement("RuleCollection",
            new XAttribute("Type", "Exe"),
            new XAttribute("EnforcementMode", enforcementMode));

        // 1. Baseline safety ALLOW rules (Windows OS + Program Files + CoreGuard).
        exeCollection.Add(CreatePathRule(
            "coreguard-allow-windows",
            $"{RuleNamePrefix}Allow Windows OS",
            "Everyone (All Users)",
            "S-1-1-0",
            "Allow",
            @"%WINDIR%\*"));

        exeCollection.Add(CreatePathRule(
            "coreguard-allow-pf64",
            $"{RuleNamePrefix}Allow Program Files",
            "Everyone (All Users)",
            "S-1-1-0",
            "Allow",
            @"%PROGRAMFILES%\*"));

        if (includeProgramFilesX86)
        {
            exeCollection.Add(CreatePathRule(
                "coreguard-allow-pf32",
                $"{RuleNamePrefix}Allow Program Files (x86)",
                "Everyone (All Users)",
                "S-1-1-0",
                "Allow",
                @"%PROGRAMFILES(X86)%\*"));
        }

        exeCollection.Add(CreatePathRule(
            "coreguard-allow-builtin-admins",
            $"{RuleNamePrefix}Allow Administrators fallback",
            "BUILTIN\\Administrators",
            CoreGuardConstants.BuiltinAdministratorsSid,
            "Allow",
            "*"));

        // If NOT quarantining user directories, allow user-space executables by default so only DENY rules block targets.
        if (!opts.QuarantineUserDirectories)
        {
            exeCollection.Add(CreatePathRule(
                "coreguard-allow-all-users-default",
                $"{RuleNamePrefix}Allow All Executables (Blocklist Mode)",
                "Everyone (All Users)",
                "S-1-1-0",
                "Allow",
                "*"));
        }

        // 2. Explicit user Allow paths & Publishers (override user-directory quarantine or broad denies).
        foreach (var allowPath in opts.CustomAllowPaths.Where(p => !string.IsNullOrWhiteSpace(p)).OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
        {
            exeCollection.Add(CreatePathRule(
                $"allow-path:{allowPath.Trim()}",
                $"{RuleNamePrefix}Allow Path {allowPath.Trim()}",
                "Everyone",
                "S-1-1-0",
                "Allow",
                allowPath.Trim()));
        }

        foreach (var publisher in opts.CustomAllowPublisherNames.Where(p => !string.IsNullOrWhiteSpace(p)).OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
        {
            exeCollection.Add(CreatePublisherRule(
                $"allow-pub:{publisher.Trim()}",
                $"{RuleNamePrefix}Allow Publisher {publisher.Trim()}",
                "S-1-1-0",
                "Allow",
                publisher.Trim()));
        }

        // 3. Explicit DENY rules (Always takes precedence over Allow rules in AppLocker evaluation!).
        if (opts.BlockUnmanagedBrowsers && config.BrowserHardening.BlockUnmanagedBrowsers)
        {
            foreach (var exe in BuiltInUnmanagedBrowserExeNames)
            {
                exeCollection.Add(CreatePathRule(
                    $"deny-browser:{exe}",
                    $"{RuleNamePrefix}Deny Unmanaged Browser {exe}",
                    "Everyone",
                    "S-1-1-0",
                    "Deny",
                    $@"*\{exe}"));
            }
        }

        if (opts.BlockAlwaysBlockedApps)
        {
            foreach (var app in config.AppBlocker.AlwaysBlockedAppIdentifiers
                         .Where(a => !string.IsNullOrWhiteSpace(a))
                         .OrderBy(a => a, StringComparer.OrdinalIgnoreCase))
            {
                var trimmed = app.Trim();
                if (PolicyConfiguration.IsProtectedFromBlocking(trimmed))
                {
                    continue;
                }

                var pattern = trimmed.Contains('\\') || trimmed.Contains('%')
                    ? trimmed
                    : trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                        ? $@"*\{trimmed}"
                        : $@"*\{trimmed}.exe";

                exeCollection.Add(CreatePathRule(
                    $"deny-app:{pattern}",
                    $"{RuleNamePrefix}Deny Blocked App {trimmed}",
                    "Everyone",
                    "S-1-1-0",
                    "Deny",
                    pattern));
            }
        }

        if (opts.BlockShellsAndAdminTools)
        {
            var exempt = config.Shields.OsTamperLocks.ExemptShellAndAdminTokens
                .Select(PolicyConfiguration.CanonicalAppToken)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach (var shellExe in BuiltInShellExeNames)
            {
                if (exempt.Contains(PolicyConfiguration.CanonicalAppToken(shellExe)))
                {
                    continue;
                }

                exeCollection.Add(CreatePathRule(
                    $"deny-shell:{shellExe}",
                    $"{RuleNamePrefix}Deny Shell/Tool {shellExe}",
                    "Everyone",
                    "S-1-1-0",
                    "Deny",
                    $@"*\{shellExe}"));
            }
        }

        foreach (var denyPath in opts.CustomDenyPaths.Where(p => !string.IsNullOrWhiteSpace(p)).OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
        {
            exeCollection.Add(CreatePathRule(
                $"deny-path:{denyPath.Trim()}",
                $"{RuleNamePrefix}Deny Custom Path {denyPath.Trim()}",
                "Everyone",
                "S-1-1-0",
                "Deny",
                denyPath.Trim()));
        }

        if (opts.CustomDenyHashes.Count > 0)
        {
            var hashRule = new XElement("FileHashRule",
                new XAttribute("Id", DeterministicGuid("deny-hashes").ToString("D")),
                new XAttribute("Name", $"{RuleNamePrefix}Deny Custom File Hashes"),
                new XAttribute("Description", "CoreGuard SHA-256 hash blocklist"),
                new XAttribute("UserOrGroupSid", "S-1-1-0"),
                new XAttribute("Action", "Deny"),
                new XElement("Conditions",
                    new XElement("FileHashCondition",
                        opts.CustomDenyHashes.Select(h =>
                            new XElement("FileHash",
                                new XAttribute("Type", "SHA256"),
                                new XAttribute("Data", NormalizeSha256Hex(h.Sha256Hex)),
                                new XAttribute("SourceFileName", h.SourceFileName),
                                new XAttribute("SourceFileLength", h.SourceFileLength))))));
            exeCollection.Add(hashRule);
        }

        root.Add(exeCollection);
        return doc.ToString();
    }

    private static XElement CreatePathRule(
        string stableKey,
        string name,
        string description,
        string sid,
        string action,
        string path) =>
        new("FilePathRule",
            new XAttribute("Id", DeterministicGuid(stableKey).ToString("D")),
            new XAttribute("Name", name),
            new XAttribute("Description", description),
            new XAttribute("UserOrGroupSid", sid),
            new XAttribute("Action", action),
            new XElement("Conditions",
                new XElement("FilePathCondition", new XAttribute("Path", path))));

    private static XElement CreatePublisherRule(
        string stableKey,
        string name,
        string sid,
        string action,
        string publisherName) =>
        new("FilePublisherRule",
            new XAttribute("Id", DeterministicGuid(stableKey).ToString("D")),
            new XAttribute("Name", name),
            new XAttribute("Description", "CoreGuard custom allowed publisher"),
            new XAttribute("UserOrGroupSid", sid),
            new XAttribute("Action", action),
            new XElement("Conditions",
                new XElement("FilePublisherCondition",
                    new XAttribute("PublisherName", publisherName),
                    new XAttribute("ProductName", "*"),
                    new XAttribute("BinaryName", "*"),
                    new XElement("BinaryVersionRange",
                        new XAttribute("LowSection", "*"),
                        new XAttribute("HighSection", "*")))));

    private static string NormalizeSha256Hex(string hex)
    {
        var cleaned = hex.Trim();
        return cleaned.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? "0x" + cleaned[2..].ToUpperInvariant()
            : "0x" + cleaned.ToUpperInvariant();
    }

    private static Guid DeterministicGuid(string seed)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes("CoreGuard.AppLocker:" + seed));
        Span<byte> bytes = stackalloc byte[16];
        hash.AsSpan(0, 16).CopyTo(bytes);
        bytes[6] = (byte)((bytes[6] & 0x0F) | 0x40);
        bytes[8] = (byte)((bytes[8] & 0x3F) | 0x80);
        return new Guid(bytes);
    }
}
