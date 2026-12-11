using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Security;

/// <summary>
/// Builds enterprise Microsoft AppLocker XML policies (Exe + Script + Msi collections) for Windows 10/11
/// Enterprise, Education, and IoT Enterprise (skipped gracefully on Home/Pro where local GPO AppLocker
/// is unsupported by AppIDSvc, while ETW/PE enforcement covers all editions).
/// Includes explicit Exceptions blocking execution from user-writable C:\Windows\ subdirectories.
/// </summary>
public static class AppLockerPolicyBuilder
{
    public const string RuleNamePrefix = "CoreGuard: ";

    private static readonly string[] WindowsWritableExceptionSubdirs =
    [
        @"%WINDIR%\Temp\*",
        @"%WINDIR%\Tasks\*",
        @"%WINDIR%\Tracing\*",
        @"%WINDIR%\Debug\*",
        @"%WINDIR%\System32\Tasks\*",
        @"%WINDIR%\System32\spool\drivers\color\*",
        @"%WINDIR%\Registration\CRMLog\*"
    ];

    private static readonly string[] BuiltInUnmanagedBrowserExeNames =
    [
        "opera.exe", "vivaldi.exe", "tor.exe", "duckduckgo.exe",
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

        // 1. Baseline safety ALLOW rules (with Exceptions blocking execution from writable C:\Windows\ folders).
        exeCollection.Add(CreatePathRule(
            "coreguard-allow-windows",
            $"{RuleNamePrefix}Allow Windows OS (Excluding Writable Subdirs)",
            "Everyone (All Users)",
            "S-1-1-0",
            "Allow",
            @"%WINDIR%\*",
            WindowsWritableExceptionSubdirs));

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

        // If NOT quarantining user directories, allow Administrators & Everyone by default so only DENY rules block targets.
        // When QuarantineUserDirectories is active, omit the global Allow * for Administrators so quarantine applies cleanly to admin accounts too.
        if (!opts.QuarantineUserDirectories)
        {
            exeCollection.Add(CreatePathRule(
                "coreguard-allow-builtin-admins",
                $"{RuleNamePrefix}Allow Administrators fallback",
                "BUILTIN\\Administrators",
                CoreGuardConstants.BuiltinAdministratorsSid,
                "Allow",
                "*"));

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

        foreach (var publisher in opts.CustomAllowPublisherNames
                     .Where(IsValidX500PublisherDn)
                     .OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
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

                if (trimmed.StartsWith("path:", StringComparison.OrdinalIgnoreCase))
                {
                    var p = trimmed["path:".Length..].Trim();
                    if (!string.IsNullOrEmpty(p))
                    {
                        exeCollection.Add(CreatePathRule(
                            $"deny-app-path:{p}",
                            $"{RuleNamePrefix}Deny Blocked Path {p}",
                            "Everyone",
                            "S-1-1-0",
                            "Deny",
                            p));
                    }
                    continue;
                }

                if (trimmed.StartsWith("signer:", StringComparison.OrdinalIgnoreCase))
                {
                    var pub = trimmed["signer:".Length..].Trim();
                    if (IsValidX500PublisherDn(pub))
                    {
                        exeCollection.Add(CreatePublisherRule(
                            $"deny-app-pub:{pub}",
                            $"{RuleNamePrefix}Deny Blocked Publisher {pub}",
                            "S-1-1-0",
                            "Deny",
                            pub));
                    }
                    continue;
                }

                if (trimmed.StartsWith("auto:", StringComparison.OrdinalIgnoreCase))
                {
                    string? signer = null;
                    string? path = null;
                    string? name = null;
                    foreach (var part in trimmed["auto:".Length..].Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        var eq = part.IndexOf('=');
                        if (eq <= 0 || eq >= part.Length - 1) continue;
                        var k = part[..eq].Trim().ToLowerInvariant();
                        var v = part[(eq + 1)..].Trim();
                        if (k == "signer") signer = v;
                        else if (k == "path") path = v;
                        else if (k == "name") name = v;
                    }

                    if (!string.IsNullOrEmpty(signer) && IsValidX500PublisherDn(signer))
                    {
                        exeCollection.Add(CreatePublisherRule(
                            $"deny-auto-pub:{signer}",
                            $"{RuleNamePrefix}Deny Auto Publisher {signer}",
                            "S-1-1-0",
                            "Deny",
                            signer));
                    }
                    else if (!string.IsNullOrEmpty(path) &&
                             !(path.EndsWith(@"\*", StringComparison.Ordinal) &&
                               CoreGuard.Core.Processes.ProcessPolicyEvaluator.IsSharedOrBroadDirectory(path[..^2])))
                    {
                        exeCollection.Add(CreatePathRule(
                            $"deny-auto-path:{path}",
                            $"{RuleNamePrefix}Deny Auto Path {path}",
                            "Everyone",
                            "S-1-1-0",
                            "Deny",
                            path));
                    }
                    else if (!string.IsNullOrEmpty(name))
                    {
                        var p = name.Contains('\\') || name.Contains('%')
                            ? name
                            : name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? $@"*\{name}" : $@"*\{name}.exe";
                        exeCollection.Add(CreatePathRule(
                            $"deny-auto-name:{p}",
                            $"{RuleNamePrefix}Deny Auto App {name}",
                            "Everyone",
                            "S-1-1-0",
                            "Deny",
                            p));
                    }
                    continue;
                }

                if (trimmed.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase) ||
                    trimmed.StartsWith("thumbprint:", StringComparison.OrdinalIgnoreCase))
                {
                    // Plain sha256:/thumbprint: without file length are enforced directly by ETW/ProcessEnforcer;
                    // FileHashRule with known length uses CustomDenyHashes below.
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
            var allowedTokens = config.Shields.OsTamperLocks.ExemptShellAndAdminTokens
                .Select(PolicyConfiguration.CanonicalAppToken)
                .Where(t => !string.IsNullOrEmpty(t))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach (var shellExe in BuiltInShellExeNames)
            {
                if (allowedTokens.Contains(PolicyConfiguration.CanonicalAppToken(shellExe)))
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

        var validHashes = opts.CustomDenyHashes
            .Where(h => !string.IsNullOrWhiteSpace(h.SourceFileName) &&
                        h.SourceFileLength > 0 &&
                        IsValidSha256Hex(h.Sha256Hex))
            .ToList();
        if (validHashes.Count > 0)
        {
            var hashRule = new XElement("FileHashRule",
                new XAttribute("Id", DeterministicGuid("deny-hashes").ToString("D")),
                new XAttribute("Name", $"{RuleNamePrefix}Deny Custom File Hashes"),
                new XAttribute("Description", "CoreGuard SHA-256 hash blocklist"),
                new XAttribute("UserOrGroupSid", "S-1-1-0"),
                new XAttribute("Action", "Deny"),
                new XElement("Conditions",
                    new XElement("FileHashCondition",
                        validHashes.Select(h =>
                            new XElement("FileHash",
                                new XAttribute("Type", "SHA256"),
                                new XAttribute("Data", NormalizeSha256Hex(h.Sha256Hex)),
                                new XAttribute("SourceFileName", h.SourceFileName),
                                new XAttribute("SourceFileLength", h.SourceFileLength))))));
            exeCollection.Add(hashRule);
        }

        root.Add(exeCollection);

        // 4. Script collection (.ps1, .bat, .cmd, .vbs, .js) — stops untrusted scripts in user temp/downloads.
        var scriptCollection = new XElement("RuleCollection",
            new XAttribute("Type", "Script"),
            new XAttribute("EnforcementMode", enforcementMode));
        scriptCollection.Add(CreatePathRule(
            "coreguard-script-allow-windows",
            $"{RuleNamePrefix}Allow Windows Scripts",
            "Everyone (All Users)",
            "S-1-1-0",
            "Allow",
            @"%WINDIR%\*",
            WindowsWritableExceptionSubdirs));
        scriptCollection.Add(CreatePathRule(
            "coreguard-script-allow-pf64",
            $"{RuleNamePrefix}Allow Program Files Scripts",
            "Everyone (All Users)",
            "S-1-1-0",
            "Allow",
            @"%PROGRAMFILES%\*"));
        if (includeProgramFilesX86)
        {
            scriptCollection.Add(CreatePathRule(
                "coreguard-script-allow-pf32",
                $"{RuleNamePrefix}Allow Program Files (x86) Scripts",
                "Everyone (All Users)",
                "S-1-1-0",
                "Allow",
                @"%PROGRAMFILES(X86)%\*"));
        }
        if (!opts.QuarantineUserDirectories)
        {
            scriptCollection.Add(CreatePathRule(
                "coreguard-script-allow-admins",
                $"{RuleNamePrefix}Allow Administrators Scripts",
                "BUILTIN\\Administrators",
                CoreGuardConstants.BuiltinAdministratorsSid,
                "Allow",
                "*"));

            scriptCollection.Add(CreatePathRule(
                "coreguard-script-allow-all",
                $"{RuleNamePrefix}Allow Scripts (Blocklist Mode)",
                "Everyone (All Users)",
                "S-1-1-0",
                "Allow",
                "*"));
        }
        if (opts.BlockShellsAndAdminTools)
        {
            scriptCollection.Add(CreatePathRule(
                "coreguard-script-deny-downloads",
                $"{RuleNamePrefix}Deny Scripts in Downloads",
                "Everyone",
                "S-1-1-0",
                "Deny",
                @"%USERPROFILE%\Downloads\*"));
            scriptCollection.Add(CreatePathRule(
                "coreguard-script-deny-temp",
                $"{RuleNamePrefix}Deny Scripts in User Temp",
                "Everyone",
                "S-1-1-0",
                "Deny",
                @"%USERPROFILE%\AppData\Local\Temp\*"));
            scriptCollection.Add(CreatePathRule(
                "coreguard-script-deny-desktop",
                $"{RuleNamePrefix}Deny Scripts on Desktop",
                "Everyone",
                "S-1-1-0",
                "Deny",
                @"%USERPROFILE%\Desktop\*"));
            scriptCollection.Add(CreatePathRule(
                "coreguard-script-deny-documents",
                $"{RuleNamePrefix}Deny Scripts in Documents",
                "Everyone",
                "S-1-1-0",
                "Deny",
                @"%USERPROFILE%\Documents\*"));
        }
        root.Add(scriptCollection);

        // 5. Windows Installer (MSI) collection.
        var msiCollection = new XElement("RuleCollection",
            new XAttribute("Type", "Msi"),
            new XAttribute("EnforcementMode", enforcementMode));
        msiCollection.Add(CreatePathRule(
            "coreguard-msi-allow-windows-installer",
            $"{RuleNamePrefix}Allow System Windows Installers",
            "Everyone (All Users)",
            "S-1-1-0",
            "Allow",
            @"%WINDIR%\Installer\*"));
        if (!opts.QuarantineUserDirectories)
        {
            msiCollection.Add(CreatePathRule(
                "coreguard-msi-allow-admins",
                $"{RuleNamePrefix}Allow Administrators Installers",
                "BUILTIN\\Administrators",
                CoreGuardConstants.BuiltinAdministratorsSid,
                "Allow",
                "*"));

            msiCollection.Add(CreatePathRule(
                "coreguard-msi-allow-all",
                $"{RuleNamePrefix}Allow Installers (Blocklist Mode)",
                "Everyone (All Users)",
                "S-1-1-0",
                "Allow",
                "*"));
        }
        root.Add(msiCollection);

        return doc.ToString();
    }

    private static bool IsValidX500PublisherDn(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        var trimmed = value.Trim();
        return trimmed == "*" || (trimmed.Contains("O=", StringComparison.OrdinalIgnoreCase) && trimmed.Contains(','));
    }

    private static bool IsValidSha256Hex(string? hex)
    {
        if (string.IsNullOrWhiteSpace(hex)) return false;
        var trimmed = hex.Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) trimmed = trimmed[2..];
        return trimmed.Length == 64 && trimmed.All(Uri.IsHexDigit);
    }

    private static XElement CreatePathRule(
        string stableKey,
        string name,
        string description,
        string sid,
        string action,
        string path,
        IEnumerable<string>? exceptions = null)
    {
        var rule = new XElement("FilePathRule",
            new XAttribute("Id", DeterministicGuid(stableKey).ToString("D")),
            new XAttribute("Name", name),
            new XAttribute("Description", description),
            new XAttribute("UserOrGroupSid", sid),
            new XAttribute("Action", action),
            new XElement("Conditions",
                new XElement("FilePathCondition", new XAttribute("Path", path))));

        var exList = exceptions?.Where(e => !string.IsNullOrWhiteSpace(e)).ToList();
        if (exList is { Count: > 0 })
        {
            rule.Add(new XElement("Exceptions",
                exList.Select(e => new XElement("FilePathCondition", new XAttribute("Path", e)))));
        }

        return rule;
    }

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
