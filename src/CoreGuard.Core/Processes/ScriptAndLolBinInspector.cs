using System.Text.RegularExpressions;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Processes;

public sealed record PayloadOriginEvidence(
    string ResolvedPath,
    int? MotwZoneId,
    bool IsPostWatermarkOrNew,
    bool IsInHighRiskDropZone,
    bool IsInDeveloperWorkspace);

/// <summary>
/// Pure deterministic cross-platform analyzer for script hosts &amp; LOLBins (Decision 7).
/// Detects download/execute cradles, obfuscated payloads, and resolves script/payload file paths
/// (including relative paths resolved against WoW64-aware PEB CurrentDirectory).
/// </summary>
public static partial class ScriptAndLolBinInspector
{
    public static readonly IReadOnlySet<string> ScriptHostAndLolBinTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "powershell", "pwsh", "powershellise", "cmd", "wscript", "cscript", "mshta",
        "python", "python3", "pythonw", "py", "pyw", "node", "deno", "bun", "dotnet",
        "java", "javaw", "rundll32", "regsvr32", "msiexec", "msbuild",
        "certutil", "bitsadmin", "forfiles", "pcalua", "perl", "ruby", "bash", "sh", "mintty", "wsl"
    };

    public static readonly IReadOnlySet<string> MonitoredScriptAndPayloadExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
        ".mjs", ".cjs", ".hta", ".py", ".pyw", ".jar", ".msi", ".msp", ".sct",
        ".wsf", ".wsh", ".dll", ".ocx", ".cpl", ".proj", ".csproj", ".vbproj", ".targets", ".props"
    };

    [GeneratedRegex(@"(?:^|\s)[-/](?:ec|enc|enco|encod|encode|encoded|encodedc(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)(?:[\s:]|$)|(?:^|\s)[-/](?:e|en)(?:[\s:]+)[""']?[A-Za-z0-9+/=]{16,}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PowerShellEncodedRegex();

    [GeneratedRegex(@"\b(?:exec|eval)\s*\(\s*open\s*\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PythonInlineFileExecRegex();

    [GeneratedRegex(@"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|net\.webclient|start-bitstransfer)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PowerShellDownloadRegex();

    [GeneratedRegex(@"\b(?:iex|invoke-expression|frombase64string|reflection\.assembly)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PowerShellExecOrDecodeRegex();

    [GeneratedRegex(@"""([^""]+)""|'([^']+)'|([^\s""']+)", RegexOptions.CultureInvariant)]
    private static partial Regex CommandTokenRegex();

    public static bool IsScriptHostOrLolBin(string? processName, string? originalFileName = null)
    {
        var token = PolicyConfiguration.CanonicalAppToken(processName ?? string.Empty);
        if (!string.IsNullOrEmpty(token) && ScriptHostAndLolBinTokens.Contains(token))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(originalFileName))
        {
            var origToken = PolicyConfiguration.CanonicalAppToken(Path.GetFileNameWithoutExtension(originalFileName.Trim()));
            if (!string.IsNullOrEmpty(origToken) && ScriptHostAndLolBinTokens.Contains(origToken))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Detects high-confidence download/execute cradles and obfuscated inline payloads across
    /// PowerShell, Python, Node/Deno/Bun, MSHTA, Regsvr32, Certutil, Bitsadmin, and Rundll32.
    /// Returns a plain-English block explanation if matched, or null if benign.
    /// </summary>
    public static string? DetectMaliciousCradle(string? processName, string? originalFileName, string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return null;
        }

        var token = ResolvePrimaryHostToken(processName, originalFileName);
        if (string.IsNullOrEmpty(token))
        {
            return null;
        }

        var cmd = commandLine.Trim();
        var lower = cmd.ToLowerInvariant();

        switch (token)
        {
            case "powershell":
            case "pwsh":
            case "powershellise":
                if (PowerShellEncodedRegex().IsMatch(cmd))
                {
                    return "Blocked encoded PowerShell script command.";
                }

                if (PowerShellDownloadRegex().IsMatch(cmd) &&
                    (PowerShellExecOrDecodeRegex().IsMatch(cmd) || lower.Contains('|')))
                {
                    return "Blocked PowerShell internet download-and-run command.";
                }

                if (lower.Contains("frombase64string", StringComparison.Ordinal) &&
                    (lower.Contains("iex", StringComparison.Ordinal) ||
                     lower.Contains("invoke-expression", StringComparison.Ordinal) ||
                     lower.Contains("load(", StringComparison.Ordinal)))
                {
                    return "Blocked obfuscated Base64 PowerShell command.";
                }
                break;

            case "python":
            case "python3":
            case "pythonw":
            case "py":
            case "pyw":
                if (PythonInlineFileExecRegex().IsMatch(cmd))
                {
                    return "Blocked inline Python file execution command.";
                }

                if ((lower.Contains("urllib", StringComparison.Ordinal) ||
                     lower.Contains("requests.", StringComparison.Ordinal) ||
                     lower.Contains("http.client", StringComparison.Ordinal) ||
                     lower.Contains("b64decode", StringComparison.Ordinal)) &&
                    (lower.Contains("exec(", StringComparison.Ordinal) ||
                     lower.Contains("eval(", StringComparison.Ordinal) ||
                     lower.Contains("subprocess", StringComparison.Ordinal)))
                {
                    return "Blocked Python download-and-run or obfuscated script command.";
                }
                break;

            case "node":
            case "deno":
            case "bun":
                if ((lower.Contains(" -e ", StringComparison.Ordinal) ||
                     lower.Contains(" --eval", StringComparison.Ordinal) ||
                     lower.Contains(" eval ", StringComparison.Ordinal)) &&
                    (lower.Contains("fetch(", StringComparison.Ordinal) ||
                     lower.Contains("http://", StringComparison.Ordinal) ||
                     lower.Contains("https://", StringComparison.Ordinal) ||
                     lower.Contains("frombase64", StringComparison.Ordinal) ||
                     lower.Contains("atob(", StringComparison.Ordinal)) &&
                    (lower.Contains("eval(", StringComparison.Ordinal) ||
                     lower.Contains("function(", StringComparison.Ordinal) ||
                     lower.Contains("child_process", StringComparison.Ordinal)))
                {
                    return $"Blocked {token} download-and-run inline script command.";
                }
                break;

            case "mshta":
                if (lower.Contains("http://", StringComparison.Ordinal) ||
                    lower.Contains("https://", StringComparison.Ordinal) ||
                    lower.Contains("javascript:", StringComparison.Ordinal) ||
                    lower.Contains("vbscript:", StringComparison.Ordinal))
                {
                    return "Blocked MSHTA remote or inline script execution.";
                }
                break;

            case "regsvr32":
                if (lower.Contains("scrobj.dll", StringComparison.Ordinal) ||
                    lower.Contains("/i:http", StringComparison.Ordinal) ||
                    lower.Contains("-i:http", StringComparison.Ordinal))
                {
                    return "Blocked Regsvr32 remote scriptlet execution.";
                }
                break;

            case "certutil":
                if (lower.Contains("-urlcache", StringComparison.Ordinal) ||
                    lower.Contains("/urlcache", StringComparison.Ordinal) ||
                    lower.Contains("-decode", StringComparison.Ordinal) ||
                    lower.Contains("/decode", StringComparison.Ordinal))
                {
                    return "Blocked Certutil download or payload decode command.";
                }
                break;

            case "bitsadmin":
                if (lower.Contains("/transfer", StringComparison.Ordinal) ||
                    lower.Contains("-transfer", StringComparison.Ordinal))
                {
                    return "Blocked Bitsadmin background download command.";
                }
                break;

            case "rundll32":
                if (lower.Contains("javascript:", StringComparison.Ordinal) ||
                    lower.Contains("mshtml,", StringComparison.Ordinal) ||
                    (lower.Contains("url.dll", StringComparison.Ordinal) &&
                     (lower.Contains("http://", StringComparison.Ordinal) || lower.Contains("https://", StringComparison.Ordinal))))
                {
                    return "Blocked Rundll32 script or remote launcher command.";
                }
                break;

            case "msiexec":
                if (lower.Contains("http://", StringComparison.Ordinal) ||
                    lower.Contains("https://", StringComparison.Ordinal))
                {
                    return "Blocked remote Windows Installer URL launch.";
                }
                break;
        }

        return null;
    }

    /// <summary>
    /// Extracts candidate script/payload file paths from a host process's command line, resolving
    /// relative paths against <paramref name="currentDirectory"/> (read from PEB/WoW64 PEB).
    /// </summary>
    public static List<string> ExtractReferencedPayloadPaths(
        string? processName,
        string? originalFileName,
        string? commandLine,
        string? currentDirectory)
    {
        var results = new List<string>();
        if (string.IsNullOrWhiteSpace(commandLine) || !IsScriptHostOrLolBin(processName, originalFileName))
        {
            return results;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var tokenIndex = 0;

        foreach (Match match in CommandTokenRegex().Matches(commandLine))
        {
            var raw = match.Groups[1].Success
                ? match.Groups[1].Value
                : match.Groups[2].Success
                    ? match.Groups[2].Value
                    : match.Groups[3].Value;

            tokenIndex++;
            if (tokenIndex == 1 || string.IsNullOrWhiteSpace(raw))
            {
                // Skip argv[0] (the host executable itself).
                continue;
            }

            foreach (var subToken in ExpandCompoundCommandTokens(raw))
            {
                var candidate = NormalizeCandidateToken(subToken);
                if (string.IsNullOrWhiteSpace(candidate) || !HasMonitoredExtension(candidate))
                {
                    continue;
                }

                if (candidate.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                    candidate.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string? resolved = TryCombinePath(candidate, currentDirectory);
                if (!string.IsNullOrWhiteSpace(resolved) && seen.Add(resolved))
                {
                    results.Add(resolved);
                    if (results.Count >= 8)
                    {
                        return results;
                    }
                }
            }
        }

        return results;
    }

    private static IEnumerable<string> ExpandCompoundCommandTokens(string raw)
    {
        yield return raw;

        // Quoted compound command strings such as `powershell -Command "& '.\evil.ps1'"` or `cmd /c "cd /d C:\foo && evil.bat"`
        // arrive as a single outer token; expand nested single-quoted segments and command-separator clauses too.
        if (raw.IndexOfAny([' ', '\t', '&', '|', ';', '\'']) < 0)
        {
            yield break;
        }

        foreach (Match inner in CommandTokenRegex().Matches(raw))
        {
            var val = inner.Groups[1].Success
                ? inner.Groups[1].Value
                : inner.Groups[2].Success
                    ? inner.Groups[2].Value
                    : inner.Groups[3].Value;
            if (!string.IsNullOrWhiteSpace(val) && !string.Equals(val, raw, StringComparison.Ordinal))
            {
                yield return val;
            }
        }
    }

    private static string NormalizeCandidateToken(string raw)
    {
        var candidate = raw.Trim();
        if (string.IsNullOrEmpty(candidate))
        {
            return string.Empty;
        }

        // Strip common switch prefixes that may be attached directly to a file path:
        // e.g. regsvr32 /i:foo.sct, powershell -File:evil.ps1, cmd /cC:\path\evil.bat, cmd /k.\evil.cmd
        string[] attachedPrefixes =
        [
            "/i:", "-i:", "/f:", "-f:", "-file:", "/file:", "-command:", "/command:",
            "/c", "-c", "/k", "-k"
        ];
        foreach (var prefix in attachedPrefixes)
        {
            if (candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && candidate.Length > prefix.Length)
            {
                var remainder = candidate[prefix.Length..].Trim('"', '\'');
                // For /c or /k without colon, only strip when followed by a plausible path or script token (not another switch).
                if (prefix.EndsWith(':') ||
                    remainder.StartsWith('\\') ||
                    remainder.StartsWith('.') ||
                    (remainder.Length >= 3 && char.IsAsciiLetter(remainder[0]) && remainder[1] == ':') ||
                    HasMonitoredExtension(remainder))
                {
                    candidate = remainder;
                    break;
                }
            }
        }

        // Rundll32 syntax: "C:\path\evil.dll,EntryPoint"
        var commaIdx = candidate.IndexOf(',');
        if (commaIdx > 0)
        {
            var beforeComma = candidate[..commaIdx].Trim('"', '\'');
            if (HasMonitoredExtension(beforeComma))
            {
                candidate = beforeComma;
            }
        }

        return candidate.Trim().TrimStart('&', '.', ' ').Length == 0
            ? string.Empty
            : candidate.Trim().TrimStart('&').Trim().Trim('"', '\'').TrimEnd(';', '&', '|', ')', '\'', '"');
    }

    /// <summary>
    /// Evaluates whether a referenced script/payload file should be blocked under Smart Protection / Strict Lockdown.
    /// - Files with Internet download mark (ZoneId >= 3) are ALWAYS blocked (even inside Developer Workspaces).
    /// - Newly created (post-watermark) or High-Risk drop-zone scripts/payloads are blocked outside opt-in Developer Workspaces.
    /// </summary>
    public static string? EvaluatePayloadEvidence(
        string hostProcessName,
        IReadOnlyList<PayloadOriginEvidence> payloads)
    {
        foreach (var payload in payloads)
        {
            var fileName = AppGroupKeyBuilder.ExtractWindowsFileName(payload.ResolvedPath);
            if (payload.MotwZoneId >= 3)
            {
                return $"Blocked downloaded script or installer '{fileName}' launched via {hostProcessName}.";
            }

            if (payload.IsInHighRiskDropZone)
            {
                return $"Blocked script or payload '{fileName}' in a high-risk folder launched via {hostProcessName}.";
            }

            if (payload.IsPostWatermarkOrNew && !payload.IsInDeveloperWorkspace)
            {
                return $"Blocked newly created script or payload '{fileName}' launched via {hostProcessName}.";
            }
        }

        return null;
    }

    public static bool IsPathInsideDeveloperWorkspaces(
        string? path,
        IReadOnlyList<DeveloperWorkspaceEntry>? workspaces)
    {
        if (string.IsNullOrWhiteSpace(path) || workspaces is null || workspaces.Count == 0)
        {
            return false;
        }

        // Collapse any relative segments so C:\DevWorkspace\..\Users\Alice\evil.ps1 can NEVER spoof workspace containment!
        var norm = CollapseRelativeSegments(path);
        if (AppGroupKeyBuilder.HasPathTraversalOrInvalidSegment(norm))
        {
            return false;
        }

        foreach (var ws in workspaces)
        {
            if (string.IsNullOrWhiteSpace(ws.FolderPath) ||
                !AppGroupKeyBuilder.IsSafeDeveloperWorkspacePath(ws.FolderPath))
            {
                continue;
            }

            var wsRoot = AppGroupKeyBuilder.NormalizePath(ws.FolderPath).TrimEnd('\\') + @"\";
            if (norm.StartsWith(wsRoot, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasMonitoredExtension(string candidate)
    {
        var lastDot = candidate.LastIndexOf('.');
        if (lastDot < 0 || lastDot >= candidate.Length - 1)
        {
            return false;
        }

        var ext = candidate[lastDot..];
        return MonitoredScriptAndPayloadExtensions.Contains(ext);
    }

    private static string? TryCombinePath(string candidate, string? currentDirectory)
    {
        var norm = candidate.Replace('/', '\\').Trim();
        if (string.IsNullOrWhiteSpace(norm))
        {
            return null;
        }

        if (norm.StartsWith(@"\\", StringComparison.Ordinal) ||
            (norm.Length >= 3 && char.IsAsciiLetter(norm[0]) && norm[1] == ':' && norm[2] == '\\'))
        {
            return CollapseRelativeSegments(norm);
        }

        if (string.IsNullOrWhiteSpace(currentDirectory))
        {
            return null;
        }

        var cwd = AppGroupKeyBuilder.NormalizePath(currentDirectory).TrimEnd('\\');
        if (cwd.Length < 2)
        {
            return null;
        }

        // Handle drive-relative "\folder\script.ps1"
        if (norm.StartsWith('\\') && cwd.Length >= 2 && cwd[1] == ':')
        {
            return CollapseRelativeSegments(cwd[..2] + norm);
        }

        return CollapseRelativeSegments(cwd + "\\" + norm);
    }

    private static string CollapseRelativeSegments(string rawPath)
    {
        var norm = AppGroupKeyBuilder.NormalizePath(rawPath);
        string prefix;
        string remainder;
        if (norm.StartsWith(@"\\", StringComparison.Ordinal))
        {
            prefix = @"\\";
            remainder = norm[2..];
        }
        else if (norm.Length >= 3 && char.IsAsciiLetter(norm[0]) && norm[1] == ':' && norm[2] == '\\')
        {
            prefix = norm[..3];
            remainder = norm[3..];
        }
        else
        {
            return norm;
        }

        var stack = new List<string>();
        foreach (var seg in remainder.Split('\\', StringSplitOptions.RemoveEmptyEntries))
        {
            if (seg == ".")
            {
                continue;
            }

            if (seg == "..")
            {
                if (stack.Count > 0)
                {
                    stack.RemoveAt(stack.Count - 1);
                }

                continue;
            }

            stack.Add(seg);
        }

        return prefix + string.Join('\\', stack);
    }

    private static string ResolvePrimaryHostToken(string? processName, string? originalFileName)
    {
        var tok = PolicyConfiguration.CanonicalAppToken(processName ?? string.Empty);
        if (!string.IsNullOrEmpty(tok) && ScriptHostAndLolBinTokens.Contains(tok))
        {
            return tok;
        }

        if (!string.IsNullOrWhiteSpace(originalFileName))
        {
            var orig = PolicyConfiguration.CanonicalAppToken(Path.GetFileNameWithoutExtension(originalFileName.Trim()));
            if (!string.IsNullOrEmpty(orig) && ScriptHostAndLolBinTokens.Contains(orig))
            {
                return orig;
            }
        }

        return string.Empty;
    }
}
