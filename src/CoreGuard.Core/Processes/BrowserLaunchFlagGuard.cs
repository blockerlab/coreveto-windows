using CoreGuard.Core.Models;

namespace CoreGuard.Core.Processes;

/// <summary>
/// Pure deterministic launch-flag guard for managed Chromium/Edge/Brave and Firefox browsers (Decision Q5).
/// Blocks proxy, DNS/host-resolver, extension-bypass, remote-debugging, QUIC/DoH, and Safe-Mode CLI overrides
/// while cleanly exempting verified child processes (--type=* for Chromium / -contentproc for Firefox)
/// ONLY when spawned by the same browser executable (preventing CLI spoofing of --type=*).
/// </summary>
public static class BrowserLaunchFlagGuard
{
    private static readonly HashSet<string> ChromiumBrowserTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "brave"
    };

    private static readonly HashSet<string> AlwaysBlockedChromiumFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--proxy-server",
        "--proxy-pac-url",
        "--proxy-auto-detect",
        "--proxy-bypass-list",
        "--no-proxy-server",
        "--host-resolver-rules",
        "--host-rules",
        "--dns-over-https-templates",
        "--force-dns-over-https",
        "--disable-web-security",
        "--ignore-certificate-errors",
        "--ignore-ssl-errors",
        "--remote-debugging-port",
        "--remote-debugging-pipe",
        "--remote-allow-origins"
    };

    private static readonly HashSet<string> ExtensionBypassChromiumFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--load-extension",
        "--disable-extensions",
        "--disable-extensions-except"
    };

    private static readonly HashSet<string> QuicBypassChromiumFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--enable-quic",
        "--origin-to-force-quic-on"
    };

    private static readonly string[] BlockedDohOrEchFeatureMarkers =
    [
        "dnsoverhttps",
        "asyncdns",
        "encryptedclienthello",
        "usednshttpssvcb"
    ];

    public static bool IsGuardActive(PolicyConfiguration config)
    {
        var bh = config.BrowserHardening;
        return bh.ManagedBrowsersEnabled ||
               bh.BlockInternalBrowserEscapeRoutes ||
               bh.BlockUnapprovedExtensions ||
               bh.DisableDeveloperTools ||
               config.Dns.Enabled ||
               config.Dns.BlockQuicAndDohBypassIps ||
               config.Dns.BlockVpnTunnelPorts ||
               config.Shields.BlockVpnAndProxyAppsWhenLocked;
    }

    public static bool IsBrowserFlagGuardTarget(string? processName, string? originalFileName = null)
    {
        var token = ResolveManagedBrowserToken(processName, originalFileName);
        return token is not null;
    }

    /// <summary>
    /// Evaluates whether a managed browser launch carries dangerous policy-bypass CLI flags.
    /// Returns a terminating ProcessEnforcementDecision when matched, or null if permitted.
    /// </summary>
    public static ProcessEnforcementDecision? Evaluate(
        ProcessInspectionInfo proc,
        PolicyConfiguration config)
    {
        if (string.IsNullOrWhiteSpace(proc.CommandLine) || !IsGuardActive(config))
        {
            return null;
        }

        var bh = config.BrowserHardening;

        var browserToken = ResolveManagedBrowserToken(proc.ProcessName, proc.OriginalFileName);
        if (browserToken is null)
        {
            return null;
        }

        var args = TokenizeCommandLine(proc.CommandLine);
        if (args.Count <= 1)
        {
            return null;
        }

        var isFirefox = string.Equals(browserToken, "firefox", StringComparison.OrdinalIgnoreCase);

        // Verified browser child process exemption (--type=* for Chromium/Edge/Brave, -contentproc for Firefox):
        // ONLY exempt when the parent process is the SAME browser binary so an attacker cannot spoof --type=renderer from cmd/explorer.
        if (IsVerifiedBrowserChildProcess(proc, browserToken, isFirefox, args))
        {
            return null;
        }

        var enforceExtensionFlags =
            bh.ManagedBrowsersEnabled &&
            (bh.BlockUnapprovedExtensions || bh.ForcedExtensions.Count > 0 || bh.BlockInternalBrowserEscapeRoutes);
        var enforceQuicAndDohFlags =
            config.Dns.Enabled ||
            config.Dns.BlockQuicAndDohBypassIps ||
            config.Dns.FirewallMode >= FirewallMode.StrictAntiBypass ||
            bh.ForceBrowserDoH;
        var allowQuicFlags =
            config.Dns.AllowQuicCompatibilityOptOut &&
            !config.Dns.IsEmergencyLockdownActive;
        var enforceDevToolsFlags =
            bh.ManagedBrowsersEnabled && (bh.DisableDeveloperTools || bh.BlockInternalBrowserEscapeRoutes);

        for (var i = 1; i < args.Count; i++)
        {
            var rawArg = args[i];
            if (string.IsNullOrWhiteSpace(rawArg))
            {
                continue;
            }

            if (!isFirefox && rawArg == "--")
            {
                break; // Chromium base::CommandLine stops parsing switches at "--".
            }

            if (isFirefox)
            {
                if (EvaluateFirefoxFlag(rawArg, bh, enforceDevToolsFlags, enforceExtensionFlags) is { } ffFlag)
                {
                    return BuildDecision(proc.ProcessName, ffFlag);
                }
            }
            else
            {
                var nextArg = i + 1 < args.Count ? args[i + 1] : null;
                if (EvaluateChromiumFlag(rawArg, nextArg, enforceExtensionFlags, enforceQuicAndDohFlags, allowQuicFlags) is { } crFlag)
                {
                    return BuildDecision(proc.ProcessName, crFlag);
                }
            }
        }

        return null;
    }

    private static string? EvaluateChromiumFlag(
        string rawArg,
        string? nextArg,
        bool enforceExtensionFlags,
        bool enforceQuicAndDohFlags,
        bool allowQuicFlags)
    {
        // Chromium base::CommandLine on Windows accepts "--", "-", and "/" switch prefixes.
        string stripped;
        if (rawArg.StartsWith("--", StringComparison.Ordinal))
        {
            stripped = rawArg[2..];
        }
        else if (rawArg.StartsWith('-') || rawArg.StartsWith('/'))
        {
            stripped = rawArg[1..];
        }
        else
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(stripped))
        {
            return null;
        }

        var eqIdx = stripped.IndexOf('=');
        var bareName = (eqIdx > 0 ? stripped[..eqIdx] : stripped).Trim();
        if (bareName.Length == 0 || bareName.Contains('\\') || bareName.Contains('/'))
        {
            return null;
        }

        var flagName = "--" + bareName;
        var flagValue = eqIdx > 0 && eqIdx < stripped.Length - 1 ? stripped[(eqIdx + 1)..] : string.Empty;

        if (AlwaysBlockedChromiumFlags.Contains(flagName))
        {
            return flagName;
        }

        if (enforceExtensionFlags && ExtensionBypassChromiumFlags.Contains(flagName))
        {
            return flagName;
        }

        if (enforceQuicAndDohFlags)
        {
            if (!allowQuicFlags && QuicBypassChromiumFlags.Contains(flagName))
            {
                return flagName;
            }

            if (flagName.Equals("--enable-features", StringComparison.OrdinalIgnoreCase))
            {
                var effectiveValue = !string.IsNullOrWhiteSpace(flagValue)
                    ? flagValue
                    : (nextArg is not null && !nextArg.StartsWith('-') && !nextArg.StartsWith('/') ? nextArg : string.Empty);
                if (!string.IsNullOrWhiteSpace(effectiveValue) &&
                    BlockedDohOrEchFeatureMarkers.Any(m => effectiveValue.Contains(m, StringComparison.OrdinalIgnoreCase)))
                {
                    return $"{flagName} ({effectiveValue})";
                }
            }
        }

        return null;
    }

    private static string? EvaluateFirefoxFlag(
        string rawArg,
        BrowserHardeningPolicy bh,
        bool enforceDevToolsFlags,
        bool enforceExtensionFlags)
    {
        if (!rawArg.StartsWith('-') && !rawArg.StartsWith('/'))
        {
            return null;
        }

        var eqIdx = rawArg.IndexOf('=');
        var normalized = (eqIdx > 0 ? rawArg[..eqIdx] : rawArg).Trim().TrimStart('-', '/');

        if ((bh.ManagedBrowsersEnabled || enforceExtensionFlags || bh.BlockInternalBrowserEscapeRoutes) &&
            normalized.Equals("safe-mode", StringComparison.OrdinalIgnoreCase))
        {
            return rawArg;
        }

        if (normalized.Equals("start-debugger-server", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("remote-debugging-port", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("jsdebugger", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("marionette", StringComparison.OrdinalIgnoreCase))
        {
            return rawArg;
        }

        if (enforceDevToolsFlags &&
            (normalized.Equals("devtools", StringComparison.OrdinalIgnoreCase) ||
             normalized.Equals("jsconsole", StringComparison.OrdinalIgnoreCase)))
        {
            return rawArg;
        }

        return null;
    }

    private static bool IsVerifiedBrowserChildProcess(
        ProcessInspectionInfo proc,
        string browserToken,
        bool isFirefox,
        IReadOnlyList<string> args)
    {
        var hasChildFlag = false;
        for (var i = 1; i < args.Count; i++)
        {
            var arg = args[i];
            if (arg == "--")
            {
                break;
            }

            if (!isFirefox &&
                arg.StartsWith("--type=", StringComparison.OrdinalIgnoreCase) &&
                arg.Length > "--type=".Length)
            {
                hasChildFlag = true;
                break;
            }

            if (isFirefox &&
                (arg.Equals("-contentproc", StringComparison.OrdinalIgnoreCase) ||
                 arg.Equals("--contentproc", StringComparison.OrdinalIgnoreCase)))
            {
                hasChildFlag = true;
                break;
            }
        }

        if (!hasChildFlag)
        {
            return false;
        }

        // Anti-spoofing invariant: require verified parent executable matching the SAME browser executable!
        if (string.IsNullOrWhiteSpace(proc.ParentExecutablePath))
        {
            return false;
        }

        var parentNorm = AppGroupKeyBuilder.NormalizePath(proc.ParentExecutablePath);
        var kind = browserToken.ToLowerInvariant() switch
        {
            "chrome" => ManagedBrowserKind.Chrome,
            "msedge" => ManagedBrowserKind.Edge,
            "brave" => ManagedBrowserKind.Brave,
            "firefox" => ManagedBrowserKind.Firefox,
            _ => (ManagedBrowserKind?)null
        };
        if (kind is not { } browserKind)
        {
            return false;
        }

        // Anti-spoofing invariant: BOTH parent (and self if known) MUST live in an authentic install path
        // for this exact browser kind — never exempt a self-spawned copy inside Downloads\chrome.exe!
        if (!ProcessPolicyEvaluator.IsAuthenticBrowserInstallPath(browserKind, parentNorm))
        {
            return false;
        }

        // Anti-spoofing invariant: never exempt an explicitly unsigned or tampered child helper.
        if (proc.EffectiveSignatureStatus is SignatureVerificationStatus.Unsigned or SignatureVerificationStatus.Tampered)
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(proc.ExecutablePath))
        {
            var selfNorm = AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);
            if (!ProcessPolicyEvaluator.IsAuthenticBrowserInstallPath(browserKind, selfNorm))
            {
                return false;
            }

            if (string.Equals(parentNorm, selfNorm, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        var parentFile = AppGroupKeyBuilder.ExtractWindowsFileName(parentNorm);
        var dot = parentFile.LastIndexOf('.');
        var parentStem = dot > 0 ? parentFile[..dot] : parentFile;
        var parentToken = PolicyConfiguration.CanonicalAppToken(parentStem);
        return string.Equals(parentToken, browserToken, StringComparison.OrdinalIgnoreCase);
    }

    private static ProcessEnforcementDecision BuildDecision(string processName, string offendingFlag) =>
        new(
            ShouldTerminate: true,
            Reason: $"Blocked {processName} launch with restricted bypass flag '{offendingFlag}'.",
            EventKind: BlockedEventKind.TamperAttempt,
            MatchedRule: ProcessRuleId.Tier3BrowserLaunchFlagBypass,
            ShouldRecordInInbox: true,
            IsReversibleViaAllow: false,
            DeepLinkSection: "BrowserHardening",
            RuleBadge: "Browser Flag Bypass");

    private static string? ResolveManagedBrowserToken(string? processName, string? originalFileName)
    {
        static string? MatchToken(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            var stem = Path.GetFileNameWithoutExtension(raw.Trim());
            var canon = PolicyConfiguration.CanonicalAppToken(stem);
            if (ChromiumBrowserTokens.Contains(canon)) return canon;
            if (string.Equals(canon, "firefox", StringComparison.OrdinalIgnoreCase)) return "firefox";
            return null;
        }

        return MatchToken(processName) ?? MatchToken(originalFileName);
    }

    internal static List<string> TokenizeCommandLine(string commandLine) =>
        ScriptAndLolBinInspector.TokenizeCommandLine(commandLine);
}
