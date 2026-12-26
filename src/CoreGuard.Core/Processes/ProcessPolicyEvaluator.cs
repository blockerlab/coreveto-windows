using System.Text.RegularExpressions;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Processes;

public sealed record ProcessInspectionInfo(
    int ProcessId,
    string ProcessName,
    string? ExecutablePath,
    string? FileDescription = null,
    string? ProductName = null,
    string? OriginalFileName = null,
    string? CompanyName = null,
    bool? AuthenticodeValid = null,
    string? AuthenticodeSigner = null,
    string? AuthenticodeThumbprint = null,
    string? PackageFamilyName = null,
    bool HasEmbeddedBrowserEngine = false,
    bool HasWebView2Engine = false,
    string? Sha256Hash = null,
    string? CommandLine = null,
    SignatureVerificationStatus? SignatureStatus = null,
    int? ParentProcessId = null,
    string? ParentAppGroupKey = null,
    int? MotwZoneId = null,
    string? MotwHostUrl = null,
    ProcessDriveKind DriveKind = ProcessDriveKind.Unknown,
    long? FileUsn = null,
    ulong? VolumeUsnJournalId = null,
    bool HasExternalHardlink = false,
    IReadOnlyList<string>? HardlinkPaths = null,
    bool PathResolutionFailed = false,
    bool IsPreBaselineVerified = false,
    bool IsSafeSelfUpdate = false,
    bool IsScopedInstallerChild = false,
    bool IsInInstallWindow = false,
    string? CurrentDirectory = null,
    string? ScriptOrLolBinBlockReason = null,
    string? SuspiciousSideloadDllPath = null,
    string? ParentExecutablePath = null,
    string? ParentSignerCn = null,
    string? ParentProductName = null,
    bool ParentIsTrustedSignedApp = false,
    bool? IsElevated = null,
    string? SuspiciousSideloadReason = null,
    bool HasMultipleHardlinks = false)
{
    public SignatureVerificationStatus EffectiveSignatureStatus =>
        SignatureStatus ?? AuthenticodeValid switch
        {
            true => SignatureVerificationStatus.Valid,
            false => SignatureVerificationStatus.Unsigned,
            null => SignatureVerificationStatus.Unknown
        };

    public IReadOnlyList<string> CandidateTokens()
    {
        var tokens = new List<string>(8);
        void AddIfPresent(string? s)
        {
            if (!string.IsNullOrWhiteSpace(s))
            {
                tokens.Add(s.Trim());
            }
        }

        AddIfPresent(ProcessName);
        if (!string.IsNullOrWhiteSpace(ExecutablePath))
        {
            var trimmedPath = ExecutablePath.Trim();
            var lastSep = trimmedPath.LastIndexOfAny(['\\', '/']);
            var fileName = lastSep >= 0 ? trimmedPath[(lastSep + 1)..] : trimmedPath;
            AddIfPresent(fileName);
            AddIfPresent(Path.GetFileNameWithoutExtension(fileName));
        }

        AddIfPresent(OriginalFileName);
        AddIfPresent(ProductName);
        AddIfPresent(FileDescription);
        AddIfPresent(PackageFamilyName);
        AddIfPresent(AuthenticodeSigner);
        return tokens;
    }
}

public sealed record ProcessEnforcementDecision(
    bool ShouldTerminate,
    string? Reason,
    BlockedEventKind EventKind = BlockedEventKind.ProcessTerminated,
    bool ShouldQueuePendingApproval = false,
    ProcessRuleId MatchedRule = ProcessRuleId.None,
    bool IsDryRunAudit = false,
    bool ShouldRecordInInbox = false,
    bool IsReversibleViaAllow = false,
    string? DeepLinkSection = null,
    string? RuleBadge = null,
    bool ShouldOfflineSandbox = false);

/// <summary>
/// Pure deterministic Tier 0-6 policy evaluator deciding whether a running Windows process should be terminated,
/// dry-run audited, or allowed. Inspects executable path/name, PE VersionInfo metadata, 4-state signature status,
/// Mark-of-the-Web (Zone.Identifier), volume type, MSIX package identity, and loaded browser/WebView modules.
/// </summary>
public static class ProcessPolicyEvaluator
{
    private static readonly HashSet<string> AdminAndShellTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "pwsh", "windowsterminal", "wt", "regedit", "regedt32", "reg",
        "sc", "taskkill", "bcdedit", "wbadmin", "takeown", "icacls",
        "taskmgr", "mmc", "procexp", "procexp64", "procmon", "procmon64",
        "processhacker", "systeminformer", "wireshark", "fiddler", "charles", "proxyman", "mitmproxy",
        "windowspowershell", "registryeditor", "taskmanager"
    };

    private static readonly HashSet<string> VpnAndProxyTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "nordvpn", "expressvpn", "protonvpn", "mullvadvpn", "mullvad", "surfshark",
        "piaclient", "privateinternetaccess", "cyberghost", "windscribe", "openvpn",
        "openconnect", "wireguard", "tailscale", "tailscaled", "cloudflarewarp", "warpcli",
        "psiphon", "psiphon3", "orbot", "tor", "lantern", "clash", "v2ray", "xray",
        "shadowsocks", "singbox", "hiddify", "nekoray", "ultrasurf", "hotspotshield",
        "yogadns", "yogadnsservice", "yogadnsconsole", "dnscryptproxy", "stubby",
        "unbound", "adguardhome", "nextdns", "simplednscrypt", "controld"
    };

    private static readonly HashSet<string> VirtualizationAndWslTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "wsl", "wslhost", "wslservice", "windowssandbox", "windowssandboxclient",
        "virtualbox", "virtualboxvm", "vboxheadless", "vmware", "vmwarevmx",
        "qemusystemx8664", "qemusystemaarch64", "qemusystemi386", "qemu",
        "vmconnect", "virtmgmt", "vmcreate",
        "podmandesktop", "rancherdesktop", "utm",
        "bluestacks", "hdplayer", "nox", "ldplayer", "dnplayer", "memu", "genymotion",
        "sandboxie", "sandman", "sbiecontrol"
    };

    public static readonly IReadOnlySet<string> RemoteDesktopTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "anydesk", "teamviewer", "rustdesk", "parsec", "mstsc",
        "ultravnc", "tightvnc", "realvnc", "vncviewer", "tigervnc",
        "splashtop", "nomachine", "nxplayer", "nxnode", "moonlight",
        "jump", "jumpdesktop", "remoting_host", "chromeremotedesktop",
        "screenconnect", "logmein", "ammyy", "supremo"
    };

    public static readonly IReadOnlySet<string> SshTunnelToolTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "autossh", "sshuttle"
    };

    private static readonly HashSet<string> UsbBootAndDiskToolTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "rufus", "balenaetcher", "etcher", "ventoy2disk", "ventoyplugson",
        "unetbootin", "mediacreationtool", "easybcd", "easyuefi",
        "diskpart", "bcdedit", "reagentc", "bootrec", "diskmgmt",
        "aomeipartition", "minitoolpartition", "win32diskimager", "poweriso", "ultraiso"
    };

    private static readonly HashSet<string> RecoveryEscapeToolTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "reagentc", "bcdedit", "msconfig", "rstrui", "bootrec", "easybcd", "easyuefi", "wbadmin"
    };

    private static readonly HashSet<string> StrictCliInterpreterTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "python", "pythonw", "py", "node", "deno", "bun", "perl", "ruby",
        "cscript", "wscript", "mshta", "bash", "sh", "mintty", "gitbash",
        "certutil", "bitsadmin"
    };

    // Disqualified from Signed-Only Offline Sandbox (Decision Q1): interpreters, script hosts, shells,
    // debuggers, reverse-engineering tools, automation/RPA/browser-drivers, tunnels, and remote control tools
    // are ALWAYS process-killed rather than permitted to run offline.
    private static readonly HashSet<string> OfflineSandboxDisqualifiedTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        // Interpreters, shells, script hosts, compilers & network CLI tools
        "cmd", "powershell", "pwsh", "powershellise", "windowsterminal", "wt", "conhost", "openconsole",
        "wscript", "cscript", "mshta", "python", "python3", "pythonw", "py", "pyw",
        "node", "deno", "bun", "dotnet", "java", "javaw", "perl", "ruby", "lua", "php", "rscript", "julia",
        "tclsh", "wish", "awk", "gawk", "sed", "bash", "sh", "zsh", "fish", "ksh", "csh", "tcsh", "mintty",
        "gitbash", "wsl", "wslhost", "ubuntu", "debian", "kali",
        "rundll32", "regsvr32", "msiexec", "msbuild", "csc", "vbc", "ilasm", "jsc", "installutil", "regasm", "regsvcs",
        "certutil", "bitsadmin", "forfiles", "pcalua", "pcwrun", "odbcconf", "cmstp", "infdefaultinstall",
        "mavinject", "scriptrunner", "presentationhost", "verclsid", "hh", "esentutl", "makecab", "extrac32",
        "curl", "wget", "aria2c", "ssh", "scp", "sftp", "plink", "putty", "nc", "ncat", "netcat", "socat",
        "telnet", "ftp", "tftp", "schtasks", "at", "wmic", "sc", "reg", "regedit", "regedt32", "net", "net1",
        "netsh", "vssadmin", "wbadmin", "bcdedit", "reagentc", "diskpart", "takeown", "icacls", "taskkill",
        "fltmc", "pnputil", "wevtutil", "control", "mmc", "taskmgr",
        // Debuggers, injection, process & packet inspection tools
        "windbg", "windbgx", "cdb", "ntsd", "kd", "livekd", "dbgview", "x64dbg", "x32dbg", "ollydbg",
        "ida", "ida64", "idaq", "idaq64", "ghidra", "radare2", "r2", "frida", "fridaserver",
        "cheatengine", "cheatenginex8664", "processhacker", "systeminformer", "procexp", "procexp64",
        "procmon", "procmon64", "apimonitor", "gdb", "lldb", "vsdbg", "msvsmon", "dnspy", "ilspy", "dotpeek",
        "procdump", "procdump64", "handle", "handle64", "autoruns", "autorunsc",
        "wireshark", "tshark", "dumpcap", "fiddler", "charles", "proxyman", "mitmproxy", "burpsuite",
        // Automation, RPA, macro, WebDriver, tunneling & remote-control tools
        "autohotkey", "autohotkeyu64", "autohotkey64", "autohotkey32", "ahk", "autoit3", "autoit3x64",
        "chromedriver", "msedgedriver", "geckodriver", "iedriverserver", "safaridriver",
        "playwright", "selenium", "appium", "puppeteer", "sikulix", "uipath", "nircmd", "nircmdc",
        "psexec", "psexec64", "winrs", "winrm", "anydesk", "teamviewer", "rustdesk", "parsec",
        "ultravnc", "tightvnc", "realvnc", "vncviewer", "mstsc", "ammyy", "supremo", "splashtop",
        "screenconnect", "logmein", "ngrok", "cloudflared", "chisel", "frpc", "frps", "rathole", "bore",
        // Dual-use privilege/service/ACL/Sysinternals (including ARM64 *64a binaries), hex/PE editors, local proxies, firewall/DNS/clock & runtime bypass tools
        "nsudo", "nsudolc", "nsudolg", "runasti", "execti", "advancedrun", "paexec", "nssm",
        "setacl", "subinacl", "accesschk", "accesschk64", "accesschk64a",
        "autoruns64", "autoruns64a", "autorunsc64", "autorunsc64a", "winobj", "winobj64", "winobj64a",
        "pskill", "pskill64", "pskill64a", "pssuspend", "pssuspend64", "pssuspend64a",
        "psservice", "psservice64", "psservice64a", "tcpview", "tcpview64", "tcpview64a",
        "procexp64a", "procmon64a", "procdump64a", "handle64a", "psexec64a", "dbgview64", "dbgview64a",
        "processlasso", "dcontrol", "hxd", "pebear", "cffexplorer", "xenos",
        "proxifier", "privoxy", "tinyproxy", "ccproxy", "3proxy", "stunnel", "gost",
        "simplewall", "glasswire", "tinywall", "dnsjumper", "hostsman",
        "runasdate", "nettime", "go", "busybox", "winget", "appinstallercli", "tar"
    };

    private static readonly HashSet<string> MediaAndP2pDownloaderTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "yt-dlp", "ytdlp", "yt-dlp_x86", "ytdlpx86", "yt-dlp_arm64", "ytdlparm64",
        "youtube-dl", "youtubedl", "gallery-dl", "gallerydl", "aria2c",
        "qbittorrent", "utorrent", "bittorrent", "transmission-qt", "transmissionqt",
        "deluge", "jdownloader", "jdownloader2", "idman", "fdm",
        "4kvideodownloader", "4kvideodownloaderplus", "stacher", "parabolic", "tartube", "nicotine"
    };

    private static readonly string[] CliDownloaderCommandMarkers =
    [
        "-m yt_dlp", "-m youtube_dl", "-m gallery_dl",
        "yt-dlp", "youtube-dl", "gallery-dl"
    ];

    /// <summary>
    /// Classifies why an executable is targeted by Smart Protection's WebAndDownloaderApps scope.
    /// Returns null for ordinary non-browser, non-downloader apps (and never flags general dev tools like curl/wget/ffmpeg).
    /// </summary>
    public static string? DetectSmartQuarantineRiskCategory(
        ProcessInspectionInfo proc,
        IReadOnlySet<string> canonicalTokens)
    {
        if (AppGroupKeyBuilder.IsBrowserLauncher(proc.ProcessName, proc.ExecutablePath))
        {
            return "Browser";
        }

        if (proc.HasWebView2Engine || proc.HasEmbeddedBrowserEngine)
        {
            return "Web Engine (WebView2 / Electron)";
        }

        foreach (var token in canonicalTokens)
        {
            if (MediaAndP2pDownloaderTokens.Contains(token))
            {
                return "Media Downloader / P2P";
            }
        }

        if (!string.IsNullOrWhiteSpace(proc.CommandLine))
        {
            foreach (var marker in CliDownloaderCommandMarkers)
            {
                if (proc.CommandLine.Contains(marker, StringComparison.OrdinalIgnoreCase))
                {
                    return "CLI Downloader";
                }
            }
        }

        return null;
    }

    private static readonly Dictionary<ManagedBrowserKind, string[]> ManagedBrowserTokens = new()
    {
        [ManagedBrowserKind.Chrome] = ["chrome", "googlechrome"],
        [ManagedBrowserKind.Edge] = ["msedge", "microsoftedge"],
        [ManagedBrowserKind.Brave] = ["brave", "bravebrowser"],
        [ManagedBrowserKind.Firefox] = ["firefox", "mozillafirefox"]
    };

    private static readonly char OsSystemDriveLetter = ResolveOsSystemDriveLetter();

    private static char ResolveOsSystemDriveLetter()
    {
        if (OperatingSystem.IsWindows())
        {
            var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (winDir.Length >= 2 && winDir[1] == ':' && char.IsAsciiLetter(winDir[0]))
            {
                return char.ToUpperInvariant(winDir[0]);
            }
        }

        return 'C';
    }

    private static readonly HashSet<string> MegaPublisherMarkers = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft", "google", "adobe", "valve", "meta platforms", "apple inc",
        "mozilla", "nvidia", "intel", "advanced micro devices", "oracle", "jetbrains"
    };

    private static readonly string[] TrustedOemHardwareSignerCnPrefixes =
    [
        "NVIDIA Corporation",
        "Advanced Micro Devices",
        "AMD Inc",
        "Intel Corporation",
        "Intel(R)",
        "Qualcomm",
        "Realtek Semiconductor",
        "Synaptics",
        "ELAN Microelectronics"
    ];

    private static readonly string[] TrustedVmDriverStoreSignerCnPrefixes =
    [
        "Parallels International",
        "Parallels, Inc",
        "VMware, Inc",
        "Broadcom",
        "Oracle Corporation",
        "Red Hat, Inc"
    ];

    private static readonly HashSet<string> TrustedVmDriverStoreExactCns = new(StringComparer.OrdinalIgnoreCase)
    {
        "Parallels",
        "VMware",
        "Red Hat"
    };

    private static readonly HashSet<string> DefenderExecutableTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "msmpeng", "nissrv", "mpdefendercoreservice", "mpcmdrun"
    };

    private static readonly HashSet<string> CommandLineTamperEligibleTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "pwsh", "wt", "windowsterminal", "shutdown",
        "bcdedit", "reagentc", "w32tm", "tzutil", "reg", "sc", "net", "net1",
        "takeown", "icacls", "netsh", "control", "rundll32", "powershellise",
        "wmic", "fltmc", "pnputil",
        "cscript", "wscript", "mshta", "python", "python3", "py", "node", "ruby", "bash", "wsl",
        "schtasks", "wevtutil", "diskpart"
    };

    private static readonly string[] UnmanagedPathIndicators =
    [
        @"\tor browser\", @"\torbrowser\", @"\librewolf\", @"\waterfox\", @"\floorp\",
        @"\zen browser\", @"\thorium\", @"\ungoogled-chromium\", @"\mullvad browser\",
        @"\opera\", @"\opera gx\", @"\vivaldi\", @"\yandexbrowser\",
        @"\duckduckgo\", @"\arc\", @"\palemoon\", @"\seamonkey\", @"\maxthon\",
        @"\epic\", @"\chromium\", @"\falkon\", @"\qutebrowser\", @"\portableapps\"
    ];

    private static readonly string[] WritableSystemRootSubdirs =
    [
        @"\Temp\",
        @"\Tasks\",
        @"\Tracing\",
        @"\Debug\",
        @"\System32\Tasks\",
        @"\SysWOW64\Tasks\",
        @"\System32\Tasks_Migrated\",
        @"\SysWOW64\Tasks_Migrated\",
        @"\System32\Com\dmp\",
        @"\SysWOW64\Com\dmp\",
        @"\System32\FxsTmp\",
        @"\SysWOW64\FxsTmp\",
        @"\System32\spool\PRINTERS\",
        @"\SysWOW64\spool\PRINTERS\",
        @"\System32\spool\SERVERS\",
        @"\SysWOW64\spool\SERVERS\",
        @"\System32\spool\drivers\color\",
        @"\SysWOW64\spool\drivers\color\",
        @"\System32\Microsoft\Crypto\RSA\MachineKeys\",
        @"\System32\Microsoft\Crypto\DSS\MachineKeys\",
        @"\System32\Microsoft\Crypto\Keys\",
        @"\Registration\CRMLog\"
    ];

    private static readonly string[] TrustedMicrosoftStorePublisherHashes =
    [
        "_8wekyb3d8bbwe",
        "_cw5n1h2txyewy",
        "_p2npbhjsxmrez",
        "_kzf8qxf38zg5c"
    ];

    public static ProcessEnforcementDecision Evaluate(
        ProcessInspectionInfo proc,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens = null) =>
        Evaluate(proc, config, localNow, remoteUnmanagedBrowserTokens, tier6DemotedToAudit: false);

    public static ProcessEnforcementDecision Evaluate(
        ProcessInspectionInfo proc,
        PolicyConfiguration config,
        DateTimeOffset localNow,
        IReadOnlySet<string>? remoteUnmanagedBrowserTokens,
        bool tier6DemotedToAudit)
    {
        var rawCandidates = proc.CandidateTokens();
        if (rawCandidates.Count == 0)
        {
            return new ProcessEnforcementDecision(false, null);
        }

        var canonicalTokens = rawCandidates
            .Select(PolicyConfiguration.CanonicalAppToken)
            .Where(t => !string.IsNullOrEmpty(t))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var sigStatus = proc.EffectiveSignatureStatus;

        // =========================================================================
        // TIER 0a: Core Self-Protection & Kernel Pseudo-Processes (PID <= 4)
        // Always exempt ahead of all tiers so CoreGuard never kills itself or System/Idle.
        // =========================================================================
        if (IsCoreGuardOrKernelProcess(proc))
        {
            return new ProcessEnforcementDecision(
                ShouldTerminate: false,
                Reason: null,
                MatchedRule: ProcessRuleId.Tier0OsSafetyWall);
        }

        // =========================================================================
        // TIER 4 (PRE-EXEMPTION): SignatureVerificationStatus.Tampered — ALWAYS BLOCK EVERYWHERE
        // Runs AHEAD of %SystemRoot%, WindowsApps, Defender, OEM, Tier 5 trust, Daily Allowance,
        // and Circuit Breaker so a tampered/revoked binary can NEVER hide under %SystemRoot%.
        // =========================================================================
        if (sigStatus == SignatureVerificationStatus.Tampered)
        {
            return new ProcessEnforcementDecision(
                ShouldTerminate: true,
                Reason: $"Blocked binary with tampered, revoked, or untrusted digital signature ({proc.ProcessName}).",
                EventKind: BlockedEventKind.TamperAttempt,
                MatchedRule: ProcessRuleId.Tier4TamperedSignature,
                ShouldRecordInInbox: true,
                IsReversibleViaAllow: false,
                DeepLinkSection: "AppBlocker",
                RuleBadge: "Tampered Signature");
        }

        // =========================================================================
        // TIER 0b: Unconditional OS-Safety Wall (verified Microsoft OS critical binaries)
        // Completely decoupled from WebFilter.AutoTrustSafeWindowsApps.
        // =========================================================================
        if (IsAuthenticallyProtectedProcess(proc, canonicalTokens))
        {
            return new ProcessEnforcementDecision(
                ShouldTerminate: false,
                Reason: null,
                MatchedRule: ProcessRuleId.Tier0OsSafetyWall);
        }

        var isTrustedVmGuest = IsTrustedVmOrClipboardAgentPath(proc, canonicalTokens);

        // =========================================================================
        // TIER 1: BootHealthCircuitBreaker / 90s Boot & Logon Grace Window
        // Demotes ONLY Tier 6 guards to AuditLearning. Tiers 2, 3, and 4 ALWAYS enforce.
        // =========================================================================
        var demoteTier6ToAudit = tier6DemotedToAudit;

        // =========================================================================
        // TIER 2: Hard Anti-Tamper Shields (Shells, CLI tamper, VM/WSL, USB, Recovery, VPN)
        // Always routes structured non-allowable entries into the Inbox with Shield deep-link.
        // =========================================================================
        var shieldsLocked = config.AppBlocker.IsLocked(localNow) || config.Shields.ServiceDaclHardeningEnabled;
        var isAllowedDevTool = config.Shields.OsTamperLocks.ExemptShellAndAdminTokens.Count > 0 &&
            MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.Shields.OsTamperLocks.ExemptShellAndAdminTokens, isAllowlist: true) is not null;

        if (config.Shields.BlockShellsAndAdminToolsWhenLocked && shieldsLocked && !isAllowedDevTool)
        {
            var effectiveShellTokens = new HashSet<string>(AdminAndShellTokens, StringComparer.OrdinalIgnoreCase);
            if (config.Shields.CliSelfProtectionLevel == CliSelfProtectionLevel.Strict)
            {
                effectiveShellTokens.UnionWith(StrictCliInterpreterTokens);
            }

            var shellHit = canonicalTokens.FirstOrDefault(effectiveShellTokens.Contains) ??
                           MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.Shields.OsTamperLocks.CustomBlockedProcessTokens, isAllowlist: false);
            if (shellHit is not null)
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: $"Blocked admin/shell tool while locked ({shellHit}).",
                    EventKind: BlockedEventKind.TamperAttempt,
                    MatchedRule: ProcessRuleId.Tier2ShieldShellOrAdmin,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "Shields",
                    RuleBadge: "Shield Lock · Shell/Admin");
            }
        }

        if (EvaluateCommandLineTamper(proc, canonicalTokens, config, shieldsLocked, isAllowedDevTool) is { } cliDecision)
        {
            return cliDecision;
        }

        // VM / WSL shield runs AFTER VM-guest exemption so VMware/Parallels/SPICE/UTM/QEMU guest agents never get killed.
        if (config.Shields.BlockVirtualizationAndWslWhenLocked && shieldsLocked && !isTrustedVmGuest)
        {
            var virtHit = canonicalTokens.FirstOrDefault(VirtualizationAndWslTokens.Contains);
            if (virtHit is not null)
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: $"Blocked virtualization/WSL tool while locked ({virtHit}).",
                    EventKind: BlockedEventKind.TamperAttempt,
                    MatchedRule: ProcessRuleId.Tier2ShieldVirtualizationOrWsl,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "Shields",
                    RuleBadge: "Shield Lock · VM/WSL");
            }
        }

        if (config.Shields.BlockRemoteDesktopWhenLocked && shieldsLocked && !isTrustedVmGuest)
        {
            var rdpHit = canonicalTokens.FirstOrDefault(RemoteDesktopTokens.Contains);
            if (rdpHit is not null)
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: $"Blocked remote desktop client while locked ({rdpHit}).",
                    EventKind: BlockedEventKind.TamperAttempt,
                    MatchedRule: ProcessRuleId.Tier2ShieldRemoteDesktop,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "Shields",
                    RuleBadge: "Shield Lock · Remote Desktop");
            }
        }

        if (config.Shields.BlockSshTunnelsWhenLocked && shieldsLocked)
        {
            var tunnelToolHit = canonicalTokens.FirstOrDefault(SshTunnelToolTokens.Contains);
            if (tunnelToolHit is not null)
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: $"Blocked SSH tunnel tool while locked ({tunnelToolHit}).",
                    EventKind: BlockedEventKind.TamperAttempt,
                    MatchedRule: ProcessRuleId.Tier2ShieldSshTunnel,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "Shields",
                    RuleBadge: "Shield Lock · SSH Tunnel");
            }

            var isSsh = canonicalTokens.Contains("ssh");
            if (isSsh && !string.IsNullOrWhiteSpace(proc.CommandLine) &&
                ScriptAndLolBinInspector.HasSshTunnelFlag(proc.CommandLine))
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: "Blocked SSH tunnel/port-forwarding flags (-D/-L/-R/-w) while locked.",
                    EventKind: BlockedEventKind.TamperAttempt,
                    MatchedRule: ProcessRuleId.Tier2ShieldSshTunnel,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "Shields",
                    RuleBadge: "Shield Lock · SSH Tunnel");
            }
        }

        if (config.Shields.BlockUsbBootAndDiskToolsWhenLocked && shieldsLocked)
        {
            var usbBootHit = canonicalTokens.FirstOrDefault(UsbBootAndDiskToolTokens.Contains);
            if (usbBootHit is not null)
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: $"Blocked USB boot/disk tool while locked ({usbBootHit}).",
                    EventKind: BlockedEventKind.TamperAttempt,
                    MatchedRule: ProcessRuleId.Tier2ShieldUsbBootOrDisk,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "Shields",
                    RuleBadge: "Shield Lock · USB/Disk");
            }
        }

        if (config.Shields.ProtectRecoveryAndBootEntryWhenLocked && shieldsLocked)
        {
            var recHit = canonicalTokens.FirstOrDefault(RecoveryEscapeToolTokens.Contains);
            if (recHit is not null)
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: $"Blocked recovery/boot-entry modification tool while locked ({recHit}).",
                    EventKind: BlockedEventKind.TamperAttempt,
                    MatchedRule: ProcessRuleId.Tier2ShieldRecoveryEscape,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "Shields",
                    RuleBadge: "Shield Lock · Recovery");
            }
        }

        if (config.Shields.BlockVpnAndProxyAppsWhenLocked &&
            (shieldsLocked || config.Dns.Enabled))
        {
            var vpnHit = canonicalTokens.FirstOrDefault(VpnAndProxyTokens.Contains);
            if (vpnHit is not null)
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: $"Blocked VPN/proxy circumvention client ({vpnHit}).",
                    EventKind: BlockedEventKind.TamperAttempt,
                    MatchedRule: ProcessRuleId.Tier2ShieldVpnOrProxy,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "Shields",
                    RuleBadge: "Shield Lock · VPN/Proxy");
            }
        }

        // =========================================================================
        // TIER 3: Explicit User / Schedule / Browser Blocks
        // Daily Allowance applies ONLY to distraction rules and NEVER when Tampered.
        // =========================================================================
        var isAllowedManaged = IsAuthenticManagedBrowserProcess(proc, config.BrowserHardening.AllowedManagedBrowsers, canonicalTokens);

        if (config.BrowserHardening.BlockUnmanagedBrowsers)
        {
            var normalizedPath = (proc.ExecutablePath ?? string.Empty).Replace('/', '\\');
            var pathIndicatorHit = UnmanagedPathIndicators.FirstOrDefault(ind =>
                normalizedPath.Contains(ind, StringComparison.OrdinalIgnoreCase));
            if (pathIndicatorHit is not null)
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: $"Blocked unmanaged browser fork detected via path ({pathIndicatorHit.Trim('\\')}).",
                    EventKind: BlockedEventKind.ProcessTerminated,
                    MatchedRule: ProcessRuleId.Tier3ExplicitUnmanagedBrowser,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "BrowserHardening",
                    RuleBadge: "Unmanaged Browser");
            }

            var unmanagedCanonical = config.BrowserHardening.BlockedBrowserNames
                .Select(PolicyConfiguration.CanonicalAppToken)
                .Where(t => !string.IsNullOrEmpty(t))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            if (remoteUnmanagedBrowserTokens is not null)
            {
                foreach (var rt in remoteUnmanagedBrowserTokens)
                {
                    var c = PolicyConfiguration.CanonicalAppToken(rt);
                    if (!string.IsNullOrEmpty(c))
                    {
                        unmanagedCanonical.Add(c);
                    }
                }
            }

            var explicitUnmanagedHit = canonicalTokens.FirstOrDefault(unmanagedCanonical.Contains);
            if (explicitUnmanagedHit is not null &&
                (!isAllowedManaged || !ManagedBrowserTokens.Values.SelectMany(v => v).Contains(explicitUnmanagedHit, StringComparer.OrdinalIgnoreCase)))
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: $"Blocked unmanaged browser ({explicitUnmanagedHit}).",
                    EventKind: BlockedEventKind.ProcessTerminated,
                    MatchedRule: ProcessRuleId.Tier3ExplicitUnmanagedBrowser,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "BrowserHardening",
                    RuleBadge: "Unmanaged Browser");
            }
        }

        if (config.BrowserHardening.ManagedBrowsersEnabled &&
            !IsAuthenticEdgeWebView2(proc, canonicalTokens))
        {
            foreach (var (kind, tokens) in ManagedBrowserTokens)
            {
                if (!config.BrowserHardening.AllowedManagedBrowsers.Contains(kind) &&
                    tokens.Any(canonicalTokens.Contains))
                {
                    return new ProcessEnforcementDecision(
                        ShouldTerminate: true,
                        Reason: $"Blocked disallowed managed browser ({kind} not in AllowedManagedBrowsers).",
                        EventKind: BlockedEventKind.ProcessTerminated,
                        MatchedRule: ProcessRuleId.Tier3ExplicitDisallowedManagedBrowser,
                        ShouldRecordInInbox: true,
                        IsReversibleViaAllow: false,
                        DeepLinkSection: "BrowserHardening",
                        RuleBadge: "Disallowed Browser");
                }
            }
        }

        // Managed Browser Launch-Flag Guard (Decision Q5): blocks proxy/DNS/extension/debug/Safe-Mode CLI overrides
        // while cleanly exempting verified browser child processes (--type=* / -contentproc spawned by same browser).
        if (BrowserLaunchFlagGuard.Evaluate(proc, config) is { } browserFlagDecision)
        {
            return browserFlagDecision;
        }

        var allowanceActive = config.AppBlocker.IsAllowanceTemporarilyActive(rawCandidates, localNow) &&
                              sigStatus != SignatureVerificationStatus.Tampered;

        if (!allowanceActive)
        {
            if (MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.AppBlocker.AlwaysBlockedAppIdentifiers) is { } alwaysHit)
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: $"Blocked by 24/7 App Blocker ({alwaysHit}).",
                    EventKind: BlockedEventKind.ProcessTerminated,
                    MatchedRule: ProcessRuleId.Tier3ExplicitAlwaysBlocked,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "AppBlocker",
                    RuleBadge: "Always Blocked");
            }

            foreach (var mixed in config.WebFilter.MixedServiceBlocks)
            {
                if (!mixed.BlocksApp)
                {
                    continue;
                }

                var serviceTokens = MixedServiceCatalog.GetAppTokens(mixed.Service);
                if (MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, serviceTokens) is not null)
                {
                    return new ProcessEnforcementDecision(
                        ShouldTerminate: true,
                        Reason: $"Blocked Mixed Service app ({mixed.Service}).",
                        EventKind: BlockedEventKind.ProcessTerminated,
                        MatchedRule: ProcessRuleId.Tier3ExplicitMixedService,
                        ShouldRecordInInbox: true,
                        IsReversibleViaAllow: false,
                        DeepLinkSection: "WebFilter",
                        RuleBadge: $"Blocked Service · {mixed.Service}");
                }
            }

            var focusActive = config.AppBlocker.FocusModeEnabled ||
                              config.AppBlocker.IsLocked(localNow) ||
                              (config.AppBlocker.DailySchedule.IsActive(localNow) &&
                               config.AppBlocker.DailySchedule.EnforcesFocusAppsAndWeb);

            if (focusActive)
            {
                if (MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.AppBlocker.BlockedAppIdentifiers) is { } focusHit)
                {
                    return new ProcessEnforcementDecision(
                        ShouldTerminate: true,
                        Reason: $"Blocked by Focus/Scheduled App Blocker ({focusHit}).",
                        EventKind: BlockedEventKind.ProcessTerminated,
                        MatchedRule: ProcessRuleId.Tier3ExplicitFocusOrSchedule,
                        ShouldRecordInInbox: true,
                        IsReversibleViaAllow: false,
                        DeepLinkSection: "FocusSchedules",
                        RuleBadge: "Focus / Schedule Block");
                }

                foreach (var pack in config.WebFilter.EnabledCategoryPacks)
                {
                    var packApps = BlocklistCategoryPackCatalog.GetDefaultAppNames(pack);
                    if (packApps.Count > 0 && MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, packApps) is not null)
                    {
                        return new ProcessEnforcementDecision(
                            ShouldTerminate: true,
                            Reason: $"Blocked by Category Pack app rule ({pack}).",
                            EventKind: BlockedEventKind.ProcessTerminated,
                            MatchedRule: ProcessRuleId.Tier3ExplicitCategoryPack,
                            ShouldRecordInInbox: true,
                            IsReversibleViaAllow: false,
                            DeepLinkSection: "WebFilter",
                            RuleBadge: $"Category Pack · {pack}");
                    }
                }
            }
        }

        var protectionMode = config.AppBlocker.ProtectionMode;
        var isUnifiedMode = protectionMode is AppProtectionMode.SmartProtection or AppProtectionMode.StrictLockdown;
        var inActiveInstallWindow =
            proc.IsInInstallWindow &&
            config.AppBlocker.ActiveInstallWindow.IsActive(localNow.ToUniversalTime()) &&
            !config.AppBlocker.IsLocked(localNow);

        // =========================================================================
        // TIER 6e & 6f (PRE-SYSTEMROOT): Script Host / LOLBin Payload Guard & Side-by-Side DLL Sideload Guard
        // Runs AHEAD of %SystemRoot% exemption because powershell.exe, cmd.exe, wscript.exe, mshta.exe,
        // rundll32.exe, regsvr32.exe, msiexec.exe, certutil.exe, etc. are Microsoft-signed System32 binaries!
        // =========================================================================
        if (isUnifiedMode)
        {
            var cradleReason = ScriptAndLolBinInspector.DetectMaliciousCradle(
                proc.ProcessName, proc.OriginalFileName, proc.CommandLine, inActiveInstallWindow);
            if (!string.IsNullOrWhiteSpace(cradleReason))
            {
                if (demoteTier6ToAudit)
                {
                    return new ProcessEnforcementDecision(
                        ShouldTerminate: false,
                        Reason: $"[Safe Mode] {cradleReason}",
                        EventKind: BlockedEventKind.TamperAttempt,
                        MatchedRule: ProcessRuleId.Tier6ScriptOrLolBinPayload,
                        IsDryRunAudit: true,
                        ShouldRecordInInbox: true,
                        IsReversibleViaAllow: false,
                        DeepLinkSection: "AppBlocker",
                        RuleBadge: "Would Block · Safe Mode");
                }

                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: cradleReason,
                    EventKind: BlockedEventKind.TamperAttempt,
                    MatchedRule: ProcessRuleId.Tier6ScriptOrLolBinPayload,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "AppBlocker",
                    RuleBadge: "Blocked Script Command");
            }

            if (!string.IsNullOrWhiteSpace(proc.ScriptOrLolBinBlockReason) &&
                !inActiveInstallWindow &&
                !proc.IsScopedInstallerChild)
            {
                if (demoteTier6ToAudit)
                {
                    return new ProcessEnforcementDecision(
                        ShouldTerminate: false,
                        Reason: $"[Safe Mode] {proc.ScriptOrLolBinBlockReason}",
                        EventKind: BlockedEventKind.TamperAttempt,
                        MatchedRule: ProcessRuleId.Tier6ScriptOrLolBinPayload,
                        IsDryRunAudit: true,
                        ShouldRecordInInbox: true,
                        IsReversibleViaAllow: false,
                        DeepLinkSection: "AppBlocker",
                        RuleBadge: "Would Block · Safe Mode");
                }

                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: proc.ScriptOrLolBinBlockReason,
                    EventKind: BlockedEventKind.TamperAttempt,
                    MatchedRule: ProcessRuleId.Tier6ScriptOrLolBinPayload,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "AppBlocker",
                    RuleBadge: "Blocked Script / Payload");
            }
        }

        if (!string.IsNullOrWhiteSpace(proc.SuspiciousSideloadDllPath) &&
            (isUnifiedMode || config.AppBlocker.EffectiveUnsignedGuardMode != GuardEnforcementMode.Off) &&
            !inActiveInstallWindow &&
            !proc.IsScopedInstallerChild)
        {
            var dllName = AppGroupKeyBuilder.ExtractWindowsFileName(proc.SuspiciousSideloadDllPath);
            var sideloadDetail = !string.IsNullOrWhiteSpace(proc.SuspiciousSideloadReason)
                ? proc.SuspiciousSideloadReason
                : $"Blocked untrusted side-by-side library '{dllName}' loaded by {proc.ProcessName}.";
            if (demoteTier6ToAudit)
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: false,
                    Reason: $"[Safe Mode] {sideloadDetail}",
                    EventKind: BlockedEventKind.TamperAttempt,
                    MatchedRule: ProcessRuleId.Tier6DllSideload,
                    IsDryRunAudit: true,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: false,
                    DeepLinkSection: "AppBlocker",
                    RuleBadge: "Would Block · Safe Mode");
            }

            return new ProcessEnforcementDecision(
                ShouldTerminate: true,
                Reason: sideloadDetail,
                EventKind: BlockedEventKind.TamperAttempt,
                MatchedRule: ProcessRuleId.Tier6DllSideload,
                ShouldRecordInInbox: true,
                IsReversibleViaAllow: false,
                DeepLinkSection: "AppBlocker",
                RuleBadge: "Untrusted Library Sideload");
        }

        // =========================================================================
        // TIER 5: Unified AppTrustRule Allowlist & Unconditional Tier 6 OS/Hardware Safety Wall
        // Evaluated ONCE ahead of ALL Tier 6 guards (eliminating rule-shadowing traps).
        // (Note: Tier 4 Tampered was already enforced unconditionally ahead of Tier 0b %SystemRoot%.)
        // =========================================================================
        if (IsExemptFromTier6Guards(proc, canonicalTokens, isTrustedVmGuest))
        {
            return new ProcessEnforcementDecision(
                ShouldTerminate: false,
                Reason: null,
                MatchedRule: ProcessRuleId.Tier0OsSafetyWall);
        }

        var (tier5AllowsNewApp, tier5AllowsHeuristicAndWebView, tier5AllowsUnsigned) =
            EvaluateTier5TrustAllowlist(proc, rawCandidates, canonicalTokens, config);

        // =========================================================================
        // TIER 6: Scoped Integrity & Behavioral Guards
        // Demoted cleanly to AuditLearning when Tier 1 Circuit Breaker or 90s boot grace is active.
        // IndeterminateIoError (PPL ACCESS_DENIED, sharing violation, AV lock) MUST NEVER KILL.
        // Every block AND every AuditLearning hit routes into the unified Inbox.
        // =========================================================================
        if (sigStatus == SignatureVerificationStatus.IndeterminateIoError)
        {
            return new ProcessEnforcementDecision(
                ShouldTerminate: false,
                Reason: null,
                MatchedRule: ProcessRuleId.None);
        }

        // 6a. Heuristic Browser Detection
        if (config.BrowserHardening.BlockUnmanagedBrowsers &&
            config.BrowserHardening.AutoDetectHeuristicBrowsers &&
            proc.HasEmbeddedBrowserEngine &&
            !isAllowedManaged &&
            !tier5AllowsHeuristicAndWebView)
        {
            if (demoteTier6ToAudit)
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: false,
                    Reason: $"[Learning / Safe Mode] Would block disguised/embedded Chromium or Gecko browser ({proc.ProcessName}).",
                    EventKind: BlockedEventKind.ProcessTerminated,
                    MatchedRule: ProcessRuleId.Tier6HeuristicBrowser,
                    IsDryRunAudit: true,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: true,
                    RuleBadge: "Would Block · Learning");
            }

            return new ProcessEnforcementDecision(
                ShouldTerminate: true,
                Reason: $"Blocked disguised/embedded Chromium or Gecko browser ({proc.ProcessName}).",
                EventKind: BlockedEventKind.ProcessTerminated,
                MatchedRule: ProcessRuleId.Tier6HeuristicBrowser,
                ShouldRecordInInbox: true,
                IsReversibleViaAllow: true,
                RuleBadge: "Heuristic Browser");
        }

        // 6b. Embedded WebView App Guard
        if (config.BrowserHardening.BlockEmbeddedWebViewApps &&
            (proc.HasWebView2Engine || proc.HasEmbeddedBrowserEngine) &&
            !isAllowedManaged &&
            !tier5AllowsHeuristicAndWebView)
        {
            if (demoteTier6ToAudit)
            {
                return new ProcessEnforcementDecision(
                    ShouldTerminate: false,
                    Reason: $"[Learning / Safe Mode] Would block embedded WebView app ({proc.ProcessName}).",
                    EventKind: BlockedEventKind.ProcessTerminated,
                    MatchedRule: ProcessRuleId.Tier6EmbeddedWebView,
                    IsDryRunAudit: true,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: true,
                    RuleBadge: "Would Block · Learning");
            }

            return new ProcessEnforcementDecision(
                ShouldTerminate: true,
                Reason: $"Blocked embedded WebView app ({proc.ProcessName}).",
                EventKind: BlockedEventKind.ProcessTerminated,
                MatchedRule: ProcessRuleId.Tier6EmbeddedWebView,
                ShouldRecordInInbox: true,
                IsReversibleViaAllow: true,
                RuleBadge: "WebView");
        }

        // Developer Workspace narrow exemption (Decision 7):
        // Exempts ONLY Unsigned + zero-download-mark (MotwZoneId < 3) + no external hardlinks executables from Tier 6c/6d.
        // Tiers 2, 3, 4, 6a (Heuristic Browser), and 6b (Embedded WebView) ALWAYS remain enforced above!
        var isDevWorkspaceUnsignedZeroMotw =
            !proc.PathResolutionFailed &&
            !proc.HasExternalHardlink &&
            sigStatus == SignatureVerificationStatus.Unsigned &&
            !(proc.MotwZoneId >= 3) &&
            ScriptAndLolBinInspector.IsPathInsideDeveloperWorkspaces(proc.ExecutablePath, config.AppBlocker.DeveloperWorkspaces) &&
            (proc.HardlinkPaths is not { Count: > 1 } ||
             proc.HardlinkPaths.All(link => ScriptAndLolBinInspector.IsPathInsideDeveloperWorkspaces(link, config.AppBlocker.DeveloperWorkspaces)));

        var isStrictFullyPromoted =
            protectionMode == AppProtectionMode.StrictLockdown &&
            config.AppBlocker.StrictAutoLearn.IsPromotedToFullStrict;
        var isSmartOrPrePromoteStrict =
            protectionMode == AppProtectionMode.SmartProtection ||
            (protectionMode == AppProtectionMode.StrictLockdown && !isStrictFullyPromoted);

        // 6c. Scoped Unsigned Executable Guard (NEVER kills IndeterminateIoError; respects Smart/Strict/Legacy scopes)
        var effectiveUnsignedMode = config.AppBlocker.EffectiveUnsignedGuardMode;
        if (effectiveUnsignedMode != GuardEnforcementMode.Off &&
            sigStatus == SignatureVerificationStatus.Unsigned &&
            !tier5AllowsUnsigned &&
            !inActiveInstallWindow &&
            !proc.IsScopedInstallerChild &&
            !isDevWorkspaceUnsignedZeroMotw)
        {
            var unsignedInScope = isUnifiedMode
                ? (isStrictFullyPromoted ||
                   !proc.IsPreBaselineVerified ||
                   proc.MotwZoneId >= 3 ||
                   proc.DriveKind is ProcessDriveKind.Removable or ProcessDriveKind.Remote or ProcessDriveKind.CdRom or ProcessDriveKind.RamDisk ||
                   (!string.IsNullOrWhiteSpace(proc.ExecutablePath) &&
                    (AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath).StartsWith(@"\\", StringComparison.Ordinal) ||
                     IsHighRiskDropperPath(AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath)))))
                : IsInUnsignedEnforcementScope(proc, config.AppBlocker.UnsignedScope);

            if (unsignedInScope)
            {
                var unsignedBadge = BuildUnsignedBadge(proc);
                if (effectiveUnsignedMode == GuardEnforcementMode.AuditLearning || demoteTier6ToAudit)
                {
                    return new ProcessEnforcementDecision(
                        ShouldTerminate: false,
                        Reason: $"[Safe Mode] Would block unsigned app ({proc.ProcessName}) — {unsignedBadge}.",
                        EventKind: BlockedEventKind.TamperAttempt,
                        MatchedRule: ProcessRuleId.Tier6UnsignedInScope,
                        IsDryRunAudit: true,
                        ShouldRecordInInbox: true,
                        IsReversibleViaAllow: true,
                        RuleBadge: "Would Block · Learning");
                }

                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: $"Blocked unsigned app ({proc.ProcessName}) — {unsignedBadge}.",
                    EventKind: BlockedEventKind.TamperAttempt,
                    MatchedRule: ProcessRuleId.Tier6UnsignedInScope,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: true,
                    RuleBadge: unsignedBadge);
            }
        }

        // 6d. Smart Protection / Strict Lockdown New App Guard — respects Daily Allowance, Safe Self-Update,
        // Scoped Installer Inheritance, Hardened Install Window, and Pre-Baseline MFT-USN verification.
        var effectiveNewAppMode = config.AppBlocker.EffectiveNewAppGuardEnforcementMode;
        if (!allowanceActive &&
            effectiveNewAppMode != GuardEnforcementMode.Off &&
            !isAllowedManaged &&
            !tier5AllowsNewApp &&
            !inActiveInstallWindow &&
            !proc.IsScopedInstallerChild &&
            !proc.IsSafeSelfUpdate &&
            !isDevWorkspaceUnsignedZeroMotw)
        {
            var allowedByPreBaseline =
                isSmartOrPrePromoteStrict &&
                proc.IsPreBaselineVerified &&
                !(proc.MotwZoneId >= 3) &&
                proc.DriveKind is not (ProcessDriveKind.Removable or ProcessDriveKind.Remote or ProcessDriveKind.CdRom or ProcessDriveKind.RamDisk);

            if (!allowedByPreBaseline)
            {
                string? smartScopeRisk = null;
                if (protectionMode == AppProtectionMode.SmartProtection &&
                    config.AppBlocker.SmartQuarantineScope == SmartQuarantineScope.WebAndDownloaderApps)
                {
                    smartScopeRisk = DetectSmartQuarantineRiskCategory(proc, canonicalTokens);
                    if (smartScopeRisk is null)
                    {
                        return new ProcessEnforcementDecision(
                            ShouldTerminate: false,
                            Reason: null,
                            MatchedRule: ProcessRuleId.None);
                    }
                }

                var riskTag = smartScopeRisk is not null ? $"New-App Guard · {smartScopeRisk}" : null;

                if (effectiveNewAppMode == GuardEnforcementMode.AuditLearning || demoteTier6ToAudit)
                {
                    return new ProcessEnforcementDecision(
                        ShouldTerminate: false,
                        Reason: riskTag is not null
                            ? $"[Safe Mode] {riskTag}: would quarantine unapproved app ({proc.ProcessName})."
                            : $"[Safe Mode] Would quarantine unapproved app ({proc.ProcessName}).",
                        EventKind: BlockedEventKind.ProcessTerminated,
                        MatchedRule: ProcessRuleId.Tier6NewAppQuarantine,
                        IsDryRunAudit: true,
                        ShouldRecordInInbox: true,
                        IsReversibleViaAllow: true,
                        RuleBadge: "Would Block · Learning");
                }

                // Signed-Only WFP Offline Sandbox (Decision Q1 & Q6):
                // In SmartProtection with KeepOffline enabled, validly signed, verified non-elevated,
                // non-WebView2, non-embedded-browser, non-interpreter/debugger/automation unknown apps
                // run offline in a kernel WFP Sublayer-2 sandbox (loopback-only, 0ms drop, zero popups until online).
                if (protectionMode == AppProtectionMode.SmartProtection &&
                    config.AppBlocker.EffectiveUnknownSignedAppBehavior == UnknownSignedAppHandling.KeepOffline &&
                    IsEligibleForOfflineSandbox(proc, canonicalTokens, out _))
                {
                    return new ProcessEnforcementDecision(
                        ShouldTerminate: false,
                        Reason: riskTag is not null
                            ? $"{riskTag}: kept offline in CoreVeto WFP Sandbox ({proc.ProcessName}) — internet and LAN access blocked until allowed."
                            : $"Kept offline in CoreVeto WFP Sandbox ({proc.ProcessName}) — internet and LAN access blocked until allowed.",
                        EventKind: BlockedEventKind.AppNetworkBlocked,
                        MatchedRule: ProcessRuleId.Tier6OfflineSandbox,
                        ShouldRecordInInbox: false,
                        IsReversibleViaAllow: true,
                        RuleBadge: "Blocked from internet",
                        ShouldOfflineSandbox: true);
                }

                var badge = proc.MotwZoneId >= 3
                    ? "Downloaded App"
                    : (isStrictFullyPromoted ? "Unapproved App" : "New App");
                var reason = riskTag is not null
                    ? $"{riskTag}: quarantined unapproved app ({proc.ProcessName}) — review in App Inbox to allow."
                    : (isUnifiedMode
                        ? $"Quarantined unapproved app ({proc.ProcessName}) — review in App Inbox to allow."
                        : $"Blocked by Smart Quarantine ({config.AppBlocker.NewAppGuard}): unapproved app {proc.ProcessName}.");

                return new ProcessEnforcementDecision(
                    ShouldTerminate: true,
                    Reason: reason,
                    EventKind: BlockedEventKind.ProcessTerminated,
                    ShouldQueuePendingApproval: config.AppBlocker.NewAppGuard == NewAppGuardMode.DelayBeforeLaunch,
                    MatchedRule: ProcessRuleId.Tier6NewAppQuarantine,
                    ShouldRecordInInbox: true,
                    IsReversibleViaAllow: true,
                    RuleBadge: badge);
            }
        }

        return new ProcessEnforcementDecision(
            ShouldTerminate: false,
            Reason: null,
            MatchedRule: (tier5AllowsNewApp || tier5AllowsHeuristicAndWebView || tier5AllowsUnsigned)
                ? ProcessRuleId.Tier5UnifiedTrustAllowlist
                : ProcessRuleId.None);
    }

    /// <summary>
    /// Determines whether a process was legitimately launched during an active, unlocked Install New App window.
    /// Prevents already-running offline-sandboxed apps (started BEFORE the Install Window opened) from being
    /// silently un-sandboxed on the 2-second periodic enforcement sweep when the user opens an Install Window.
    /// </summary>
    public static bool IsProcessLaunchedDuringInstallWindow(
        InstallWindowState window,
        DateTimeOffset nowUtc,
        bool isPolicyLocked,
        long processCreateFileTimeUtc,
        bool isAlreadySandboxed = false)
    {
        if (isPolicyLocked || !window.IsActive(nowUtc))
        {
            return false;
        }

        if (window.StartedAtUtc is { } startedUtc)
        {
            if (processCreateFileTimeUtc > 0)
            {
                return processCreateFileTimeUtc >= startedUtc.ToFileTime();
            }

            // Fail closed for an already-sandboxed process whose creation timestamp could not be queried.
            if (isAlreadySandboxed)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Evaluates Decision Q1 eligibility for the Signed-Only WFP Offline Sandbox:
    /// requires validly signed, positively verified non-elevated (IsElevated == false), non-WebView2,
    /// non-embedded-browser, non-interpreter/debugger/automation/browser/VPN, and resolvable local path.
    /// Fails closed (returns false -> Process-Kill) on any ambiguity.
    /// </summary>
    public static bool IsEligibleForOfflineSandbox(
        ProcessInspectionInfo proc,
        IReadOnlySet<string> canonicalTokens,
        out string disqualificationReason)
    {
        if (proc.EffectiveSignatureStatus != SignatureVerificationStatus.Valid)
        {
            disqualificationReason = "Binary does not have a valid Authenticode signature.";
            return false;
        }

        // Fail-closed elevation gate: must be positively verified non-elevated (IsElevated == false).
        if (proc.IsElevated != false)
        {
            disqualificationReason = proc.IsElevated == true
                ? "Elevated / high-integrity processes cannot enter Offline Sandbox."
                : "Process elevation state could not be verified (failing closed).";
            return false;
        }

        if (proc.PathResolutionFailed || string.IsNullOrWhiteSpace(proc.ExecutablePath))
        {
            disqualificationReason = "Executable path could not be canonically resolved.";
            return false;
        }

        var normPath = AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);
        if (proc.DriveKind is ProcessDriveKind.Remote or ProcessDriveKind.Removable or ProcessDriveKind.CdRom or ProcessDriveKind.RamDisk ||
            normPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            disqualificationReason = "Remote, removable, optical/ISO, or RAM-disk executables cannot enter Offline Sandbox.";
            return false;
        }

        if (proc.HasExternalHardlink ||
            proc.HasMultipleHardlinks ||
            proc.HardlinkPaths is { Count: > 1 })
        {
            disqualificationReason = "Multi-hardlink executables are disqualified from Offline Sandbox (ALE_APP_ID alias bypass risk).";
            return false;
        }

        if (proc.HasWebView2Engine || proc.HasEmbeddedBrowserEngine)
        {
            disqualificationReason = "WebView2 and embedded browser engines are disqualified from Offline Sandbox.";
            return false;
        }

        if (AppGroupKeyBuilder.IsBrowserLauncher(proc.ProcessName, proc.ExecutablePath) ||
            ScriptAndLolBinInspector.IsScriptHostOrLolBin(proc.ProcessName, proc.OriginalFileName))
        {
            disqualificationReason = "Browsers, script hosts, and LOLBins are disqualified from Offline Sandbox.";
            return false;
        }

        foreach (var tok in canonicalTokens)
        {
            if (OfflineSandboxDisqualifiedTokens.Contains(tok) ||
                VpnAndProxyTokens.Contains(tok) ||
                VirtualizationAndWslTokens.Contains(tok) ||
                UsbBootAndDiskToolTokens.Contains(tok) ||
                RecoveryEscapeToolTokens.Contains(tok))
            {
                disqualificationReason = $"High-risk tool/interpreter/debugger/automation/VPN '{tok}' is disqualified from Offline Sandbox.";
                return false;
            }
        }

        disqualificationReason = string.Empty;
        return true;
    }

    /// <summary>
    /// Detects if a trusted app or Inbox entry is shadowed by an explicit Tier 3 rule
    /// (AlwaysBlocked, MixedService, Focus/Schedule, CategoryPack, or Unmanaged/Disallowed Browser),
    /// so the UI can warn the user clearly that allowing it in Tier 5 will still be overridden by Tier 3.
    /// </summary>
    public static string? DetectTier3ShadowingWarning(
        ProcessInspectionInfo proc,
        PolicyConfiguration config,
        DateTimeOffset localNow)
    {
        var rawCandidates = proc.CandidateTokens();
        if (rawCandidates.Count == 0)
        {
            return null;
        }

        var canonicalTokens = rawCandidates
            .Select(PolicyConfiguration.CanonicalAppToken)
            .Where(t => !string.IsNullOrEmpty(t))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        if (MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.AppBlocker.AlwaysBlockedAppIdentifiers) is { } alwaysHit)
        {
            return $"Shadowed by 24/7 Always-Blocked rule ({alwaysHit}). Remove it from Always-Blocked Apps to allow launches.";
        }

        foreach (var mixed in config.WebFilter.MixedServiceBlocks)
        {
            if (mixed.BlocksApp &&
                MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, MixedServiceCatalog.GetAppTokens(mixed.Service)) is not null)
            {
                return $"Shadowed by Mixed Service app block ({mixed.Service}).";
            }
        }

        if (MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.AppBlocker.BlockedAppIdentifiers) is { } focusHit)
        {
            return $"Shadowed by Focus / Scheduled App Blocker rule ({focusHit}) while Focus or Daily Schedule is active.";
        }

        foreach (var pack in config.WebFilter.EnabledCategoryPacks)
        {
            var packApps = BlocklistCategoryPackCatalog.GetDefaultAppNames(pack);
            if (packApps.Count > 0 && MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, packApps) is not null)
            {
                return $"Shadowed by Category Pack ({pack}) during Focus / Schedule sessions.";
            }
        }

        if (config.BrowserHardening.BlockUnmanagedBrowsers)
        {
            var unmanagedCanonical = config.BrowserHardening.BlockedBrowserNames
                .Select(PolicyConfiguration.CanonicalAppToken)
                .Where(t => !string.IsNullOrEmpty(t))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            var hit = canonicalTokens.FirstOrDefault(unmanagedCanonical.Contains);
            if (hit is not null && !IsAuthenticManagedBrowserProcess(proc, config.BrowserHardening.AllowedManagedBrowsers, canonicalTokens))
            {
                return $"Shadowed by Unmanaged Browser block ({hit}) in Browser Hardening.";
            }
        }

        return null;
    }

    public static bool IsInUnsignedEnforcementScope(ProcessInspectionInfo proc, UnsignedEnforcementScope scope)
    {
        if (proc.EffectiveSignatureStatus != SignatureVerificationStatus.Unsigned)
        {
            return false;
        }

        var rawPath = proc.ExecutablePath;
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return scope == UnsignedEnforcementScope.AllNonSystemPaths;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(rawPath);
        var isUnc = norm.StartsWith(@"\\", StringComparison.Ordinal);

        // Spoofed protected OS / CoreGuard process names outside their authentic install/OS root are ALWAYS in scope!
        var procToken = PolicyConfiguration.CanonicalAppToken(proc.ProcessName);
        if (PolicyConfiguration.IsProtectedFromBlocking(procToken))
        {
            return true;
        }

        if (scope == UnsignedEnforcementScope.AllNonSystemPaths)
        {
            // Authentic Microsoft-signed %SystemRoot% binaries are already exempted at Tier 0b/Tier 5.
            // An UNSIGNED binary inside %SystemRoot% must NEVER be exempted.
            return true;
        }

        // Tier 1 triggers MUST run BEFORE Fixed OS Program Files exemptions so an Internet-downloaded
        // unsigned binary (MOTW ZoneId >= 3) or USB/UNC binary can never bypass enforcement by being moved/extracted there.
        if (proc.MotwZoneId >= 3 ||
            proc.DriveKind is ProcessDriveKind.Removable or ProcessDriveKind.Remote or ProcessDriveKind.CdRom or ProcessDriveKind.RamDisk ||
            isUnc)
        {
            return true;
        }

        if (IsHighRiskDropperPath(norm))
        {
            return true;
        }

        // Fixed OS-volume %ProgramFiles%, %ProgramFiles(x86)%, WindowsApps, and DriverStore\FileRepository
        // (with no MOTW) are exempt from Unsigned in Tier 1 & Tier 2 (while Tampered is always caught in Tier 4).
        if (!proc.PathResolutionFailed &&
            IsFixedOsProgramOrDriverStorePath(norm))
        {
            return false;
        }

        if (scope == UnsignedEnforcementScope.HighRiskMotwAndUserAppData &&
            IsUserProfileOrAppDataPath(norm))
        {
            return true;
        }

        return false;
    }

    public static string BuildUnsignedBadge(ProcessInspectionInfo proc)
    {
        if (proc.DriveKind == ProcessDriveKind.Removable)
        {
            return "Unsigned on USB Drive";
        }

        if (proc.DriveKind == ProcessDriveKind.CdRom)
        {
            return "Unsigned on Optical/ISO Drive";
        }

        if (proc.DriveKind == ProcessDriveKind.RamDisk)
        {
            return "Unsigned on RAM Disk";
        }

        if (proc.DriveKind == ProcessDriveKind.Remote ||
            (!string.IsNullOrWhiteSpace(proc.ExecutablePath) &&
             AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath).StartsWith(@"\\", StringComparison.Ordinal)))
        {
            return "Unsigned on Network Share";
        }

        if (!string.IsNullOrWhiteSpace(proc.ExecutablePath))
        {
            var norm = AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);
            if (norm.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase))
            {
                return "Unsigned in Downloads";
            }

            if (norm.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase))
            {
                return "Unsigned on Desktop";
            }

            if (norm.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase))
            {
                return "Unsigned in Temp";
            }

            if (norm.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase))
            {
                return "Unsigned in Public Folder";
            }
        }

        if (proc.MotwZoneId >= 3)
        {
            return "Unsigned (Internet Download)";
        }

        return "Unsigned Executable";
    }

    private static (bool AllowsNewApp, bool AllowsHeuristicAndWebView, bool AllowsUnsigned) EvaluateTier5TrustAllowlist(
        ProcessInspectionInfo proc,
        IReadOnlyList<string> rawCandidates,
        HashSet<string> canonicalTokens,
        PolicyConfiguration config)
    {
        var allowsNewApp = false;
        var allowsHeuristicAndWebView = false;
        var allowsUnsigned = false;

        // 1. Evaluate structured Tier 5 AppTrustRules in strict deterministic precedence:
        //    msix: -> folder: -> pubprod: -> binary:<sha256> -> signer:
        var rules = config.AppBlocker.AppTrustRules;
        if (rules.Count > 0)
        {
            static int ScopeRank(AppTrustScope s) => s switch
            {
                AppTrustScope.MsixPackage => 0,
                AppTrustScope.InstallFolder => 1,
                AppTrustScope.PublisherAndProduct => 2,
                AppTrustScope.ExactBinaryHash => 3,
                AppTrustScope.PublisherGlobal => 4,
                _ => 5
            };

            foreach (var rule in rules.OrderBy(r => ScopeRank(r.Scope)))
            {
                if (MatchesAppTrustRule(proc, rule))
                {
                    allowsNewApp = true;
                    if (rule.OverridesHeuristicAndWebView) allowsHeuristicAndWebView = true;
                    if (rule.OverridesUnsigned) allowsUnsigned = true;
                }
            }
        }

        // 2. Evaluate backward-compatible ApprovedAppIdentifiers allowlist entries.
        if (config.AppBlocker.ApprovedAppIdentifiers.Count > 0 &&
            MatchesConfiguredApps(proc, rawCandidates, canonicalTokens, config.AppBlocker.ApprovedAppIdentifiers, isAllowlist: true) is not null)
        {
            allowsNewApp = true;
            allowsHeuristicAndWebView = true;
            allowsUnsigned = true;
        }

        return (allowsNewApp, allowsHeuristicAndWebView, allowsUnsigned);
    }

    public static bool MatchesAppTrustRule(ProcessInspectionInfo proc, AppTrustRule rule)
    {
        if (string.IsNullOrWhiteSpace(rule.Value))
        {
            return false;
        }

        var canonical = rule.CanonicalKey;
        switch (rule.Scope)
        {
            case AppTrustScope.MsixPackage:
            {
                var targetPfn = canonical.StartsWith("msix:", StringComparison.OrdinalIgnoreCase)
                    ? canonical["msix:".Length..]
                    : canonical;
                var procPfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(proc.PackageFamilyName, proc.ExecutablePath);
                return !string.IsNullOrWhiteSpace(targetPfn) &&
                       !string.IsNullOrWhiteSpace(procPfn) &&
                       string.Equals(procPfn, targetPfn, StringComparison.OrdinalIgnoreCase);
            }

            case AppTrustScope.InstallFolder:
            {
                var targetFolder = canonical.StartsWith("folder:", StringComparison.OrdinalIgnoreCase)
                    ? canonical["folder:".Length..]
                    : canonical;
                // Defense-in-depth hard invariants:
                // 1) NEVER honor folder trust on a shared/broad directory.
                // 2) Fail closed if final canonical path resolution failed or an external hardlink exists.
                if (proc.PathResolutionFailed ||
                    proc.HasExternalHardlink ||
                    string.IsNullOrWhiteSpace(targetFolder) ||
                    IsSharedOrBroadDirectory(targetFolder) ||
                    !AppGroupKeyBuilder.IsSafeInstallFolderRuleValue(targetFolder) ||
                    string.IsNullOrWhiteSpace(proc.ExecutablePath))
                {
                    return false;
                }

                var procPath = AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);
                var folderPrefix = targetFolder.TrimEnd('\\') + @"\";
                if (!procPath.StartsWith(folderPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                // Hardlink invariant: if the file has multiple NTFS links, EVERY hardlink MUST reside inside targetFolder.
                if (proc.HardlinkPaths is { Count: > 1 })
                {
                    foreach (var link in proc.HardlinkPaths)
                    {
                        var normLink = AppGroupKeyBuilder.NormalizePath(link);
                        if (!normLink.StartsWith(folderPrefix, StringComparison.OrdinalIgnoreCase))
                        {
                            return false;
                        }
                    }
                }

                // Unsigned executables in user-writable folders (e.g. %LOCALAPPDATA%\Programs, game libraries, non-OS drives)
                // can NEVER match InstallFolder trust — they must use ExactBinaryHash (SHA-256) only.
                if (AppGroupKeyBuilder.IsUserWritableInstallFolder(targetFolder) &&
                    proc.EffectiveSignatureStatus != SignatureVerificationStatus.Valid)
                {
                    return false;
                }

                // SignerPin enforcement: when the folder rule pins a Signer CN, require a valid signature from that exact CN.
                if (!string.IsNullOrWhiteSpace(rule.PinnedSignerCn))
                {
                    if (proc.EffectiveSignatureStatus != SignatureVerificationStatus.Valid)
                    {
                        return false;
                    }

                    var procSignerCn = AppGroupKeyBuilder.ExtractSignerCommonName(proc.AuthenticodeSigner);
                    if (string.IsNullOrWhiteSpace(procSignerCn) ||
                        !string.Equals(procSignerCn, rule.PinnedSignerCn.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                }
                else if (rule.ApprovedWatermarkUsn is { } approvedUsn)
                {
                    // For folders without a SignerPin that carry an ApprovedWatermarkUsn (e.g. admin-only %ProgramFiles%
                    // unsigned app approvals), fail closed on ANY binary (signed or unsigned) written after approval,
                    // after an NTFS USN journal reset, or whose USN/journal identity cannot be verified.
                    if (rule.VolumeUsnJournalId is { } ruleJournalId &&
                        (proc.VolumeUsnJournalId is null || proc.VolumeUsnJournalId.Value != ruleJournalId))
                    {
                        return false;
                    }

                    if (proc.FileUsn is null || proc.FileUsn.Value > approvedUsn)
                    {
                        return false;
                    }
                }

                return true;
            }

            case AppTrustScope.PublisherAndProduct:
            {
                if (proc.EffectiveSignatureStatus != SignatureVerificationStatus.Valid)
                {
                    return false;
                }

                var body = canonical.StartsWith("pubprod:", StringComparison.OrdinalIgnoreCase)
                    ? canonical["pubprod:".Length..]
                    : canonical;
                var sep = body.IndexOf('|');
                if (sep <= 0 || sep >= body.Length - 1)
                {
                    return false;
                }

                var targetSigner = body[..sep].Trim();
                var targetProduct = body[(sep + 1)..].Trim();
                var procSigner = AppGroupKeyBuilder.ExtractSignerCommonName(proc.AuthenticodeSigner);
                var procProduct = proc.ProductName?.Trim();
                return !string.IsNullOrWhiteSpace(procSigner) &&
                       !string.IsNullOrWhiteSpace(procProduct) &&
                       string.Equals(procSigner, targetSigner, StringComparison.OrdinalIgnoreCase) &&
                       string.Equals(procProduct, targetProduct, StringComparison.OrdinalIgnoreCase);
            }

            case AppTrustScope.ExactBinaryHash:
            {
                var targetHash = canonical.StartsWith("binary:", StringComparison.OrdinalIgnoreCase)
                    ? canonical["binary:".Length..]
                    : canonical;
                // Strictly reject legacy binary:path: / path: / name: fallbacks.
                if (!AppGroupKeyBuilder.IsValidExactBinaryHashValue(targetHash))
                {
                    return false;
                }

                return !string.IsNullOrWhiteSpace(proc.Sha256Hash) &&
                       string.Equals(proc.Sha256Hash.Trim(), targetHash, StringComparison.OrdinalIgnoreCase);
            }

            case AppTrustScope.PublisherGlobal:
            {
                if (proc.EffectiveSignatureStatus != SignatureVerificationStatus.Valid)
                {
                    return false;
                }

                var targetSigner = canonical.StartsWith("signer:", StringComparison.OrdinalIgnoreCase)
                    ? canonical["signer:".Length..].Trim()
                    : canonical.Trim();
                var targetCn = AppGroupKeyBuilder.ExtractSignerCommonName(targetSigner);
                var procSigner = AppGroupKeyBuilder.ExtractSignerCommonName(proc.AuthenticodeSigner);
                return !string.IsNullOrWhiteSpace(targetSigner) &&
                       !string.IsNullOrWhiteSpace(procSigner) &&
                       ((!string.IsNullOrWhiteSpace(targetCn) &&
                         string.Equals(procSigner, targetCn, StringComparison.OrdinalIgnoreCase)) ||
                        string.Equals(proc.AuthenticodeSigner?.Trim(), targetSigner, StringComparison.OrdinalIgnoreCase));
            }

            default:
                return false;
        }
    }

    internal static bool IsFixedOsProgramFilesPath(string normalizedPath) =>
        IsDrivePrefix(normalizedPath, @":\Program Files\") ||
        IsDrivePrefix(normalizedPath, @":\Program Files (x86)\");

    private static bool IsFixedOsProgramOrDriverStorePath(string normalizedPath) =>
        IsFixedOsProgramFilesPath(normalizedPath) ||
        IsDrivePrefix(normalizedPath, @":\Program Files\WindowsApps\") ||
        IsDrivePrefix(normalizedPath, @":\Windows\System32\DriverStore\FileRepository\");

    public static bool IsHighRiskDropZonePath(string normalizedPath) =>
        IsHighRiskDropperPath(normalizedPath);

    private static bool IsHighRiskDropperPath(string normalizedPath)
    {
        if (normalizedPath.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
            normalizedPath.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (normalizedPath.Contains(@"\Users\", StringComparison.OrdinalIgnoreCase))
        {
            if (normalizedPath.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
                normalizedPath.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase) ||
                normalizedPath.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) ||
                normalizedPath.Contains(@"\AppData\LocalLow\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        // Writable %SystemRoot% drop zones must ALWAYS be treated as high-risk dropper locations.
        if (IsUnderWindowsDirectory(normalizedPath, out var winRel) &&
            WritableSystemRootSubdirs.Any(sub => winRel.StartsWith(sub, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    private static bool IsUserProfileOrAppDataPath(string normalizedPath) =>
        normalizedPath.Contains(@"\Users\", StringComparison.OrdinalIgnoreCase) ||
        normalizedPath.Contains(@"\AppData\Local\", StringComparison.OrdinalIgnoreCase) ||
        normalizedPath.Contains(@"\AppData\Roaming\", StringComparison.OrdinalIgnoreCase);

    private static bool IsAuthenticManagedBrowserProcess(
        ProcessInspectionInfo proc,
        IReadOnlySet<ManagedBrowserKind> allowedBrowsers,
        IReadOnlySet<string> canonicalTokens)
    {
        if (proc.PathResolutionFailed ||
            proc.EffectiveSignatureStatus != SignatureVerificationStatus.Valid ||
            string.IsNullOrWhiteSpace(proc.ExecutablePath))
        {
            return false;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);
        if (norm.StartsWith(@"\\", StringComparison.Ordinal) ||
            proc.DriveKind is ProcessDriveKind.Removable or ProcessDriveKind.Remote or ProcessDriveKind.CdRom or ProcessDriveKind.RamDisk ||
            IsHighRiskDropperPath(norm))
        {
            return false;
        }

        var signerCn = AppGroupKeyBuilder.ExtractSignerCommonName(proc.AuthenticodeSigner);
        if (string.IsNullOrWhiteSpace(signerCn))
        {
            return false;
        }

        foreach (var kind in allowedBrowsers)
        {
            if (!ManagedBrowserTokens.TryGetValue(kind, out var tokens) || !tokens.Any(canonicalTokens.Contains))
            {
                continue;
            }

            if (IsAuthenticBrowserSigner(kind, signerCn) && IsAuthenticBrowserInstallPath(kind, norm))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsAuthenticBrowserSigner(ManagedBrowserKind kind, string signerCn) => kind switch
    {
        ManagedBrowserKind.Chrome =>
            signerCn.Equals("Google LLC", StringComparison.OrdinalIgnoreCase) ||
            signerCn.Equals("Google Inc", StringComparison.OrdinalIgnoreCase),
        ManagedBrowserKind.Edge =>
            IsMicrosoftSigner(signerCn),
        ManagedBrowserKind.Brave =>
            signerCn.Equals("Brave Software, Inc.", StringComparison.OrdinalIgnoreCase) ||
            signerCn.Equals("Brave Software Inc", StringComparison.OrdinalIgnoreCase),
        ManagedBrowserKind.Firefox =>
            signerCn.Equals("Mozilla Corporation", StringComparison.OrdinalIgnoreCase),
        _ => false
    };

    public static bool IsAuthenticBrowserInstallPath(ManagedBrowserKind kind, string norm) => kind switch
    {
        ManagedBrowserKind.Chrome =>
            IsDrivePrefix(norm, @":\Program Files\Google\Chrome\") ||
            IsDrivePrefix(norm, @":\Program Files (x86)\Google\Chrome\") ||
            IsCanonicalUserAppDataLocalSubpath(norm, @"Google\Chrome\"),
        ManagedBrowserKind.Edge =>
            IsDrivePrefix(norm, @":\Program Files\Microsoft\Edge\") ||
            IsDrivePrefix(norm, @":\Program Files (x86)\Microsoft\Edge\") ||
            IsDrivePrefix(norm, @":\Program Files\Microsoft\EdgeCore\") ||
            IsDrivePrefix(norm, @":\Program Files (x86)\Microsoft\EdgeCore\") ||
            IsDrivePrefix(norm, @":\Program Files\Microsoft\EdgeWebView\") ||
            IsDrivePrefix(norm, @":\Program Files (x86)\Microsoft\EdgeWebView\") ||
            IsDrivePrefix(norm, @":\Program Files\WindowsApps\Microsoft.MicrosoftEdge_") ||
            IsDrivePrefix(norm, @":\Program Files\WindowsApps\Microsoft.MicrosoftEdge.") ||
            IsCanonicalUserAppDataLocalSubpath(norm, @"Microsoft\Edge\"),
        ManagedBrowserKind.Brave =>
            IsDrivePrefix(norm, @":\Program Files\BraveSoftware\Brave-Browser\") ||
            IsDrivePrefix(norm, @":\Program Files (x86)\BraveSoftware\Brave-Browser\") ||
            IsCanonicalUserAppDataLocalSubpath(norm, @"BraveSoftware\Brave-Browser\"),
        ManagedBrowserKind.Firefox =>
            IsDrivePrefix(norm, @":\Program Files\Mozilla Firefox\") ||
            IsDrivePrefix(norm, @":\Program Files (x86)\Mozilla Firefox\") ||
            IsDrivePrefix(norm, @":\Program Files\WindowsApps\Mozilla.Firefox_") ||
            IsCanonicalUserAppDataLocalSubpath(norm, @"Mozilla Firefox\"),
        _ => false
    };

    private static bool IsCanonicalUserAppDataLocalSubpath(string normalizedPath, string localSubpath)
    {
        var p = AppGroupKeyBuilder.NormalizePath(normalizedPath);
        if (!IsDrivePrefix(p, @":\Users\") || AppGroupKeyBuilder.HasPathTraversalOrInvalidSegment(p))
        {
            return false;
        }

        // Expect <OsDrive>:\Users\<single-user>\AppData\Local\<localSubpath>...
        var afterUsers = p[9..]; // after "C:\Users\"
        var sep = afterUsers.IndexOf('\\');
        if (sep <= 0)
        {
            return false;
        }

        var userSegment = afterUsers[..sep];
        if (userSegment.Equals("Public", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var remainder = afterUsers[(sep + 1)..];
        var expectedPrefix = @"AppData\Local\" + localSubpath;
        return remainder.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsDrivePrefix(string normalizedPath, string suffix)
    {
        var p = AppGroupKeyBuilder.NormalizePath(normalizedPath);
        return p.Length > suffix.Length + 1 &&
               char.ToUpperInvariant(p[0]) == OsSystemDriveLetter &&
               p[1] == ':' &&
               p[2..].StartsWith(suffix[1..], StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsSharedOrBroadDirectory(string? directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return true;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(directoryPath).TrimEnd('\\');
        if (norm.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return true;
        }

        if (norm.Length <= 2 || (norm.Length == 2 && norm[1] == ':'))
        {
            return true;
        }

        var rel = norm.Length >= 2 && norm[1] == ':' ? norm[2..] : norm;
        if (string.IsNullOrEmpty(rel))
        {
            return true;
        }

        if (rel.Equals(@"\Windows", StringComparison.OrdinalIgnoreCase) ||
            rel.StartsWith(@"\Windows\", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Temp", StringComparison.OrdinalIgnoreCase) ||
            rel.StartsWith(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Program Files", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Program Files (x86)", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Program Files\Common Files", StringComparison.OrdinalIgnoreCase) ||
            rel.StartsWith(@"\Program Files\Common Files\", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Program Files (x86)\Common Files", StringComparison.OrdinalIgnoreCase) ||
            rel.StartsWith(@"\Program Files (x86)\Common Files\", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Program Files\WindowsApps", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\ProgramData", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Users", StringComparison.OrdinalIgnoreCase) ||
            rel.Equals(@"\Users\Public", StringComparison.OrdinalIgnoreCase) ||
            rel.StartsWith(@"\Users\Public\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Game library container roots must NEVER become broad InstallFolder trust rules.
        if (rel.EndsWith(@"\Steam", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\Steam\steamapps", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\Steam\steamapps\common", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\SteamLibrary", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\SteamLibrary\steamapps", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\SteamLibrary\steamapps\common", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\Epic Games", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\GOG Galaxy", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\GOG Galaxy\Games", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\GOG Games", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\EA Games", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\Origin Games", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\Battle.net", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\Ubisoft Game Launcher", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\Ubisoft Game Launcher\games", StringComparison.OrdinalIgnoreCase) ||
            rel.EndsWith(@"\XboxGames", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (rel.StartsWith(@"\Users\", StringComparison.OrdinalIgnoreCase))
        {
            var userRel = rel[@"\Users\".Length..];
            var parts = userRel.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length <= 1)
            {
                return true; // C:\Users\<user>
            }

            if (parts[1] is var sub &&
                (sub.Equals("Downloads", StringComparison.OrdinalIgnoreCase) ||
                 sub.Equals("Desktop", StringComparison.OrdinalIgnoreCase) ||
                 sub.Equals("Documents", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            if (parts.Length >= 3 &&
                parts[1].StartsWith("OneDrive", StringComparison.OrdinalIgnoreCase) &&
                (parts[2].Equals("Downloads", StringComparison.OrdinalIgnoreCase) ||
                 parts[2].Equals("Desktop", StringComparison.OrdinalIgnoreCase) ||
                 parts[2].Equals("Documents", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            if (parts.Length == 2 && sub.Equals("AppData", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (parts.Length == 3 &&
                parts[1].Equals("AppData", StringComparison.OrdinalIgnoreCase) &&
                (parts[2].Equals("Local", StringComparison.OrdinalIgnoreCase) ||
                 parts[2].Equals("Roaming", StringComparison.OrdinalIgnoreCase) ||
                 parts[2].Equals("LocalLow", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            if (parts.Length >= 4 &&
                parts[1].Equals("AppData", StringComparison.OrdinalIgnoreCase) &&
                parts[2].Equals("Local", StringComparison.OrdinalIgnoreCase) &&
                parts[3].Equals("Temp", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (parts.Length == 4 &&
                parts[1].Equals("AppData", StringComparison.OrdinalIgnoreCase) &&
                parts[2].Equals("Local", StringComparison.OrdinalIgnoreCase) &&
                parts[3].Equals("Programs", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsCoreGuardOrKernelProcess(ProcessInspectionInfo proc)
    {
        var procToken = PolicyConfiguration.CanonicalAppToken(proc.ProcessName);
        if (proc.ProcessId is >= 0 and <= 4 &&
            string.IsNullOrWhiteSpace(proc.ExecutablePath) &&
            (procToken is "system" or "idle" or "registry" || PolicyConfiguration.IsProtectedFromBlocking(procToken)))
        {
            return true;
        }

        if ((!procToken.StartsWith("coreguard", StringComparison.OrdinalIgnoreCase) &&
            !procToken.StartsWith("coreveto", StringComparison.OrdinalIgnoreCase)) ||
            string.IsNullOrWhiteSpace(proc.ExecutablePath) ||
            proc.PathResolutionFailed)
        {
            return false;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);
        var appDir = AppContext.BaseDirectory?.Trim().Replace('/', '\\').TrimEnd('\\');
        return IsDrivePrefix(norm, @":\Program Files\CoreGuard\") ||
               IsDrivePrefix(norm, @":\Program Files (x86)\CoreGuard\") ||
               IsDrivePrefix(norm, @":\Program Files\CoreVeto\") ||
               IsDrivePrefix(norm, @":\Program Files (x86)\CoreVeto\") ||
               (!string.IsNullOrEmpty(appDir) && norm.StartsWith(appDir + @"\", StringComparison.OrdinalIgnoreCase));
    }

    private static bool HasVerifiedMicrosoftSignature(ProcessInspectionInfo proc) =>
        proc.EffectiveSignatureStatus == SignatureVerificationStatus.Valid &&
        (string.IsNullOrWhiteSpace(proc.AuthenticodeSigner) || IsMicrosoftSigner(proc.AuthenticodeSigner));

    private static bool IsAuthenticallyProtectedProcess(ProcessInspectionInfo proc, IReadOnlySet<string> canonicalTokens)
    {
        var procToken = PolicyConfiguration.CanonicalAppToken(proc.ProcessName);
        if (!PolicyConfiguration.IsProtectedFromBlocking(procToken))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(proc.ExecutablePath) || proc.PathResolutionFailed)
        {
            return proc.ProcessId is > 0 and <= 4;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);

        // Real Windows Defender binaries under %ProgramData%\Microsoft\Windows Defender\Platform\<ver>\
        // MUST carry a valid Microsoft Authenticode signature (tampered/unsigned impostors are NOT protected!).
        if (DefenderExecutableTokens.Contains(procToken) &&
            IsDrivePrefix(norm, @":\ProgramData\Microsoft\Windows Defender\Platform\"))
        {
            return HasVerifiedMicrosoftSignature(proc);
        }

        // Windows Touch Keyboard / Handwriting Panel (TabTip.exe) under Common Files\microsoft shared\ink\
        if (procToken.Equals("tabtip", StringComparison.OrdinalIgnoreCase) &&
            (IsDrivePrefix(norm, @":\Program Files\Common Files\microsoft shared\ink\") ||
             IsDrivePrefix(norm, @":\Program Files (x86)\Common Files\microsoft shared\ink\")) &&
            HasVerifiedMicrosoftSignature(proc))
        {
            return true;
        }

        // Microsoft Office Click-to-Run service under Common Files\Microsoft Shared\ClickToRun\
        if (procToken.Equals("officeclicktorun", StringComparison.OrdinalIgnoreCase) &&
            (IsDrivePrefix(norm, @":\Program Files\Common Files\Microsoft Shared\ClickToRun\") ||
             IsDrivePrefix(norm, @":\Program Files (x86)\Common Files\Microsoft Shared\ClickToRun\")) &&
            HasVerifiedMicrosoftSignature(proc))
        {
            return true;
        }

        // Windows OS critical binaries (explorer, svchost, lsass, lsaiso, wudfhost, IMEs, accessibility, etc.)
        // are ONLY protected inside non-writable %SystemRoot% AND require valid Microsoft signature
        // (or PPL IndeterminateIoError; Unsigned, Tampered, and third-party signed binaries are NEVER protected!).
        if (!IsWindowsSystemExecutablePath(norm))
        {
            return false;
        }

        return proc.EffectiveSignatureStatus switch
        {
            SignatureVerificationStatus.Valid => string.IsNullOrWhiteSpace(proc.AuthenticodeSigner) || IsMicrosoftSigner(proc.AuthenticodeSigner),
            SignatureVerificationStatus.IndeterminateIoError => true,
            // Unknown only happens in synthetic non-Windows unit tests that did not run signature verification;
            // WindowsProcessEnforcer ALWAYS runs AuthenticodeVerifier on %SystemRoot% binaries at runtime.
            SignatureVerificationStatus.Unknown => string.IsNullOrWhiteSpace(proc.AuthenticodeSigner),
            _ => false
        };
    }

    /// <summary>
    /// Unconditional OS, Microsoft inbox, accessibility, VM guest, and signed OEM hardware safety wall for Tier 6 guards.
    /// Completely decoupled from WebFilter.AutoTrustSafeWindowsApps (which applies strictly to Keyword Scanner).
    /// </summary>
    private static bool IsExemptFromTier6Guards(
        ProcessInspectionInfo proc,
        IReadOnlySet<string> canonicalTokens,
        bool isTrustedVmGuest)
    {
        if (isTrustedVmGuest)
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(proc.ExecutablePath) || proc.PathResolutionFailed)
        {
            return false;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);

        // Authentic Microsoft-signed %SystemRoot% non-writable executables (System32, SysWOW64, SystemApps, DriverStore).
        // Unsigned, tampered, or third-party-signed executables inside %SystemRoot% are NEVER exempted.
        if (IsWindowsSystemExecutablePath(norm) && HasVerifiedMicrosoftSignature(proc))
        {
            return true;
        }

        // Authentic Microsoft Edge WebView2 runtime under Program Files.
        if (IsAuthenticEdgeWebView2(proc, canonicalTokens))
        {
            return true;
        }

        // Authentic Microsoft inbox / Store / OneDrive apps (decoupled from AutoTrustSafeWindowsApps!).
        if (IsSafeMicrosoftInboxApp(proc, canonicalTokens, norm))
        {
            return true;
        }

        // Signed OEM GPU / Audio / Touchpad & VM guest helpers under fixed OS Program Files or DriverStore.
        if (IsSignedOemHardwareOrVmHelper(proc, norm))
        {
            return true;
        }

        return false;
    }

    public static bool NeedsSha256Hashing(PolicyConfiguration config) =>
        config.AppBlocker.AlwaysBlockedAppIdentifiers.Any(IsSha256Rule) ||
        config.AppBlocker.BlockedAppIdentifiers.Any(IsSha256Rule) ||
        config.AppBlocker.ApprovedAppIdentifiers.Any(IsSha256Rule) ||
        config.AppBlocker.AppTrustRules.Any(r => r.Scope == AppTrustScope.ExactBinaryHash) ||
        config.Shields.OsTamperLocks.ExemptShellAndAdminTokens.Any(IsSha256Rule) ||
        config.Shields.OsTamperLocks.CustomBlockedProcessTokens.Any(IsSha256Rule);

    private static bool IsSha256Rule(string entry)
    {
        var t = entry.Trim();
        return t.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase) ||
               (t.StartsWith("auto:", StringComparison.OrdinalIgnoreCase) &&
                t.Contains("sha256=", StringComparison.OrdinalIgnoreCase));
    }

    private static string? MatchesConfiguredApps(
        IReadOnlyList<string> rawCandidates,
        HashSet<string> canonicalTokens,
        IEnumerable<string> configured) =>
        MatchesConfiguredApps(proc: null, rawCandidates, canonicalTokens, configured);

    private static string? MatchesConfiguredApps(
        ProcessInspectionInfo? proc,
        IReadOnlyList<string> rawCandidates,
        HashSet<string> canonicalTokens,
        IEnumerable<string> configured,
        bool isAllowlist = false)
    {
        foreach (var entry in configured)
        {
            var trimmed = entry.Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
                continue;
            }

            if (trimmed.StartsWith("auto:", StringComparison.OrdinalIgnoreCase))
            {
                if (MatchesAutoIdentityToken(proc, rawCandidates, canonicalTokens, trimmed["auto:".Length..], isAllowlist))
                {
                    return trimmed;
                }

                continue;
            }

            if (trimmed.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
            {
                var targetHash = trimmed["sha256:".Length..].Trim();
                if (!string.IsNullOrEmpty(targetHash) &&
                    !string.IsNullOrWhiteSpace(proc?.Sha256Hash) &&
                    string.Equals(proc.Sha256Hash.Trim(), targetHash, StringComparison.OrdinalIgnoreCase))
                {
                    return trimmed;
                }

                continue;
            }

            if (trimmed.StartsWith("thumbprint:", StringComparison.OrdinalIgnoreCase))
            {
                var targetThumb = trimmed["thumbprint:".Length..].Trim();
                if (!string.IsNullOrEmpty(targetThumb) &&
                    !string.IsNullOrWhiteSpace(proc?.AuthenticodeThumbprint) &&
                    string.Equals(proc.AuthenticodeThumbprint.Trim(), targetThumb, StringComparison.OrdinalIgnoreCase))
                {
                    return trimmed;
                }

                continue;
            }

            if (trimmed.StartsWith("signer:", StringComparison.OrdinalIgnoreCase))
            {
                var targetSigner = trimmed["signer:".Length..].Trim();
                var sigStatus = proc?.EffectiveSignatureStatus ?? SignatureVerificationStatus.Unknown;
                if (!string.IsNullOrEmpty(targetSigner) &&
                    sigStatus is not (SignatureVerificationStatus.Tampered or SignatureVerificationStatus.Unsigned) &&
                    !string.IsNullOrWhiteSpace(proc?.AuthenticodeSigner) &&
                    proc.AuthenticodeSigner.Contains(targetSigner, StringComparison.OrdinalIgnoreCase))
                {
                    return trimmed;
                }

                continue;
            }

            if (trimmed.StartsWith("path:", StringComparison.OrdinalIgnoreCase))
            {
                var pattern = trimmed["path:".Length..].Trim().Replace('/', '\\');
                var exePath = proc?.ExecutablePath is { Length: > 0 } ep ? AppGroupKeyBuilder.NormalizePath(ep) : null;
                if (!string.IsNullOrEmpty(pattern) &&
                    !string.IsNullOrEmpty(exePath) &&
                    MatchesWildcardPath(exePath, pattern))
                {
                    return trimmed;
                }

                continue;
            }

            if (rawCandidates.Any(c => string.Equals(c, trimmed, StringComparison.OrdinalIgnoreCase)))
            {
                return trimmed;
            }

            var canonical = PolicyConfiguration.CanonicalAppToken(trimmed);
            if (!string.IsNullOrEmpty(canonical) && canonicalTokens.Contains(canonical))
            {
                return trimmed;
            }
        }

        return null;
    }

    private static bool MatchesAutoIdentityToken(
        ProcessInspectionInfo? proc,
        IReadOnlyList<string> rawCandidates,
        HashSet<string> canonicalTokens,
        string autoBody,
        bool isAllowlist)
    {
        string? signer = null;
        string? sha256 = null;
        string? pathPattern = null;
        string? nameToken = null;
        string? productToken = null;

        foreach (var part in autoBody.Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = part.IndexOf('=');
            if (eq <= 0 || eq >= part.Length - 1)
            {
                continue;
            }

            var key = part[..eq].Trim().ToLowerInvariant();
            var val = part[(eq + 1)..].Trim();
            if (string.IsNullOrEmpty(val))
            {
                continue;
            }

            switch (key)
            {
                case "signer": signer = val; break;
                case "sha256": sha256 = val; break;
                case "path": pathPattern = val.Replace('/', '\\'); break;
                case "name": nameToken = val; break;
                case "product": productToken = val; break;
            }
        }

        var hashMatch = !string.IsNullOrEmpty(sha256) &&
                        !string.IsNullOrWhiteSpace(proc?.Sha256Hash) &&
                        string.Equals(proc.Sha256Hash.Trim(), sha256, StringComparison.OrdinalIgnoreCase);
        var sigStatus = proc?.EffectiveSignatureStatus ?? SignatureVerificationStatus.Unknown;
        var signerMatch = !string.IsNullOrEmpty(signer) &&
                          sigStatus is not (SignatureVerificationStatus.Tampered or SignatureVerificationStatus.Unsigned) &&
                          !string.IsNullOrWhiteSpace(proc?.AuthenticodeSigner) &&
                          proc.AuthenticodeSigner.Contains(signer, StringComparison.OrdinalIgnoreCase);
        var exePath = proc?.ExecutablePath is { Length: > 0 } ep ? AppGroupKeyBuilder.NormalizePath(ep) : null;
        var pathMatch = !string.IsNullOrEmpty(pathPattern) &&
                        !string.IsNullOrEmpty(exePath) &&
                        MatchesWildcardPath(exePath, pathPattern);
        var productMatch = !string.IsNullOrEmpty(productToken) &&
                           !string.IsNullOrWhiteSpace(proc?.ProductName) &&
                           string.Equals(proc.ProductName.Trim(), productToken, StringComparison.OrdinalIgnoreCase);
        var nameMatch = !string.IsNullOrEmpty(nameToken) &&
                        (rawCandidates.Any(c => string.Equals(c, nameToken, StringComparison.OrdinalIgnoreCase)) ||
                         (PolicyConfiguration.CanonicalAppToken(nameToken) is { Length: > 0 } cTok && canonicalTokens.Contains(cTok)));
        var isMegaPublisher = !string.IsNullOrEmpty(signer) &&
                              MegaPublisherMarkers.Any(m => signer.Contains(m, StringComparison.OrdinalIgnoreCase));

        if (isAllowlist)
        {
            if (!string.IsNullOrEmpty(signer) || !string.IsNullOrEmpty(sha256))
            {
                if (hashMatch)
                {
                    return true;
                }

                if (signerMatch)
                {
                    return isMegaPublisher ? (productMatch || pathMatch || nameMatch) : true;
                }

                return false;
            }

            if (string.IsNullOrEmpty(pathPattern) && !string.IsNullOrEmpty(nameToken))
            {
                return nameMatch;
            }
        }
        else
        {
            if (hashMatch)
            {
                return true;
            }

            if (signerMatch)
            {
                if (!isMegaPublisher || productMatch || pathMatch || nameMatch)
                {
                    return true;
                }

                return false;
            }
        }

        if (pathMatch)
        {
            return true;
        }

        if (!isAllowlist && nameMatch)
        {
            return true;
        }

        return false;
    }

    private static bool MatchesWildcardPath(string value, string pattern)
    {
        if (!pattern.Contains('*') && !pattern.Contains('?'))
        {
            if (pattern.StartsWith('\\') && !pattern.StartsWith(@"\\", StringComparison.Ordinal))
            {
                return value.EndsWith(pattern, StringComparison.OrdinalIgnoreCase);
            }

            return string.Equals(value, pattern, StringComparison.OrdinalIgnoreCase);
        }

        var regexPattern = "^" + Regex.Escape(pattern)
            .Replace("\\*", ".*")
            .Replace("\\?", ".") + "$";
        return Regex.IsMatch(
            value,
            regexPattern,
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    private static ProcessEnforcementDecision? EvaluateCommandLineTamper(
        ProcessInspectionInfo proc,
        HashSet<string> canonicalTokens,
        PolicyConfiguration config,
        bool shieldsLocked,
        bool isAllowedDevTool)
    {
        var cmd = proc.CommandLine?.Trim() ?? string.Empty;

        if (config.Shields.ProtectRecoveryAndBootEntryWhenLocked &&
            shieldsLocked &&
            canonicalTokens.Contains("shutdown") &&
            Regex.IsMatch(cmd, @"(?:^|\s)[/-]o(?:\s|$)", RegexOptions.IgnoreCase))
        {
            return new ProcessEnforcementDecision(
                ShouldTerminate: true,
                Reason: "Blocked WinRE Advanced Startup reboot (shutdown /o) while Safe Recovery is locked.",
                EventKind: BlockedEventKind.TamperAttempt,
                MatchedRule: ProcessRuleId.Tier2ShieldRecoveryEscape,
                ShouldRecordInInbox: true,
                IsReversibleViaAllow: false,
                DeepLinkSection: "Shields",
                RuleBadge: "Shield Lock · Recovery");
        }

        var cliLevel = config.Shields.CliSelfProtectionLevel;
        if (!config.HasActiveRestrictions)
        {
            return null;
        }

        var isStrictLolBin = canonicalTokens.Any(t => t is "powershellise" or "wmic" or "fltmc" or "pnputil");
        if (cliLevel == CliSelfProtectionLevel.Strict && shieldsLocked && isStrictLolBin && !isAllowedDevTool)
        {
            return new ProcessEnforcementDecision(
                ShouldTerminate: true,
                Reason: $"Blocked strict administrative tool ({proc.ProcessName}).",
                EventKind: BlockedEventKind.TamperAttempt,
                MatchedRule: ProcessRuleId.Tier2ShieldCliTamper,
                ShouldRecordInInbox: true,
                IsReversibleViaAllow: false,
                DeepLinkSection: "Shields",
                RuleBadge: "Shield Lock · Strict CLI");
        }

        if (string.IsNullOrEmpty(cmd))
        {
            return null;
        }

        if (!canonicalTokens.Any(CommandLineTamperEligibleTools.Contains))
        {
            return null;
        }

        var lowerCmd = cmd.ToLowerInvariant();
        if ((lowerCmd.Contains("coreguard", StringComparison.Ordinal) || lowerCmd.Contains("coreveto", StringComparison.Ordinal)) &&
            (lowerCmd.Contains("stop", StringComparison.Ordinal) ||
             lowerCmd.Contains("delete", StringComparison.Ordinal) ||
             lowerCmd.Contains("config", StringComparison.Ordinal) ||
             lowerCmd.Contains("sdset", StringComparison.Ordinal) ||
             lowerCmd.Contains("disable", StringComparison.Ordinal) ||
             lowerCmd.Contains("failure", StringComparison.Ordinal) ||
             lowerCmd.Contains("remove-service", StringComparison.Ordinal) ||
             lowerCmd.Contains("set-service", StringComparison.Ordinal) ||
             lowerCmd.Contains("takeown", StringComparison.Ordinal) ||
             lowerCmd.Contains("icacls", StringComparison.Ordinal)))
        {
            return new ProcessEnforcementDecision(
                ShouldTerminate: true,
                Reason: $"Blocked CLI tamper attempt targeting CoreVeto ({proc.ProcessName}).",
                EventKind: BlockedEventKind.TamperAttempt,
                MatchedRule: ProcessRuleId.Tier2ShieldCliTamper,
                ShouldRecordInInbox: true,
                IsReversibleViaAllow: false,
                DeepLinkSection: "Shields",
                RuleBadge: "Shield Lock · CLI Tamper");
        }

        var isW32TmTamper =
            lowerCmd.Contains("w32tm", StringComparison.Ordinal) &&
            (lowerCmd.Contains("/unregister", StringComparison.Ordinal) ||
             lowerCmd.Contains("-unregister", StringComparison.Ordinal) ||
             lowerCmd.Contains("/config", StringComparison.Ordinal) ||
             lowerCmd.Contains("-config", StringComparison.Ordinal) ||
             lowerCmd.Contains("/disable", StringComparison.Ordinal) ||
             lowerCmd.Contains("-disable", StringComparison.Ordinal) ||
             lowerCmd.Contains("syncfromflags:no", StringComparison.Ordinal) ||
             lowerCmd.Contains("/manualpeerlist", StringComparison.Ordinal));

        if (config.Shields.SystemTimeAndAuthProtectionEnabled &&
            (isW32TmTamper ||
             lowerCmd.Contains("tzutil", StringComparison.Ordinal) ||
             lowerCmd.Contains("set-timezone", StringComparison.Ordinal) ||
             lowerCmd.Contains("timedate.cpl", StringComparison.Ordinal) ||
             lowerCmd.Contains("set-date", StringComparison.Ordinal)))
        {
            return new ProcessEnforcementDecision(
                ShouldTerminate: true,
                Reason: $"Blocked CLI system clock change ({proc.ProcessName}).",
                EventKind: BlockedEventKind.TamperAttempt,
                MatchedRule: ProcessRuleId.Tier2ShieldCliTamper,
                ShouldRecordInInbox: true,
                IsReversibleViaAllow: false,
                DeepLinkSection: "Shields",
                RuleBadge: "Shield Lock · Clock");
        }

        if (config.Shields.ProtectRecoveryAndBootEntryWhenLocked &&
            shieldsLocked &&
            (lowerCmd.Contains("bcdedit", StringComparison.Ordinal) ||
             lowerCmd.Contains("reagentc", StringComparison.Ordinal)))
        {
            return new ProcessEnforcementDecision(
                ShouldTerminate: true,
                Reason: $"Blocked CLI boot/recovery modification ({proc.ProcessName}).",
                EventKind: BlockedEventKind.TamperAttempt,
                MatchedRule: ProcessRuleId.Tier2ShieldRecoveryEscape,
                ShouldRecordInInbox: true,
                IsReversibleViaAllow: false,
                DeepLinkSection: "Shields",
                RuleBadge: "Shield Lock · Recovery");
        }

        if (lowerCmd.Contains("settingspagevisibility", StringComparison.Ordinal) ||
            lowerCmd.Contains(@"drivers\etc\hosts", StringComparison.Ordinal) ||
            lowerCmd.Contains(@"policies\google\chrome", StringComparison.Ordinal) ||
            lowerCmd.Contains(@"policies\microsoft\edge", StringComparison.Ordinal) ||
            lowerCmd.Contains(@"policies\bravesoftware", StringComparison.Ordinal) ||
            lowerCmd.Contains("set-dnsclientserveraddress", StringComparison.Ordinal) ||
            (lowerCmd.Contains("netsh", StringComparison.Ordinal) && lowerCmd.Contains("set dns", StringComparison.Ordinal)))
        {
            return new ProcessEnforcementDecision(
                ShouldTerminate: true,
                Reason: $"Blocked CLI tamper attempt against protected DNS/browser/hosts settings ({proc.ProcessName}).",
                EventKind: BlockedEventKind.TamperAttempt,
                MatchedRule: ProcessRuleId.Tier2ShieldCliTamper,
                ShouldRecordInInbox: true,
                IsReversibleViaAllow: false,
                DeepLinkSection: "Shields",
                RuleBadge: "Shield Lock · CLI Tamper");
        }

        if (cliLevel == CliSelfProtectionLevel.Strict &&
            shieldsLocked &&
            !isAllowedDevTool &&
            (canonicalTokens.Contains("powershell") || canonicalTokens.Contains("pwsh")) &&
            Regex.IsMatch(lowerCmd, @"(?:^|\s)-(?:e|en|enc|encodedcommand)\b"))
        {
            return new ProcessEnforcementDecision(
                ShouldTerminate: true,
                Reason: "Blocked obfuscated encoded PowerShell command in Strict CLI protection.",
                EventKind: BlockedEventKind.TamperAttempt,
                MatchedRule: ProcessRuleId.Tier2ShieldCliTamper,
                ShouldRecordInInbox: true,
                IsReversibleViaAllow: false,
                DeepLinkSection: "Shields",
                RuleBadge: "Shield Lock · Strict CLI");
        }

        return null;
    }

    private static bool IsUnderWindowsDirectory(string normalizedPath, out string winRelative)
    {
        winRelative = string.Empty;
        var winDir = OperatingSystem.IsWindows()
            ? (Environment.GetEnvironmentVariable("SystemRoot") ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows))
            : @"C:\Windows";
        if (string.IsNullOrWhiteSpace(winDir))
        {
            winDir = @"C:\Windows";
        }

        winDir = winDir.TrimEnd('\\');
        if (normalizedPath.StartsWith(winDir + @"\", StringComparison.OrdinalIgnoreCase))
        {
            winRelative = normalizedPath[winDir.Length..];
            return true;
        }

        if (IsDrivePrefix(normalizedPath, @":\Windows\"))
        {
            winRelative = normalizedPath[10..]; // after "X:\Windows"
            return true;
        }

        return false;
    }

    public static bool IsWindowsSystemExecutablePath(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        var normalized = AppGroupKeyBuilder.NormalizePath(executablePath);
        if (!IsUnderWindowsDirectory(normalized, out var winRel))
        {
            return false;
        }

        // World-writable / user-writable folders inside %SystemRoot% must NEVER be trusted as OS system paths.
        foreach (var writableSubdir in WritableSystemRootSubdirs)
        {
            if (winRel.StartsWith(writableSubdir, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsCanonicalWindowsAppsPath(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        var normalized = AppGroupKeyBuilder.NormalizePath(executablePath);
        return IsDrivePrefix(normalized, @":\Program Files\WindowsApps\");
    }

    public static bool IsCanonicalDriverStorePath(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        var normalized = AppGroupKeyBuilder.NormalizePath(executablePath);
        return IsDrivePrefix(normalized, @":\Windows\System32\DriverStore\FileRepository\");
    }

    public static bool IsTrustedDriverStoreSigner(string? signer)
    {
        var signerCn = AppGroupKeyBuilder.ExtractSignerCommonName(signer);
        if (string.IsNullOrWhiteSpace(signerCn))
        {
            return false;
        }

        return IsMicrosoftSigner(signerCn) ||
               TrustedOemHardwareSignerCnPrefixes.Any(s =>
                   signerCn.StartsWith(s, StringComparison.OrdinalIgnoreCase)) ||
               TrustedVmDriverStoreSignerCnPrefixes.Any(s =>
                   signerCn.StartsWith(s, StringComparison.OrdinalIgnoreCase)) ||
               TrustedVmDriverStoreExactCns.Contains(signerCn);
    }

    private static bool IsAuthenticEdgeWebView2(ProcessInspectionInfo proc, IReadOnlySet<string> canonicalTokens)
    {
        if (string.IsNullOrWhiteSpace(proc.ExecutablePath) ||
            proc.PathResolutionFailed ||
            !HasVerifiedMicrosoftSignature(proc) ||
            !canonicalTokens.Contains("msedgewebview2"))
        {
            return false;
        }

        var normalized = AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);
        return (IsDrivePrefix(normalized, @":\Program Files\Microsoft\") ||
                IsDrivePrefix(normalized, @":\Program Files (x86)\Microsoft\")) &&
               normalized.Contains(@"\Microsoft\EdgeWebView\", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Strict first-party Microsoft OS / Platform signer check (excludes "Microsoft Windows Store Publisher",
    /// which signs ALL third-party Microsoft Store apps and must NEVER grant %SystemRoot%/OS/Edge privileges).
    /// </summary>
    public static bool IsMicrosoftSigner(string? signer)
    {
        var cn = AppGroupKeyBuilder.ExtractSignerCommonName(signer);
        if (string.IsNullOrWhiteSpace(cn))
        {
            return false;
        }

        return cn.Equals("Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
               cn.Equals("Microsoft Windows", StringComparison.OrdinalIgnoreCase) ||
               cn.Equals("Microsoft Windows Publisher", StringComparison.OrdinalIgnoreCase) ||
               cn.Equals("Microsoft Windows Component Publisher", StringComparison.OrdinalIgnoreCase) ||
               cn.Equals("Microsoft Windows Hardware Compatibility Publisher", StringComparison.OrdinalIgnoreCase) ||
               cn.Equals("Microsoft Dynamic Code Publisher", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Microsoft signer check for verified WindowsApps inbox packages, additionally accepting
    /// "Microsoft Windows Store Publisher" ONLY when paired with a verified Microsoft inbox PackageFamilyName + publisher hash.
    /// </summary>
    private static bool IsMicrosoftStoreOrFirstPartySigner(string? signer)
    {
        if (IsMicrosoftSigner(signer))
        {
            return true;
        }

        var cn = AppGroupKeyBuilder.ExtractSignerCommonName(signer);
        return !string.IsNullOrWhiteSpace(cn) &&
               cn.Equals("Microsoft Windows Store Publisher", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsSafeMicrosoftInboxApp(
        ProcessInspectionInfo proc,
        IReadOnlySet<string> canonicalTokens,
        string normalized)
    {
        if (proc.PathResolutionFailed || proc.EffectiveSignatureStatus != SignatureVerificationStatus.Valid)
        {
            return false;
        }

        var isKnownBrowser = ManagedBrowserTokens.Values
            .SelectMany(v => v)
            .Any(canonicalTokens.Contains);
        if (isKnownBrowser)
        {
            return false;
        }

        const string windowsAppsPrefixSuffix = @":\Program Files\WindowsApps\";
        var inWindowsApps = IsDrivePrefix(normalized, windowsAppsPrefixSuffix);
        var inMicrosoftProgramFiles =
            IsDrivePrefix(normalized, @":\Program Files\Microsoft\") ||
            IsDrivePrefix(normalized, @":\Program Files (x86)\Microsoft\");
        var inLocalMicrosoftOneDrive =
            IsCanonicalUserAppDataLocalSubpath(normalized, @"Microsoft\OneDrive\");

        if (!inWindowsApps && !inMicrosoftProgramFiles && !inLocalMicrosoftOneDrive)
        {
            return false;
        }

        if (inLocalMicrosoftOneDrive)
        {
            return IsMicrosoftSigner(proc.AuthenticodeSigner) &&
                   canonicalTokens.Overlaps(["onedrive", "onedrivesyncservice", "onedrivestandaloneupdater", "filecoauth"]);
        }

        if (inMicrosoftProgramFiles)
        {
            return IsMicrosoftSigner(proc.AuthenticodeSigner);
        }

        if (inWindowsApps)
        {
            // ALWAYS enforce BOTH verified Microsoft/Store signature AND canonical Microsoft inbox package identity
            // so third-party Microsoft Store apps (e.g. Telegram/Discord/Spotify signed by "Microsoft Windows Store Publisher")
            // can NEVER bypass Smart Protection or Strict Lockdown!
            var isFirstPartyMsSig = IsMicrosoftSigner(proc.AuthenticodeSigner);
            var isStoreOrNullSig = IsMicrosoftStoreOrFirstPartySigner(proc.AuthenticodeSigner) ||
                                   string.IsNullOrWhiteSpace(proc.AuthenticodeSigner);
            if (!isFirstPartyMsSig && !isStoreOrNullSig)
            {
                return false;
            }

            var idx = normalized.IndexOf(windowsAppsPrefixSuffix, StringComparison.OrdinalIgnoreCase);
            var remainder = idx >= 0
                ? normalized[(idx + windowsAppsPrefixSuffix.Length)..]
                : normalized;
            var slashIdx = remainder.IndexOf('\\');
            var packageFolder = slashIdx > 0 ? remainder[..slashIdx] : remainder;
            var familyOrFolder = !string.IsNullOrWhiteSpace(proc.PackageFamilyName)
                ? proc.PackageFamilyName.Trim()
                : packageFolder;

            var isMicrosoftPackage =
                familyOrFolder.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase) ||
                familyOrFolder.StartsWith("MicrosoftWindows.", StringComparison.OrdinalIgnoreCase) ||
                familyOrFolder.StartsWith("MicrosoftCorporationII.", StringComparison.OrdinalIgnoreCase) ||
                familyOrFolder.StartsWith("Windows.", StringComparison.OrdinalIgnoreCase);
            var hasMicrosoftPublisherHash = TrustedMicrosoftStorePublisherHashes.Any(h =>
                familyOrFolder.EndsWith(h, StringComparison.OrdinalIgnoreCase));

            // First-party Microsoft CN requires Microsoft package prefix; Store Publisher (used for all Store apps)
            // additionally requires a canonical Microsoft publisher hash (_8wekyb3d8bbwe / _cw5n1h2txyewy / etc.).
            return isFirstPartyMsSig
                ? isMicrosoftPackage
                : (isMicrosoftPackage && hasMicrosoftPublisherHash);
        }

        return false;
    }

    private static bool IsSignedOemHardwareOrVmHelper(ProcessInspectionInfo proc, string normalized)
    {
        if (proc.EffectiveSignatureStatus != SignatureVerificationStatus.Valid ||
            string.IsNullOrWhiteSpace(proc.AuthenticodeSigner))
        {
            return false;
        }

        var signerCn = AppGroupKeyBuilder.ExtractSignerCommonName(proc.AuthenticodeSigner);
        if (string.IsNullOrWhiteSpace(signerCn))
        {
            return false;
        }

        var inDriverStore = IsDrivePrefix(normalized, @":\Windows\System32\DriverStore\FileRepository\");
        if (inDriverStore)
        {
            return TrustedOemHardwareSignerCnPrefixes.Any(s =>
                       signerCn.StartsWith(s, StringComparison.OrdinalIgnoreCase)) ||
                   TrustedVmDriverStoreSignerCnPrefixes.Any(s =>
                       signerCn.StartsWith(s, StringComparison.OrdinalIgnoreCase)) ||
                   TrustedVmDriverStoreExactCns.Contains(signerCn);
        }

        var inTrustedProgramFiles =
            IsDrivePrefix(normalized, @":\Program Files\") ||
            IsDrivePrefix(normalized, @":\Program Files (x86)\");
        if (!inTrustedProgramFiles)
        {
            return false;
        }

        // Only match OEM GPU/Audio/Touchpad hardware signers strictly by extracted Common Name prefix
        // (never arbitrary DN substrings like "AMD" in L=Camden, and never blanket VM hypervisor vendors
        // like Oracle/VMware/Broadcom outside their DriverStore or Guest Tools paths).
        return TrustedOemHardwareSignerCnPrefixes.Any(s =>
            signerCn.StartsWith(s, StringComparison.OrdinalIgnoreCase));
    }

    private static readonly string[] TrustedVmVendorMarkers =
    [
        "VMware", "Broadcom", "Oracle", "Parallels", "Red Hat", "RedHat", "Microsoft", "QEMU", "Spice", "VirtIO", "UTM", "OSY"
    ];

    private static bool IsTrustedVmOrClipboardAgentPath(
        ProcessInspectionInfo proc,
        IReadOnlySet<string> canonicalTokens)
    {
        if (proc.EffectiveSignatureStatus == SignatureVerificationStatus.Tampered)
        {
            return false;
        }

        if (proc.EffectiveSignatureStatus == SignatureVerificationStatus.Valid &&
            (string.IsNullOrWhiteSpace(proc.AuthenticodeSigner) ||
             !TrustedVmVendorMarkers.Any(m => proc.AuthenticodeSigner.Contains(m, StringComparison.OrdinalIgnoreCase))))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(proc.ExecutablePath))
        {
            return false;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);
        var isCommercialHypervisorPath =
            IsDrivePrefix(norm, @":\Program Files\VMware\VMware Tools\") ||
            IsDrivePrefix(norm, @":\Program Files (x86)\VMware\VMware Tools\") ||
            IsDrivePrefix(norm, @":\Program Files\Oracle\VirtualBox Guest Additions\") ||
            IsDrivePrefix(norm, @":\Program Files\Parallels\Parallels Tools\") ||
            IsDrivePrefix(norm, @":\Program Files (x86)\Parallels\Parallels Tools\");
        if (isCommercialHypervisorPath && proc.EffectiveSignatureStatus == SignatureVerificationStatus.Unsigned)
        {
            return false;
        }

        return IsTrustedVmOrClipboardAgentPath(proc.ExecutablePath, canonicalTokens);
    }

    private static bool IsTrustedVmOrClipboardAgentPath(
        string? executablePath,
        IReadOnlySet<string> canonicalTokens)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        var normalized = AppGroupKeyBuilder.NormalizePath(executablePath);
        return ((IsDrivePrefix(normalized, @":\Program Files\SPICE Guest Tools\") ||
                 IsDrivePrefix(normalized, @":\Program Files (x86)\SPICE Guest Tools\") ||
                 IsDrivePrefix(normalized, @":\Program Files\UTM Guest Tools\") ||
                 IsDrivePrefix(normalized, @":\Program Files (x86)\UTM Guest Tools\")) &&
                canonicalTokens.Overlaps(["vdagent", "vdservice"])) ||
               ((IsDrivePrefix(normalized, @":\Program Files\SPICE webdavd\") ||
                 IsDrivePrefix(normalized, @":\Program Files (x86)\SPICE webdavd\")) &&
                canonicalTokens.Overlaps(["spice-webdavd", "spicewebdavd"])) ||
               ((IsDrivePrefix(normalized, @":\Program Files\Virtio-Win\") ||
                 IsDrivePrefix(normalized, @":\Program Files\Qemu-ga\")) &&
                canonicalTokens.Overlaps(["qemu-ga", "qemuga", "vdagent", "vdservice"])) ||
               ((IsDrivePrefix(normalized, @":\Program Files\VMware\VMware Tools\") ||
                 IsDrivePrefix(normalized, @":\Program Files (x86)\VMware\VMware Tools\")) &&
                canonicalTokens.Overlaps(["vmtoolsd", "vmwareuser", "vmwaretray", "vm3dservice"])) ||
               (IsDrivePrefix(normalized, @":\Program Files\Oracle\VirtualBox Guest Additions\") &&
                canonicalTokens.Overlaps(["vboxtray", "vboxservice"])) ||
               ((IsDrivePrefix(normalized, @":\Program Files\Parallels\Parallels Tools\") ||
                 IsDrivePrefix(normalized, @":\Program Files (x86)\Parallels\Parallels Tools\")) &&
                canonicalTokens.Overlaps(["prl_cc", "prl_tools", "prlcc", "prltools", "prl_tools_service", "prltoolsservice"]));
    }
}
