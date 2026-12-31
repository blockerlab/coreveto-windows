namespace CoreGuard.Core;

/// <summary>
/// Shared constants across CoreGuard for Windows and CoreGuard for macOS.
/// </summary>
public static class CoreGuardConstants
{
    public const string ServiceName = "CoreGuardService";
    public const string ServiceDisplayName = "CoreVeto Protection Service";
    public const string IpcPipeName = "CoreGuard.IPC";

    /// <summary>
    /// Well-known SID for the local Administrators group across all Windows locales.
    /// Never look up the local Administrators group by localized English name.
    /// </summary>
    public const string BuiltinAdministratorsSid = "S-1-5-32-544";

    /// <summary>
    /// Chromium enforces a hard 1,000-entry ceiling on URLBlocklist / URLAllowlist.
    /// Bulk domain blocklists must live in the local DNS server and hosts file.
    /// </summary>
    public const int ChromiumMaxUrlBlocklistEntries = 1000;

    /// <summary>
    /// Default base URL for the shared CoreGuard community remote blocklist catalog.
    /// </summary>
    public const string DefaultRemoteListsBaseUrl = "https://gitlab.com/blockerlab/coredpc/-/raw/main/lists";

    /// <summary>
    /// Secondary GitHub mirror base URL used automatically if GitLab is unreachable or rate-limited (HTTP 429).
    /// </summary>
    public const string DefaultRemoteListsFallbackBaseUrl = "https://raw.githubusercontent.com/blockerlab/coredpc/main/lists";

    /// <summary>
    /// HaGeZi DoH bypass IP feed used in strict anti-bypass WFP mode.
    /// </summary>
    public const string HageziDohBypassIpsUrl = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/doh.txt";
    public const string HageziDohBypassIpsFallbackUrl = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt";

    /// <summary>
    /// HaGeZi DoH / VPN / proxy bypass domain feed enforced inside the local DNS engine.
    /// </summary>
    public const string HageziDohVpnBypassDomainsUrl = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-vpn-proxy-bypass-onlydomains.txt";
    public const string HageziDohVpnBypassDomainsFallbackUrl = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt";

    /// <summary>
    /// Windows NCSI endpoint used to detect hotel/campus captive portals.
    /// </summary>
    public const string CaptivePortalProbeUrl = "http://www.msftconnecttest.com/connecttest.txt";
    public const string CaptivePortalExpectedBody = "Microsoft Connect Test";
    public const int CaptivePortalMaxGraceSeconds = 300;

    /// <summary>
    /// Pinned Ed25519 release signing identity shared with the BlockerGuy release pipeline.
    /// </summary>
    public const string ReleaseSigningKeyId = "blockerguy-release-2026-v1";
    public const string ReleaseSigningPublicKeyBase64 = "WsTJQlC4j1Hb8j+stvGFooK0AB3jOqNTgkAfV7LXxx0=";

    /// <summary>
    /// Canonical Windows runtime paths (protected by SYSTEM-only NTFS ACLs).
    /// </summary>
    public static class Paths
    {
        public const string ProgramDataRoot = @"C:\ProgramData\CoreGuard";
        public const string StateFile = @"C:\ProgramData\CoreGuard\state.json";
        public const string RecoveryLockboxFile = @"C:\ProgramData\CoreGuard\recovery-lockbox.json";
        public const string RemoteListsDirectory = @"C:\ProgramData\CoreGuard\remote-lists";
        public const string DohVpnBypassDomainsCachePath = @"C:\ProgramData\CoreGuard\remote-lists\doh_vpn_bypass_domains.txt";
        public const string LogsDirectory = @"C:\ProgramData\CoreGuard\logs";
        public static string HostsFile { get; } = ResolveHostsFilePath();

        private static string ResolveHostsFilePath()
        {
            if (!OperatingSystem.IsWindows())
            {
                return @"C:\Windows\System32\drivers\etc\hosts";
            }

            if (Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess)
            {
                var winDir = Environment.GetEnvironmentVariable("SystemRoot")
                    ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                return Path.Combine(winDir, "Sysnative", "drivers", "etc", "hosts");
            }

            return Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");
        }
    }
}
