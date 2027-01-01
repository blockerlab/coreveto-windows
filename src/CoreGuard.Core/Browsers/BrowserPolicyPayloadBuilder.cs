using System.Text.Json;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Browsers;

public sealed record ChromiumPolicyPlan(
    Dictionary<string, int> DwordPolicies,
    Dictionary<string, string> StringPolicies,
    IReadOnlyList<string> UrlBlocklist,
    IReadOnlyList<string> UrlAllowlist,
    IReadOnlyList<string> ImagesAllowedForUrls,
    IReadOnlyList<string> ExtensionInstallForcelist,
    IReadOnlyList<string> ExtensionInstallBlocklist,
    string? ExtensionSettingsJson,
    IReadOnlyList<string>? ExtensionInstallAllowlist = null);

/// <summary>
/// Builds deterministic, spec-compliant Windows Enterprise Policy plans for Chromium (Chrome/Edge/Brave)
/// and Mozilla Firefox (distribution\policies.json).
/// Enforces Chromium's 1,000-entry URLBlocklist ceiling and Store-only forced extensions for non-domain PCs.
/// </summary>
public static class BrowserPolicyPayloadBuilder
{
    private static readonly string[] InternalEscapeRoutes =
    [
        "chrome://extensions",
        "chrome://flags",
        "chrome://policy",
        "chrome://settings/security",
        "chrome://settings/reset",
        "chrome://settings/clearBrowserData",
        "chrome://settings/system",
        "chrome://net-internals",
        "chrome://inspect",
        "chrome://dino",
        "edge://extensions",
        "edge://flags",
        "edge://policy",
        "edge://settings/privacy",
        "edge://settings/reset",
        "edge://settings/clearBrowserData",
        "edge://settings/system",
        "edge://inspect",
        "edge://surf",
        "brave://extensions",
        "brave://flags",
        "brave://policy",
        "brave://tor",
        "brave://settings/security",
        "brave://settings/reset",
        "brave://settings/clearBrowserData",
        "brave://settings/shields"
    ];

    private static readonly string[] InstallerBlockPatterns =
    [
        "*://*/*.exe*",
        "*://*/*.msi*",
        "*://*/*.msix*",
        "*://*/*.msixbundle*",
        "*://*/*.bat*",
        "*://*/*.ps1*"
    ];

    public static ChromiumPolicyPlan BuildChromiumPlan(
        PolicyConfiguration config,
        ManagedBrowserKind browserKind)
    {
        var bh = config.BrowserHardening;
        var wf = config.WebFilter;
        var dwords = new Dictionary<string, int>(StringComparer.Ordinal);
        var strings = new Dictionary<string, string>(StringComparer.Ordinal);

        var enforceQuicAndEchOff =
            config.Dns.Enabled ||
            bh.ForceBrowserDoH ||
            config.Dns.BlockQuicAndDohBypassIps ||
            config.Dns.FirewallMode >= FirewallMode.StrictAntiBypass;
        var quicOptOutEffective =
            config.Dns.AllowQuicCompatibilityOptOut &&
            !config.Dns.IsEmergencyLockdownActive;
        var enforceDirectProxy =
            config.Shields.BlockVpnAndProxyAppsWhenLocked ||
            config.Dns.BlockVpnTunnelPorts ||
            bh.LockBrowserProxyDirect;
        var enforceProxyPolicy =
            bh.ManagedBrowsersEnabled ||
            config.Dns.Enabled ||
            enforceDirectProxy;

        if (!bh.ManagedBrowsersEnabled)
        {
            // Even if managed browser UI hardening is off, honor DNS Lock off-switch OR ForceBrowserDoH template
            // so browser DoH behavior matches UI toggles and cannot silently bypass loopback DNS.
            if (config.Dns.Enabled)
            {
                strings["DnsOverHttpsMode"] = "off";
                dwords["BuiltInDnsClientEnabled"] = 0;
            }
            else if (bh.ForceBrowserDoH && !string.IsNullOrWhiteSpace(config.Dns.Provider.ServerUrl))
            {
                strings["DnsOverHttpsMode"] = "secure";
                strings["DnsOverHttpsTemplates"] = config.Dns.Provider.ServerUrl;
            }

            if (enforceQuicAndEchOff)
            {
                if (!quicOptOutEffective)
                {
                    dwords["QuicAllowed"] = 0;
                }
                dwords["EncryptedClientHelloEnabled"] = 0;
            }

            if (enforceProxyPolicy)
            {
                strings["ProxyMode"] = enforceDirectProxy ? "direct" : "system";
            }

            return new ChromiumPolicyPlan(dwords, strings, [], [], [], [], [], null, []);
        }

        if (bh.DisableIncognito)
        {
            dwords["IncognitoModeAvailability"] = 1; // Disabled
            if (browserKind == ManagedBrowserKind.Edge)
            {
                dwords["InPrivateModeAvailability"] = 1;
            }
        }

        if (bh.DisableHistoryDeletion)
        {
            dwords["AllowDeletingBrowserHistory"] = 0;
        }

        if (bh.DisableGuestAndProfileCreation)
        {
            dwords["BrowserGuestModeEnabled"] = 0;
            dwords["BrowserAddPersonEnabled"] = 0;
        }

        if (bh.DisableDeveloperTools)
        {
            dwords["DeveloperToolsAvailability"] = 2; // Disallow everywhere
        }

        if (bh.TextOnlyNoImagesMode)
        {
            dwords["DefaultImagesSetting"] = 2; // Block images by default (Text-Only Mode)
        }

        if (wf.SafeSearchEnforced)
        {
            dwords["ForceGoogleSafeSearch"] = 1;
            if (browserKind == ManagedBrowserKind.Edge)
            {
                dwords["ForceBingSafeSearch"] = 2; // Strict
            }
        }

        if (bh.YouTubeMode != YouTubeRestrictionMode.Unrestricted)
        {
            dwords["ForceYouTubeRestrict"] = bh.YouTubeMode == YouTubeRestrictionMode.Strict ? 2 : 1;
        }

        // When CoreGuard DNS is active, route browsers through CoreGuard's local 127.0.0.1:53 filtering
        // DoH proxy + WFP lock (direct browser DoH would be blocked by WFP ScopeUpstreamDohToServiceOnly).
        if (config.Dns.Enabled)
        {
            strings["DnsOverHttpsMode"] = "off";
            dwords["BuiltInDnsClientEnabled"] = 0;
        }
        else if (bh.ForceBrowserDoH && !string.IsNullOrWhiteSpace(config.Dns.Provider.ServerUrl))
        {
            strings["DnsOverHttpsMode"] = "secure";
            strings["DnsOverHttpsTemplates"] = config.Dns.Provider.ServerUrl;
        }

        if (enforceQuicAndEchOff)
        {
            if (!quicOptOutEffective)
            {
                dwords["QuicAllowed"] = 0;
            }
            dwords["EncryptedClientHelloEnabled"] = 0;
        }

        // Decision Q5: Chromium ProxyMode defaults to "system" and tightens automatically to "direct"
        // when the Block VPNs & Proxies shield (or VPN tunnel port block) is enabled.
        if (enforceProxyPolicy)
        {
            strings["ProxyMode"] = enforceDirectProxy ? "direct" : "system";
        }

        if (bh.BlockInternalBrowserEscapeRoutes)
        {
            dwords["RemoteDebuggingAllowed"] = 0;
        }

        if (bh.BlockUnapprovedExtensions)
        {
            dwords["ExtensionDeveloperModeSettings"] = 1; // Disallow developer mode extensions
            dwords["BlockExternalExtensions"] = 1;
        }

        if (bh.BlockInstallerDownloads)
        {
            dwords["DownloadRestrictions"] = 1; // Block dangerous / malicious downloads
        }

        if (browserKind == ManagedBrowserKind.Brave)
        {
            if (config.Dns.BlockVpnTunnelPorts || config.Shields.BlockVpnAndProxyAppsWhenLocked || bh.BlockInternalBrowserEscapeRoutes)
            {
                dwords["TorDisabled"] = 1;
                dwords["BraveVPNDisabled"] = 1;
                dwords["BraveAIChatEnabled"] = 0;
            }
        }
        else if (browserKind == ManagedBrowserKind.Edge && bh.BlockInternalBrowserEscapeRoutes)
        {
            dwords["HubsSidebarEnabled"] = 0;
        }

        // Build prioritized URLBlocklist strictly capped at 1,000 entries (Chromium hard ceiling).
        var blocklist = new List<string>();
        var seenBlock = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void AddBlock(string entry)
        {
            if (blocklist.Count >= CoreGuardConstants.ChromiumMaxUrlBlocklistEntries)
            {
                return;
            }

            var cleaned = entry.Trim();
            if (!string.IsNullOrEmpty(cleaned) && seenBlock.Add(cleaned))
            {
                blocklist.Add(cleaned);
            }
        }

        if (bh.BlockInternalBrowserEscapeRoutes)
        {
            foreach (var r in InternalEscapeRoutes)
            {
                AddBlock(r);
            }
        }

        if (wf.SafeSearchEnforced && bh.LockSafeSearchUrlParameters)
        {
            foreach (var pattern in SearchEngineCatalog.SafeSearchBypassUrlPatterns)
            {
                AddBlock(pattern);
            }
        }

        if (bh.BlockInstallerDownloads)
        {
            foreach (var pattern in InstallerBlockPatterns)
            {
                AddBlock(pattern);
            }
        }

        // Zero-extension distraction removal URL rules (Shorts / Reels / Watch) prioritized within the 1,000-entry cap.
        foreach (var preset in bh.DistractionRemovalPresets.OrderBy(p => p))
        {
            foreach (var pattern in preset.ZeroExtensionUrlBlockPatterns())
            {
                AddBlock(pattern);
            }
        }

        // Block shared-host public DoH endpoints when DNS filtering + DoH bypass blocking are active
        // (never blocking the active DNS provider's own host).
        if (config.Dns.Enabled && config.Dns.BlockQuicAndDohBypassIps)
        {
            var activeDohHost = Uri.TryCreate(config.Dns.Provider.ServerUrl, UriKind.Absolute, out var activeUri)
                ? activeUri.Host
                : string.Empty;
            string[] sharedDohHosts =
            [
                "dns.google",
                "cloudflare-dns.com",
                "mozilla.cloudflare-dns.com",
                "dns.quad9.net",
                "doh.opendns.com",
                "dns.adguard-dns.com",
                "doh.cleanbrowsing.org"
            ];
            foreach (var dohHost in sharedDohHosts)
            {
                if (!string.Equals(dohHost, activeDohHost, StringComparison.OrdinalIgnoreCase))
                {
                    AddBlock(dohHost);
                }
            }
        }

        // Prioritize explicit user-blocked domains before category-pack domains inside the 1,000-entry cap.
        foreach (var domain in wf.BlockedDomains.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            AddBlock(domain);
        }
        foreach (var domain in wf.EffectiveBlockedDomains().OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            AddBlock(domain);
        }

        var allowlist = wf.AllowedWebPatterns
            .Select(p => p.Trim())
            .Where(p => !string.IsNullOrEmpty(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
            .Take(CoreGuardConstants.ChromiumMaxUrlBlocklistEntries)
            .ToList();

        var imagesAllowed = bh.TextOnlyNoImagesMode
            ? config.Dns.AllowedDomains
                .Concat(wf.AllowedWebPatterns)
                .Select(WebFilterPolicy.ExtractHost)
                .Where(h => !string.IsNullOrEmpty(h))
                .SelectMany(h => new[] { $"https://[*.]{h}", $"http://[*.]{h}" })
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
                .Take(CoreGuardConstants.ChromiumMaxUrlBlocklistEntries)
                .ToList()
            : [];

        // Forced & Allowed extensions: only official Store-hosted extensions (or bare Store IDs defaulting to Chrome Web Store)
        // work on non-domain-joined Windows PCs.
        var forcelist = new List<string>();
        var allowlistExts = new List<string>();
        var extensionSettings = new Dictionary<string, object>(StringComparer.Ordinal);
        var seenExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddChromiumExtensionEntries(string raw, bool forceInstall)
        {
            var parsed = BrowserExtensionParser.Parse(raw);
            if (parsed is null)
            {
                return;
            }

            void Emit(string id, string updateUrl)
            {
                if (!BrowserExtensionParser.IsValidChromiumExtensionId(id) || !seenExt.Add(id))
                {
                    return;
                }

                if (forceInstall)
                {
                    forcelist.Add($"{id};{updateUrl}");
                    extensionSettings[id] = new
                    {
                        installation_mode = "force_installed",
                        update_url = updateUrl
                    };
                }
                else
                {
                    allowlistExts.Add(id);
                    extensionSettings[id] = new
                    {
                        installation_mode = "allowed",
                        update_url = updateUrl
                    };
                }
            }

            if (parsed.Store == ExtensionStoreKind.BuiltInPreset)
            {
                var chromiumUpdateUrl = browserKind == ManagedBrowserKind.Edge
                    ? BrowserExtensionParser.EdgeUpdateUrl
                    : BrowserExtensionParser.ChromeUpdateUrl;
                switch (parsed.FriendlyName)
                {
                    case "CoreVeto":
                        Emit(
                            browserKind == ManagedBrowserKind.Edge
                                ? BrowserExtensionParser.CoreVetoEdgeExtensionId
                                : BrowserExtensionParser.CoreVetoChromeExtensionId,
                            chromiumUpdateUrl);
                        break;
                    case "uBlock Origin Lite":
                        Emit(
                            browserKind == ManagedBrowserKind.Edge
                                ? BrowserExtensionParser.UBlockOriginLiteEdgeExtensionId
                                : BrowserExtensionParser.UBlockOriginLiteChromeExtensionId,
                            chromiumUpdateUrl);
                        break;
                    case "uBlock Origin":
                        // Chrome deprecated MV2 uBlock Origin; map Chrome to uBlock Origin Lite automatically.
                        if (browserKind == ManagedBrowserKind.Chrome)
                        {
                            Emit("ddkjiahejlhfcafbddmgiahcphecmpfh", BrowserExtensionParser.ChromeUpdateUrl);
                        }
                        else if (browserKind == ManagedBrowserKind.Edge)
                        {
                            Emit("odfafepnkmbhccpbejgmiehpchacaeak", BrowserExtensionParser.EdgeUpdateUrl);
                        }
                        else
                        {
                            Emit("cjpalhdlnbpafiamejdnhcphjbkeiagm", BrowserExtensionParser.ChromeUpdateUrl);
                        }
                        break;
                    case "Plucky Lite":
                        if (browserKind == ManagedBrowserKind.Edge)
                        {
                            Emit("mbiehjpcjnckjbpegnahbjgeddpmeigj", BrowserExtensionParser.EdgeUpdateUrl);
                        }
                        break;
                    case "AdGuard AdBlocker":
                        Emit(
                            browserKind == ManagedBrowserKind.Edge
                                ? "pdffkfellgipmhklpdmokmckkkfcopbh"
                                : "bgnkhhnnamicmpeenaelnjfhikgbkllg",
                            chromiumUpdateUrl);
                        break;
                    case "BlockSite":
                        Emit("eiimnmioipafcokbfikbljfdeojpcgbh", BrowserExtensionParser.ChromeUpdateUrl);
                        break;
                    case "Blocksi AI Web Filter":
                        Emit("celjchjgliegnlalhjegfcaacphgdkij", BrowserExtensionParser.ChromeUpdateUrl);
                        break;
                }
            }
            else if (parsed.ExtensionId is { } extId)
            {
                if (parsed.UpdateUrl is { } updateUrl &&
                    (parsed.Store == ExtensionStoreKind.ChromeWebStore ||
                     (parsed.Store == ExtensionStoreKind.EdgeAddons && browserKind == ManagedBrowserKind.Edge)))
                {
                    Emit(extId, updateUrl);
                }
                else if (parsed.Store == ExtensionStoreKind.Custom &&
                         parsed.UpdateUrl is null &&
                         BrowserExtensionParser.IsValidChromiumExtensionId(extId))
                {
                    // Bare 32-char Chromium extension IDs default to Chrome Web Store update_url;
                    // off-store Custom entries with an explicit non-Store .crx URL remain rejected.
                    Emit(extId, BrowserExtensionParser.ChromeUpdateUrl);
                }
            }
        }

        foreach (var raw in bh.ForcedExtensions)
        {
            AddChromiumExtensionEntries(raw, forceInstall: true);
        }

        foreach (var raw in bh.AllowedExtensions)
        {
            AddChromiumExtensionEntries(raw, forceInstall: false);
        }

        var extBlocklist = bh.BlockUnapprovedExtensions ? (IReadOnlyList<string>)["*"] : [];
        if (bh.BlockUnapprovedExtensions)
        {
            extensionSettings["*"] = new { installation_mode = "blocked" };
        }

        var extSettingsJson = extensionSettings.Count > 0
            ? JsonSerializer.Serialize(extensionSettings)
            : null;

        return new ChromiumPolicyPlan(
            dwords,
            strings,
            blocklist,
            allowlist,
            imagesAllowed,
            forcelist,
            extBlocklist,
            extSettingsJson,
            allowlistExts);
    }

    public static string BuildFirefoxPoliciesJson(
        PolicyConfiguration config,
        IReadOnlyCollection<string>? remoteKeywords = null,
        IReadOnlyCollection<string>? remoteDomains = null)
    {
        var bh = config.BrowserHardening;
        var wf = config.WebFilter;
        var policies = new Dictionary<string, object>(StringComparer.Ordinal);

        var lockedPrefs = new Dictionary<string, object>(StringComparer.Ordinal);
        void SetLockedPref(string name, object val) =>
            lockedPrefs[name] = new { Value = val, Status = "locked" };

        // Enforce DNSOverHTTPS regardless of ManagedBrowsersEnabled so Firefox honors CoreGuard DNS Lock or DoH template.
        if (config.Dns.Enabled)
        {
            policies["DNSOverHTTPS"] = new { Enabled = false, Locked = true, Fallback = false };
        }
        else if (bh.ForceBrowserDoH && !string.IsNullOrWhiteSpace(config.Dns.Provider.ServerUrl))
        {
            policies["DNSOverHTTPS"] = new
            {
                Enabled = true,
                ProviderURL = config.Dns.Provider.ServerUrl,
                Locked = true,
                Fallback = false
            };
        }

        if (config.Dns.BlockQuicAndDohBypassIps || config.Dns.Enabled)
        {
            var ffQuicOptOutEffective =
                config.Dns.AllowQuicCompatibilityOptOut &&
                !config.Dns.IsEmergencyLockdownActive;
            if (!ffQuicOptOutEffective)
            {
                SetLockedPref("network.http.http3.enable", false);
            }
            SetLockedPref("network.dns.echconfig.enabled", false);
            SetLockedPref("network.dns.http3_echconfig.enabled", false);
        }

        // Decision Q5: Firefox Proxy policy ("system" by default, tightened to "none" when Block VPNs & Proxies or Proxy Direct Lock is on).
        var firefoxDirectProxy =
            config.Shields.BlockVpnAndProxyAppsWhenLocked ||
            config.Dns.BlockVpnTunnelPorts ||
            bh.LockBrowserProxyDirect;
        if (bh.ManagedBrowsersEnabled || config.Dns.Enabled || firefoxDirectProxy)
        {
            policies["Proxy"] = new
            {
                Mode = firefoxDirectProxy ? "none" : "system",
                Locked = true
            };
        }

        if (bh.ManagedBrowsersEnabled)
        {
            if (bh.DisableIncognito)
            {
                policies["DisablePrivateBrowsing"] = true;
            }

            if (bh.BlockInternalBrowserEscapeRoutes)
            {
                policies["BlockAboutConfig"] = true;
                policies["BlockAboutProfiles"] = true;
                policies["BlockAboutSupport"] = true;
                policies["BlockAboutAddons"] = bh.BlockUnapprovedExtensions;
            }

            if (bh.DisableGuestAndProfileCreation)
            {
                policies["DisableFirefoxAccounts"] = true;
            }

            if (bh.BlockUnapprovedExtensions || bh.BlockInternalBrowserEscapeRoutes)
            {
                policies["DisableSafeMode"] = true;
                policies["DisableProfileRefresh"] = true;
                policies["DisableProfileImport"] = true;
            }

            if (bh.DisableDeveloperTools)
            {
                policies["DisableDeveloperTools"] = true;
            }

            if (bh.DisableHistoryDeletion)
            {
                policies["DisableForgetButton"] = true;
                policies["SanitizeOnShutdown"] = false;
                SetLockedPref("places.history.enabled", true);
                SetLockedPref("privacy.sanitize.sanitizeOnShutdown", false);
                SetLockedPref("privacy.clearOnShutdown.history", false);
                SetLockedPref("privacy.clearOnShutdown_v2.browsingHistoryAndDownloads", false);
            }

            if (bh.TextOnlyNoImagesMode)
            {
                SetLockedPref("permissions.default.image", 2);
            }

            var blockPatterns = new List<string>();
            if (wf.SafeSearchEnforced && bh.LockSafeSearchUrlParameters)
            {
                foreach (var pattern in SearchEngineCatalog.SafeSearchBypassUrlPatterns)
                {
                    if (pattern.Contains("://", StringComparison.Ordinal))
                    {
                        blockPatterns.Add(pattern);
                    }
                }
            }

            if (bh.BlockInstallerDownloads)
            {
                foreach (var pattern in InstallerBlockPatterns)
                {
                    blockPatterns.Add(pattern);
                }
            }

            foreach (var preset in bh.DistractionRemovalPresets.OrderBy(p => p))
            {
                foreach (var rawPattern in preset.ZeroExtensionUrlBlockPatterns())
                {
                    blockPatterns.Add(ToFirefoxPattern(rawPattern));
                }
            }

            if (wf.BlockedKeywords.Count > 0)
            {
                var ignoredSet = new HashSet<string>(
                    wf.IgnoredKeywords.Select(k => k.Trim().ToLowerInvariant()).Where(k => k.Length > 0),
                    StringComparer.OrdinalIgnoreCase);
                foreach (var rawKw in wf.BlockedKeywords.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                {
                    var trimmed = rawKw.Trim().ToLowerInvariant();
                    if (trimmed.Length < 6 || ignoredSet.Contains(trimmed) || trimmed.Any(ch => !char.IsLetterOrDigit(ch) && ch is not ('-' or '_')))
                    {
                        continue;
                    }

                    blockPatterns.Add($"*://*/*{trimmed}*");
                }
            }

            if (config.Dns.Enabled && config.Dns.BlockQuicAndDohBypassIps)
            {
                var activeDohHost = Uri.TryCreate(config.Dns.Provider.ServerUrl, UriKind.Absolute, out var activeUri)
                    ? activeUri.Host
                    : string.Empty;
                string[] sharedDohHosts =
                [
                    "dns.google",
                    "cloudflare-dns.com",
                    "mozilla.cloudflare-dns.com",
                    "dns.quad9.net",
                    "doh.opendns.com",
                    "dns.adguard-dns.com",
                    "doh.cleanbrowsing.org"
                ];
                foreach (var dohHost in sharedDohHosts)
                {
                    if (!string.Equals(dohHost, activeDohHost, StringComparison.OrdinalIgnoreCase))
                    {
                        blockPatterns.Add($"*://*.{dohHost}/*");
                        blockPatterns.Add($"*://{dohHost}/*");
                    }
                }
            }

            // Prioritize user-blocked domains before category-pack domains inside Firefox's 1,000-pattern cap.
            var orderedFirefoxDomains = wf.BlockedDomains
                .OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
                .Concat(wf.EffectiveBlockedDomains().OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(1000);
            foreach (var domain in orderedFirefoxDomains)
            {
                if (domain == "*")
                {
                    blockPatterns.Add("<all_urls>");
                }
                else
                {
                    var host = WebFilterPolicy.ExtractHost(domain);
                    if (!string.IsNullOrEmpty(host))
                    {
                        blockPatterns.Add($"*://*.{host}/*");
                        blockPatterns.Add($"*://{host}/*");
                    }
                }
            }

            var exceptions = new List<string>();
            foreach (var raw in wf.AllowedWebPatterns.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            {
                var norm = WebFilterPolicy.NormalizeWebPattern(raw);
                if (!string.IsNullOrEmpty(norm))
                {
                    exceptions.Add(norm.Contains('/') ? $"*://{norm}*" : $"*://*.{norm}/*");
                }
            }

            if (blockPatterns.Count > 0 || exceptions.Count > 0)
            {
                policies["WebsiteFilter"] = new
                {
                    Block = blockPatterns
                        .Where(p => !p.StartsWith("about:", StringComparison.OrdinalIgnoreCase))
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .Take(1000)
                        .ToArray(),
                    Exceptions = exceptions.Distinct(StringComparer.OrdinalIgnoreCase).Take(1000).ToArray()
                };
            }

            var extSettings = new Dictionary<string, object>(StringComparer.Ordinal);
            var firefoxInstallUrls = new List<string>();
            if (bh.BlockUnapprovedExtensions)
            {
                extSettings["*"] = new { installation_mode = "blocked" };
            }

            foreach (var raw in bh.ForcedExtensions)
            {
                var parsed = BrowserExtensionParser.Parse(raw);
                if (parsed is null)
                {
                    continue;
                }

                if (parsed.Store == ExtensionStoreKind.BuiltInPreset &&
                    parsed.FriendlyName == "CoreVeto")
                {
                    extSettings[BrowserExtensionParser.CoreVetoFirefoxExtensionId] = new
                    {
                        installation_mode = "force_installed",
                        install_url = BrowserExtensionParser.CoreVetoFirefoxInstallUrl
                    };
                }
                else if (parsed.Store == ExtensionStoreKind.BuiltInPreset &&
                    parsed.FriendlyName is "uBlock Origin" or "uBlock Origin Lite")
                {
                    extSettings["uBlock0@raymondhill.net"] = new
                    {
                        installation_mode = "force_installed",
                        install_url = "https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi"
                    };
                }
                else if (parsed.Store == ExtensionStoreKind.BuiltInPreset &&
                         parsed.FriendlyName == "AdGuard AdBlocker")
                {
                    extSettings["adguardadblocker@adguard.com"] = new
                    {
                        installation_mode = "force_installed",
                        install_url = "https://addons.mozilla.org/firefox/downloads/latest/adguard-adblocker/latest.xpi"
                    };
                }
                else if (parsed.Store == ExtensionStoreKind.FirefoxAddons)
                {
                    var hasGeckoId = parsed.ExtensionId is { } geckoId &&
                                     (geckoId.Contains('@') || (geckoId.StartsWith('{') && geckoId.EndsWith('}')));
                    if (hasGeckoId && !string.IsNullOrWhiteSpace(parsed.UpdateUrl))
                    {
                        extSettings[parsed.ExtensionId!] = new
                        {
                            installation_mode = "force_installed",
                            install_url = parsed.UpdateUrl
                        };
                    }
                    else if (!string.IsNullOrWhiteSpace(parsed.UpdateUrl))
                    {
                        firefoxInstallUrls.Add(parsed.UpdateUrl);
                    }
                    else if (parsed.ExtensionId is { } fallbackId)
                    {
                        extSettings[fallbackId] = new
                        {
                            installation_mode = "force_installed"
                        };
                    }
                }
            }

            foreach (var rawAllow in bh.AllowedExtensions)
            {
                var parsed = BrowserExtensionParser.Parse(rawAllow);
                if (parsed is null)
                {
                    continue;
                }

                string? allowGeckoId = parsed.Store switch
                {
                    ExtensionStoreKind.BuiltInPreset when parsed.FriendlyName == "CoreVeto" => BrowserExtensionParser.CoreVetoFirefoxExtensionId,
                    ExtensionStoreKind.BuiltInPreset when parsed.FriendlyName is "uBlock Origin" or "uBlock Origin Lite" => "uBlock0@raymondhill.net",
                    ExtensionStoreKind.BuiltInPreset when parsed.FriendlyName == "AdGuard AdBlocker" => "adguardadblocker@adguard.com",
                    ExtensionStoreKind.FirefoxAddons when parsed.ExtensionId is { } g && (g.Contains('@') || (g.StartsWith('{') && g.EndsWith('}'))) => g,
                    _ => null
                };

                if (!string.IsNullOrEmpty(allowGeckoId) && !extSettings.ContainsKey(allowGeckoId))
                {
                    extSettings[allowGeckoId] = new
                    {
                        installation_mode = "allowed"
                    };
                }
            }

            if (firefoxInstallUrls.Count > 0)
            {
                policies["Extensions"] = new
                {
                    Install = firefoxInstallUrls.Distinct(StringComparer.OrdinalIgnoreCase).ToArray()
                };
            }

            if (extSettings.Count > 0)
            {
                policies["ExtensionSettings"] = extSettings;
            }
        }

        if (lockedPrefs.Count > 0)
        {
            policies["Preferences"] = lockedPrefs;
        }

        if (ShouldProvisionBuiltInCoreVetoPolicy(config))
        {
            var payload = BuildCompanionManagedPolicyPayload(config, DateTimeOffset.UtcNow, remoteKeywords, remoteDomains);
            policies["3rdparty"] = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["Extensions"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    [BrowserExtensionParser.CoreVetoFirefoxExtensionId] = payload
                }
            };
        }

        var root = new Dictionary<string, object> { ["policies"] = policies };
        return JsonSerializer.Serialize(root, new JsonSerializerOptions { WriteIndented = true });
    }

    private static string ToFirefoxPattern(string raw) =>
        raw.Contains('/', StringComparison.Ordinal) ? $"*://{raw}*" : $"*://{raw}/*";

    /// <summary>
    /// Returns true when CoreVeto MV3 companion managed storage (3rdparty) should be provisioned
    /// for Chrome/Edge/Brave/Firefox.
    /// </summary>
    public static bool ShouldProvisionBuiltInCoreVetoPolicy(PolicyConfiguration config)
    {
        var bh = config.BrowserHardening;
        var wf = config.WebFilter;
        var note = config.Accountability?.Normalized().CommitmentNote ?? string.Empty;
        if (bh.DistractionRemovalPresets.Count > 0 ||
            bh.MediaRules.Count > 0 ||
            wf.BlockedKeywords.Count > 0 ||
            wf.BrainStrictTopics.Count > 0 ||
            wf.BrainAllowedContextNotes.Count > 0 ||
            wf.MixedServiceBlocks.Count > 0 ||
            config.RemoteLists.Enabled ||
            !string.IsNullOrWhiteSpace(note) ||
            !string.IsNullOrWhiteSpace(bh.CompanionExtensionId))
        {
            return true;
        }

        foreach (var raw in bh.ForcedExtensions)
        {
            var trimmed = raw.Trim();
            if (trimmed.Equals("coreveto", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Equals("coreveto companion", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains(BrowserExtensionParser.CoreVetoChromeExtensionId, StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains(BrowserExtensionParser.CoreVetoEdgeExtensionId, StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains(BrowserExtensionParser.CoreVetoFirefoxExtensionId, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Builds the exact MV3 CoreVeto managed_schema.json payload shared with macOS BrowserPolicyWriter.
    /// </summary>
    public static Dictionary<string, object> BuildCompanionManagedPolicyPayload(
        PolicyConfiguration config,
        DateTimeOffset now,
        IReadOnlyCollection<string>? remoteKeywords = null,
        IReadOnlyCollection<string>? remoteDomains = null)
    {
        var bh = config.BrowserHardening;
        var wf = config.WebFilter;
        var presets = bh.DistractionRemovalPresets
            .Select(p => p.ToWireId())
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToArray();

        var mediaRules = bh.MediaRules
            .Select(r => r.Normalized())
            .Where(r => r.IsActive(now))
            .Select(r =>
            {
                var entry = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["id"] = r.Id.ToString(),
                    ["hostPattern"] = r.HostPattern,
                    ["action"] = r.Action.ToWireId(),
                    ["cssSelectors"] = r.CssSelectors.ToArray()
                };
                if (r.ExpiresAtUtc is { } exp)
                {
                    entry["expiresAtEpochMs"] = exp.ToUnixTimeMilliseconds();
                }

                return entry;
            })
            .ToArray();

        var localKeywords = wf.BlockedKeywords
            .Select(k => k.Trim())
            .Where(k => k.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(k => k, StringComparer.OrdinalIgnoreCase);
        var remoteKeywordsNormalized = (remoteKeywords ?? [])
            .Select(k => k.Trim())
            .Where(k => k.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(k => k, StringComparer.OrdinalIgnoreCase);
        var fleeKeywords = localKeywords
            .Concat(remoteKeywordsNormalized)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(4000)
            .ToArray();

        var localBlockedDomains = wf.BlockedDomains
            .Select(d => WebFilterPolicy.ExtractHost(d) ?? d.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(d => d.Length > 0 && d != "*")
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase);
        var remoteBlockedDomains = (remoteDomains ?? [])
            .Select(d => WebFilterPolicy.ExtractHost(d) ?? d.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(d => d.Length > 0 && d != "*")
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase);
        var blockedDomains = localBlockedDomains
            .Concat(remoteBlockedDomains)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(4000)
            .ToArray();

        var ignoredKeywords = wf.IgnoredKeywords
            .Select(k => k.Trim())
            .Where(k => k.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(k => k, StringComparer.OrdinalIgnoreCase)
            .Take(250)
            .ToArray();

        var allowedDomains = config.Dns.AllowedDomains
            .Concat(wf.AllowedWebPatterns.Select(WebFilterPolicy.ExtractHost).Where(h => !string.IsNullOrEmpty(h)).Select(h => h!))
            .Select(d => d.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(d => d.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .Take(250)
            .ToArray();

        var commitmentNote = config.Accountability?.Normalized().CommitmentNote ?? string.Empty;

        var payload = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["schemaVersion"] = 1,
            ["blockPageStyle"] = bh.BlockPageStyle.ToWireId(),
            ["distractionPresets"] = presets,
            ["mediaRules"] = mediaRules,
            ["fleeKeywords"] = fleeKeywords,
            ["ignoredKeywords"] = ignoredKeywords,
            ["allowedDomains"] = allowedDomains,
            ["mixedSiteNsfw"] = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["enabled"] = true,
                ["contextBrainEnabled"] = wf.ContextBrainEnabled,
                ["strictTopics"] = ContextBrain.NormalizeBrainSet(wf.BrainStrictTopics, 80, 30)
                    .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                    .ToArray(),
                ["allowedContextNotes"] = ContextBrain.NormalizeBrainSet(wf.BrainAllowedContextNotes, 100, 20)
                    .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                    .ToArray()
            },
            ["requireIncognitoNotice"] = !bh.DisableIncognito,
            ["commitmentNote"] = commitmentNote
        };
        if (blockedDomains.Length > 0)
        {
            payload["blockedDomains"] = blockedDomains;
        }
        if (wf.MixedServiceBlocks.Any(b => b.Service == MixedService.Telegram && b.Scope == MixedServiceScope.AppOnly))
        {
            payload["telegramGuard"] = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["enabled"] = true,
                ["blockUnofficialViewers"] = true
            };
        }
        return payload;
    }
}
