using System.Text.Json;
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
    string? ExtensionSettingsJson);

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
        "chrome://net-internals",
        "edge://extensions",
        "edge://flags",
        "edge://policy",
        "edge://settings/privacy",
        "edge://settings/reset",
        "brave://extensions",
        "brave://flags",
        "brave://policy",
        "brave://tor",
        "brave://settings/security",
        "brave://settings/reset"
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

        if (!bh.ManagedBrowsersEnabled)
        {
            // Even if managed browser UI hardening is off, disable browser-level external DoH bypass
            // whenever CoreGuard Loopback DNS is active so Chrome/Edge/Brave cannot silently route around 127.0.0.1.
            if (config.Dns.Enabled)
            {
                strings["DnsOverHttpsMode"] = "off";
                dwords["BuiltInDnsClientEnabled"] = 0;
            }

            return new ChromiumPolicyPlan(dwords, strings, [], [], [], [], [], null);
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

        // Forced extensions: only official Store-hosted extensions work on non-domain-joined Windows PCs.
        var forcelist = new List<string>();
        var extensionSettings = new Dictionary<string, object>(StringComparer.Ordinal);
        var seenExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddForcedChromiumExt(string id, string updateUrl)
        {
            if (!BrowserExtensionParser.IsValidChromiumExtensionId(id) || !seenExt.Add(id))
            {
                return;
            }

            forcelist.Add($"{id};{updateUrl}");
            extensionSettings[id] = new
            {
                installation_mode = "force_installed",
                update_url = updateUrl
            };
        }

        foreach (var raw in bh.ForcedExtensions)
        {
            var parsed = BrowserExtensionParser.Parse(raw);
            if (parsed is null)
            {
                continue;
            }

            if (parsed.Store == ExtensionStoreKind.BuiltInPreset)
            {
                var chromiumUpdateUrl = browserKind == ManagedBrowserKind.Edge
                    ? BrowserExtensionParser.EdgeUpdateUrl
                    : BrowserExtensionParser.ChromeUpdateUrl;
                switch (parsed.FriendlyName)
                {
                    case "uBlock Origin Lite":
                        AddForcedChromiumExt("ddkjiahejlhfcafbddmgiahcphecmpfh", BrowserExtensionParser.ChromeUpdateUrl);
                        break;
                    case "uBlock Origin":
                        // Chrome deprecated MV2 uBlock Origin; map Chrome to uBlock Origin Lite automatically.
                        if (browserKind == ManagedBrowserKind.Chrome)
                        {
                            AddForcedChromiumExt("ddkjiahejlhfcafbddmgiahcphecmpfh", BrowserExtensionParser.ChromeUpdateUrl);
                        }
                        else if (browserKind == ManagedBrowserKind.Edge)
                        {
                            AddForcedChromiumExt("odfafepnkmbhccpbejgmiehpchacaeak", BrowserExtensionParser.EdgeUpdateUrl);
                        }
                        else
                        {
                            AddForcedChromiumExt("cjpalhdlnbpafiamejdnhcphjbkeiagm", BrowserExtensionParser.ChromeUpdateUrl);
                        }
                        break;
                    case "Plucky Lite":
                        if (browserKind == ManagedBrowserKind.Edge)
                        {
                            AddForcedChromiumExt("mbiehjpcjnckjbpegnahbjgeddpmeigj", BrowserExtensionParser.EdgeUpdateUrl);
                        }
                        break;
                    case "AdGuard AdBlocker":
                        AddForcedChromiumExt(
                            browserKind == ManagedBrowserKind.Edge
                                ? "pdffkfellgipmhklpdmokmckkkfcopbh"
                                : "bgnkhhnnamicmpeenaelnjfhikgbkllg",
                            chromiumUpdateUrl);
                        break;
                    case "BlockSite":
                        AddForcedChromiumExt("eiimnmioipafcokbfikbljfdeojpcgbh", BrowserExtensionParser.ChromeUpdateUrl);
                        break;
                    case "Blocksi AI Web Filter":
                        AddForcedChromiumExt("celjchjgliegnlalhjegfcaacphgdkij", BrowserExtensionParser.ChromeUpdateUrl);
                        break;
                }
            }
            else if (parsed.ExtensionId is { } extId &&
                     parsed.UpdateUrl is { } updateUrl &&
                     (parsed.Store == ExtensionStoreKind.ChromeWebStore ||
                      (parsed.Store == ExtensionStoreKind.EdgeAddons && browserKind == ManagedBrowserKind.Edge)))
            {
                AddForcedChromiumExt(extId, updateUrl);
            }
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
            extSettingsJson);
    }

    public static string BuildFirefoxPoliciesJson(PolicyConfiguration config)
    {
        var bh = config.BrowserHardening;
        var wf = config.WebFilter;
        var policies = new Dictionary<string, object>(StringComparer.Ordinal);

        // Enforce DNSOverHTTPS regardless of ManagedBrowsersEnabled so Firefox cannot bypass Loopback DNS.
        if (config.Dns.Enabled)
        {
            policies["DNSOverHTTPS"] = new { Enabled = false, Locked = true };
        }
        else if (bh.ManagedBrowsersEnabled && bh.ForceBrowserDoH && !string.IsNullOrWhiteSpace(config.Dns.Provider.ServerUrl))
        {
            policies["DNSOverHTTPS"] = new
            {
                Enabled = true,
                ProviderURL = config.Dns.Provider.ServerUrl,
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
                policies["BlockAboutAddons"] = bh.BlockUnapprovedExtensions;
            }

            if (bh.DisableDeveloperTools)
            {
                policies["DisableDeveloperTools"] = true;
            }

            if (bh.DisableHistoryDeletion)
            {
                policies["DisableForgetButton"] = true;
            }

            var blockPatterns = new List<string>();
            foreach (var domain in wf.EffectiveBlockedDomains().OrderBy(x => x, StringComparer.OrdinalIgnoreCase).Take(1000))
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
                    Block = blockPatterns.Distinct(StringComparer.OrdinalIgnoreCase).Take(1000).ToArray(),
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

        var root = new Dictionary<string, object> { ["policies"] = policies };
        return JsonSerializer.Serialize(root, new JsonSerializerOptions { WriteIndented = true });
    }
}
