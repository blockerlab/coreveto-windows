using System.Text.Json;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Browsers;

public sealed record ExpectedForcedExtension(
    string RawToken,
    string ExtensionId,
    string DisplayName,
    DateTimeOffset? AddedAtUtc);

public sealed record BrowserExtensionViolation(
    string BrowserKind,
    string BrowserDisplayName,
    string ProfileName,
    string ExtensionId,
    string ExtensionDisplayName,
    string Detail);

public sealed record BrowserExtensionWatchdogResult(
    IReadOnlyList<BrowserExtensionTamperAlert> ActiveAlerts,
    IReadOnlySet<string> BrowserKindsToTerminate,
    IReadOnlyList<BrowserExtensionTamperAlert> NewlyExpiredAlerts);

/// <summary>
/// Pure cross-platform evaluator for multi-profile Chromium (Preferences + Secure Preferences + manifest)
/// and Firefox (extensions.json) forced-extension integrity with launch, install, and termination grace windows.
/// </summary>
public static class BrowserExtensionWatchdogEvaluator
{
    public static readonly TimeSpan DefaultLaunchGrace = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan DefaultExtensionInstallGrace = TimeSpan.FromSeconds(300);
    public static readonly TimeSpan DefaultTerminationGrace = TimeSpan.FromSeconds(10);

    public static IReadOnlyList<ExpectedForcedExtension> ResolveExpectedExtensions(
        BrowserHardeningPolicy bh,
        ManagedBrowserKind browserKind)
    {
        var list = new List<ExpectedForcedExtension>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in bh.ForcedExtensions)
        {
            var parsed = BrowserExtensionParser.Parse(raw);
            if (parsed is null)
            {
                continue;
            }

            bh.ForcedExtensionAddedAtUtc.TryGetValue(raw, out var addedAt);
            DateTimeOffset? addedNullable = addedAt == default ? null : addedAt;

            void Add(string id, string displayName)
            {
                var norm = id.Trim().ToLowerInvariant();
                if (norm.Length > 0 && seen.Add(norm))
                {
                    list.Add(new ExpectedForcedExtension(raw, norm, displayName, addedNullable));
                }
            }

            if (browserKind == ManagedBrowserKind.Firefox)
            {
                if (parsed.Store == ExtensionStoreKind.BuiltInPreset && parsed.FriendlyName == "CoreVeto")
                {
                    Add(BrowserExtensionParser.CoreVetoFirefoxExtensionId, "CoreVeto");
                }
                else if (parsed.Store == ExtensionStoreKind.BuiltInPreset &&
                         parsed.FriendlyName is "uBlock Origin" or "uBlock Origin Lite")
                {
                    Add("uBlock0@raymondhill.net", "uBlock Origin");
                }
                else if (parsed.Store == ExtensionStoreKind.BuiltInPreset &&
                         parsed.FriendlyName == "AdGuard AdBlocker")
                {
                    Add("adguardadblocker@adguard.com", "AdGuard AdBlocker");
                }
                else if (parsed.Store == ExtensionStoreKind.FirefoxAddons &&
                         !string.IsNullOrWhiteSpace(parsed.ExtensionId))
                {
                    Add(parsed.ExtensionId!, parsed.FriendlyName ?? raw);
                }
            }
            else if (parsed.Store == ExtensionStoreKind.BuiltInPreset)
            {
                var presetName = parsed.FriendlyName ?? raw;
                switch (parsed.FriendlyName)
                {
                    case "CoreVeto":
                        Add(
                            browserKind == ManagedBrowserKind.Edge
                                ? BrowserExtensionParser.CoreVetoEdgeExtensionId
                                : BrowserExtensionParser.CoreVetoChromeExtensionId,
                            presetName);
                        break;
                    case "uBlock Origin Lite":
                        Add(
                            browserKind == ManagedBrowserKind.Edge
                                ? BrowserExtensionParser.UBlockOriginLiteEdgeExtensionId
                                : BrowserExtensionParser.UBlockOriginLiteChromeExtensionId,
                            presetName);
                        break;
                    case "uBlock Origin":
                        var uboId = browserKind switch
                        {
                            ManagedBrowserKind.Chrome => BrowserExtensionParser.UBlockOriginLiteChromeExtensionId,
                            ManagedBrowserKind.Edge => "odfafepnkmbhccpbejgmiehpchacaeak",
                            _ => "cjpalhdlnbpafiamejdnhcphjbkeiagm"
                        };
                        Add(uboId, presetName);
                        break;
                    case "Plucky Lite":
                        if (browserKind == ManagedBrowserKind.Edge)
                        {
                            Add("mbiehjpcjnckjbpegnahbjgeddpmeigj", presetName);
                        }
                        break;
                    case "AdGuard AdBlocker":
                        Add(
                            browserKind == ManagedBrowserKind.Edge
                                ? BrowserExtensionParser.AdGuardEdgeExtensionId
                                : BrowserExtensionParser.AdGuardChromeExtensionId,
                            presetName);
                        break;
                    case "BlockSite":
                        Add("eiimnmioipafcokbfikbljfdeojpcgbh", presetName);
                        break;
                    case "Blocksi AI Web Filter":
                        Add("celjchjgliegnlalhjegfcaacphgdkij", presetName);
                        break;
                }
            }
            else if (!string.IsNullOrWhiteSpace(parsed.ExtensionId) &&
                     BrowserExtensionParser.IsValidChromiumExtensionId(parsed.ExtensionId) &&
                     (parsed.Store == ExtensionStoreKind.ChromeWebStore ||
                      (parsed.Store == ExtensionStoreKind.EdgeAddons && browserKind == ManagedBrowserKind.Edge) ||
                      (parsed.Store == ExtensionStoreKind.Custom && parsed.UpdateUrl is null)))
            {
                Add(parsed.ExtensionId!, parsed.FriendlyName ?? raw);
            }
        }

        return list;
    }

    public static IReadOnlyList<BrowserExtensionViolation> InspectChromiumMergedPreferences(
        string browserKind,
        string browserDisplayName,
        string profileName,
        string? preferencesJson,
        string? securePreferencesJson,
        IReadOnlyList<ExpectedForcedExtension> expected,
        Func<string, bool> hasValidManifest)
    {
        if (expected.Count == 0)
        {
            return [];
        }

        var merged = new Dictionary<string, (int? State, bool HasDisableReasons)>(StringComparer.OrdinalIgnoreCase);
        MergeChromiumSettingsJson(preferencesJson, merged);
        MergeChromiumSettingsJson(securePreferencesJson, merged);

        var violations = new List<BrowserExtensionViolation>();
        foreach (var ext in expected)
        {
            if (!merged.TryGetValue(ext.ExtensionId, out var entry))
            {
                violations.Add(new BrowserExtensionViolation(
                    browserKind,
                    browserDisplayName,
                    profileName,
                    ext.ExtensionId,
                    ext.DisplayName,
                    $"Required extension '{ext.DisplayName}' is missing from profile '{profileName}'."));
                continue;
            }

            if (entry.State != 1)
            {
                violations.Add(new BrowserExtensionViolation(
                    browserKind,
                    browserDisplayName,
                    profileName,
                    ext.ExtensionId,
                    ext.DisplayName,
                    $"Required extension '{ext.DisplayName}' is disabled (state={entry.State?.ToString() ?? "unset"}) in profile '{profileName}'."));
                continue;
            }

            if (entry.HasDisableReasons)
            {
                violations.Add(new BrowserExtensionViolation(
                    browserKind,
                    browserDisplayName,
                    profileName,
                    ext.ExtensionId,
                    ext.DisplayName,
                    $"Required extension '{ext.DisplayName}' has active disable reasons in profile '{profileName}'."));
                continue;
            }

            if (!hasValidManifest(ext.ExtensionId))
            {
                violations.Add(new BrowserExtensionViolation(
                    browserKind,
                    browserDisplayName,
                    profileName,
                    ext.ExtensionId,
                    ext.DisplayName,
                    $"Required extension '{ext.DisplayName}' files are missing or corrupted in profile '{profileName}'."));
            }
        }

        return violations;
    }

    private static void MergeChromiumSettingsJson(
        string? json,
        Dictionary<string, (int? State, bool HasDisableReasons)> target)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return;
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("extensions", out var extensionsElem) ||
                extensionsElem.ValueKind != JsonValueKind.Object ||
                !extensionsElem.TryGetProperty("settings", out var settingsElem) ||
                settingsElem.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            foreach (var prop in settingsElem.EnumerateObject())
            {
                if (prop.Value.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var key = prop.Name.Trim().ToLowerInvariant();
                if (key.Length == 0)
                {
                    continue;
                }

                int? state = null;
                if (prop.Value.TryGetProperty("state", out var stateElem) &&
                    stateElem.ValueKind == JsonValueKind.Number &&
                    stateElem.TryGetInt32(out var parsedState))
                {
                    state = parsedState;
                }

                var hasDisableReasons = false;
                if (prop.Value.TryGetProperty("disable_reasons", out var drElem))
                {
                    if (drElem.ValueKind == JsonValueKind.Array && drElem.GetArrayLength() > 0)
                    {
                        hasDisableReasons = true;
                    }
                    else if (drElem.ValueKind == JsonValueKind.Number && drElem.TryGetInt64(out var drBits) && drBits != 0)
                    {
                        hasDisableReasons = true;
                    }
                }

                target[key] = (state, hasDisableReasons);
            }
        }
        catch (JsonException)
        {
            // Malformed preferences JSON is handled safely as no override from this file.
        }
    }

    public static IReadOnlyList<BrowserExtensionViolation> InspectFirefoxExtensionsJson(
        string browserKind,
        string browserDisplayName,
        string profileName,
        string? extensionsJson,
        IReadOnlyList<ExpectedForcedExtension> expected)
    {
        if (expected.Count == 0 || string.IsNullOrWhiteSpace(extensionsJson))
        {
            return [];
        }

        try
        {
            using var doc = JsonDocument.Parse(extensionsJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("addons", out var addonsElem) ||
                addonsElem.ValueKind != JsonValueKind.Array)
            {
                return [];
            }

            var addons = addonsElem.EnumerateArray()
                .Where(e => e.ValueKind == JsonValueKind.Object)
                .ToList();

            var violations = new List<BrowserExtensionViolation>();
            foreach (var ext in expected)
            {
                JsonElement? match = null;
                foreach (var addon in addons)
                {
                    var id = addon.TryGetProperty("id", out var idElem) && idElem.ValueKind == JsonValueKind.String
                        ? idElem.GetString()?.Trim().ToLowerInvariant()
                        : null;
                    if (string.Equals(id, ext.ExtensionId, StringComparison.OrdinalIgnoreCase))
                    {
                        match = addon;
                        break;
                    }

                    // Slug fallback for AMO identifiers without '@'.
                    if (!ext.ExtensionId.Contains('@'))
                    {
                        var sourceUri = addon.TryGetProperty("sourceURI", out var su) && su.ValueKind == JsonValueKind.String
                            ? su.GetString()
                            : null;
                        var localeName = addon.TryGetProperty("defaultLocale", out var dl) &&
                                         dl.ValueKind == JsonValueKind.Object &&
                                         dl.TryGetProperty("name", out var dn) &&
                                         dn.ValueKind == JsonValueKind.String
                            ? dn.GetString()
                            : null;
                        if ((!string.IsNullOrWhiteSpace(sourceUri) &&
                             sourceUri.Contains(ext.ExtensionId, StringComparison.OrdinalIgnoreCase)) ||
                            (!string.IsNullOrWhiteSpace(localeName) &&
                             string.Equals(localeName.Trim(), ext.DisplayName.Trim(), StringComparison.OrdinalIgnoreCase)))
                        {
                            match = addon;
                            break;
                        }
                    }
                }

                if (match is not { } m)
                {
                    violations.Add(new BrowserExtensionViolation(
                        browserKind,
                        browserDisplayName,
                        profileName,
                        ext.ExtensionId,
                        ext.DisplayName,
                        $"Required extension '{ext.DisplayName}' is missing from Firefox profile '{profileName}'."));
                    continue;
                }

                var active = m.TryGetProperty("active", out var actElem) && actElem.ValueKind == JsonValueKind.True;
                var userDisabled = m.TryGetProperty("userDisabled", out var udElem) && udElem.ValueKind == JsonValueKind.True;
                var appDisabled = m.TryGetProperty("appDisabled", out var adElem) && adElem.ValueKind == JsonValueKind.True;

                if (!active || userDisabled || appDisabled)
                {
                    violations.Add(new BrowserExtensionViolation(
                        browserKind,
                        browserDisplayName,
                        profileName,
                        ext.ExtensionId,
                        ext.DisplayName,
                        $"Required extension '{ext.DisplayName}' is disabled in Firefox profile '{profileName}'."));
                }
            }

            return violations;
        }
        catch (JsonException)
        {
            return [];
        }
    }
}

/// <summary>
/// Stateful countdown tracker applying launch, install, and 10s termination grace periods.
/// </summary>
public sealed class BrowserExtensionWatchdogTracker
{
    private readonly Dictionary<string, DateTimeOffset> _firstDetectedAtByAlertId = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _expiredAlertIds = new(StringComparer.OrdinalIgnoreCase);

    public TimeSpan LaunchGrace { get; init; } = BrowserExtensionWatchdogEvaluator.DefaultLaunchGrace;
    public TimeSpan ExtensionInstallGrace { get; init; } = BrowserExtensionWatchdogEvaluator.DefaultExtensionInstallGrace;
    public TimeSpan TerminationGrace { get; init; } = BrowserExtensionWatchdogEvaluator.DefaultTerminationGrace;

    public BrowserExtensionWatchdogResult Evaluate(
        IReadOnlyList<BrowserExtensionViolation> rawViolations,
        IReadOnlyDictionary<string, DateTimeOffset> browserEarliestStartUtc,
        IReadOnlyDictionary<string, DateTimeOffset?> extensionAddedAtById,
        DateTimeOffset now)
    {
        var activeAlertIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var alerts = new List<BrowserExtensionTamperAlert>();
        var toTerminate = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var newlyExpired = new List<BrowserExtensionTamperAlert>();

        foreach (var v in rawViolations)
        {
            if (browserEarliestStartUtc.TryGetValue(v.BrowserKind, out var startedAt) &&
                now - startedAt < LaunchGrace)
            {
                continue;
            }

            if (extensionAddedAtById.TryGetValue(v.ExtensionId, out var addedAt) &&
                addedAt is { } added &&
                now - added < ExtensionInstallGrace)
            {
                continue;
            }

            var id = $"{v.BrowserKind}:{v.ProfileName}:{v.ExtensionId}";
            activeAlertIds.Add(id);
            if (!_firstDetectedAtByAlertId.TryGetValue(id, out var firstDetected))
            {
                firstDetected = now;
                _firstDetectedAtByAlertId[id] = firstDetected;
            }

            var willCloseAt = firstDetected + TerminationGrace;
            var alert = new BrowserExtensionTamperAlert(
                id,
                v.BrowserKind,
                v.BrowserDisplayName,
                v.ProfileName,
                v.ExtensionId,
                v.ExtensionDisplayName,
                v.Detail,
                firstDetected,
                willCloseAt);
            alerts.Add(alert);

            if (now >= willCloseAt)
            {
                toTerminate.Add(v.BrowserKind);
                if (_expiredAlertIds.Add(id))
                {
                    newlyExpired.Add(alert);
                }
            }
        }

        var staleIds = _firstDetectedAtByAlertId.Keys
            .Where(k => !activeAlertIds.Contains(k))
            .ToArray();
        foreach (var stale in staleIds)
        {
            _firstDetectedAtByAlertId.Remove(stale);
            _expiredAlertIds.Remove(stale);
        }

        return new BrowserExtensionWatchdogResult(alerts, toTerminate, newlyExpired);
    }

    public void Reset()
    {
        _firstDetectedAtByAlertId.Clear();
        _expiredAlertIds.Clear();
    }
}
