using System.Buffers;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Security;

public sealed record ParsedSettingsRule(
    string RawRule,
    SettingsControlLockMode Mode,
    string TargetTerm,
    string? LockedValue = null,
    string? ProcessName = null);

public sealed record SettingsUiElementInfo(
    string ProcessName,
    string WindowTitle,
    string? ElementName,
    string? AutomationId,
    string? ControlType,
    bool? ToggleIsOn = null,
    string? CurrentValue = null);

public sealed record SettingsGuardDecision(
    bool BlockInput,
    bool CloseWindow,
    string? MatchedRule,
    string? Reason);

public sealed record ElementPickerTarget(
    string ProcessName,
    string ControlType,
    string? AutomationId,
    string ElementName,
    SettingsControlLockMode Mode,
    string? LockedValue = null)
{
    public string ToRuleString() => SettingsGuardRules.EncodeRule(Mode, ElementName, LockedValue);
}

/// <summary>
/// Pure rule parser, Windows SettingsPageVisibility URI builder, and 0ms UI-interaction evaluator.
/// Mirrors CoreGuard for macOS Screen Time / Settings rules and Element Picker semantics.
/// </summary>
public static class SettingsGuardRules
{
    private static readonly Dictionary<string, string[]> RuleToSettingsUris = new(StringComparer.OrdinalIgnoreCase)
    {
        ["date & time"] = ["dateandtime", "regionformatting"],
        ["date and time"] = ["dateandtime", "regionformatting"],
        ["set time automatically"] = ["dateandtime"],
        ["set time and date automatically"] = ["dateandtime"],
        ["proxy"] = ["network-proxy"],
        ["internet properties"] = ["network-proxy"],
        ["vpn"] = ["network-vpn"],
        ["wifi & ethernet"] = ["network-wifisettings", "network-ethernet"],
        ["network connections"] = ["network-vpn", "network-wifisettings", "network-ethernet"],
        ["other users"] = ["accounts-otherusers", "accounts-family"],
        ["users & groups"] = ["accounts-otherusers", "accounts-family"],
        ["recovery"] = ["recovery"],
        ["windows update"] = ["windowsupdate"],
        ["apps & features"] = ["appsfeatures"],
        ["startup disk"] = ["recovery"],
        ["sharing"] = ["network-mobilehotspot", "crossdevice"],
        ["windows defender"] = ["windowsdefender"]
    };

    /// <summary>
    /// Builds the HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\SettingsPageVisibility
    /// string (e.g. "hide:dateandtime;network-proxy;network-vpn;accounts-otherusers;recovery").
    /// Returns null when no pages should be hidden.
    /// </summary>
    public static string? BuildSettingsPageVisibilityValue(PolicyConfiguration config)
    {
        var shields = config.Shields;
        if (!shields.ProtectSensitiveSettingsPanesWhenLocked &&
            !shields.SystemTimeAndAuthProtectionEnabled &&
            !shields.ProtectRecoveryAndBootEntryWhenLocked)
        {
            return null;
        }

        var uris = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (shields.ProtectRecoveryAndBootEntryWhenLocked)
        {
            uris.Add("recovery");
        }

        if (shields.SystemTimeAndAuthProtectionEnabled)
        {
            var hasSpecificTimeToggleRule = shields.ProtectSensitiveSettingsPanesWhenLocked &&
                shields.BlockedSettingsItems.Any(r =>
                {
                    var p = ParseRule(r);
                    return p is not null &&
                           string.IsNullOrWhiteSpace(p.ProcessName) &&
                           p.Mode == SettingsControlLockMode.LockOn &&
                           (string.Equals(p.TargetTerm, "set time automatically", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(p.TargetTerm, "set time and date automatically", StringComparison.OrdinalIgnoreCase));
                });

            if (!hasSpecificTimeToggleRule)
            {
                uris.Add("dateandtime");
            }
        }

        if (shields.ProtectSensitiveSettingsPanesWhenLocked)
        {
            foreach (var raw in shields.BlockedSettingsItems)
            {
                var parsed = ParseRule(raw);
                if (parsed is null ||
                    !string.IsNullOrWhiteSpace(parsed.ProcessName) ||
                    parsed.Mode is not (SettingsControlLockMode.Block or SettingsControlLockMode.TrapClose))
                {
                    // Control-level rules (LockOn/LockOff/LockValue) and app-scoped rules must keep
                    // Windows Settings pages openable so only explicit Settings-page blocks hide URIs.
                    continue;
                }

                if (RuleToSettingsUris.TryGetValue(parsed.TargetTerm, out var mapped))
                {
                    uris.UnionWith(mapped);
                }
                else if (parsed.TargetTerm.StartsWith("ms-settings:", StringComparison.OrdinalIgnoreCase))
                {
                    var page = parsed.TargetTerm["ms-settings:".Length..].Trim();
                    if (!string.IsNullOrEmpty(page))
                    {
                        uris.Add(page);
                    }
                }
            }
        }

        if (uris.Count == 0)
        {
            return null;
        }

        var ordered = uris.OrderBy(u => u, StringComparer.OrdinalIgnoreCase);
        return "hide:" + string.Join(';', ordered);
    }

    public static string EncodeRule(
        SettingsControlLockMode mode,
        string targetTerm,
        string? lockedValue = null,
        string? processName = null)
    {
        var cleanedTarget = targetTerm.Trim().ToLowerInvariant();
        var cleanProc = NormalizeProcessToken(processName);
        var procSuffix = string.IsNullOrEmpty(cleanProc) ? string.Empty : $"@{cleanProc}";
        return mode switch
        {
            SettingsControlLockMode.Block => string.IsNullOrEmpty(procSuffix) ? cleanedTarget : $"block{procSuffix}:{cleanedTarget}",
            SettingsControlLockMode.LockOn => $"lock_on{procSuffix}:{cleanedTarget}",
            SettingsControlLockMode.LockOff => $"lock_off{procSuffix}:{cleanedTarget}",
            SettingsControlLockMode.TrapClose => $"trap_close{procSuffix}:{cleanedTarget}",
            SettingsControlLockMode.LockValue => $"lock_value{procSuffix}:{cleanedTarget}={(lockedValue ?? string.Empty).Trim().ToLowerInvariant()}",
            _ => cleanedTarget
        };
    }

    public static HashSet<string> GetMonitoredCustomProcesses(ShieldProtectionPolicy shields)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!shields.ProtectSensitiveSettingsPanesWhenLocked)
        {
            return result;
        }

        foreach (var raw in shields.BlockedSettingsItems)
        {
            var parsed = ParseRule(raw);
            if (!string.IsNullOrWhiteSpace(parsed?.ProcessName))
            {
                result.Add(parsed.ProcessName!);
            }
        }

        return result;
    }

    public static ParsedSettingsRule? ParseRule(string rawRule)
    {
        var trimmed = rawRule.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return null;
        }

        var lower = trimmed.ToLowerInvariant();
        var colon = lower.IndexOf(':');
        if (colon > 0)
        {
            var prefix = lower[..colon].Trim();
            var rest = lower[(colon + 1)..].Trim();

            string modeToken = prefix;
            string? procName = null;
            var at = prefix.IndexOf('@');
            if (at > 0)
            {
                modeToken = prefix[..at].Trim();
                procName = NormalizeProcessToken(prefix[(at + 1)..]);
                if (string.IsNullOrEmpty(procName))
                {
                    procName = null;
                }
            }

            switch (modeToken)
            {
                case "lock_on":
                    return string.IsNullOrEmpty(rest) ? null : new ParsedSettingsRule(trimmed, SettingsControlLockMode.LockOn, rest, null, procName);
                case "lock_off":
                    return string.IsNullOrEmpty(rest) ? null : new ParsedSettingsRule(trimmed, SettingsControlLockMode.LockOff, rest, null, procName);
                case "trap_close":
                case "trapclose":
                    return string.IsNullOrEmpty(rest) ? null : new ParsedSettingsRule(trimmed, SettingsControlLockMode.TrapClose, rest, null, procName);
                case "lock_value":
                {
                    var eq = rest.IndexOf('=');
                    if (eq <= 0)
                    {
                        return null;
                    }

                    var term = rest[..eq].Trim();
                    var val = rest[(eq + 1)..].Trim();
                    return string.IsNullOrEmpty(term) ? null : new ParsedSettingsRule(trimmed, SettingsControlLockMode.LockValue, term, val, procName);
                }
                case "block":
                    return string.IsNullOrEmpty(rest) ? null : new ParsedSettingsRule(trimmed, SettingsControlLockMode.Block, rest, null, procName);
            }
        }

        return new ParsedSettingsRule(trimmed, SettingsControlLockMode.Block, lower);
    }

    public static bool HasLockOnTimeRule(ShieldProtectionPolicy shields)
    {
        foreach (var rawRule in shields.BlockedSettingsItems)
        {
            var parsed = ParseRule(rawRule);
            if (parsed is not null &&
                parsed.Mode == SettingsControlLockMode.LockOn &&
                parsed.TargetTerm.Contains("time", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static string NormalizeCompact(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        if (value.Length <= 512)
        {
            Span<char> buf = stackalloc char[value.Length];
            var len = 0;
            foreach (var ch in value)
            {
                if (char.IsLetterOrDigit(ch))
                {
                    buf[len++] = char.ToLowerInvariant(ch);
                }
            }

            return new string(buf[..len]);
        }

        var rented = ArrayPool<char>.Shared.Rent(value.Length);
        try
        {
            var len = 0;
            foreach (var ch in value)
            {
                if (char.IsLetterOrDigit(ch))
                {
                    rented[len++] = char.ToLowerInvariant(ch);
                }
            }

            return new string(rented, 0, len);
        }
        finally
        {
            ArrayPool<char>.Shared.Return(rented);
        }
    }

    public static bool IsSettingsHostProcess(string? processName)
    {
        var token = NormalizeProcessToken(processName);
        return token is "systemsettings" or "applicationframehost" or "control" or "rundll32" or "mmc";
    }

    public static string NormalizeProcessToken(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return string.Empty;
        }

        var token = processName.Trim().ToLowerInvariant();
        if (token.EndsWith(".exe", StringComparison.Ordinal))
        {
            token = token[..^4];
        }

        return token;
    }

    /// <summary>
    /// Evaluates a mouse click or keyboard activation against a UI Automation element in Windows Settings
    /// or any user-picked Element Picker target.
    /// </summary>
    public static SettingsGuardDecision EvaluateUiInteraction(
        SettingsUiElementInfo element,
        ShieldProtectionPolicy shields,
        bool isEnforcementActive)
    {
        if (!isEnforcementActive || !shields.ProtectSensitiveSettingsPanesWhenLocked)
        {
            return new SettingsGuardDecision(false, false, null, null);
        }

        var controlHaystacks = new[]
        {
            element.ElementName,
            element.AutomationId
        }
        .Where(s => !string.IsNullOrWhiteSpace(s))
        .Select(s => s!.Trim().ToLowerInvariant())
        .ToArray();

        var pageHaystacks = new[]
        {
            element.ElementName,
            element.AutomationId,
            element.WindowTitle
        }
        .Where(s => !string.IsNullOrWhiteSpace(s))
        .Select(s => s!.Trim().ToLowerInvariant())
        .ToArray();

        if (pageHaystacks.Length == 0)
        {
            return new SettingsGuardDecision(false, false, null, null);
        }

        var elementProc = NormalizeProcessToken(element.ProcessName);
        var isSettingsHost = IsSettingsHostProcess(elementProc);
        foreach (var rawRule in shields.BlockedSettingsItems)
        {
            var rule = ParseRule(rawRule);
            if (rule is null)
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(rule.ProcessName))
            {
                if (!string.Equals(rule.ProcessName, elementProc, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
            }
            else if (!isSettingsHost)
            {
                continue;
            }

            // Only unscoped Windows Settings page rules (e.g. "proxy", "vpn", "date & time") or explicit TrapClose rules
            // match WindowTitle. App-scoped Block rules (e.g. block@msedge:Sign in) target a specific control and must
            // NEVER match WindowTitle or lock the entire browser window/keyboard when the tab title contains that text.
            var matchesWindowTitle =
                rule.Mode == SettingsControlLockMode.TrapClose ||
                (rule.Mode == SettingsControlLockMode.Block && string.IsNullOrWhiteSpace(rule.ProcessName));
            var haystacks = matchesWindowTitle ? pageHaystacks : controlHaystacks;

            var compactTarget = NormalizeCompact(rule.TargetTerm);
            var matched = haystacks.Any(h => h.Contains(rule.TargetTerm, StringComparison.Ordinal));
            if (!matched && !string.IsNullOrEmpty(compactTarget) && !string.IsNullOrWhiteSpace(element.AutomationId))
            {
                matched = NormalizeCompact(element.AutomationId).Contains(compactTarget, StringComparison.Ordinal);
            }

            if (haystacks.Length == 0 || !matched)
            {
                continue;
            }

            switch (rule.Mode)
            {
                case SettingsControlLockMode.Block:
                    return new SettingsGuardDecision(true, false, rule.RawRule, $"Blocked settings control matching '{rule.TargetTerm}'.");

                case SettingsControlLockMode.TrapClose:
                    return new SettingsGuardDecision(true, true, rule.RawRule, $"Trap-closed restricted settings control '{rule.TargetTerm}'.");

                case SettingsControlLockMode.LockOn:
                    // Block interaction ONLY if toggle is already ON (or state unknown); allow turning it back ON!
                    if (element.ToggleIsOn is null or true)
                    {
                        return new SettingsGuardDecision(true, false, rule.RawRule, $"Control '{rule.TargetTerm}' is locked ON.");
                    }

                    return new SettingsGuardDecision(false, false, null, null);

                case SettingsControlLockMode.LockOff:
                    // Block interaction ONLY if toggle is already OFF (or state unknown); allow turning it back OFF!
                    if (element.ToggleIsOn is null or false)
                    {
                        return new SettingsGuardDecision(true, false, rule.RawRule, $"Control '{rule.TargetTerm}' is locked OFF.");
                    }

                    return new SettingsGuardDecision(false, false, null, null);

                case SettingsControlLockMode.LockValue:
                    var curVal = element.CurrentValue?.Trim().ToLowerInvariant();
                    if (string.IsNullOrEmpty(curVal) ||
                        string.Equals(curVal, rule.LockedValue, StringComparison.Ordinal))
                    {
                        return new SettingsGuardDecision(true, false, rule.RawRule, $"Control '{rule.TargetTerm}' is locked to '{rule.LockedValue}'.");
                    }

                    // Current value doesn't match desired locked value -> allow user to restore it.
                    return new SettingsGuardDecision(false, false, null, null);
            }
        }

        return new SettingsGuardDecision(false, false, null, null);
    }
}
