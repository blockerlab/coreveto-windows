using CoreGuard.Core.Models;

namespace CoreGuard.Core.Security;

public sealed record ParsedSettingsRule(
    string RawRule,
    SettingsControlLockMode Mode,
    string TargetTerm,
    string? LockedValue = null);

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
        ["set time automatically"] = ["dateandtime"],
        ["set time and date automatically"] = ["dateandtime"],
        ["proxy"] = ["network-proxy"],
        ["vpn"] = ["network-vpn"],
        ["other users"] = ["accounts-otherusers", "accounts-family"],
        ["users & groups"] = ["accounts-otherusers", "accounts-family"],
        ["recovery"] = ["recovery"],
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
                           p.Mode is SettingsControlLockMode.LockOn or SettingsControlLockMode.LockOff or SettingsControlLockMode.LockValue &&
                           p.TargetTerm.Contains("time", StringComparison.OrdinalIgnoreCase);
                });

            if (!hasSpecificTimeToggleRule)
            {
                uris.Add("dateandtime");
            }
        }

        if (shields.ProtectSensitiveSettingsPanesWhenLocked)
        {
            if (config.Dns.Enabled)
            {
                uris.Add("network-proxy");
                uris.Add("network-vpn");
            }

            if (shields.DemoteAdminWhileLocked)
            {
                uris.Add("accounts-otherusers");
                uris.Add("recovery");
            }

            foreach (var raw in shields.BlockedSettingsItems)
            {
                var parsed = ParseRule(raw);
                if (parsed is null || parsed.Mode is not (SettingsControlLockMode.Block or SettingsControlLockMode.TrapClose))
                {
                    // Control-level rules (LockOn/LockOff/LockValue) must keep the parent Settings page openable
                    // so the user can still restore a toggle back ON or view unrelated settings on the same page.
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

    public static string EncodeRule(SettingsControlLockMode mode, string targetTerm, string? lockedValue = null)
    {
        var cleanedTarget = targetTerm.Trim().ToLowerInvariant();
        return mode switch
        {
            SettingsControlLockMode.Block => cleanedTarget,
            SettingsControlLockMode.LockOn => $"lock_on:{cleanedTarget}",
            SettingsControlLockMode.LockOff => $"lock_off:{cleanedTarget}",
            SettingsControlLockMode.TrapClose => $"trap_close:{cleanedTarget}",
            SettingsControlLockMode.LockValue => $"lock_value:{cleanedTarget}={(lockedValue ?? string.Empty).Trim().ToLowerInvariant()}",
            _ => cleanedTarget
        };
    }

    public static ParsedSettingsRule? ParseRule(string rawRule)
    {
        var trimmed = rawRule.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return null;
        }

        var lower = trimmed.ToLowerInvariant();

        if (lower.StartsWith("lock_on:", StringComparison.Ordinal))
        {
            var term = lower["lock_on:".Length..].Trim();
            return string.IsNullOrEmpty(term) ? null : new ParsedSettingsRule(trimmed, SettingsControlLockMode.LockOn, term);
        }

        if (lower.StartsWith("lock_off:", StringComparison.Ordinal))
        {
            var term = lower["lock_off:".Length..].Trim();
            return string.IsNullOrEmpty(term) ? null : new ParsedSettingsRule(trimmed, SettingsControlLockMode.LockOff, term);
        }

        if (lower.StartsWith("trap_close:", StringComparison.Ordinal))
        {
            var term = lower["trap_close:".Length..].Trim();
            return string.IsNullOrEmpty(term) ? null : new ParsedSettingsRule(trimmed, SettingsControlLockMode.TrapClose, term);
        }

        if (lower.StartsWith("lock_value:", StringComparison.Ordinal))
        {
            var body = lower["lock_value:".Length..].Trim();
            var eq = body.IndexOf('=');
            if (eq <= 0)
            {
                return null;
            }

            var term = body[..eq].Trim();
            var val = body[(eq + 1)..].Trim();
            return string.IsNullOrEmpty(term) ? null : new ParsedSettingsRule(trimmed, SettingsControlLockMode.LockValue, term, val);
        }

        if (lower.StartsWith("block:", StringComparison.Ordinal))
        {
            var term = lower["block:".Length..].Trim();
            return string.IsNullOrEmpty(term) ? null : new ParsedSettingsRule(trimmed, SettingsControlLockMode.Block, term);
        }

        return new ParsedSettingsRule(trimmed, SettingsControlLockMode.Block, lower);
    }

    /// <summary>
    /// Evaluates a mouse click or keyboard activation against a UI Automation element in Windows Settings
    /// or a user-picked Element Picker target.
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

        foreach (var rawRule in shields.BlockedSettingsItems)
        {
            var rule = ParseRule(rawRule);
            if (rule is null)
            {
                continue;
            }

            // Control-level rules (LockOn/LockOff/LockValue) must only match the targeted control itself
            // (ElementName or AutomationId), never WindowTitle, or unrelated toggles on the same page get blocked.
            var haystacks = rule.Mode is SettingsControlLockMode.Block or SettingsControlLockMode.TrapClose
                ? pageHaystacks
                : controlHaystacks;

            if (haystacks.Length == 0 || !haystacks.Any(h => h.Contains(rule.TargetTerm, StringComparison.Ordinal)))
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
