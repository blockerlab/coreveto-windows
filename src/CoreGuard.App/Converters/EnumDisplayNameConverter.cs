using System.Globalization;
using System.Windows.Data;
using CoreGuard.App.Services;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;

namespace CoreGuard.App.Converters;

/// <summary>
/// Converts CoreGuard enum values into plain-English labels for ComboBoxes while keeping two-way enum bindings intact.
/// </summary>
public sealed class EnumDisplayNameConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        FirewallMode.Standard => "Standard (DNS Filter + SafeSearch)",
        FirewallMode.StrictAntiBypass => "Strict Anti-Bypass (Block Direct DNS & QUIC/VPN Bypass)",
        FirewallMode.AllowlistOnly => "Allowlist-Only (Allowed Domains + LAN Only)",
        FirewallMode.InternetBlackout => "Full Internet Blackout (LAN Only)",

        CommandPromptLockMode.Off => "Off (Allow Command Prompt & Scripts)",
        CommandPromptLockMode.BlockInteractiveAllowScripts => "Block Interactive Prompt Only (Allow .bat/.cmd Scripts)",
        CommandPromptLockMode.BlockAll => "Block All (Interactive Prompt & .bat/.cmd Scripts)",

        AppLockerEnforcementMode.Off => "Off (Use Real-Time App Blocker Only)",
        AppLockerEnforcementMode.AuditOnly => "Audit Only (Log Violations, Do Not Block)",
        AppLockerEnforcementMode.Enforce => "Enforce (Enterprise / Education Pre-Launch Block)",

        SearchEngineEnforcementMode.Unrestricted => "Enforce SafeSearch Only (Allow All Search Engines)",
        SearchEngineEnforcementMode.BlockAlternativeEngines => "SafeSearch + Block Unsupported Alternative Search Engines",
        SearchEngineEnforcementMode.StrictAllowlist => "Strict Search Allowlist (Approved Engines Only)",

        KeywordBlockingScope.BrowsersOnly => "Browsers Only (Pages, Titles & Address Bars)",
        KeywordBlockingScope.BrowsersAndApps => "Browsers (Pages & URLs) + Desktop App Titles",
        KeywordBlockingScope.BrowsersAndWindowContent => "Browsers & All Desktop Apps (Visible Content, Recommended)",

        AppProtectionMode.Off => "Off (Explicit Blocks & Shields Only)",
        AppProtectionMode.SmartProtection => "Smart Protection (Recommended)",
        AppProtectionMode.StrictLockdown => "Strict Lockdown (Approved Apps Only)",

        UnknownSignedAppHandling.KeepOffline => "Keep Unknown Signed Apps Offline (Recommended)",
        UnknownSignedAppHandling.BlockCompletely => "Block All Unknown Apps Completely",

        NewAppGuardMode.Off => "Off (Allow Unblocked Apps Immediately)",
        NewAppGuardMode.DelayBeforeLaunch => "Quarantine & Approve New Apps (Recommended)",
        NewAppGuardMode.LockCompletely => "Block All Unknown New Apps Immediately",

        GuardEnforcementMode.Off => "Off",
        GuardEnforcementMode.AuditLearning => "Learning Mode (Dry-Run Audit — Zero Kills)",
        GuardEnforcementMode.Enforce => "Enforce (Active Blocking)",

        UnsignedEnforcementScope.HighRiskAndMotwOnly => "Tier 1: Downloads, Temp, USB, Network & Internet Files (Recommended)",
        UnsignedEnforcementScope.HighRiskMotwAndUserAppData => "Tier 2: High-Risk + User AppData & Profile Folders",
        UnsignedEnforcementScope.AllNonSystemPaths => "Tier 3: Legacy Strict (All Non-System Paths — Caution)",

        AuditLearningWindowPreset.Hours24 => "24 Hours (Recommended)",
        AuditLearningWindowPreset.Hours72 => "72 Hours",
        AuditLearningWindowPreset.Manual => "Manual (Stay in Learning Mode Until Switched)",

        AppTrustScope.MsixPackage => "MSIX Store Package",
        AppTrustScope.InstallFolder => "Dedicated Install Folder",
        AppTrustScope.PublisherAndProduct => "Publisher + Product",
        AppTrustScope.ExactBinaryHash => "Exact Binary Hash (SHA-256)",
        AppTrustScope.PublisherGlobal => "Global Publisher Certificate",

        SignatureVerificationStatus.Valid => "Valid Signature",
        SignatureVerificationStatus.Unsigned => "Unsigned",
        SignatureVerificationStatus.Tampered => "Tampered / Untrusted Signature",
        SignatureVerificationStatus.IndeterminateIoError => "I/O Locked (Indeterminate — Spared)",
        SignatureVerificationStatus.Unknown => "Not Inspected",

        AppIdentityRuleMode.AutoSmartIdentity => "Recommended Auto (Publisher + Path)",
        AppIdentityRuleMode.PublisherSignature => "Publisher Signature (signer:...)",
        AppIdentityRuleMode.ExactSha256Hash => "Exact File Hash (sha256:...)",
        AppIdentityRuleMode.InstallFolderPath => "Install Folder Path (path:...)",
        AppIdentityRuleMode.AppNameAndMetadata => "App Name & Metadata",

        FolderProtectionMode.PreventFolderDeleteAllowAppWrites => "Protect Folder Only (Apps Can Write Inside)",
        FolderProtectionMode.PreserveContentsAppendFriendly => "Append-Only Lock (Allow New Files, Lock Existing)",
        FolderProtectionMode.StrictImmutableVault => "Read-Only Vault (Prevent Renaming, Edits & Deletion)",

        BlockNotificationMode.Off => "Off (Silent)",
        BlockNotificationMode.Compact => "Compact Toast",
        BlockNotificationMode.Detailed => "Detailed Toast",

        CliSelfProtectionLevel.Balanced => "Balanced (Recommended — Blocks Tamper Commands Only)",
        CliSelfProtectionLevel.Strict => "Strict (Blocks Encoded Scripts & Risky Tools)",

        YouTubeRestrictionMode.Unrestricted => "Off (Normal YouTube)",
        YouTubeRestrictionMode.Moderate => "Moderate Restricted Mode",
        YouTubeRestrictionMode.Strict => "Strict Restricted Mode",

        SettingsControlLockMode.Block => "Block / Close Control or Page",
        SettingsControlLockMode.LockOn => "Lock Switch ON (Auto-Restore)",
        SettingsControlLockMode.LockOff => "Lock Switch OFF (Auto-Restore)",
        SettingsControlLockMode.LockValue => "Lock Exact Value (Auto-Restore)",
        SettingsControlLockMode.TrapClose => "Trap & Close Window Immediately",

        DnsOverrideKind.Cname => "CNAME Alias",
        DnsOverrideKind.StaticIp => "Static IP",

        MixedServiceScope.Off => "Off",
        MixedServiceScope.AppAndWeb => "App & Web",
        MixedServiceScope.AppOnly => "App Only",
        MixedServiceScope.WebOnly => "Web Only",

        AuditActionKind.AppliedImmediately => "Applied Immediately",
        AuditActionKind.QueuedPending => "Queued (Cooldown)",
        AuditActionKind.ConfirmedPending => "Confirmed After Cooldown",
        AuditActionKind.OverriddenWithPasscode => "Overridden via Passcode",
        AuditActionKind.OverrideFailedInvalidPasscode => "Failed Passcode Attempt",
        AuditActionKind.CancelledPending => "Cancelled",
        AuditActionKind.ExpiredPending => "Expired",
        AuditActionKind.TamperDefended => "Tamper Attempt Defended",
        AuditActionKind.TamperAttempt => "Tamper Attempt",
        AuditActionKind.UninstallAuthorized => "Uninstall Authorized",

        BlockedEventKind.ProcessTerminated => "App Blocked",
        BlockedEventKind.KeywordMatch => "Content Blocked",
        BlockedEventKind.TamperAttempt => "Tamper Blocked",
        BlockedEventKind.DnsBlocked => "DNS Blocked",
        BlockedEventKind.AppNetworkBlocked => "Blocked from internet",

        null => string.Empty,
        _ => value.ToString() ?? string.Empty
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}
