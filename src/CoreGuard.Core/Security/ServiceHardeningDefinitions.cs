namespace CoreGuard.Core.Security;

/// <summary>
/// SDDL templates and SafeBoot registry definitions for CoreGuard.Service anti-tamper hardening.
/// </summary>
public static class ServiceHardeningDefinitions
{
    /// <summary>
    /// Hardened service DACL:
    /// - SY (LocalSystem): Full Control (CCDCLCSWRPWPDTLOCRSDRCWDWO)
    /// - BA (Builtin Administrators): Query/Start/Enumerate/ReadControl only (CCLCSWRPLORC) — NO STOP, DELETE, CHANGE_CONFIG, WRITE_DAC, WRITE_OWNER
    /// - IU (Interactive Users): Query Status/Config only (CCLCSWLO)
    /// </summary>
    public const string HardenedServiceSddl =
        "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLORC;;;BA)(A;;CCLCSWLO;;;IU)";

    /// <summary>
    /// Standard restorable service DACL applied when hardening is disabled or uninstall is authorized.
    /// </summary>
    public const string StandardServiceSddl =
        "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLO;;;IU)";

    public const string SafeBootMinimalKeyPath =
        $@"SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\{CoreGuardConstants.ServiceName}";

    public const string SafeBootNetworkKeyPath =
        $@"SYSTEM\CurrentControlSet\Control\SafeBoot\Network\{CoreGuardConstants.ServiceName}";
}
