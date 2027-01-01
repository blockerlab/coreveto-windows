using CoreGuard.Core.Models;

namespace CoreGuard.Service.Browsers;

/// <summary>
/// Applies enterprise browser policies across:
/// - Chrome (HKLM\SOFTWARE\Policies\Google\Chrome)
/// - Edge (HKLM\SOFTWARE\Policies\Microsoft\Edge)
/// - Brave (HKLM\SOFTWARE\Policies\BraveSoftware\Brave)
/// - Firefox (C:\Program Files\Mozilla Firefox\distribution\policies.json)
/// Also manages Windows DNSClient DisableSmartNameResolution to stop SMHNR leaks.
/// </summary>
public interface IBrowserPolicyWriter
{
    Task ApplyAsync(
        PolicyConfiguration config,
        CancellationToken cancellationToken,
        IReadOnlyCollection<string>? remoteKeywords = null,
        IReadOnlyCollection<string>? remoteDomains = null);
}
