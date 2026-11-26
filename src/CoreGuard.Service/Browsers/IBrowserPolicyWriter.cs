using CoreGuard.Core.Models;

namespace CoreGuard.Service.Browsers;

/// <summary>
/// Applies enterprise browser policies across:
/// - Chrome (HKLM\SOFTWARE\Policies\Google\Chrome)
/// - Edge (HKLM\SOFTWARE\Policies\Microsoft\Edge)
/// - Brave (HKLM\SOFTWARE\Policies\BraveSoftware\Brave)
/// - Firefox (C:\Program Files\Mozilla Firefox\distribution\policies.json)
/// Must respect Chromium's 1,000-entry URLBlocklist limit and Store-only forced extension rules on non-domain PCs.
/// </summary>
public interface IBrowserPolicyWriter
{
    Task ApplyAsync(
        BrowserHardeningPolicy browserPolicy,
        WebFilterPolicy webFilter,
        CancellationToken cancellationToken);
}
