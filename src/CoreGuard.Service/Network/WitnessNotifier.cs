using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using CoreGuard.Core.Security;
using Microsoft.Extensions.Logging;

namespace CoreGuard.Service.Network;

/// <summary>
/// Opt-in, HTTPS-only, metadata-only Witness webhook notifier.
/// Never transmits browsing history, URLs, domains, keywords, or local reflection notes.
/// </summary>
public sealed class WitnessNotifier(ILogger<WitnessNotifier> logger) : IDisposable
{
    private static readonly TimeSpan TamperThrottleWindow = TimeSpan.FromMinutes(5);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastTamperAlertUtc =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly HttpClient _http = new(new HttpClientHandler
    {
        UseCookies = false,
        AllowAutoRedirect = false
    })
    {
        Timeout = TimeSpan.FromSeconds(10)
    };

    public async Task<(bool Ok, string Message)> SendEventAsync(
        AccountabilitySettings settings,
        string eventKind,
        string summary,
        string priority = "default",
        CancellationToken cancellationToken = default)
    {
        if (!settings.HasWitnessWebhook)
        {
            return (false, "No Witness webhook configured.");
        }

        return await PostWebhookAsync(settings.WitnessWebhookUrl!, eventKind, summary, priority, cancellationToken);
    }

    public Task<(bool Ok, string Message)> SendTamperEventThrottledAsync(
        AccountabilitySettings settings,
        string throttleKey,
        string summary,
        CancellationToken cancellationToken = default)
    {
        if (!settings.HasWitnessWebhook || !settings.WitnessNotifyOnTamper)
        {
            return Task.FromResult((false, "Tamper alerts disabled."));
        }

        var now = DateTimeOffset.UtcNow;
        var key = string.IsNullOrWhiteSpace(throttleKey) ? "tamper" : throttleKey.Trim();
        if (_lastTamperAlertUtc.TryGetValue(key, out var last) && (now - last) < TamperThrottleWindow)
        {
            return Task.FromResult((false, "Tamper alert throttled."));
        }

        _lastTamperAlertUtc[key] = now;
        return SendEventAsync(settings, "Tamper Attempt", summary, "high", cancellationToken);
    }

    public Task<(bool Ok, string Message)> SendTestPingAsync(
        string webhookUrl,
        CancellationToken cancellationToken = default) =>
        PostWebhookAsync(webhookUrl, "Test Ping", "CoreVeto Windows Witness webhook verified.", "default", cancellationToken);

    private async Task<(bool Ok, string Message)> PostWebhookAsync(
        string rawUrl,
        string eventKind,
        string summary,
        string priority,
        CancellationToken cancellationToken)
    {
        if (!WitnessWebhookValidator.ValidateHttpsUrl(rawUrl, out var url, out var error))
        {
            return (false, error);
        }

        var uri = new Uri(url);
        var isNtfy = uri.Host.Contains("ntfy", StringComparison.OrdinalIgnoreCase);

        using var req = new HttpRequestMessage(HttpMethod.Post, uri);
        req.Headers.UserAgent.ParseAdd("CoreVeto-Windows-Witness/1.8.0");

        if (isNtfy)
        {
            req.Headers.TryAddWithoutValidation("Title", $"CoreVeto Windows - {eventKind}");
            req.Headers.TryAddWithoutValidation("Priority", priority);
            req.Content = new StringContent(summary, Encoding.UTF8, "text/plain");
        }
        else
        {
            var payload = WitnessWebhookValidator.BuildJsonWebhookPayload(eventKind, summary, DateTimeOffset.UtcNow);
            req.Content = new StringContent(payload, Encoding.UTF8, "application/json");
        }

        try
        {
            using var resp = await _http.SendAsync(req, cancellationToken);
            if (resp.IsSuccessStatusCode)
            {
                return (true, $"Witness alert delivered (HTTP {(int)resp.StatusCode}).");
            }

            logger.LogWarning("Witness webhook returned HTTP {Status}.", (int)resp.StatusCode);
            return (false, $"Witness webhook returned HTTP {(int)resp.StatusCode}.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            logger.LogWarning(ex, "Witness webhook request failed.");
            return (false, $"Witness webhook failed: {ex.Message}");
        }
    }

    public void Dispose() => _http.Dispose();
}
