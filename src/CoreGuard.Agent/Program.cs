using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using Windows.Win32;
using Windows.Win32.UI.WindowsAndMessaging;

namespace CoreGuard.Agent;

/// <summary>
/// Interactive user-session (Session 1+) companion agent monitored by CoreGuard.Service.
/// Enforces single-instance Mutex per user session, hosts native COM UI Automation (IUIAutomation)
/// keyword/window scanning (honoring KeywordBlockingScope), WH_MOUSE_LL / WH_KEYBOARD_LL Settings Guard,
/// and 15s IPC heartbeats on a dedicated Win32 STA pump.
/// </summary>
internal static class Program
{
    private static readonly HashSet<string> BrowserProcessNames = new(
        ["chrome", "msedge", "brave", "firefox", "opera", "vivaldi", "arc", "zen", "waterfox", "librewolf"],
        StringComparer.OrdinalIgnoreCase);

    private static volatile PolicyConfiguration? _activePolicy;
    private static volatile CompiledKeywordMatcher? _keywordMatcher;

    [STAThread]
    private static void Main(string[] args)
    {
        // Prevent SessionAgentWatchdog from ever running duplicate agent instances in the same desktop session.
        using var singleInstance = new Mutex(initiallyOwned: true, @"Local\CoreGuard.Agent.SingleInstance", out var createdNew);
        if (!createdNew)
        {
            return;
        }

        using var cts = new CancellationTokenSource();
        AppDomain.CurrentDomain.ProcessExit += (_, _) => cts.Cancel();

        var ipc = new AgentIpcClient();
        var scanner = new ComUiAutomationScanner();

        using var inputHook = new SettingsInputHook(
            scanner,
            () => _activePolicy,
            evt => _ = ipc.ReportBlockedEventAsync(evt, cts.Token));

        try
        {
            inputHook.Install();
        }
        catch (Exception)
        {
            // Non-Windows or restricted desktop environment.
        }

        // Background policy sync + heartbeat + foreground window keyword scanner.
        _ = Task.Run(() => RunBackgroundLoopsAsync(ipc, scanner, cts.Token), cts.Token);

        // Win32 STA message loop required for WH_MOUSE_LL / WH_KEYBOARD_LL hooks.
        // GetMessage returns >0 for normal messages, 0 for WM_QUIT, and -1 on error.
        try
        {
            while (!cts.IsCancellationRequested && PInvoke.GetMessage(out MSG msg, default, 0, 0).Value > 0)
            {
                PInvoke.TranslateMessage(in msg);
                PInvoke.DispatchMessage(in msg);
            }
        }
        catch (Exception) when (cts.IsCancellationRequested)
        {
            // Clean exit.
        }
    }

    private static async Task RunBackgroundLoopsAsync(
        AgentIpcClient ipc,
        ComUiAutomationScanner scanner,
        CancellationToken ct)
    {
        var lastHeartbeatUtc = DateTimeOffset.MinValue;
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(750));

        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                var now = DateTimeOffset.UtcNow;
                if (now - lastHeartbeatUtc >= TimeSpan.FromSeconds(15))
                {
                    lastHeartbeatUtc = now;
                    await ipc.SendHeartbeatAsync(ct);

                    var snapshot = await ipc.FetchPolicySnapshotAsync(ct);
                    if (snapshot is not null)
                    {
                        _activePolicy = snapshot.Configuration;
                        _keywordMatcher = new CompiledKeywordMatcher(
                            snapshot.Configuration.WebFilter.BlockedKeywords,
                            snapshot.Configuration.WebFilter.IgnoredKeywords,
                            snapshot.Configuration.WebFilter.AllowedWebPatterns,
                            snapshot.Configuration.WebFilter.AllowlistExemptsKeywords);
                    }
                }

                var matcher = _keywordMatcher;
                var policy = _activePolicy;
                if (matcher is null || matcher.IsEmpty || policy is null)
                {
                    continue;
                }

                var fg = scanner.CaptureForegroundWindow();
                if (fg is null || PolicyConfiguration.IsProtectedFromBlocking(fg.ProcessName))
                {
                    continue;
                }

                // Honor KeywordScope.BrowsersOnly so non-browser apps aren't closed when scope is BrowsersOnly.
                if (policy.WebFilter.KeywordScope == KeywordBlockingScope.BrowsersOnly &&
                    !BrowserProcessNames.Contains(fg.ProcessName))
                {
                    continue;
                }

                var texts = policy.WebFilter.KeywordScope == KeywordBlockingScope.BrowsersAndWindowContent &&
                            !string.IsNullOrWhiteSpace(fg.FocusedElementText)
                    ? new[] { fg.WindowTitle, fg.FocusedElementText! }
                    : new[] { fg.WindowTitle };

                var hit = matcher.FindMatch(texts);
                if (hit is not null)
                {
                    scanner.CloseWindow(fg.WindowHandle);
                    await ipc.ReportBlockedEventAsync(new BlockedEventRecord(
                        Guid.NewGuid(),
                        DateTimeOffset.Now,
                        BlockedEventKind.KeywordMatch,
                        fg.ProcessName,
                        $"Closed window matching keyword \"{hit}\"."), ct);
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Shutdown cleanly.
        }
    }
}
