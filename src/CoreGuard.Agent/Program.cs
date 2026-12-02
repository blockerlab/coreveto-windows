using System.Text.Json;
using System.Threading.Channels;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using Windows.Win32;
using Windows.Win32.UI.WindowsAndMessaging;

namespace CoreGuard.Agent;

/// <summary>
/// Interactive user-session (Session 1+) companion agent monitored by CoreGuard.Service.
/// Enforces single-instance Mutex per user session, hosts native COM UI Automation (IUIAutomation)
/// keyword/window scanning (honoring KeywordBlockingScope), WH_MOUSE_LL / WH_KEYBOARD_LL Settings Guard,
/// and adaptive IPC heartbeats on a dedicated Win32 STA pump.
/// </summary>
internal static class Program
{
    private static readonly HashSet<string> BrowserProcessNames = new(
        ["chrome", "msedge", "brave", "firefox", "opera", "vivaldi", "arc", "zen", "waterfox", "librewolf"],
        StringComparer.OrdinalIgnoreCase);

    private static volatile PolicyConfiguration? _activePolicy;
    private static volatile CompiledKeywordMatcher? _keywordMatcher;

    [STAThread]
    private static unsafe void Main(string[] args)
    {
        // Prevent SessionAgentWatchdog from ever running duplicate agent instances in the same desktop session.
        using var singleInstance = new Mutex(initiallyOwned: true, @"Local\CoreGuard.Agent.SingleInstance", out var createdNew);
        if (!createdNew)
        {
            return;
        }

        using var cts = new CancellationTokenSource();
        var hookThreadId = PInvoke.GetCurrentThreadId();
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            cts.Cancel();
            PInvoke.PostThreadMessage(hookThreadId, PInvoke.WM_QUIT, default, default);
        };

        var ipc = new AgentIpcClient();
        var scanner = new ComUiAutomationScanner();
        var eventChannel = Channel.CreateUnbounded<BlockedEventRecord>(new UnboundedChannelOptions
        {
            SingleReader = true
        });

        using var inputHook = new SettingsInputHook(
            scanner,
            () => _activePolicy,
            evt => eventChannel.Writer.TryWrite(evt));

        try
        {
            inputHook.Install();
        }
        catch (Exception)
        {
            // Non-Windows or restricted desktop environment.
        }

        _ = Task.Run(() => DrainBlockedEventsAsync(eventChannel.Reader, ipc, cts.Token), cts.Token);

        // Dedicated MTA scanner thread isolates COM UIA RCWs from the STA low-level hook pump.
        var scannerThread = new Thread(() => RunBackgroundLoopsAsync(ipc, scanner, cts.Token).GetAwaiter().GetResult())
        {
            IsBackground = true,
            Name = "CoreGuard.Agent.Scanner"
        };
        scannerThread.SetApartmentState(ApartmentState.MTA);
        scannerThread.Start();

        var hookRefreshTimerId = PInvoke.SetTimer(default, 0, 60_000, null);

        // Win32 STA message loop required for WH_MOUSE_LL / WH_KEYBOARD_LL hooks.
        // GetMessage returns >0 for normal messages, 0 for WM_QUIT, and -1 on error.
        try
        {
            while (!cts.IsCancellationRequested && PInvoke.GetMessage(out MSG msg, default, 0, 0).Value > 0)
            {
                if (msg.hwnd.IsNull && msg.message == PInvoke.WM_TIMER)
                {
                    try
                    {
                        inputHook.Reinstall();
                    }
                    catch (Exception)
                    {
                        // Best-effort hook watchdog refresh.
                    }

                    continue;
                }

                PInvoke.TranslateMessage(in msg);
                PInvoke.DispatchMessage(in msg);
            }
        }
        catch (Exception) when (cts.IsCancellationRequested)
        {
            // Clean exit.
        }
        finally
        {
            eventChannel.Writer.TryComplete();
            if (hookRefreshTimerId != 0)
            {
                PInvoke.KillTimer(default, hookRefreshTimerId);
            }
        }
    }

    private static async Task DrainBlockedEventsAsync(
        ChannelReader<BlockedEventRecord> reader,
        AgentIpcClient ipc,
        CancellationToken ct)
    {
        try
        {
            await foreach (var evt in reader.ReadAllAsync(ct))
            {
                await ipc.ReportBlockedEventAsync(evt, ct);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Shutdown cleanly.
        }
    }

    private static async Task RunBackgroundLoopsAsync(
        AgentIpcClient ipc,
        ComUiAutomationScanner scanner,
        CancellationToken ct)
    {
        var lastHeartbeatUtc = DateTimeOffset.MinValue;
        var isConnected = false;
        string? lastWebFilterJson = null;
        var lastRemoteKeywordsFingerprint = string.Empty;
        string[] cachedRemoteKeywords = [];
        var tabCloseAttempts = new Dictionary<nint, (string Title, int Attempts, long LastTickMs)>();
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(750));

        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                var now = DateTimeOffset.UtcNow;
                var syncInterval = isConnected ? TimeSpan.FromSeconds(4) : TimeSpan.FromSeconds(2);
                if (now - lastHeartbeatUtc >= syncInterval)
                {
                    lastHeartbeatUtc = now;
                    isConnected = await ipc.SendHeartbeatAsync(ct);

                    if (isConnected)
                    {
                        var snapshot = await ipc.FetchPolicySnapshotAsync(ct);
                        if (snapshot is not null)
                        {
                            _activePolicy = snapshot.Configuration;
                            var remoteKeywords = snapshot.Configuration.RemoteLists.Enabled
                                ? await ipc.FetchRemoteKeywordsAsync(ct)
                                : [];
                            cachedRemoteKeywords = remoteKeywords;
                            var remoteFp = remoteKeywords.Length == 0
                                ? string.Empty
                                : $"{remoteKeywords.Length}:{remoteKeywords[0]}:{remoteKeywords[^1]}";
                            var webFilterJson = JsonSerializer.Serialize(snapshot.Configuration.WebFilter, PolicyEngineJson.Options);

                            if (!string.Equals(webFilterJson, lastWebFilterJson, StringComparison.Ordinal) ||
                                !string.Equals(remoteFp, lastRemoteKeywordsFingerprint, StringComparison.Ordinal))
                            {
                                lastWebFilterJson = webFilterJson;
                                lastRemoteKeywordsFingerprint = remoteFp;
                                var combinedKeywords = new HashSet<string>(
                                    snapshot.Configuration.WebFilter.BlockedKeywords,
                                    StringComparer.OrdinalIgnoreCase);
                                combinedKeywords.UnionWith(cachedRemoteKeywords);

                                _keywordMatcher = new CompiledKeywordMatcher(
                                    combinedKeywords,
                                    snapshot.Configuration.WebFilter.IgnoredKeywords,
                                    snapshot.Configuration.WebFilter.AllowedWebPatterns,
                                    snapshot.Configuration.WebFilter.AllowlistExemptsKeywords);
                            }
                        }
                    }
                }

                var policy = _activePolicy;
                if (policy is not null &&
                    scanner.TryEnforceActiveWindowRules(policy) is { } activeEnforce)
                {
                    await ipc.ReportBlockedEventAsync(new BlockedEventRecord(
                        Guid.NewGuid(),
                        DateTimeOffset.Now,
                        BlockedEventKind.TamperAttempt,
                        activeEnforce.Target,
                        activeEnforce.Reason), ct);
                }

                var matcher = _keywordMatcher;
                if (matcher is null || matcher.IsEmpty || policy is null)
                {
                    continue;
                }

                var includeFocusedText = policy.WebFilter.ScanTypedTextFields &&
                    policy.WebFilter.KeywordScope == KeywordBlockingScope.BrowsersAndWindowContent;
                var fg = scanner.CaptureForegroundWindow(
                    includeFocusedText,
                    shouldSkipUia: (name, exePath) =>
                        PolicyConfiguration.IsProtectedFromBlocking(name) ||
                        WebFilterPolicy.IsTrustedScannerProcess(name, exePath, policy.WebFilter),
                    scanBrowserAddressBar: true);
                if (fg is null ||
                    PolicyConfiguration.IsProtectedFromBlocking(fg.ProcessName) ||
                    WebFilterPolicy.IsTrustedScannerProcess(fg.ProcessName, fg.ExecutablePath, policy.WebFilter))
                {
                    continue;
                }

                var isBrowser = BrowserProcessNames.Contains(fg.ProcessName);

                // Honor KeywordScope.BrowsersOnly so non-browser apps aren't closed when scope is BrowsersOnly.
                if (policy.WebFilter.KeywordScope == KeywordBlockingScope.BrowsersOnly && !isBrowser)
                {
                    continue;
                }

                var textList = new List<string>(3) { fg.WindowTitle };
                if (isBrowser && !string.IsNullOrWhiteSpace(fg.BrowserAddressBarUrl))
                {
                    textList.Add(fg.BrowserAddressBarUrl);
                }

                if (policy.WebFilter.ScanTypedTextFields && (includeFocusedText || isBrowser) && !string.IsNullOrWhiteSpace(fg.FocusedElementText))
                {
                    textList.Add(fg.FocusedElementText);
                }

                var hit = matcher.FindMatch(textList);
                if (hit is null)
                {
                    continue;
                }

                if (isBrowser)
                {
                    var nowMs = Environment.TickCount64;
                    if (tabCloseAttempts.TryGetValue(fg.WindowHandle, out var prev))
                    {
                        if (nowMs - prev.LastTickMs < 3_000)
                        {
                            continue;
                        }

                        var sameTitle = string.Equals(prev.Title, fg.WindowTitle, StringComparison.Ordinal);
                        var attempts = sameTitle ? prev.Attempts + 1 : 1;
                        if (attempts > 2)
                        {
                            scanner.CloseWindow(fg.WindowHandle);
                            tabCloseAttempts.Remove(fg.WindowHandle);
                            await ipc.ReportBlockedEventAsync(new BlockedEventRecord(
                                Guid.NewGuid(),
                                DateTimeOffset.Now,
                                BlockedEventKind.KeywordMatch,
                                fg.ProcessName,
                                $"Closed browser window matching keyword \"{hit}\"."), ct);
                            continue;
                        }

                        scanner.CloseBrowserTab(fg.WindowHandle);
                        tabCloseAttempts[fg.WindowHandle] = (fg.WindowTitle, attempts, nowMs);
                    }
                    else
                    {
                        if (tabCloseAttempts.Count >= 64)
                        {
                            tabCloseAttempts.Clear();
                        }

                        scanner.CloseBrowserTab(fg.WindowHandle);
                        tabCloseAttempts[fg.WindowHandle] = (fg.WindowTitle, 1, nowMs);
                    }

                    await ipc.ReportBlockedEventAsync(new BlockedEventRecord(
                        Guid.NewGuid(),
                        DateTimeOffset.Now,
                        BlockedEventKind.KeywordMatch,
                        fg.ProcessName,
                        $"Closed browser tab matching keyword \"{hit}\"."), ct);
                }
                else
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
