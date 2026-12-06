using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using Windows.Win32;
using Windows.Win32.UI.WindowsAndMessaging;

namespace CoreGuard.Agent;

/// <summary>
/// Interactive user-session (Session 1+) companion agent monitored by CoreGuard.Service.
/// Enforces verified single-instance per user session, hosts native COM UI Automation (IUIAutomation)
/// keyword/window scanning on a dedicated MTA thread, WH_MOUSE_LL / WH_KEYBOARD_LL Settings Guard
/// backed by lock-free O(1) hit-rect caches, and an independent IPC heartbeat/policy sync loop.
/// </summary>
internal static class Program
{
    private const uint WmSyncInputHook = 0x8000 + 1; // WM_APP + 1

    private static volatile PolicyConfiguration? _activePolicy;
    private static volatile CompiledKeywordMatcher? _keywordMatcher;

    [DllImport("user32.dll")]
    private static extern bool SetProcessDpiAwarenessContext(nint dpiContext);

    [STAThread]
    private static unsafe void Main(string[] args)
    {
        TryEnablePerMonitorV2Dpi();

        // Prevent duplicate agents in the same session, while resisting unprivileged Local\ Mutex squatting:
        // only exit if a genuine CoreGuard.Agent process is already alive in our SessionId.
        using var singleInstance = new Mutex(initiallyOwned: true, @"Local\CoreGuard.Agent.SingleInstance", out var createdNew);
        if (!createdNew && IsAnotherAgentRunningInCurrentSession())
        {
            return;
        }

        using var cts = new CancellationTokenSource();
        var hookThreadId = PInvoke.GetCurrentThreadId();
        EventHandler onProcessExit = (_, _) =>
        {
            try
            {
                cts.Cancel();
                PInvoke.PostThreadMessage(hookThreadId, PInvoke.WM_QUIT, default, default);
            }
            catch (ObjectDisposedException)
            {
                // Ignore race during final teardown.
            }
        };
        AppDomain.CurrentDomain.ProcessExit += onProcessExit;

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

        _ = Task.Run(() => DrainBlockedEventsAsync(eventChannel.Reader, ipc, cts.Token), cts.Token);
        _ = Task.Run(() => RunIpcSyncLoopAsync(ipc, hookThreadId, cts.Token), cts.Token);

        // Dedicated MTA scanner thread isolates COM UIA RCWs from both the STA hook pump and async IPC heartbeats.
        var scannerThread = new Thread(() => RunScannerLoop(eventChannel.Writer, scanner, cts.Token))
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
                if (msg.hwnd.IsNull && msg.message == WmSyncInputHook)
                {
                    try
                    {
                        if (_activePolicy?.Shields.ProtectSensitiveSettingsPanesWhenLocked == true)
                        {
                            inputHook.EnsureInstalled();
                        }
                        else
                        {
                            inputHook.SafeDispose();
                        }
                    }
                    catch (Exception)
                    {
                        // Non-Windows or restricted desktop environment.
                    }

                    continue;
                }

                if (msg.hwnd.IsNull && msg.message == PInvoke.WM_TIMER)
                {
                    try
                    {
                        if (_activePolicy?.Shields.ProtectSensitiveSettingsPanesWhenLocked == true)
                        {
                            inputHook.Reinstall();
                        }
                        else
                        {
                            inputHook.SafeDispose();
                        }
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
            AppDomain.CurrentDomain.ProcessExit -= onProcessExit;
            cts.Cancel();
            eventChannel.Writer.TryComplete();
            if (hookRefreshTimerId != 0)
            {
                PInvoke.KillTimer(default, hookRefreshTimerId);
            }
        }
    }

    private static void TryEnablePerMonitorV2Dpi()
    {
        try
        {
            SetProcessDpiAwarenessContext(new nint(-4)); // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
        }
        catch
        {
            // Manifest also configures PerMonitorV2 on Windows 10+.
        }
    }

    private static bool IsAnotherAgentRunningInCurrentSession()
    {
        try
        {
            using var current = Process.GetCurrentProcess();
            var myPid = current.Id;
            var mySession = current.SessionId;
            var myName = Path.GetFileNameWithoutExtension(Environment.ProcessPath ?? current.ProcessName);
            foreach (var proc in Process.GetProcessesByName(myName))
            {
                using (proc)
                {
                    if (proc.Id != myPid && proc.SessionId == mySession)
                    {
                        return true;
                    }
                }
            }
        }
        catch
        {
            // Ignore process enumeration error.
        }

        return false;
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
        catch (Exception ex)
        {
            Debug.WriteLine($"[CoreGuard.Agent] Blocked event drain error: {ex.Message}");
        }
    }

    private static async Task RunIpcSyncLoopAsync(AgentIpcClient ipc, uint hookThreadId, CancellationToken ct)
    {
        var isConnected = false;
        string? lastWebFilterJson = null;
        var lastRemoteKeywordsFingerprint = string.Empty;
        string[] cachedRemoteKeywords = [];
        bool? lastWantInputHook = null;

        while (!ct.IsCancellationRequested)
        {
            try
            {
                isConnected = await ipc.SendHeartbeatAsync(ct);
                if (isConnected)
                {
                    var snapshot = await ipc.FetchPolicySnapshotAsync(ct);
                    if (snapshot is not null)
                    {
                        _activePolicy = snapshot.Configuration;
                        var wantHook = snapshot.Configuration.Shields.ProtectSensitiveSettingsPanesWhenLocked;
                        if (wantHook != lastWantInputHook)
                        {
                            lastWantInputHook = wantHook;
                            try
                            {
                                PInvoke.PostThreadMessage(hookThreadId, WmSyncInputHook, default, default);
                            }
                            catch
                            {
                                // Ignore during teardown.
                            }
                        }
                        var remoteKeywords = snapshot.Configuration.RemoteLists.Enabled
                            ? await ipc.FetchRemoteKeywordsAsync(ct)
                            : [];
                        cachedRemoteKeywords = remoteKeywords;
                        var remoteFp = ComputeKeywordsFingerprint(remoteKeywords);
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
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                isConnected = false;
                Debug.WriteLine($"[CoreGuard.Agent] IPC sync error: {ex.Message}");
            }

            try
            {
                await Task.Delay(isConnected ? TimeSpan.FromSeconds(4) : TimeSpan.FromSeconds(2), ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
        }
    }

    private static string ComputeKeywordsFingerprint(string[] keywords)
    {
        if (keywords.Length == 0)
        {
            return string.Empty;
        }

        using var inc = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var kw in keywords)
        {
            inc.AppendData(Encoding.UTF8.GetBytes(kw));
            inc.AppendData([(byte)'\n']);
        }

        return $"{keywords.Length}:{Convert.ToHexString(inc.GetHashAndReset())}";
    }

    private static void RunScannerLoop(
        ChannelWriter<BlockedEventRecord> eventWriter,
        ComUiAutomationScanner scanner,
        CancellationToken ct)
    {
        var tabCloseAttempts = new Dictionary<(nint Hwnd, string HitKeyword), (string Title, int Attempts, long LastTickMs)>();
        long lastFullScanTickMs = 0;

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var policy = _activePolicy;
                if (policy?.Shields.ProtectSensitiveSettingsPanesWhenLocked == true)
                {
                    scanner.ProbeCursorElement(policy);
                }

                var loopNowMs = Environment.TickCount64;
                if (loopNowMs - lastFullScanTickMs >= 650)
                {
                    lastFullScanTickMs = loopNowMs;
                    if (policy is not null &&
                        scanner.TryEnforceActiveWindowRules(policy) is { } activeEnforce)
                    {
                        eventWriter.TryWrite(new BlockedEventRecord(
                            Guid.NewGuid(),
                            DateTimeOffset.Now,
                            BlockedEventKind.TamperAttempt,
                            activeEnforce.Target,
                            activeEnforce.Reason));
                    }

                var matcher = _keywordMatcher;
                if (matcher is not null && !matcher.IsEmpty && policy is not null)
                {
                    var includeFocusedText = policy.WebFilter.ScanTypedTextFields &&
                        policy.WebFilter.KeywordScope == KeywordBlockingScope.BrowsersAndWindowContent;
                    var fg = scanner.CaptureForegroundWindow(
                        includeFocusedText,
                        shouldSkipUia: (name, exePath) =>
                            PolicyConfiguration.IsProtectedFromBlocking(name) ||
                            WebFilterPolicy.IsTrustedScannerProcess(name, exePath, policy.WebFilter),
                        scanBrowserAddressBar: true,
                        includeFocusedTextForBrowsers: policy.WebFilter.ScanTypedTextFields);

                    if (fg is not null &&
                        !PolicyConfiguration.IsProtectedFromBlocking(fg.ProcessName) &&
                        !WebFilterPolicy.IsTrustedScannerProcess(fg.ProcessName, fg.ExecutablePath, policy.WebFilter))
                    {
                        var isBrowser = ComUiAutomationScanner.BrowserProcessNames.Contains(fg.ProcessName);
                        if (policy.WebFilter.KeywordScope != KeywordBlockingScope.BrowsersOnly || isBrowser)
                        {
                            var textList = new List<string>(3) { fg.WindowTitle };
                            if (isBrowser && !string.IsNullOrWhiteSpace(fg.BrowserAddressBarUrl))
                            {
                                textList.Add(fg.BrowserAddressBarUrl);
                            }

                            if (policy.WebFilter.ScanTypedTextFields &&
                                (includeFocusedText || isBrowser) &&
                                !string.IsNullOrWhiteSpace(fg.FocusedElementText))
                            {
                                textList.Add(fg.FocusedElementText);
                            }

                            var hit = matcher.FindMatch(textList);
                            if (hit is not null)
                            {
                                if (isBrowser)
                                {
                                    var nowMs = Environment.TickCount64;
                                    var key = (fg.WindowHandle, hit.ToLowerInvariant());
                                    if (tabCloseAttempts.TryGetValue(key, out var prev))
                                    {
                                        if (nowMs - prev.LastTickMs >= 3_000)
                                        {
                                            var sameTitle = string.Equals(prev.Title, fg.WindowTitle, StringComparison.Ordinal);
                                            var attempts = sameTitle ? prev.Attempts + 1 : 1;
                                            if (attempts > 2)
                                            {
                                                if (scanner.CloseWindow(fg.WindowHandle))
                                                {
                                                    tabCloseAttempts.Remove(key);
                                                    eventWriter.TryWrite(new BlockedEventRecord(
                                                        Guid.NewGuid(),
                                                        DateTimeOffset.Now,
                                                        BlockedEventKind.KeywordMatch,
                                                        fg.ProcessName,
                                                        $"Closed browser window matching keyword \"{hit}\"."));
                                                }
                                            }
                                            else
                                            {
                                                scanner.CloseBrowserTab(fg.WindowHandle);
                                                tabCloseAttempts[key] = (fg.WindowTitle, attempts, nowMs);
                                                eventWriter.TryWrite(new BlockedEventRecord(
                                                    Guid.NewGuid(),
                                                    DateTimeOffset.Now,
                                                    BlockedEventKind.KeywordMatch,
                                                    fg.ProcessName,
                                                    $"Closed browser tab matching keyword \"{hit}\"."));
                                            }
                                        }
                                    }
                                    else
                                    {
                                        if (tabCloseAttempts.Count >= 64)
                                        {
                                            tabCloseAttempts.Clear();
                                        }

                                        scanner.CloseBrowserTab(fg.WindowHandle);
                                        tabCloseAttempts[key] = (fg.WindowTitle, 1, nowMs);
                                        eventWriter.TryWrite(new BlockedEventRecord(
                                            Guid.NewGuid(),
                                            DateTimeOffset.Now,
                                            BlockedEventKind.KeywordMatch,
                                            fg.ProcessName,
                                            $"Closed browser tab matching keyword \"{hit}\"."));
                                    }
                                }
                                else if (scanner.CloseWindow(fg.WindowHandle))
                                {
                                    eventWriter.TryWrite(new BlockedEventRecord(
                                        Guid.NewGuid(),
                                        DateTimeOffset.Now,
                                        BlockedEventKind.KeywordMatch,
                                        fg.ProcessName,
                                        $"Closed window matching keyword \"{hit}\"."));
                                }
                            }
                        }
                    }
                }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"[CoreGuard.Agent] Scanner loop error: {ex.Message}");
            }

            var waitMs = _activePolicy?.Shields.ProtectSensitiveSettingsPanesWhenLocked == true ? 120 : 750;
            if (ct.WaitHandle.WaitOne(waitMs))
            {
                break;
            }
        }
    }
}
