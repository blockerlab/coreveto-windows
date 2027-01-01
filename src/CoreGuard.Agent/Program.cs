using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Ipc;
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
    private const uint WmSyncFrozenScreen = 0x8000 + 2; // WM_APP + 2

    private static volatile PolicyConfiguration? _activePolicy;
    private static volatile CompiledKeywordMatcher? _keywordMatcher;
    private static volatile FrozenScreenSnapshot? _activeFrozenScreen;
    private static readonly WindowsBrainTier2 _windowsBrainTier2 = new();

    [StructLayout(LayoutKind.Sequential)]
    private struct LASTINPUTINFO
    {
        public uint cbSize;
        public uint dwTime;
    }

    [DllImport("user32.dll")]
    private static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

    private static bool IsUserActiveWithinTwoMinutes()
    {
        try
        {
            var lii = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<LASTINPUTINFO>() };
            if (!GetLastInputInfo(ref lii))
            {
                return true;
            }

            var idleMs = unchecked((uint)Environment.TickCount - lii.dwTime);
            return idleMs < 120_000;
        }
        catch
        {
            return true;
        }
    }

    [DllImport("user32.dll")]
    private static extern bool SetProcessDpiAwarenessContext(nint dpiContext);

    [DllImport("user32.dll")]
    private static extern bool IsDialogMessageW(nint hDlg, ref MSG lpMsg);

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
        using var frozenOverlay = new FrozenScreenOverlayController(
            passcode => ipc.UnlockFrozenScreenAsync(passcode, cts.Token),
            onUnlockedOnSta: () =>
            {
                _activeFrozenScreen = FrozenScreenSnapshot.Inactive;
                inputHook.IsFrozenScreenActive = false;
                if (_activePolicy?.Shields.ProtectSensitiveSettingsPanesWhenLocked != true)
                {
                    inputHook.SafeDispose();
                }
            });

        _ = Task.Run(() => DrainBlockedEventsAsync(eventChannel.Reader, ipc, cts.Token), cts.Token);
        _ = Task.Run(() => RunIpcSyncLoopAsync(ipc, hookThreadId, cts.Token), cts.Token);

        // Dedicated MTA scanner thread isolates COM UIA RCWs from both the STA hook pump and async IPC heartbeats.
        var scannerThread = new Thread(() => RunScannerLoop(eventChannel.Writer, scanner, ipc, cts.Token))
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
                        var wantHook = _activePolicy?.Shields.ProtectSensitiveSettingsPanesWhenLocked == true ||
                                       _activeFrozenScreen?.IsActive == true;
                        inputHook.IsFrozenScreenActive = _activeFrozenScreen?.IsActive == true;
                        if (wantHook)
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

                if (msg.hwnd.IsNull && msg.message == WmSyncFrozenScreen)
                {
                    try
                    {
                        var frozen = _activeFrozenScreen;
                        var isFrozen = frozen?.IsActive == true;
                        inputHook.IsFrozenScreenActive = isFrozen;
                        frozenOverlay.UpdateSnapshot(frozen);
                        if (isFrozen || _activePolicy?.Shields.ProtectSensitiveSettingsPanesWhenLocked == true)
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
                        // Best-effort Frozen Screen overlay sync.
                    }

                    continue;
                }

                if (msg.hwnd.IsNull && msg.message == PInvoke.WM_TIMER)
                {
                    try
                    {
                        var wantHook = _activePolicy?.Shields.ProtectSensitiveSettingsPanesWhenLocked == true ||
                                       _activeFrozenScreen?.IsActive == true;
                        inputHook.IsFrozenScreenActive = _activeFrozenScreen?.IsActive == true;
                        if (_activeFrozenScreen?.IsActive == true)
                        {
                            frozenOverlay.UpdateSnapshot(_activeFrozenScreen);
                        }

                        if (wantHook)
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

                if (frozenOverlay.PrimaryWindow != nint.Zero)
                {
                    if (msg.message == 0x0100 && msg.wParam.Value == 0x0D)
                    {
                        frozenOverlay.TriggerUnlockFromEnterKey();
                        continue;
                    }

                    if (IsDialogMessageW(frozenOverlay.PrimaryWindow, ref msg))
                    {
                        continue;
                    }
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
            frozenOverlay.HideAll();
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
        long lastRemoteKeywordsVersion = -1;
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

                        var status = await ipc.FetchServiceStatusAsync(ct);
                        _activeFrozenScreen = status?.FrozenScreen;
                        try
                        {
                            PInvoke.PostThreadMessage(hookThreadId, WmSyncFrozenScreen, default, default);
                        }
                        catch
                        {
                            // Ignore during teardown.
                        }

                        var remoteKeywordsChanged = false;
                        if (!snapshot.Configuration.RemoteLists.Enabled)
                        {
                            if (lastRemoteKeywordsVersion != -1 || cachedRemoteKeywords.Length > 0)
                            {
                                lastRemoteKeywordsVersion = -1;
                                cachedRemoteKeywords = [];
                                remoteKeywordsChanged = true;
                            }
                        }
                        else
                        {
                            var serverKwVersion = status?.RemoteKeywordsVersion ?? -2;
                            if (status is null || serverKwVersion != lastRemoteKeywordsVersion)
                            {
                                var fetched = await ipc.FetchRemoteKeywordsAsync(ct);
                                if (fetched is not null)
                                {
                                    cachedRemoteKeywords = fetched;
                                    lastRemoteKeywordsVersion = serverKwVersion;
                                    remoteKeywordsChanged = true;
                                }
                            }
                        }

                        var webFilterJson = JsonSerializer.Serialize(snapshot.Configuration.WebFilter, PolicyEngineJson.Options);

                        if (!string.Equals(webFilterJson, lastWebFilterJson, StringComparison.Ordinal) ||
                            remoteKeywordsChanged)
                        {
                            lastWebFilterJson = webFilterJson;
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

    private static void RunScannerLoop(
        ChannelWriter<BlockedEventRecord> eventWriter,
        ComUiAutomationScanner scanner,
        AgentIpcClient ipc,
        CancellationToken ct)
    {
        var tabCloseAttempts = new Dictionary<(nint Hwnd, string HitKeyword), (string Title, int Attempts, long LastTickMs)>();
        var nonWebMinimizeCooldowns = new Dictionary<nint, long>();
        var proactiveScanCache = new Dictionary<nint, (string Signature, long TickMs)>();
        var proactiveSkipProcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CoreGuard.App", "CoreGuard.Agent", "CoreGuard.Service",
            "explorer", "ShellExperienceHost", "SearchHost",
            "StartMenuExperienceHost", "LockApp", "Taskmgr"
        };
        long lastFullScanTickMs = 0;
        long lastForegroundReportTickMs = 0;
        var fullScanTick = 0;
        (nint Hwnd, string ContextKey, ulong Fingerprint, CompiledKeywordMatcher Matcher)? lastCleanVisibleContentScan = null;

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
                var hasManualKeywords = matcher is not null && !matcher.IsEmpty;
                var proactiveBrainActive = policy?.WebFilter.ContextBrainEnabled == true;
                var hasBlockSets = policy?.AppBlocker.IndependentBlockSets.Any(b => b.Enabled) == true;
                if (policy is not null && (hasManualKeywords || proactiveBrainActive || hasBlockSets))
                {
                    var scanKeywords = hasManualKeywords || proactiveBrainActive;
                    var includeFocusedText = scanKeywords &&
                        policy.WebFilter.ScanTypedTextFields &&
                        policy.WebFilter.KeywordScope == KeywordBlockingScope.BrowsersAndWindowContent;
                    var userActive = IsUserActiveWithinTwoMinutes();
                    var tick = ++fullScanTick;
                    // When AFK on an already-clean window, slow content scraping to ~10s heartbeat to save CPU/battery.
                    var onContentTick = (!userActive && lastCleanVisibleContentScan is not null)
                        ? (tick % 16 == 0)
                        : (tick % 2 == 0);
                    var scanBrowserWebContent = scanKeywords && onContentTick;
                    var scanNonBrowserWindowContent = scanKeywords &&
                        policy.WebFilter.KeywordScope == KeywordBlockingScope.BrowsersAndWindowContent &&
                        onContentTick;
                    var fg = scanner.CaptureForegroundWindow(
                        includeFocusedText,
                        shouldSkipUia: (pid, name, exePath) =>
                            !hasBlockSets && scanner.TrustVerifier.IsScannerExemptProcess(pid, name, exePath, policy.WebFilter),
                        scanBrowserAddressBar: true,
                        includeFocusedTextForBrowsers: scanKeywords && policy.WebFilter.ScanTypedTextFields,
                        scanBrowserWebContent: scanBrowserWebContent,
                        scanNonBrowserWindowContent: scanNonBrowserWindowContent);

                    if (hasBlockSets && fg is not null && loopNowMs - lastForegroundReportTickMs >= 2000)
                    {
                        lastForegroundReportTickMs = loopNowMs;
                        var fgReport = new ForegroundActivityReport(
                            fg.ProcessId,
                            fg.ProcessName,
                            fg.ExecutablePath,
                            fg.BrowserAddressBarUrl,
                            userActive,
                            DateTimeOffset.UtcNow);
                        _ = ipc.ReportForegroundActivityAsync(fgReport, ct);
                    }

                    if (scanKeywords && fg is not null &&
                        !scanner.TrustVerifier.IsScannerExemptProcess(fg.ProcessId, fg.ProcessName, fg.ExecutablePath, policy.WebFilter))
                    {
                        var isBrowser = ComUiAutomationScanner.BrowserProcessNames.Contains(fg.ProcessName);
                        if (policy.WebFilter.KeywordScope != KeywordBlockingScope.BrowsersOnly || isBrowser)
                        {
                            var textList = new List<string>(4) { fg.WindowTitle };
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

                            var browserUrl = isBrowser ? fg.BrowserAddressBarUrl : null;
                            var contentContextKey = isBrowser ? (browserUrl ?? string.Empty) : (fg.WindowTitle ?? string.Empty);
                            ulong? scannedPageFingerprint = null;
                            if (!string.IsNullOrWhiteSpace(fg.VisiblePageText))
                            {
                                var pageFingerprint = CoreGuard.Core.Engine.BrowserWebContentSampler.ComputeFingerprint(
                                    contentContextKey,
                                    fg.VisiblePageText);
                                var isUnchangedCleanPage = lastCleanVisibleContentScan is { } cached &&
                                    cached.Hwnd == fg.WindowHandle &&
                                    string.Equals(cached.ContextKey, contentContextKey, StringComparison.Ordinal) &&
                                    cached.Fingerprint == pageFingerprint &&
                                    ReferenceEquals(cached.Matcher, matcher);
                                if (!isUnchangedCleanPage)
                                {
                                    textList.Add(fg.VisiblePageText);
                                    scannedPageFingerprint = pageFingerprint;
                                }
                            }

                            var hit = (matcher is not null && !matcher.IsEmpty)
                                ? matcher.FindMatch(textList, browserAddressBarUrl: browserUrl, restrictAllowlistToBrowserUrl: true)
                                : null;
                            if (hit is not null && policy.WebFilter.ContextBrainEnabled)
                            {
                                var hitFromTypedInput =
                                    !string.IsNullOrWhiteSpace(fg.FocusedElementText) &&
                                    matcher is not null &&
                                    matcher.FindMatch([fg.FocusedElementText], browserAddressBarUrl: browserUrl, restrictAllowlistToBrowserUrl: true) is not null;
                                var hitFromSearchUrl = ContextBrain.IsSearchQueryUrl(browserUrl);

                                if (!hitFromTypedInput && !hitFromSearchUrl)
                                {
                                    var eval = ContextBrain.EvaluateNativeAppContext(
                                        fg.ProcessName,
                                        fg.WindowTitle ?? string.Empty,
                                        browserUrl,
                                        fg.VisiblePageText ?? string.Empty,
                                        [hit],
                                        isTypedInput: false,
                                        strictTopics: policy.WebFilter.BrainStrictTopics,
                                        allowedContextNotes: policy.WebFilter.BrainAllowedContextNotes);

                                    if (eval.Verdict == ContextBrainVerdict.Allow)
                                    {
                                        if (scannedPageFingerprint.HasValue && matcher is not null)
                                        {
                                            lastCleanVisibleContentScan = (fg.WindowHandle, contentContextKey, scannedPageFingerprint.Value, matcher);
                                        }
                                        hit = null;
                                    }
                                    else if (eval.Verdict == ContextBrainVerdict.Borderline)
                                    {
                                        var tier2 = _windowsBrainTier2.ClassifyBorderlineAsync(
                                            fg.ProcessName,
                                            browserUrl,
                                            fg.WindowTitle ?? string.Empty,
                                            fg.VisiblePageText ?? string.Empty,
                                            hit,
                                            policy.WebFilter.BrainStrictTopics,
                                            policy.WebFilter.BrainAllowedContextNotes,
                                            ct,
                                            timeout: TimeSpan.FromMilliseconds(900)).GetAwaiter().GetResult();
                                        if (tier2 == ContextBrainVerdict.Allow)
                                        {
                                            if (scannedPageFingerprint.HasValue && matcher is not null)
                                            {
                                                lastCleanVisibleContentScan = (fg.WindowHandle, contentContextKey, scannedPageFingerprint.Value, matcher);
                                            }
                                            hit = null;
                                        }
                                    }
                                }
                            }
                            else if (hit is null && proactiveBrainActive && !proactiveSkipProcs.Contains(fg.ProcessName))
                            {
                                static string HumanSmartShieldLabel(string reason) => reason switch
                                {
                                    "user_strict_topic" or "telegram_user_strict_topic" => "Smart Shield: blocked topic",
                                    "proactive_search_intent" or "search_query_strict" or "typed_input_strict" => "Smart Shield: sensitive search",
                                    "ml_proactive_high_risk" or "proactive_high_risk" => "Smart Shield: explicit content",
                                    _ => "Smart Shield: unsafe content"
                                };

                                var urlAllowed = false;
                                if (!string.IsNullOrWhiteSpace(browserUrl) &&
                                    Uri.TryCreate(browserUrl, UriKind.Absolute, out var bUri))
                                {
                                    var host = bUri.Host.Trim().ToLowerInvariant();
                                    if (host.StartsWith("www.", StringComparison.Ordinal)) host = host[4..];
                                    var reqPath = string.IsNullOrEmpty(bUri.AbsolutePath) ? "/" : bUri.AbsolutePath.ToLowerInvariant();
                                    foreach (var d in policy.Dns.AllowedDomains)
                                    {
                                        var cd = d.Trim().ToLowerInvariant();
                                        if (cd.StartsWith("www.", StringComparison.Ordinal)) cd = cd[4..];
                                        if (cd.Length > 0 && (host == cd || host.EndsWith("." + cd, StringComparison.Ordinal)))
                                        {
                                            urlAllowed = true;
                                            break;
                                        }
                                    }
                                    if (!urlAllowed)
                                    {
                                        foreach (var rawPat in policy.WebFilter.AllowedWebPatterns)
                                        {
                                            var norm = WebFilterPolicy.NormalizeWebPattern(rawPat);
                                            if (string.IsNullOrEmpty(norm)) continue;
                                            var slashIdx = norm.IndexOf('/');
                                            if (slashIdx >= 0)
                                            {
                                                var patHost = norm[..slashIdx];
                                                if (patHost.StartsWith("www.", StringComparison.Ordinal)) patHost = patHost[4..];
                                                var patPath = norm[slashIdx..];
                                                if ((host == patHost || host.EndsWith("." + patHost, StringComparison.Ordinal)) &&
                                                    (reqPath == patPath || reqPath.StartsWith(patPath.EndsWith('/') ? patPath : patPath + "/", StringComparison.Ordinal)))
                                                {
                                                    urlAllowed = true;
                                                    break;
                                                }
                                            }
                                            else
                                            {
                                                var patHost = norm.StartsWith("www.", StringComparison.Ordinal) ? norm[4..] : norm;
                                                if (host == patHost || host.EndsWith("." + patHost, StringComparison.Ordinal))
                                                {
                                                    urlAllowed = true;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                if (!urlAllowed)
                                {
                                    // 1. Check focused/typed input strictly as typed intent first (enforce definite Block only).
                                    if (policy.WebFilter.ScanTypedTextFields &&
                                        !string.IsNullOrWhiteSpace(fg.FocusedElementText))
                                    {
                                        var typedEval = ContextBrain.EvaluateProactiveContext(
                                            fg.ProcessName,
                                            browserUrl,
                                            string.Empty,
                                            fg.FocusedElementText,
                                            isSearchPage: ContextBrain.IsSearchQueryUrl(browserUrl),
                                            isTypedInput: true,
                                            strictTopics: policy.WebFilter.BrainStrictTopics,
                                            allowedContextNotes: policy.WebFilter.BrainAllowedContextNotes);
                                        if (typedEval.Verdict == ContextBrainVerdict.Block)
                                        {
                                            hit = HumanSmartShieldLabel(typedEval.Reason);
                                        }
                                    }

                                    // 2. Check full window title/URL/body context if typed check didn't trigger.
                                    if (hit is null)
                                    {
                                        var joined = string.Join(' ', textList);
                                        if (joined.Length > 1500) joined = joined[..1500];
                                        var sig = $"{fg.WindowTitle}|{browserUrl ?? ""}|{joined.GetHashCode()}";
                                        var pNow = Environment.TickCount64;
                                        var recentlyChecked = proactiveScanCache.TryGetValue(fg.WindowHandle, out var pPrev)
                                            && string.Equals(pPrev.Signature, sig, StringComparison.Ordinal)
                                            && (pNow - pPrev.TickMs) < 15_000;
                                        if (!recentlyChecked)
                                        {
                                            if (proactiveScanCache.Count > 128) proactiveScanCache.Clear();
                                            proactiveScanCache[fg.WindowHandle] = (sig, pNow);
                                            var pEval = ContextBrain.EvaluateProactiveContext(
                                                fg.ProcessName,
                                                browserUrl,
                                                fg.WindowTitle ?? string.Empty,
                                                joined,
                                                isSearchPage: ContextBrain.IsSearchQueryUrl(browserUrl),
                                                isTypedInput: false,
                                                strictTopics: policy.WebFilter.BrainStrictTopics,
                                                allowedContextNotes: policy.WebFilter.BrainAllowedContextNotes);
                                            if (pEval.Verdict == ContextBrainVerdict.Block)
                                            {
                                                hit = HumanSmartShieldLabel(pEval.Reason);
                                            }
                                            else if (pEval.Verdict == ContextBrainVerdict.Borderline)
                                            {
                                                var label = HumanSmartShieldLabel(pEval.Reason);
                                                var tier2 = _windowsBrainTier2.ClassifyBorderlineAsync(
                                                    fg.ProcessName,
                                                    browserUrl,
                                                    fg.WindowTitle ?? string.Empty,
                                                    joined,
                                                    label,
                                                    policy.WebFilter.BrainStrictTopics,
                                                    policy.WebFilter.BrainAllowedContextNotes,
                                                    ct,
                                                    timeout: TimeSpan.FromMilliseconds(900)).GetAwaiter().GetResult();
                                                // Proactive borderline NEVER force-closes without explicit Tier 2 block confirmation.
                                                if (tier2 == ContextBrainVerdict.Block)
                                                {
                                                    hit = label;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if (hit is not null)
                            {
                                lastCleanVisibleContentScan = null;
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
                                                if (scanner.MinimizeWindow(fg.WindowHandle))
                                                {
                                                    tabCloseAttempts.Remove(key);
                                                    eventWriter.TryWrite(new BlockedEventRecord(
                                                        Guid.NewGuid(),
                                                        DateTimeOffset.Now,
                                                        BlockedEventKind.KeywordMatch,
                                                        fg.ProcessName,
                                                        $"Minimized browser window matching keyword \"{hit}\"."));
                                                }
                                            }
                                            else
                                            {
                                                scanner.CloseBrowserTab(fg.WindowHandle);
                                                tabCloseAttempts[key] = (fg.WindowTitle ?? string.Empty, attempts, nowMs);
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
                                        tabCloseAttempts[key] = (fg.WindowTitle ?? string.Empty, 1, nowMs);
                                        eventWriter.TryWrite(new BlockedEventRecord(
                                            Guid.NewGuid(),
                                            DateTimeOffset.Now,
                                            BlockedEventKind.KeywordMatch,
                                            fg.ProcessName,
                                            $"Closed browser tab matching keyword \"{hit}\"."));
                                    }
                                }
                                else
                                {
                                    var nowMs = Environment.TickCount64;
                                    if ((!nonWebMinimizeCooldowns.TryGetValue(fg.WindowHandle, out var lastMinMs) || nowMs - lastMinMs >= 5_000) &&
                                        scanner.MinimizeWindow(fg.WindowHandle))
                                    {
                                        if (nonWebMinimizeCooldowns.Count >= 64)
                                        {
                                            nonWebMinimizeCooldowns.Clear();
                                        }

                                        nonWebMinimizeCooldowns[fg.WindowHandle] = nowMs;
                                        eventWriter.TryWrite(new BlockedEventRecord(
                                            Guid.NewGuid(),
                                            DateTimeOffset.Now,
                                            BlockedEventKind.KeywordMatch,
                                            fg.ProcessName,
                                            $"Minimized window matching keyword \"{hit}\"."));
                                    }
                                }
                            }
                            else if (scannedPageFingerprint is { } cleanFp && matcher is not null)
                            {
                                lastCleanVisibleContentScan = (
                                    fg.WindowHandle,
                                    contentContextKey,
                                    cleanFp,
                                    matcher);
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
