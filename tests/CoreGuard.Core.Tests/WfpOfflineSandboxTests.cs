using System.Text.Json;
using CoreGuard.Core.Browsers;
using CoreGuard.Core.Engine;
using CoreGuard.Core.Models;
using CoreGuard.Core.Processes;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class WfpOfflineSandboxTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Q1_OfflineSandboxEligibility_AllowsValidSignedNonElevated_AndFailsClosedOnEveryDisqualifier()
    {
        var engine = PolicyEngine.CreateRecommendedInitialState();
        Assert.True(engine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        var cfg = engine.Configuration;
        Assert.Equal(UnknownSignedAppHandling.KeepOffline, cfg.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // Eligible unknown validly signed, verified non-elevated (IsElevated == false) app -> Offline Sandbox (0 popups until online).
        var signedUnknownApp = new ProcessInspectionInfo(
            ProcessId: 1001,
            ProcessName: "AcmeNotes",
            ExecutablePath: @"C:\Users\Alice\Downloads\AcmeNotes.exe",
            ProductName: "AcmeNotes",
            AuthenticodeSigner: "CN=Acme Software LLC",
            SignatureStatus: SignatureVerificationStatus.Valid,
            MotwZoneId: 3,
            IsPreBaselineVerified: false,
            IsElevated: false);

        var sandboxDec = ProcessPolicyEvaluator.Evaluate(signedUnknownApp, cfg, T0);
        Assert.False(sandboxDec.ShouldTerminate);
        Assert.True(sandboxDec.ShouldOfflineSandbox);
        Assert.Equal(ProcessRuleId.Tier6OfflineSandbox, sandboxDec.MatchedRule);
        Assert.Equal(BlockedEventKind.AppNetworkBlocked, sandboxDec.EventKind);
        Assert.False(sandboxDec.ShouldRecordInInbox);
        Assert.True(sandboxDec.IsReversibleViaAllow);
        Assert.Equal("Blocked from internet", sandboxDec.RuleBadge);

        // Fail-closed: unsigned binary is ALWAYS process-killed (outside Dev Workspaces).
        var unsignedDec = ProcessPolicyEvaluator.Evaluate(
            signedUnknownApp with { SignatureStatus = SignatureVerificationStatus.Unsigned, AuthenticodeSigner = null },
            cfg, T0);
        Assert.True(unsignedDec.ShouldTerminate);
        Assert.False(unsignedDec.ShouldOfflineSandbox);

        // Fail-closed: tampered binary is ALWAYS process-killed (Tier 4).
        var tamperedDec = ProcessPolicyEvaluator.Evaluate(
            signedUnknownApp with { SignatureStatus = SignatureVerificationStatus.Tampered },
            cfg, T0);
        Assert.True(tamperedDec.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier4TamperedSignature, tamperedDec.MatchedRule);
        Assert.False(tamperedDec.ShouldOfflineSandbox);

        // Fail-closed: elevated (true) OR indeterminate elevation (null) -> Process-Kill!
        var elevatedDec = ProcessPolicyEvaluator.Evaluate(signedUnknownApp with { IsElevated = true }, cfg, T0);
        Assert.True(elevatedDec.ShouldTerminate);
        Assert.False(elevatedDec.ShouldOfflineSandbox);

        var unknownElevDec = ProcessPolicyEvaluator.Evaluate(signedUnknownApp with { IsElevated = null }, cfg, T0);
        Assert.True(unknownElevDec.ShouldTerminate);
        Assert.False(unknownElevDec.ShouldOfflineSandbox);

        // Fail-closed: WebView2 and embedded browser engines are disqualified -> Process-Kill!
        var webViewDec = ProcessPolicyEvaluator.Evaluate(signedUnknownApp with { HasWebView2Engine = true }, cfg, T0);
        Assert.True(webViewDec.ShouldTerminate);
        Assert.False(webViewDec.ShouldOfflineSandbox);

        var cefDec = ProcessPolicyEvaluator.Evaluate(signedUnknownApp with { HasEmbeddedBrowserEngine = true }, cfg, T0);
        Assert.True(cefDec.ShouldTerminate);
        Assert.False(cefDec.ShouldOfflineSandbox);

        // Fail-closed: remote/UNC paths and unresolved paths -> Process-Kill!
        var uncDec = ProcessPolicyEvaluator.Evaluate(
            signedUnknownApp with { ExecutablePath = @"\\fileserver\share\AcmeNotes.exe", DriveKind = ProcessDriveKind.Remote },
            cfg, T0);
        Assert.True(uncDec.ShouldTerminate);
        Assert.False(uncDec.ShouldOfflineSandbox);

        var unresolvedDec = ProcessPolicyEvaluator.Evaluate(
            signedUnknownApp with { PathResolutionFailed = true },
            cfg, T0);
        Assert.True(unresolvedDec.ShouldTerminate);
        Assert.False(unresolvedDec.ShouldOfflineSandbox);

        // Fail-closed: interpreters, debuggers, automation, tunneling, remote control, VPN tools -> Process-Kill!
        foreach (var badTool in new[] { "python", "node", "windbg", "x64dbg", "autohotkey", "chromedriver", "playwright", "anydesk", "ngrok", "wireguard", "powershell" })
        {
            var toolProc = signedUnknownApp with
            {
                ProcessName = badTool,
                ExecutablePath = $@"C:\Users\Alice\Downloads\{badTool}.exe"
            };
            var toolDec = ProcessPolicyEvaluator.Evaluate(toolProc, cfg, T0);
            Assert.True(toolDec.ShouldTerminate, $"Disqualified tool '{badTool}' must be process-killed, not offline-sandboxed.");
            Assert.False(toolDec.ShouldOfflineSandbox, $"Disqualified tool '{badTool}' must not enter Offline Sandbox.");
        }

        // Decision Q1: Opt-in Developer Workspaces are NOT offline-sandboxed (non-MOTW local builds run normally).
        var devCfg = cfg with
        {
            AppBlocker = cfg.AppBlocker with
            {
                DeveloperWorkspaces =
                [
                    new DeveloperWorkspaceEntry { FolderPath = @"C:\dev\myproj", DisplayName = "MyProj", AddedAtUtc = T0 }
                ]
            }
        };
        var devBuild = new ProcessInspectionInfo(
            1050, "mytool", @"C:\dev\myproj\bin\Debug\mytool.exe",
            SignatureStatus: SignatureVerificationStatus.Unsigned,
            IsElevated: false);
        var devDec = ProcessPolicyEvaluator.Evaluate(devBuild, devCfg, T0);
        Assert.False(devDec.ShouldTerminate);
        Assert.False(devDec.ShouldOfflineSandbox);

        // StrictLockdown ALWAYS enforces BlockCompletely even if stored preference was KeepOffline.
        var strictCfg = cfg with
        {
            AppBlocker = cfg.AppBlocker with
            {
                ProtectionMode = AppProtectionMode.StrictLockdown,
                UnknownSignedAppBehavior = UnknownSignedAppHandling.KeepOffline,
                StrictAutoLearn = new StrictAutoLearnState { IsPromotedToFullStrict = true }
            }
        };
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, strictCfg.AppBlocker.EffectiveUnknownSignedAppBehavior);
        var strictDec = ProcessPolicyEvaluator.Evaluate(signedUnknownApp, strictCfg, T0);
        Assert.True(strictDec.ShouldTerminate);
        Assert.False(strictDec.ShouldOfflineSandbox);
    }

    [Fact]
    public void Q2_HybridStaticDllSideloadGate_KillsTamperedSystemHijackAndDropZone_AllowsDedicatedInstallOssDlls()
    {
        var exeTime = new DateTime(2026, 12, 14, 10, 0, 0, DateTimeKind.Utc);
        var dedicatedHost = StaticDllSideloadGate.BuildHostContext(
            @"C:\Program Files\AcmeApp\AcmeApp.exe",
            hostSignerCn: "Acme Software LLC",
            hostLastWriteUtc: exeTime,
            isHostSigned: true,
            hostInDeveloperWorkspace: false);

        // 1. Tampered DLL -> ALWAYS blocked everywhere (even inside Dedicated Install Folder & Dev Workspace).
        var tamperedDll = new DllSideloadCandidate(
            @"C:\Program Files\AcmeApp\sqlite3.dll",
            SignatureVerificationStatus.Tampered,
            LastWriteUtc: exeTime);
        Assert.True(StaticDllSideloadGate.EvaluateCandidate(tamperedDll, dedicatedHost).ShouldBlock);

        var devHost = StaticDllSideloadGate.BuildHostContext(
            @"C:\dev\myproj\bin\app.exe", null, exeTime, isHostSigned: false, hostInDeveloperWorkspace: true);
        Assert.True(StaticDllSideloadGate.EvaluateCandidate(
            tamperedDll with { FullPath = @"C:\dev\myproj\bin\helper.dll", IsInDeveloperWorkspace = true },
            devHost).ShouldBlock);

        // 2. Unsigned or foreign-signed Windows system-DLL hijack names -> blocked everywhere including Dedicated Install Folders!
        foreach (var hijackName in new[] { "version.dll", "dbghelp.dll", "dxgi.dll", "winhttp.dll", "amsi.dll", "winspool.drv" })
        {
            var unsignedHijack = new DllSideloadCandidate(
                $@"C:\Program Files\AcmeApp\{hijackName}",
                SignatureVerificationStatus.Unsigned,
                LastWriteUtc: exeTime);
            Assert.True(StaticDllSideloadGate.EvaluateCandidate(unsignedHijack, dedicatedHost).ShouldBlock,
                $"Unsigned system-DLL hijack '{hijackName}' must be blocked.");

            var foreignHijack = unsignedHijack with
            {
                SignatureStatus = SignatureVerificationStatus.Valid,
                SignerCn = "CN=Random Third Party LLC"
            };
            Assert.True(StaticDllSideloadGate.EvaluateCandidate(foreignHijack, dedicatedHost).ShouldBlock,
                $"Foreign-signed system-DLL hijack '{hijackName}' must be blocked.");

            // Genuine Microsoft-signed system DLL -> allowed.
            var msSigned = unsignedHijack with
            {
                SignatureStatus = SignatureVerificationStatus.Valid,
                SignerCn = "CN=Microsoft Corporation, O=Microsoft Corporation"
            };
            Assert.False(StaticDllSideloadGate.EvaluateCandidate(msSigned, dedicatedHost).ShouldBlock,
                $"Microsoft-signed '{hijackName}' should be permitted.");
        }

        // 3. Dedicated Install Folder -> co-installed non-system OSS DLLs (unsigned, non-MOTW) are ALLOWED!
        foreach (var ossDll in new[] { "sqlite3.dll", "libssl-3-x64.dll", "Qt6Core.dll", "zlib1.dll", "avcodec-60.dll" })
        {
            var coInstalled = new DllSideloadCandidate(
                $@"C:\Program Files\AcmeApp\{ossDll}",
                SignatureVerificationStatus.Unsigned,
                LastWriteUtc: exeTime);
            Assert.False(StaticDllSideloadGate.EvaluateCandidate(coInstalled, dedicatedHost).ShouldBlock,
                $"Co-installed OSS DLL '{ossDll}' inside Dedicated Install Folder must be allowed.");

            // Same folder, MOTW-tainted unsigned DLL -> BLOCKED!
            Assert.True(StaticDllSideloadGate.EvaluateCandidate(coInstalled with { MotwZoneId = 3 }, dedicatedHost).ShouldBlock,
                $"MOTW-tainted unsigned DLL '{ossDll}' must be blocked even in Dedicated Install Folder.");
        }

        // 4. High-Risk Drop Zones (Downloads / Desktop / Temp / Public) ->
        //    kill unsigned, MOTW-tainted foreign, newer-than-exe foreign, or foreign-signed DLLs!
        var dropZoneHost = StaticDllSideloadGate.BuildHostContext(
            @"C:\Users\Alice\Downloads\SignedApp.exe",
            hostSignerCn: "Acme Software LLC",
            hostLastWriteUtc: exeTime,
            isHostSigned: true,
            hostInDeveloperWorkspace: false);

        Assert.True(StaticDllSideloadGate.EvaluateCandidate(
            new DllSideloadCandidate(@"C:\Users\Alice\Downloads\helper.dll", SignatureVerificationStatus.Unsigned, LastWriteUtc: exeTime),
            dropZoneHost).ShouldBlock);

        Assert.True(StaticDllSideloadGate.EvaluateCandidate(
            new DllSideloadCandidate(@"C:\Users\Alice\Downloads\helper.dll", SignatureVerificationStatus.Valid, SignerCn: "CN=Other Corp", MotwZoneId: 3, LastWriteUtc: exeTime),
            dropZoneHost).ShouldBlock);

        Assert.True(StaticDllSideloadGate.EvaluateCandidate(
            new DllSideloadCandidate(@"C:\Users\Alice\Downloads\helper.dll", SignatureVerificationStatus.Valid, SignerCn: "CN=Other Corp", LastWriteUtc: exeTime.AddSeconds(30)),
            dropZoneHost).ShouldBlock);

        // Same-signer bundled DLL in Drop Zone (not a system hijack name) -> allowed.
        Assert.False(StaticDllSideloadGate.EvaluateCandidate(
            new DllSideloadCandidate(@"C:\Users\Alice\Downloads\acme_core.dll", SignatureVerificationStatus.Valid, SignerCn: "CN=Acme Software LLC", LastWriteUtc: exeTime),
            dropZoneHost).ShouldBlock);

        // Fail-closed: SignatureVerificationStatus.Unknown in Drop Zone MUST be blocked (only IndeterminateIoError is spared).
        Assert.True(StaticDllSideloadGate.EvaluateCandidate(
            new DllSideloadCandidate(@"C:\Users\Alice\Downloads\mystery.dll", SignatureVerificationStatus.Unknown, LastWriteUtc: exeTime),
            dropZoneHost).ShouldBlock);
        Assert.False(StaticDllSideloadGate.EvaluateCandidate(
            new DllSideloadCandidate(@"C:\Users\Alice\Downloads\locked.dll", SignatureVerificationStatus.IndeterminateIoError, LastWriteUtc: exeTime),
            dropZoneHost).ShouldBlock);

        // Shared root drop zones vs dedicated drop-zone subfolders (prevents stray unrelated DLLs in Downloads/%TEMP% from killing installers).
        Assert.True(StaticDllSideloadGate.IsSharedRootDropZoneDirectory(@"C:\Users\Alice\Downloads"));
        Assert.True(StaticDllSideloadGate.IsSharedRootDropZoneDirectory(@"C:\Users\Alice\Desktop"));
        Assert.True(StaticDllSideloadGate.IsSharedRootDropZoneDirectory(@"C:\Users\Alice\AppData\Local\Temp"));
        Assert.True(StaticDllSideloadGate.IsSharedRootDropZoneDirectory(@"C:\Users\Public\Downloads"));
        Assert.True(StaticDllSideloadGate.IsSharedRootDropZoneDirectory(@"C:\Windows\Temp"));
        Assert.False(StaticDllSideloadGate.IsSharedRootDropZoneDirectory(@"C:\Users\Alice\Downloads\ExtractedBundle"));
        Assert.False(StaticDllSideloadGate.IsSharedRootDropZoneDirectory(@"C:\Users\Alice\AppData\Local\Temp\nsis_1234"));
        Assert.False(StaticDllSideloadGate.IsSharedRootDropZoneDirectory(@"C:\Program Files\AcmeApp"));
    }

    [Fact]
    public void Q5_ManagedBrowserHardening_ProxyPolicyAndLaunchFlagGuard_WithVerifiedChildExemption()
    {
        // 1. Chromium ProxyMode & Firefox Proxy policy: "system" by default, "direct"/"none" when Block VPNs & Proxies is on!
        var baseCfg = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy { ManagedBrowsersEnabled = true },
            Dns = new DnsPolicy { Enabled = true }
        };

        var crSystem = BrowserPolicyPayloadBuilder.BuildChromiumPlan(baseCfg, ManagedBrowserKind.Chrome);
        Assert.Equal("system", crSystem.StringPolicies["ProxyMode"]);

        using (var ffSystemDoc = JsonDocument.Parse(BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(baseCfg)))
        {
            var proxyObj = ffSystemDoc.RootElement.GetProperty("policies").GetProperty("Proxy");
            Assert.Equal("system", proxyObj.GetProperty("Mode").GetString());
            Assert.True(proxyObj.GetProperty("Locked").GetBoolean());
        }

        // Tighten automatically when BlockVpnAndProxyAppsWhenLocked is ON!
        var vpnShieldCfg = baseCfg with
        {
            Shields = baseCfg.Shields with { BlockVpnAndProxyAppsWhenLocked = true }
        };
        var crDirect = BrowserPolicyPayloadBuilder.BuildChromiumPlan(vpnShieldCfg, ManagedBrowserKind.Edge);
        Assert.Equal("direct", crDirect.StringPolicies["ProxyMode"]);

        using (var ffDirectDoc = JsonDocument.Parse(BrowserPolicyPayloadBuilder.BuildFirefoxPoliciesJson(vpnShieldCfg)))
        {
            var proxyObj = ffDirectDoc.RootElement.GetProperty("policies").GetProperty("Proxy");
            Assert.Equal("none", proxyObj.GetProperty("Mode").GetString());
            Assert.True(proxyObj.GetProperty("Locked").GetBoolean());
        }

        // Also tightens when BlockVpnTunnelPorts is ON (even if ManagedBrowsersEnabled is false)!
        var vpnPortOnlyCfg = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy { ManagedBrowsersEnabled = false },
            Dns = new DnsPolicy { Enabled = true, BlockVpnTunnelPorts = true }
        };
        Assert.Equal("direct", BrowserPolicyPayloadBuilder.BuildChromiumPlan(vpnPortOnlyCfg, ManagedBrowserKind.Brave).StringPolicies["ProxyMode"]);

        // 2. Browser Launch-Flag Guard: blocks bypass CLI flags across --, -, / prefixes and space-separated values!
        var chromeBase = new ProcessInspectionInfo(
            ProcessId: 2001,
            ProcessName: "chrome",
            ExecutablePath: @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            AuthenticodeSigner: "CN=Google LLC, O=Google LLC",
            SignatureStatus: SignatureVerificationStatus.Valid,
            ParentExecutablePath: @"C:\Windows\explorer.exe");

        var blockedCommands = new[]
        {
            "\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\" --proxy-server=http://127.0.0.1:8080",
            "chrome.exe --proxy-server socks5://127.0.0.1:1080",
            "chrome.exe -proxy-server=http://1.2.3.4:8080",
            "chrome.exe /proxy-server=http://1.2.3.4:8080",
            "chrome.exe --proxy-pac-url=https://evil.test/p.pac",
            "chrome.exe --host-resolver-rules=\"MAP * 1.2.3.4\"",
            "chrome.exe --dns-over-https-templates=https://evil.test/dns-query",
            "chrome.exe --remote-debugging-port=9222",
            "chrome.exe --load-extension=C:\\evil\\ext",
            "chrome.exe --disable-extensions",
            "chrome.exe --enable-quic",
            "chrome.exe --enable-features=DnsOverHttps",
            "chrome.exe --enable-features EncryptedClientHello"
        };

        var guardCfg = baseCfg with
        {
            BrowserHardening = baseCfg.BrowserHardening with
            {
                BlockUnapprovedExtensions = true,
                DisableDeveloperTools = true
            }
        };

        foreach (var cmd in blockedCommands)
        {
            var dec = ProcessPolicyEvaluator.Evaluate(chromeBase with { CommandLine = cmd }, guardCfg, T0);
            Assert.True(dec.ShouldTerminate, $"Expected BrowserLaunchFlagGuard to block: {cmd}");
            Assert.Equal(ProcessRuleId.Tier3BrowserLaunchFlagBypass, dec.MatchedRule);
        }

        // Spoofed --type=renderer from cmd.exe / explorer.exe / Downloads\chrome.exe MUST STILL BE BLOCKED!
        var spoofedChild = chromeBase with
        {
            CommandLine = "chrome.exe --type=renderer --proxy-server=http://1.2.3.4:8080",
            ParentExecutablePath = @"C:\Windows\System32\cmd.exe"
        };
        var spoofDec = BrowserLaunchFlagGuard.Evaluate(spoofedChild, guardCfg);
        Assert.NotNull(spoofDec);
        Assert.True(spoofDec!.ShouldTerminate);

        var spoofedDownloadsParent = spoofedChild with { ParentExecutablePath = @"C:\Users\Alice\Downloads\chrome.exe" };
        Assert.NotNull(BrowserLaunchFlagGuard.Evaluate(spoofedDownloadsParent, guardCfg));

        // Anti-bypass regression: self-spawned copy outside authentic install path (parent == self == Downloads\chrome.exe) MUST STILL BE BLOCKED!
        var selfSpawnedDownloadsCopy = spoofedChild with
        {
            ExecutablePath = @"C:\Users\Alice\Downloads\chrome.exe",
            ParentExecutablePath = @"C:\Users\Alice\Downloads\chrome.exe"
        };
        var selfCopyDec = BrowserLaunchFlagGuard.Evaluate(selfSpawnedDownloadsCopy, guardCfg);
        Assert.NotNull(selfCopyDec);
        Assert.True(selfCopyDec!.ShouldTerminate);

        // Verified Chromium child (--type=utility spawned by authentic chrome.exe) IS EXEMPTED (both Program Files & LocalAppData installs)!
        var verifiedChild = chromeBase with
        {
            CommandLine = "chrome.exe --type=utility --proxy-bypass-list=<-loopback> --enable-quic",
            ParentExecutablePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe"
        };
        Assert.Null(BrowserLaunchFlagGuard.Evaluate(verifiedChild, guardCfg));

        var verifiedLocalUserChild = chromeBase with
        {
            ExecutablePath = @"C:\Users\Alice\AppData\Local\Google\Chrome\Application\chrome.exe",
            ParentExecutablePath = @"C:\Users\Alice\AppData\Local\Google\Chrome\Application\chrome.exe",
            CommandLine = "chrome.exe --type=utility --enable-features=DnsOverHttps"
        };
        Assert.Null(BrowserLaunchFlagGuard.Evaluate(verifiedLocalUserChild, guardCfg));

        // Normal launch & URLs after "--" switch terminator are permitted!
        Assert.Null(BrowserLaunchFlagGuard.Evaluate(chromeBase with { CommandLine = "chrome.exe https://example.com" }, guardCfg));
        Assert.Null(BrowserLaunchFlagGuard.Evaluate(chromeBase with { CommandLine = "chrome.exe -- https://example.com/--proxy-server" }, guardCfg));

        // Firefox -safe-mode, --start-debugger-server, and -marionette/--marionette blocked, while verified -contentproc child is exempted!
        var firefoxBase = new ProcessInspectionInfo(
            2002, "firefox", @"C:\Program Files\Mozilla Firefox\firefox.exe",
            AuthenticodeSigner: "CN=Mozilla Corporation",
            SignatureStatus: SignatureVerificationStatus.Valid,
            ParentExecutablePath: @"C:\Windows\explorer.exe");

        Assert.NotNull(BrowserLaunchFlagGuard.Evaluate(firefoxBase with { CommandLine = "firefox.exe -safe-mode" }, guardCfg));
        Assert.NotNull(BrowserLaunchFlagGuard.Evaluate(firefoxBase with { CommandLine = "firefox.exe --start-debugger-server 6000" }, guardCfg));
        Assert.NotNull(BrowserLaunchFlagGuard.Evaluate(firefoxBase with { CommandLine = "firefox.exe -marionette" }, guardCfg));
        Assert.NotNull(BrowserLaunchFlagGuard.Evaluate(firefoxBase with { CommandLine = "firefox.exe --marionette" }, guardCfg));
        Assert.Null(BrowserLaunchFlagGuard.Evaluate(
            firefoxBase with
            {
                CommandLine = "firefox.exe -contentproc -parentBuildID 12345 -safe-mode",
                ParentExecutablePath = @"C:\Program Files\Mozilla Firefox\firefox.exe"
            },
            guardCfg));
    }

    [Fact]
    public void Q6_SmartProtectionDefault_UpgradeMigration_CooldownPasscodeLock_AndBackupImport()
    {
        // 1. Fresh install defaults to KeepOffline and survives JSON round-trip!
        var fresh = PolicyEngine.CreateRecommendedInitialState();
        Assert.True(fresh.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        Assert.Equal(UnknownSignedAppHandling.KeepOffline, fresh.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        var roundTripped = PolicyEngineJson.DeserializeState(PolicyEngineJson.SerializeState(fresh));
        Assert.Equal(UnknownSignedAppHandling.KeepOffline, roundTripped.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // 2. Legacy v1.1.1 state.json upgrade preserves "Block All Unknown Apps Completely"!
        const string legacyV111 = """
        {
          "configuration": {
            "appBlocker": {
              "newAppGuard": "delayBeforeLaunch",
              "newAppGuardEnforcementMode": "enforce",
              "unsignedGuardMode": "enforce",
              "blockUnsignedOrTamperedApps": true
            }
          }
        }
        """;
        var upgradedV111 = PolicyEngineJson.DeserializeState(legacyV111);
        Assert.Equal(AppProtectionMode.SmartProtection, upgradedV111.Configuration.AppBlocker.EffectiveProtectionMode);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, upgradedV111.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // Pre-sandbox v1.2.0 state.json (smartProtection without unknownSignedAppBehavior) ALSO preserves BlockCompletely!
        const string preSandboxV120 = """
        {
          "configuration": {
            "appBlocker": {
              "protectionMode": "smartProtection",
              "newAppGuard": "delayBeforeLaunch",
              "newAppGuardEnforcementMode": "enforce",
              "unsignedGuardMode": "enforce",
              "blockUnsignedOrTamperedApps": true
            }
          }
        }
        """;
        var upgradedPreSandbox = PolicyEngineJson.DeserializeState(preSandboxV120);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, upgradedPreSandbox.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // 3. Tightening KeepOffline -> BlockCompletely is IMMEDIATE; loosening BlockCompletely -> KeepOffline obeys Lock/Cooldown/Passcode!
        fresh.Cooldown = new CooldownSettings
        {
            StandardDelay = TimeSpan.FromMinutes(10),
            CriticalMinimumDelay = TimeSpan.FromMinutes(30),
            PermitDirectTightening = true
        };
        var tightenRes = fresh.SetUnknownSignedAppBehavior(UnknownSignedAppHandling.BlockCompletely, T0.AddMinutes(1));
        Assert.True(tightenRes.AppliedImmediately);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, fresh.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // Under Commitment Lock, Block -> Offline is REJECTED outright!
        Assert.True(fresh.LockFocusSession(T0.AddHours(2), T0.AddMinutes(2)).AppliedImmediately);
        var lockedLoosen = fresh.SetUnknownSignedAppBehavior(UnknownSignedAppHandling.KeepOffline, T0.AddMinutes(3));
        Assert.False(lockedLoosen.AppliedImmediately);
        Assert.Null(lockedLoosen.QueuedChange);
        Assert.Contains("Commitment Lock", lockedLoosen.Message);

        // After Commitment Lock expires, Block -> Offline queues behind Critical cooldown!
        var afterLock = T0.AddHours(3);
        var queuedLoosen = fresh.SetUnknownSignedAppBehavior(UnknownSignedAppHandling.KeepOffline, afterLock);
        Assert.False(queuedLoosen.AppliedImmediately);
        Assert.NotNull(queuedLoosen.QueuedChange);
        Assert.Equal(PolicyChangeSeverity.Critical, queuedLoosen.QueuedChange!.Severity);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, fresh.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // Early confirmation fails; confirmation after Critical cooldown succeeds!
        Assert.False(fresh.ConfirmPendingChange(queuedLoosen.QueuedChange.Id, afterLock.AddMinutes(10)).Succeeded);
        Assert.True(fresh.ConfirmPendingChange(queuedLoosen.QueuedChange.Id, afterLock.AddMinutes(31)).Succeeded);
        Assert.Equal(UnknownSignedAppHandling.KeepOffline, fresh.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // Passcode override works for queued Block -> Offline!
        var passcodeEngine = PolicyEngine.CreateRecommendedInitialState();
        Assert.True(passcodeEngine.SetPasscode("EmergencyPass!99", null, T0).AppliedImmediately);
        passcodeEngine.Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(10), CriticalMinimumDelay = TimeSpan.FromMinutes(60), PermitDirectTightening = true };
        Assert.True(passcodeEngine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        Assert.True(passcodeEngine.SetUnknownSignedAppBehavior(UnknownSignedAppHandling.BlockCompletely, T0).AppliedImmediately);
        var pendingViaPasscode = passcodeEngine.SetUnknownSignedAppBehavior(UnknownSignedAppHandling.KeepOffline, T0.AddMinutes(1));
        Assert.NotNull(pendingViaPasscode.QueuedChange);
        var overrideRes = passcodeEngine.OverridePendingChangeWithPasscode(pendingViaPasscode.QueuedChange!.Id, "EmergencyPass!99", T0.AddMinutes(2));
        Assert.True(overrideRes.Succeeded);
        Assert.Equal(UnknownSignedAppHandling.KeepOffline, passcodeEngine.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // 4. Backup import asymmetry: KeepOffline -> BlockCompletely immediate, BlockCompletely -> KeepOffline queued!
        var target = PolicyEngine.CreateRecommendedInitialState();
        target.Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(5), CriticalMinimumDelay = TimeSpan.FromMinutes(20), PermitDirectTightening = true };
        Assert.True(target.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);

        var stricterBackup = new CoreGuardBackupPayload
        {
            ExportedAt = T0,
            Configuration = target.Configuration with
            {
                AppBlocker = target.Configuration.AppBlocker with { UnknownSignedAppBehavior = UnknownSignedAppHandling.BlockCompletely }
            },
            Cooldown = target.Cooldown
        };
        var importTight = target.ImportBackup(stricterBackup, T0.AddMinutes(1));
        Assert.True(importTight.AppliedCount >= 1);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, target.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        var looserBackup = new CoreGuardBackupPayload
        {
            ExportedAt = T0,
            Configuration = target.Configuration with
            {
                AppBlocker = target.Configuration.AppBlocker with { UnknownSignedAppBehavior = UnknownSignedAppHandling.KeepOffline }
            },
            Cooldown = target.Cooldown
        };
        var importLoose = target.ImportBackup(looserBackup, T0.AddMinutes(2));
        Assert.True(importLoose.QueuedCount >= 1);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, target.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);
    }

    [Fact]
    public void Q7_InstallerContinuity_InboxDestinationMerging_Stats_AndCooldownPreservation()
    {
        // 1. Signed installer heuristic matches installers & MOTW drop-zone executables, rejects unsigned & launchers!
        Assert.True(AppGroupKeyBuilder.IsLikelySignedInstaller(
            SignatureVerificationStatus.Valid, "AcmeSetup", @"C:\Users\Alice\Downloads\AcmeSetup.exe", "Acme Installer", motwZoneId: 3));
        Assert.True(AppGroupKeyBuilder.IsLikelySignedInstaller(
            SignatureVerificationStatus.Valid, "Obsidian-1.7.7", @"C:\Users\Alice\Downloads\Obsidian-1.7.7.exe", "Obsidian", motwZoneId: 3));
        Assert.False(AppGroupKeyBuilder.IsLikelySignedInstaller(
            SignatureVerificationStatus.Unsigned, "AcmeSetup", @"C:\Users\Alice\Downloads\AcmeSetup.exe", "Acme Installer", motwZoneId: 3));
        Assert.False(AppGroupKeyBuilder.IsLikelySignedInstaller(
            SignatureVerificationStatus.Valid, "chrome", @"C:\Users\Alice\Downloads\chrome.exe", "Google Chrome", motwZoneId: 3));
        Assert.False(AppGroupKeyBuilder.IsLikelySignedInstaller(
            SignatureVerificationStatus.Valid, "powershell", @"C:\Users\Alice\Downloads\powershell.exe", "PowerShell", motwZoneId: 3));
        Assert.False(AppGroupKeyBuilder.IsLikelySignedInstaller(
            SignatureVerificationStatus.Valid, "7zFM", @"C:\Users\Alice\Downloads\7zFM.exe", "7-Zip", motwZoneId: 3));

        // 2. Offline Sandbox Inbox merging: preserves cooldown deadline, merges distinct destinations, tracks LiveProcessId!
        var engine = PolicyEngine.CreateRecommendedInitialState();
        engine.Cooldown = new CooldownSettings { StandardDelay = TimeSpan.FromMinutes(10), CriticalMinimumDelay = TimeSpan.FromMinutes(10) };
        Assert.True(engine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);

        var firstDrop = new BlockedOrQuarantinedAppEntry
        {
            GroupKey = "pubprod:acme software llc|acmenotes",
            DisplayName = "AcmeNotes",
            MatchedRule = ProcessRuleId.Tier6OfflineSandbox,
            RuleBadge = "Blocked from internet",
            RuleExplanation = "Running offline — blocked api.acme.example:443",
            IsReversibleViaAllow = true,
            SampleExecutablePath = @"C:\Users\Alice\Downloads\AcmeNotes.exe",
            SignerCn = "Acme Software LLC",
            ProductName = "AcmeNotes",
            SignatureStatus = SignatureVerificationStatus.Valid,
            Sha256Hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            IsOfflineSandboxed = true,
            BlockedNetworkDestinations = ["api.acme.example:443"],
            LiveProcessId = 4242
        };

        Assert.True(engine.RecordBlockedOrQuarantinedApp(firstDrop, T0));
        var stored1 = Assert.Single(engine.Configuration.AppBlocker.BlockedAndQuarantinedApps);
        var originalReadyAt = stored1.ReadyToAllowAtUtc;
        Assert.True(stored1.IsOfflineSandboxed);
        Assert.Equal(4242, stored1.LiveProcessId);
        Assert.Equal(["api.acme.example:443"], stored1.BlockedNetworkDestinations);

        // Second blocked network attempt 5 minutes later adds new destination WITHOUT resetting ReadyToAllowAtUtc!
        var secondDrop = firstDrop with
        {
            BlockedNetworkDestinations = ["api.acme.example:443", "telemetry.acme.example:443"]
        };
        Assert.True(engine.RecordBlockedOrQuarantinedApp(secondDrop, T0.AddMinutes(5)));
        var stored2 = Assert.Single(engine.Configuration.AppBlocker.BlockedAndQuarantinedApps);
        Assert.Equal(originalReadyAt, stored2.ReadyToAllowAtUtc);
        Assert.Equal(2, stored2.HitCount);
        Assert.Equal(["api.acme.example:443", "telemetry.acme.example:443"], stored2.BlockedNetworkDestinations);

        // Stats tracking + JSON round-trip for BlockedEventKind.AppNetworkBlocked.
        engine.Stats.Record(new BlockedEventRecord(
            Guid.NewGuid(), T0, BlockedEventKind.AppNetworkBlocked, "AcmeNotes", "Blocked api.acme.example:443"));
        Assert.Equal(1, engine.Stats.TotalNetworkSandboxBlocks);
        var deserialized = PolicyEngineJson.DeserializeState(PolicyEngineJson.SerializeState(engine));
        Assert.Equal(1, deserialized.Stats.TotalNetworkSandboxBlocks);
        Assert.Equal(2, Assert.Single(deserialized.Configuration.AppBlocker.BlockedAndQuarantinedApps).BlockedNetworkDestinations.Count);
    }

    [Fact]
    public void Regression1_UpgradeDefaultAndUnnormalizedNullUnknownSignedBehavior_PreservesBlockCompletelyAndObeysLocks()
    {
        // (a) Fresh recommended initial state defaults immediately to KeepOffline, and Off -> SmartProtection sets KeepOffline.
        var fresh = PolicyEngine.CreateRecommendedInitialState();
        Assert.Equal(UnknownSignedAppHandling.KeepOffline, fresh.Configuration.AppBlocker.UnknownSignedAppBehavior);
        Assert.Equal(UnknownSignedAppHandling.KeepOffline, fresh.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        var blankOffEngine = new PolicyEngine();
        Assert.Null(blankOffEngine.Configuration.AppBlocker.UnknownSignedAppBehavior);
        Assert.Equal(AppProtectionMode.Off, blankOffEngine.Configuration.AppBlocker.EffectiveProtectionMode);
        Assert.True(blankOffEngine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        Assert.Equal(UnknownSignedAppHandling.KeepOffline, blankOffEngine.Configuration.AppBlocker.UnknownSignedAppBehavior);
        Assert.Equal(UnknownSignedAppHandling.KeepOffline, blankOffEngine.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // (b) Raw deserialized pre-upgrade JSON WITHOUT NormalizeAfterDeserialization() MUST still resolve null -> BlockCompletely!
        const string preUpgradeRawJson = """
        {
          "configuration": {
            "appBlocker": {
              "protectionMode": "smartProtection",
              "newAppGuard": "delayBeforeLaunch",
              "newAppGuardEnforcementMode": "enforce",
              "unsignedGuardMode": "enforce",
              "blockUnsignedOrTamperedApps": true
            }
          }
        }
        """;
        var rawUpgraded = JsonSerializer.Deserialize<PolicyEngine>(preUpgradeRawJson, PolicyEngineJson.Options)!;
        Assert.Null(rawUpgraded.Configuration.AppBlocker.UnknownSignedAppBehavior);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, rawUpgraded.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // Re-applying SmartProtection on an upgraded engine with null UnknownSignedAppBehavior (EffectiveProtectionMode != Off)
        // must NEVER silently switch it to KeepOffline!
        var legacySmartUnnormalized = new PolicyEngine
        {
            Configuration = new PolicyConfiguration
            {
                AppBlocker = new AppBlockerPolicy
                {
                    ProtectionMode = null,
                    UnknownSignedAppBehavior = null,
                    NewAppGuard = NewAppGuardMode.DelayBeforeLaunch,
                    NewAppGuardEnforcementMode = GuardEnforcementMode.Enforce,
                    UnsignedGuardMode = GuardEnforcementMode.Enforce,
                    BlockUnsignedOrTamperedApps = true
                }
            }
        };
        Assert.Equal(AppProtectionMode.SmartProtection, legacySmartUnnormalized.Configuration.AppBlocker.EffectiveProtectionMode);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, legacySmartUnnormalized.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);
        Assert.True(legacySmartUnnormalized.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, legacySmartUnnormalized.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // (c) Upgraded user with null UnknownSignedAppBehavior switching BlockCompletely -> KeepOffline obeys Commitment Lock, Cooldown, and Passcode!
        rawUpgraded.Cooldown = new CooldownSettings
        {
            StandardDelay = TimeSpan.FromMinutes(10),
            CriticalMinimumDelay = TimeSpan.FromMinutes(30),
            PermitDirectTightening = true
        };

        // Calling BlockCompletely on null is already-set (no spurious queue).
        Assert.True(rawUpgraded.SetUnknownSignedAppBehavior(UnknownSignedAppHandling.BlockCompletely, T0).AppliedImmediately);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, rawUpgraded.Configuration.AppBlocker.UnknownSignedAppBehavior);

        // Test unnormalized null directly under Commitment Lock -> REJECTED!
        var lockedUpgraded = JsonSerializer.Deserialize<PolicyEngine>(preUpgradeRawJson, PolicyEngineJson.Options)!;
        lockedUpgraded.Cooldown = rawUpgraded.Cooldown;
        Assert.True(lockedUpgraded.LockFocusSession(T0.AddHours(2), T0).AppliedImmediately);
        Assert.Null(lockedUpgraded.Configuration.AppBlocker.UnknownSignedAppBehavior);
        var lockAttempt = lockedUpgraded.SetUnknownSignedAppBehavior(UnknownSignedAppHandling.KeepOffline, T0.AddMinutes(1));
        Assert.False(lockAttempt.AppliedImmediately);
        Assert.Null(lockAttempt.QueuedChange);
        Assert.Contains("Commitment Lock", lockAttempt.Message);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, lockedUpgraded.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // After lock expires -> queues behind Critical cooldown and stays BlockCompletely until confirmed!
        var afterLock = T0.AddHours(3);
        var queued = lockedUpgraded.SetUnknownSignedAppBehavior(UnknownSignedAppHandling.KeepOffline, afterLock);
        Assert.False(queued.AppliedImmediately);
        Assert.NotNull(queued.QueuedChange);
        Assert.Equal(PolicyChangeSeverity.Critical, queued.QueuedChange!.Severity);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, lockedUpgraded.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);
        Assert.False(lockedUpgraded.ConfirmPendingChange(queued.QueuedChange.Id, afterLock.AddMinutes(5)).Succeeded);
        Assert.True(lockedUpgraded.ConfirmPendingChange(queued.QueuedChange.Id, afterLock.AddMinutes(31)).Succeeded);
        Assert.Equal(UnknownSignedAppHandling.KeepOffline, lockedUpgraded.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // Emergency Passcode override on unnormalized pre-upgrade engine (with pre-existing persisted PasscodeDigest) -> succeeds!
        var passUpgraded = JsonSerializer.Deserialize<PolicyEngine>(preUpgradeRawJson, PolicyEngineJson.Options)!;
        passUpgraded.Cooldown = rawUpgraded.Cooldown;
        passUpgraded.PasscodeDigest = PasscodeDigest.Create("UpgradePass!42");
        Assert.Null(passUpgraded.Configuration.AppBlocker.UnknownSignedAppBehavior);
        var pending = passUpgraded.SetUnknownSignedAppBehavior(UnknownSignedAppHandling.KeepOffline, T0.AddMinutes(1));
        Assert.False(pending.AppliedImmediately);
        Assert.NotNull(pending.QueuedChange);
        Assert.True(passUpgraded.OverridePendingChangeWithPasscode(pending.QueuedChange!.Id, "UpgradePass!42", T0.AddMinutes(2)).Succeeded);
        Assert.Equal(UnknownSignedAppHandling.KeepOffline, passUpgraded.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        // Backup import of KeepOffline into an unnormalized pre-upgrade engine queues weakening instead of skipping!
        var backupTarget = JsonSerializer.Deserialize<PolicyEngine>(preUpgradeRawJson, PolicyEngineJson.Options)!;
        backupTarget.Cooldown = rawUpgraded.Cooldown;
        var keepOfflineBackup = new CoreGuardBackupPayload
        {
            ExportedAt = T0,
            Configuration = backupTarget.Configuration with
            {
                AppBlocker = backupTarget.Configuration.AppBlocker with { UnknownSignedAppBehavior = UnknownSignedAppHandling.KeepOffline }
            },
            Cooldown = backupTarget.Cooldown
        };
        var importRes = backupTarget.ImportBackup(keepOfflineBackup, T0.AddMinutes(1));
        Assert.True(importRes.QueuedCount >= 1);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, backupTarget.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);
    }

    [Fact]
    public void Regression2_OfflineSandboxEligibility_RejectsRemovableCdRomRemoteAndAllMultiHardlinks()
    {
        var engine = PolicyEngine.CreateRecommendedInitialState();
        Assert.True(engine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        var cfg = engine.Configuration;

        var validSignedFixed = new ProcessInspectionInfo(
            ProcessId: 3001,
            ProcessName: "AcmeNotes",
            ExecutablePath: @"C:\Users\Alice\Documents\AcmeNotes.exe",
            ProductName: "AcmeNotes",
            AuthenticodeSigner: "CN=Acme Software LLC",
            SignatureStatus: SignatureVerificationStatus.Valid,
            DriveKind: ProcessDriveKind.FixedOsVolume,
            IsPreBaselineVerified: false,
            IsElevated: false);

        // Positive controls: FixedOsVolume and FixedNonOsVolume with single link enter Offline Sandbox.
        var fixedOsDec = ProcessPolicyEvaluator.Evaluate(validSignedFixed, cfg, T0);
        Assert.False(fixedOsDec.ShouldTerminate);
        Assert.True(fixedOsDec.ShouldOfflineSandbox);

        var fixedNonOsDec = ProcessPolicyEvaluator.Evaluate(
            validSignedFixed with { ExecutablePath = @"D:\Apps\AcmeNotes.exe", DriveKind = ProcessDriveKind.FixedNonOsVolume },
            cfg, T0);
        Assert.False(fixedNonOsDec.ShouldTerminate);
        Assert.True(fixedNonOsDec.ShouldOfflineSandbox);

        // Non-fixed volumes (Removable USB, CdRom/ISO, Remote) MUST fail closed to Process-Kill!
        foreach (var badDrive in new[] { ProcessDriveKind.Removable, ProcessDriveKind.CdRom, ProcessDriveKind.Remote })
        {
            var driveDec = ProcessPolicyEvaluator.Evaluate(
                validSignedFixed with { ExecutablePath = @"E:\AcmeNotes.exe", DriveKind = badDrive },
                cfg, T0);
            Assert.True(driveDec.ShouldTerminate, $"DriveKind={badDrive} must fail closed to Process-Kill.");
            Assert.False(driveDec.ShouldOfflineSandbox, $"DriveKind={badDrive} must NOT enter Offline Sandbox.");
        }

        // Hardlink bypasses: HasExternalHardlink, HasMultipleHardlinks (same-folder mklink /H), or HardlinkPaths.Count > 1 MUST fail closed!
        var externalLinkDec = ProcessPolicyEvaluator.Evaluate(
            validSignedFixed with { HasExternalHardlink = true },
            cfg, T0);
        Assert.True(externalLinkDec.ShouldTerminate);
        Assert.False(externalLinkDec.ShouldOfflineSandbox);

        var sameFolderHardlinkDec = ProcessPolicyEvaluator.Evaluate(
            validSignedFixed with { HasExternalHardlink = false, HasMultipleHardlinks = true },
            cfg, T0);
        Assert.True(sameFolderHardlinkDec.ShouldTerminate);
        Assert.False(sameFolderHardlinkDec.ShouldOfflineSandbox);

        var multiPathListDec = ProcessPolicyEvaluator.Evaluate(
            validSignedFixed with
            {
                HasExternalHardlink = false,
                HasMultipleHardlinks = false,
                HardlinkPaths = [@"C:\Users\Alice\Documents\clean.exe", @"C:\Users\Alice\Documents\tainted.exe"]
            },
            cfg, T0);
        Assert.True(multiPathListDec.ShouldTerminate);
        Assert.False(multiPathListDec.ShouldOfflineSandbox);

        // CdRom badge and SafeSelfUpdate rejection consistency.
        Assert.Equal("Unsigned on Optical/ISO Drive", ProcessPolicyEvaluator.BuildUnsignedBadge(validSignedFixed with { DriveKind = ProcessDriveKind.CdRom }));
        Assert.Equal(SafeSelfUpdateChannel.None, SafeSelfUpdateEvaluator.Evaluate(validSignedFixed with { DriveKind = ProcessDriveKind.CdRom }, cfg));
    }

    [Fact]
    public void Regression3_PreEmptiveUsnSandboxScope_ExcludesPlainDataExtend_AndMatchesOnlyFourScopedTriggers()
    {
        var nonDropLinks = new[] { @"C:\BuildOut\MyApp.exe" };

        // Plain new-file creation (FILE_CREATE | DATA_EXTEND | CLOSE) or DATA_EXTEND alone in non-drop-zone folder -> NEVER triggers!
        Assert.Equal(
            PreEmptiveSandboxTrigger.None,
            PreEmptiveSandboxScopeEvaluator.EvaluateTrigger(
                UsnReasonFlags.FileCreate | UsnReasonFlags.DataExtend | UsnReasonFlags.Close,
                motwZoneId: null,
                nonDropLinks,
                hasMultipleHardlinks: false,
                isKnownPreBaselineOrTrackedExecutable: false,
                isUsnTrackerInitialized: true));

        Assert.Equal(
            PreEmptiveSandboxTrigger.None,
            PreEmptiveSandboxScopeEvaluator.EvaluateTrigger(
                UsnReasonFlags.DataExtend | UsnReasonFlags.Close,
                motwZoneId: null,
                nonDropLinks,
                hasMultipleHardlinks: false,
                isKnownPreBaselineOrTrackedExecutable: false,
                isUsnTrackerInitialized: false));

        // Compiler rebuilding an unknown binary outside Dev Workspaces once MFT tracker is initialized -> zero churn!
        Assert.Equal(
            PreEmptiveSandboxTrigger.None,
            PreEmptiveSandboxScopeEvaluator.EvaluateTrigger(
                UsnReasonFlags.DataTruncation | UsnReasonFlags.DataExtend | UsnReasonFlags.Close,
                motwZoneId: null,
                nonDropLinks,
                hasMultipleHardlinks: false,
                isKnownPreBaselineOrTrackedExecutable: false,
                isUsnTrackerInitialized: true));

        // Trigger (a): MOTW-tainted executable in ANY folder -> triggers MarkOfTheWeb!
        Assert.Equal(
            PreEmptiveSandboxTrigger.MarkOfTheWeb,
            PreEmptiveSandboxScopeEvaluator.EvaluateTrigger(
                UsnReasonFlags.FileCreate | UsnReasonFlags.DataExtend | UsnReasonFlags.Close,
                motwZoneId: 3,
                nonDropLinks,
                hasMultipleHardlinks: false,
                isKnownPreBaselineOrTrackedExecutable: false,
                isUsnTrackerInitialized: true));

        // Trigger (b): High-Risk Drop Zone link (even without MOTW) -> triggers HighRiskDropZone!
        Assert.Equal(
            PreEmptiveSandboxTrigger.HighRiskDropZone,
            PreEmptiveSandboxScopeEvaluator.EvaluateTrigger(
                UsnReasonFlags.FileCreate | UsnReasonFlags.DataExtend | UsnReasonFlags.Close,
                motwZoneId: null,
                [@"C:\Users\Alice\Downloads\Setup.exe"],
                hasMultipleHardlinks: false,
                isKnownPreBaselineOrTrackedExecutable: false,
                isUsnTrackerInitialized: true));

        // Trigger (c): Hardlink change or NumberOfLinks > 1 in arbitrary folder -> triggers Hardlinked!
        Assert.Equal(
            PreEmptiveSandboxTrigger.Hardlinked,
            PreEmptiveSandboxScopeEvaluator.EvaluateTrigger(
                UsnReasonFlags.HardLinkChange | UsnReasonFlags.Close,
                motwZoneId: null,
                nonDropLinks,
                hasMultipleHardlinks: false,
                isKnownPreBaselineOrTrackedExecutable: false,
                isUsnTrackerInitialized: true));

        Assert.Equal(
            PreEmptiveSandboxTrigger.Hardlinked,
            PreEmptiveSandboxScopeEvaluator.EvaluateTrigger(
                UsnReasonFlags.Close,
                motwZoneId: null,
                nonDropLinks,
                hasMultipleHardlinks: true,
                isKnownPreBaselineOrTrackedExecutable: false,
                isUsnTrackerInitialized: true));

        // Trigger (d): Overwrite/replacement of a known pre-baseline or previously tracked/approved executable -> triggers KnownExecutableOverwrite!
        Assert.Equal(
            PreEmptiveSandboxTrigger.KnownExecutableOverwrite,
            PreEmptiveSandboxScopeEvaluator.EvaluateTrigger(
                UsnReasonFlags.DataOverwrite | UsnReasonFlags.Close,
                motwZoneId: null,
                [@"C:\Program Files\AcmeApp\AcmeApp.exe"],
                hasMultipleHardlinks: false,
                isKnownPreBaselineOrTrackedExecutable: true,
                isUsnTrackerInitialized: true));

        Assert.Equal(
            PreEmptiveSandboxTrigger.KnownExecutableOverwrite,
            PreEmptiveSandboxScopeEvaluator.EvaluateTrigger(
                UsnReasonFlags.RenameNewName | UsnReasonFlags.Close,
                motwZoneId: null,
                [@"C:\Program Files\AcmeApp\AcmeApp.exe"],
                hasMultipleHardlinks: false,
                isKnownPreBaselineOrTrackedExecutable: true,
                isUsnTrackerInitialized: true));

        // Pre-warmup fallback: strict in-place overwrite (without FILE_CREATE) still triggers while MFT scan warms up.
        Assert.Equal(
            PreEmptiveSandboxTrigger.KnownExecutableOverwrite,
            PreEmptiveSandboxScopeEvaluator.EvaluateTrigger(
                UsnReasonFlags.DataOverwrite | UsnReasonFlags.Close,
                motwZoneId: null,
                [@"C:\Program Files\AcmeApp\AcmeApp.exe"],
                hasMultipleHardlinks: false,
                isKnownPreBaselineOrTrackedExecutable: false,
                isUsnTrackerInitialized: false));

        // Path matching against AppTrustRules & Inbox tracked apps.
        var trackedCfg = new PolicyConfiguration
        {
            AppBlocker = new AppBlockerPolicy
            {
                AppTrustRules =
                [
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.InstallFolder,
                        Value = @"C:\Program Files\AcmeApp",
                        DisplayName = "AcmeApp",
                        ApprovedAtUtc = T0
                    },
                    new AppTrustRule
                    {
                        Scope = AppTrustScope.MsixPackage,
                        Value = "Acme.Notes_1234567890abc",
                        DisplayName = "Acme Notes",
                        ApprovedAtUtc = T0
                    }
                ],
                BlockedAndQuarantinedApps =
                [
                    new BlockedOrQuarantinedAppEntry
                    {
                        GroupKey = "binary:abc",
                        DisplayName = "TrackedTool",
                        RuleExplanation = "Tracked",
                        SampleExecutablePath = @"C:\Tools\Tracked\tool.exe"
                    }
                ]
            }
        };

        Assert.True(PreEmptiveSandboxScopeEvaluator.IsPathMatchedByTrackedAppRules(@"C:\Program Files\AcmeApp\AcmeApp.exe", trackedCfg));
        Assert.True(PreEmptiveSandboxScopeEvaluator.IsPathMatchedByTrackedAppRules(@"C:\Program Files\WindowsApps\Acme.Notes_1.0.0.0_x64__1234567890abc\Notes.exe", trackedCfg));
        Assert.True(PreEmptiveSandboxScopeEvaluator.IsPathMatchedByTrackedAppRules(@"C:\Tools\Tracked\tool.exe", trackedCfg));
        Assert.False(PreEmptiveSandboxScopeEvaluator.IsPathMatchedByTrackedAppRules(@"C:\BuildOut\OtherApp.exe", trackedCfg));
    }

    [Fact]
    public void Regression6_DualUseDisqualifiedTokens_AndInboxLolBinInspection_CurlSshHhWinget()
    {
        var engine = PolicyEngine.CreateRecommendedInitialState();
        Assert.True(engine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        var cfg = engine.Configuration;

        // 1. Every added signed dual-use / offline tamper / Sysinternals / local proxy / automation token MUST be process-killed!
        var addedDisqualifiedTokens = new[]
        {
            "nsudo", "nsudolc", "nsudolg", "runasti", "execti", "advancedrun", "paexec", "nssm",
            "setacl", "subinacl", "accesschk", "accesschk64", "autoruns64", "winobj",
            "pskill", "pskill64", "pssuspend", "pssuspend64", "psservice", "tcpview", "tcpview64",
            "processlasso", "dcontrol", "hxd", "pebear", "cffexplorer", "xenos",
            "proxifier", "privoxy", "tinyproxy", "ccproxy", "3proxy", "stunnel", "gost",
            "simplewall", "glasswire", "tinywall", "dnsjumper", "hostsman",
            "runasdate", "nettime", "go", "busybox", "winget", "tar"
        };

        foreach (var tok in addedDisqualifiedTokens)
        {
            var proc = new ProcessInspectionInfo(
                ProcessId: 4001,
                ProcessName: tok,
                ExecutablePath: $@"C:\Users\Alice\Downloads\{tok}.exe",
                ProductName: tok,
                AuthenticodeSigner: "CN=Signed Vendor LLC",
                SignatureStatus: SignatureVerificationStatus.Valid,
                DriveKind: ProcessDriveKind.FixedOsVolume,
                IsPreBaselineVerified: false,
                IsElevated: false);

            var dec = ProcessPolicyEvaluator.Evaluate(proc, cfg, T0);
            Assert.True(dec.ShouldTerminate, $"Token '{tok}' must be process-killed, not offline-sandboxed.");
            Assert.False(dec.ShouldOfflineSandbox, $"Token '{tok}' must not enter Offline Sandbox.");
        }

        // 2. Inbox Microsoft-signed curl.exe: blocks proxy/DoH/resolve bypass flags while permitting normal curl requests!
        var inboxCurl = new ProcessInspectionInfo(
            ProcessId: 4100,
            ProcessName: "curl",
            ExecutablePath: @"C:\Windows\System32\curl.exe",
            OriginalFileName: "curl.exe",
            AuthenticodeSigner: "CN=Microsoft Windows, O=Microsoft Corporation",
            SignatureStatus: SignatureVerificationStatus.Valid,
            DriveKind: ProcessDriveKind.FixedOsVolume,
            IsPreBaselineVerified: true);

        foreach (var badCurlCmd in new[]
        {
            "curl.exe --proxy http://127.0.0.1:8080 https://example.com",
            "curl.exe --proxy=socks5://127.0.0.1:1080 https://example.com",
            "curl.exe -x http://127.0.0.1:8080 https://example.com",
            "curl.exe -sx127.0.0.1:8080 https://example.com",
            "curl.exe --doh-url https://1.1.1.1/dns-query https://example.com",
            "curl.exe --doh-url=https://dns.google/dns-query https://example.com",
            "curl.exe --resolve example.com:443:1.2.3.4 https://example.com",
            "curl.exe --resolve=example.com:443:1.2.3.4 https://example.com",
            "curl.exe --socks5 127.0.0.1:1080 https://example.com",
            "curl.exe --connect-to example.com:443:1.2.3.4:443 https://example.com",
            "--proxy http://127.0.0.1:8080 https://example.com"
        })
        {
            var dec = ProcessPolicyEvaluator.Evaluate(inboxCurl with { CommandLine = badCurlCmd }, cfg, T0);
            Assert.True(dec.ShouldTerminate, $"Expected curl LOLBin guard to block: {badCurlCmd}");
            Assert.Equal(ProcessRuleId.Tier6ScriptOrLolBinPayload, dec.MatchedRule);
        }

        foreach (var benignCurlCmd in new[]
        {
            "curl.exe https://example.com",
            "curl.exe -X POST -H \"X-Token: abc\" https://api.example.com",
            "curl.exe -sL -oindex.html https://example.com",
            "curl.exe -- https://example.com/--proxy"
        })
        {
            var dec = ProcessPolicyEvaluator.Evaluate(inboxCurl with { CommandLine = benignCurlCmd }, cfg, T0);
            Assert.False(dec.ShouldTerminate, $"Expected curl LOLBin guard to allow benign command: {benignCurlCmd}");
        }

        // 3. Inbox Microsoft-signed ssh.exe: blocks -D/-L/-R/-W/-J and forwarding -o options while allowing normal SSH!
        var inboxSsh = new ProcessInspectionInfo(
            ProcessId: 4101,
            ProcessName: "ssh",
            ExecutablePath: @"C:\Windows\System32\OpenSSH\ssh.exe",
            OriginalFileName: "ssh.exe",
            AuthenticodeSigner: "CN=Microsoft Windows, O=Microsoft Corporation",
            SignatureStatus: SignatureVerificationStatus.Valid,
            DriveKind: ProcessDriveKind.FixedOsVolume,
            IsPreBaselineVerified: true);

        foreach (var badSshCmd in new[]
        {
            "ssh.exe -D 1080 user@host",
            "ssh.exe -D1080 user@host",
            "ssh.exe -ND 1080 user@host",
            "ssh.exe -fNT -L 8080:127.0.0.1:443 user@host",
            "ssh.exe -R 9000:localhost:22 user@host",
            "ssh.exe -W target.example:443 user@host",
            "ssh.exe -J bastion user@host",
            "ssh.exe -o DynamicForward=1080 user@host",
            "ssh.exe -oLocalForward=8080:127.0.0.1:80 user@host",
            "ssh.exe -o ProxyCommand=\"nc %h %p\" user@host",
            "-D 1080 user@host"
        })
        {
            var dec = ProcessPolicyEvaluator.Evaluate(inboxSsh with { CommandLine = badSshCmd }, cfg, T0);
            Assert.True(dec.ShouldTerminate, $"Expected ssh LOLBin guard to block: {badSshCmd}");
            Assert.Equal(ProcessRuleId.Tier6ScriptOrLolBinPayload, dec.MatchedRule);
        }

        foreach (var benignSshCmd in new[]
        {
            "ssh.exe user@192.168.64.2",
            "ssh.exe -l Admin -i C:\\Users\\Alice\\.ssh\\id_ed25519_Dev -p 2222 192.168.64.2",
            "ssh.exe -lDev -iKey_RSA -oBatchMode=yes 192.168.64.2",
            "ssh.exe user@192.168.64.2 \"ls -R -L -D\""
        })
        {
            var dec = ProcessPolicyEvaluator.Evaluate(inboxSsh with { CommandLine = benignSshCmd }, cfg, T0);
            Assert.False(dec.ShouldTerminate, $"Expected ssh LOLBin guard to allow benign command: {benignSshCmd}");
        }

        // 4. Inbox Microsoft-signed hh.exe (embeds legacy IE/Trident): ALWAYS blocked in Smart Protection!
        var inboxHh = new ProcessInspectionInfo(
            ProcessId: 4102,
            ProcessName: "hh",
            ExecutablePath: @"C:\Windows\hh.exe",
            OriginalFileName: "hh.exe",
            AuthenticodeSigner: "CN=Microsoft Windows, O=Microsoft Corporation",
            SignatureStatus: SignatureVerificationStatus.Valid,
            DriveKind: ProcessDriveKind.FixedOsVolume,
            IsPreBaselineVerified: true);

        foreach (var hhCmd in new string?[] { null, "", "hh.exe https://example.com", "hh.exe C:\\Users\\Alice\\help.chm" })
        {
            var dec = ProcessPolicyEvaluator.Evaluate(inboxHh with { CommandLine = hhCmd }, cfg, T0);
            Assert.True(dec.ShouldTerminate, $"Expected hh.exe to be blocked for cmd='{hhCmd ?? "<null>"}'.");
            Assert.Equal(ProcessRuleId.Tier6ScriptOrLolBinPayload, dec.MatchedRule);
        }

        // 5. Inbox Microsoft-signed winget.exe: blocked outside Install Window, permitted inside active Install Window!
        var inboxWinget = new ProcessInspectionInfo(
            ProcessId: 4103,
            ProcessName: "winget",
            ExecutablePath: @"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.24.0.0_x64__8wekyb3d8bbwe\winget.exe",
            OriginalFileName: "winget.exe",
            AuthenticodeSigner: "CN=Microsoft Corporation, O=Microsoft Corporation",
            PackageFamilyName: "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe",
            SignatureStatus: SignatureVerificationStatus.Valid,
            DriveKind: ProcessDriveKind.FixedOsVolume,
            IsPreBaselineVerified: true,
            CommandLine: "winget.exe install Mozilla.Firefox",
            IsInInstallWindow: false);

        var wingetOutside = ProcessPolicyEvaluator.Evaluate(inboxWinget, cfg, T0);
        Assert.True(wingetOutside.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier6ScriptOrLolBinPayload, wingetOutside.MatchedRule);

        // Even with null command line outside Install Window -> fail closed!
        var wingetEmptyCmd = ProcessPolicyEvaluator.Evaluate(inboxWinget with { CommandLine = null }, cfg, T0);
        Assert.True(wingetEmptyCmd.ShouldTerminate);

        // Inside an active Install Window (and NOT Commitment Locked) -> permitted!
        var installWindowCfg = cfg with
        {
            AppBlocker = cfg.AppBlocker with
            {
                ActiveInstallWindow = new InstallWindowState
                {
                    StartedAtUtc = T0.AddMinutes(-2),
                    ActiveUntilUtc = T0.AddMinutes(13),
                    DurationMinutes = 15
                }
            }
        };
        var wingetInside = ProcessPolicyEvaluator.Evaluate(inboxWinget with { IsInInstallWindow = true }, installWindowCfg, T0);
        Assert.False(wingetInside.ShouldTerminate);

        // If Commitment Lock is active, Install Window does NOT unlock winget!
        var lockedInstallWindowCfg = installWindowCfg with
        {
            AppBlocker = installWindowCfg.AppBlocker with { LockedUntil = T0.AddHours(2) }
        };
        var wingetLocked = ProcessPolicyEvaluator.Evaluate(inboxWinget with { IsInInstallWindow = true }, lockedInstallWindowCfg, T0);
        Assert.True(wingetLocked.ShouldTerminate);
    }

    [Fact]
    public void ReviewRound2_ClosesQuoteObfuscationLolBinBypasses_RamDisk_BfeFilterResync_ToastGroupKey_AndLegacyBackupImport()
    {
        var engine = PolicyEngine.CreateRecommendedInitialState();
        Assert.True(engine.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        var cfg = engine.Configuration;

        // 1. Adversarial curl & ssh quote-obfuscation / empty-quote skipNextArg bypasses, ssh -w, curl --proxy1.0/--dns-servers, AppInstallerCLI!
        var inboxCurl = new ProcessInspectionInfo(
            ProcessId: 5100,
            ProcessName: "curl",
            ExecutablePath: @"C:\Windows\System32\curl.exe",
            OriginalFileName: "curl.exe",
            AuthenticodeSigner: "CN=Microsoft Windows, O=Microsoft Corporation",
            SignatureStatus: SignatureVerificationStatus.Valid,
            DriveKind: ProcessDriveKind.FixedOsVolume,
            IsPreBaselineVerified: true);

        foreach (var evasionCurl in new[]
        {
            "curl.exe -A \"\" --proxy http://127.0.0.1:8080 https://blocked.example",
            "curl.exe -e \"\" -x 127.0.0.1:8080 https://blocked.example",
            "curl.exe -H \"Authorization: Bearer foo\\\"bar\" --proxy http://127.0.0.1:8080 https://blocked.example",
            "curl.exe --pro\"\"xy http://127.0.0.1:8080 https://blocked.example",
            "curl.exe --doh\"\"-url https://1.1.1.1/dns-query https://blocked.example",
            "curl.exe --proxy1.0 http://127.0.0.1:8080 https://blocked.example",
            "curl.exe --dns-servers 1.1.1.1 https://blocked.example",
            "curl.exe --dns-ipv4-addr 1.1.1.1 https://blocked.example"
        })
        {
            var dec = ProcessPolicyEvaluator.Evaluate(inboxCurl with { CommandLine = evasionCurl }, cfg, T0);
            Assert.True(dec.ShouldTerminate, $"Expected curl LOLBin guard to block evasion: {evasionCurl}");
            Assert.Equal(ProcessRuleId.Tier6ScriptOrLolBinPayload, dec.MatchedRule);
        }

        // Benign curl with empty quoted arg still allowed.
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            inboxCurl with { CommandLine = "curl.exe -A \"\" https://example.com" }, cfg, T0).ShouldTerminate);

        var inboxSsh = new ProcessInspectionInfo(
            ProcessId: 5101,
            ProcessName: "ssh",
            ExecutablePath: @"C:\Windows\System32\OpenSSH\ssh.exe",
            OriginalFileName: "ssh.exe",
            AuthenticodeSigner: "CN=Microsoft Windows, O=Microsoft Corporation",
            SignatureStatus: SignatureVerificationStatus.Valid,
            DriveKind: ProcessDriveKind.FixedOsVolume,
            IsPreBaselineVerified: true);

        foreach (var evasionSsh in new[]
        {
            "ssh.exe -i \"\" -D 1080 user@host",
            "ssh.exe -o \"\" -D 1080 user@host",
            "ssh.exe -e \"\" -L 8080:127.0.0.1:80 user@host",
            "ssh.exe -\"\"D 1080 user@host",
            "ssh.exe -o\"Dynamic\"\"Forward=1080\" user@host",
            "ssh.exe -w 0:0 root@vps.example",
            "ssh.exe -fNw 0:any root@vps.example",
            "ssh.exe -o TunnelDevice=0:0 root@vps.example"
        })
        {
            var dec = ProcessPolicyEvaluator.Evaluate(inboxSsh with { CommandLine = evasionSsh }, cfg, T0);
            Assert.True(dec.ShouldTerminate, $"Expected ssh LOLBin guard to block evasion: {evasionSsh}");
            Assert.Equal(ProcessRuleId.Tier6ScriptOrLolBinPayload, dec.MatchedRule);
        }

        // Benign ssh with empty quoted arg still allowed.
        Assert.False(ProcessPolicyEvaluator.Evaluate(
            inboxSsh with { CommandLine = "ssh.exe -i \"\" user@192.168.64.2" }, cfg, T0).ShouldTerminate);

        // AppInstallerCLI (WinGet MSIX underlying executable) blocked outside Install Window, allowed inside unlocked Install Window.
        var appInstallerCli = new ProcessInspectionInfo(
            ProcessId: 5102,
            ProcessName: "AppInstallerCLI",
            ExecutablePath: @"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.24.0.0_arm64__8wekyb3d8bbwe\AppInstallerCLI.exe",
            OriginalFileName: "AppInstallerCLI.exe",
            AuthenticodeSigner: "CN=Microsoft Corporation, O=Microsoft Corporation",
            PackageFamilyName: "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe",
            SignatureStatus: SignatureVerificationStatus.Valid,
            DriveKind: ProcessDriveKind.FixedOsVolume,
            IsPreBaselineVerified: true,
            CommandLine: "AppInstallerCLI.exe install Mozilla.Firefox",
            IsInInstallWindow: false);
        Assert.True(ProcessPolicyEvaluator.Evaluate(appInstallerCli, cfg, T0).ShouldTerminate);

        // ARM64 Sysinternals *64a binaries MUST be process-killed, never offline-sandboxed!
        foreach (var armTok in new[] { "pskill64a", "accesschk64a", "autoruns64a", "pssuspend64a", "psservice64", "psservice64a", "tcpview64a", "procexp64a", "psexec64a" })
        {
            var armProc = new ProcessInspectionInfo(
                ProcessId: 5103,
                ProcessName: armTok,
                ExecutablePath: $@"C:\Users\Alice\Downloads\{armTok}.exe",
                AuthenticodeSigner: "CN=Microsoft Corporation",
                SignatureStatus: SignatureVerificationStatus.Valid,
                DriveKind: ProcessDriveKind.FixedOsVolume,
                IsPreBaselineVerified: false,
                IsElevated: false);
            var dec = ProcessPolicyEvaluator.Evaluate(armProc, cfg, T0);
            Assert.True(dec.ShouldTerminate, $"ARM64 Sysinternals token '{armTok}' must be process-killed.");
            Assert.False(dec.ShouldOfflineSandbox);
        }

        // 2. RAM Disk non-fixed volume fails closed to Process-Kill & SafeSelfUpdate rejection!
        var ramDiskProc = new ProcessInspectionInfo(
            ProcessId: 5104,
            ProcessName: "AcmeNotes",
            ExecutablePath: @"R:\AcmeNotes.exe",
            ProductName: "AcmeNotes",
            AuthenticodeSigner: "CN=Acme Software LLC",
            SignatureStatus: SignatureVerificationStatus.Valid,
            DriveKind: ProcessDriveKind.RamDisk,
            IsPreBaselineVerified: false,
            IsElevated: false);
        var ramDec = ProcessPolicyEvaluator.Evaluate(ramDiskProc, cfg, T0);
        Assert.True(ramDec.ShouldTerminate);
        Assert.False(ramDec.ShouldOfflineSandbox);
        Assert.Equal("Unsigned on RAM Disk", ProcessPolicyEvaluator.BuildUnsignedBadge(ramDiskProc));
        Assert.Equal(SafeSelfUpdateChannel.None, SafeSelfUpdateEvaluator.Evaluate(ramDiskProc, cfg));

        // 3. SandboxFilterResyncPlanner: BFE restart rebinds new runtime LUIDs instead of deleting live filters!
        var keepNoOp = SandboxFilterResyncPlanner.PlanForLiveEntry([101, 102, 103, 104], [101, 102, 103, 104]);
        Assert.Equal(SandboxFilterResyncAction.KeepAndPruneExtras, keepNoOp.Action);
        Assert.Empty(keepNoOp.FilterIdsToDelete);

        var keepPruneExtra = SandboxFilterResyncPlanner.PlanForLiveEntry([101, 102, 103, 104], [101, 102, 103, 104, 999]);
        Assert.Equal(SandboxFilterResyncAction.KeepAndPruneExtras, keepPruneExtra.Action);
        Assert.Equal([999UL], keepPruneExtra.FilterIdsToDelete);

        var bfeRestartRebind = SandboxFilterResyncPlanner.PlanForLiveEntry([101, 102, 103, 104], [501, 502, 503, 504]);
        Assert.Equal(SandboxFilterResyncAction.RebindToEngineFilters, bfeRestartRebind.Action);
        Assert.Empty(bfeRestartRebind.FilterIdsToDelete);
        Assert.Equal([501UL, 502UL, 503UL, 504UL], bfeRestartRebind.FilterIdsToBind);

        var partialRebuild = SandboxFilterResyncPlanner.PlanForLiveEntry([101, 102, 103, 104], [501, 502]);
        Assert.Equal(SandboxFilterResyncAction.RebuildCleanFilters, partialRebuild.Action);
        Assert.Equal([501UL, 502UL], partialRebuild.FilterIdsToDelete);

        var missingRebuild = SandboxFilterResyncPlanner.PlanForLiveEntry([101, 102, 103, 104], []);
        Assert.Equal(SandboxFilterResyncAction.RebuildCleanFilters, missingRebuild.Action);
        Assert.Empty(missingRebuild.FilterIdsToDelete);

        // 4. Deterministic Toast -> Inbox lookup prevents "Setup" from colliding with "Zoom Setup" & disambiguates identical DisplayNames via GroupKey!
        var inboxItems = new[]
        {
            new BlockedOrQuarantinedAppEntry
            {
                GroupKey = "pub:zoom|zoom setup",
                DisplayName = "Zoom Setup",
                RuleExplanation = "Offline",
                SampleExecutablePath = @"C:\Users\Alice\Downloads\ZoomSetup.exe",
                IsOfflineSandboxed = true
            },
            new BlockedOrQuarantinedAppEntry
            {
                GroupKey = "binary:aaa111",
                DisplayName = "Setup",
                RuleExplanation = "Offline",
                SampleExecutablePath = @"C:\Users\Alice\Downloads\Setup.exe",
                IsOfflineSandboxed = true
            },
            new BlockedOrQuarantinedAppEntry
            {
                GroupKey = "binary:bbb222",
                DisplayName = "Setup",
                RuleExplanation = "Offline",
                SampleExecutablePath = @"C:\Users\Alice\Desktop\Setup.exe",
                IsOfflineSandboxed = true
            }
        };

        // Without GroupKey, exact DisplayName "Setup" beats substring match "Zoom Setup"!
        var exactNameMatch = InboxAppLookup.FindBestMatch(
            inboxItems,
            i => i.GroupKey,
            i => i.DisplayName,
            i => i.SampleExecutablePath,
            i => i.IsOfflineSandboxed,
            groupKey: null,
            target: "Setup",
            preferOfflineSandboxed: true);
        Assert.NotNull(exactNameMatch);
        Assert.Equal("binary:aaa111", exactNameMatch!.GroupKey);

        // With GroupKey, identical DisplayNames disambiguate deterministically to the exact app!
        var exactKeyMatch = InboxAppLookup.FindBestMatch(
            inboxItems,
            i => i.GroupKey,
            i => i.DisplayName,
            i => i.SampleExecutablePath,
            i => i.IsOfflineSandboxed,
            groupKey: "binary:bbb222",
            target: "Setup",
            preferOfflineSandboxed: true);
        Assert.NotNull(exactKeyMatch);
        Assert.Equal("binary:bbb222", exactKeyMatch!.GroupKey);

        // BlockedEventRecord JSON backward compatibility (with and without GroupKey).
        var evWithKey = new BlockedEventRecord(Guid.NewGuid(), T0, BlockedEventKind.AppNetworkBlocked, "Setup", "Blocked connection to zoom.us (port 443) — app is still running locally.", GroupKey: "binary:bbb222");
        var roundTripEv = JsonSerializer.Deserialize<BlockedEventRecord>(JsonSerializer.Serialize(evWithKey, PolicyEngineJson.Options), PolicyEngineJson.Options)!;
        Assert.Equal("binary:bbb222", roundTripEv.GroupKey);

        const string legacyEventJson = """{"id":"11111111-1111-1111-1111-111111111111","timestamp":"2026-12-14T12:00:00+00:00","kind":"processTerminated","target":"app","reason":"blocked"}""";
        var legacyEv = JsonSerializer.Deserialize<BlockedEventRecord>(legacyEventJson, PolicyEngineJson.Options)!;
        Assert.Null(legacyEv.GroupKey);

        // 5. Importing a pre-v1.2.0 backup (UnknownSignedAppBehavior == null with active SmartProtection) onto a fresh v1.2.0 KeepOffline install tightens immediately to BlockCompletely!
        var freshInstall = PolicyEngine.CreateRecommendedInitialState();
        Assert.True(freshInstall.SetAppProtectionMode(AppProtectionMode.SmartProtection, T0).AppliedImmediately);
        Assert.Equal(UnknownSignedAppHandling.KeepOffline, freshInstall.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);

        var legacySmartBackup = new CoreGuardBackupPayload
        {
            ExportedAt = T0,
            Configuration = freshInstall.Configuration with
            {
                AppBlocker = freshInstall.Configuration.AppBlocker with { UnknownSignedAppBehavior = null }
            },
            Cooldown = freshInstall.Cooldown
        };
        var legacyImportRes = freshInstall.ImportBackup(legacySmartBackup, T0.AddMinutes(1));
        Assert.True(legacyImportRes.AppliedCount >= 1);
        Assert.Equal(UnknownSignedAppHandling.BlockCompletely, freshInstall.Configuration.AppBlocker.EffectiveUnknownSignedAppBehavior);
    }

    [Fact]
    public void Regression8_PreEmptiveUsnHardlinkNonExeAliasAndUnlinkGc()
    {
        // 1. Unlinking one hardlink of a multi-link file emits HARD_LINK_CHANGE | CLOSE (not FILE_DELETE) on Win11 NTFS.
        //    Tracked FileIds must trigger missing-path pruning on RENAME_OLD_NAME, RENAME_NEW_NAME, AND HARD_LINK_CHANGE.
        Assert.True(PreEmptiveSandboxScopeEvaluator.ShouldPruneTrackedFileIdOnUsnReason(
            UsnReasonFlags.HardLinkChange | UsnReasonFlags.Close));
        Assert.True(PreEmptiveSandboxScopeEvaluator.ShouldPruneTrackedFileIdOnUsnReason(
            UsnReasonFlags.RenameNewName | UsnReasonFlags.Close));
        Assert.True(PreEmptiveSandboxScopeEvaluator.ShouldPruneTrackedFileIdOnUsnReason(
            UsnReasonFlags.RenameOldName | UsnReasonFlags.Close));

        // Full FILE_DELETE is handled via ReleaseByFileId (not rename/unlink prune), and plain writes do not prune.
        Assert.False(PreEmptiveSandboxScopeEvaluator.ShouldPruneTrackedFileIdOnUsnReason(
            UsnReasonFlags.FileDelete | UsnReasonFlags.Close));
        Assert.False(PreEmptiveSandboxScopeEvaluator.ShouldPruneTrackedFileIdOnUsnReason(
            UsnReasonFlags.FileDelete | UsnReasonFlags.HardLinkChange | UsnReasonFlags.Close));
        Assert.False(PreEmptiveSandboxScopeEvaluator.ShouldPruneTrackedFileIdOnUsnReason(
            UsnReasonFlags.DataOverwrite | UsnReasonFlags.DataExtend | UsnReasonFlags.Close));

        static bool IsOwnInstall(string p) => p.StartsWith(@"C:\Program Files\CoreGuard\", StringComparison.OrdinalIgnoreCase);

        // 2. Hardlinking payload.bin -> evil.exe where OpenFileById/GetFinalPathNameByHandleW resolves to payload.bin
        //    MUST still select evil.exe instead of early-returning on the non-.exe resolved alias!
        var nonExeToExeLinks = PreEmptiveSandboxScopeEvaluator.SelectCandidateExeLinks(
            resolvedCanonicalPath: @"C:\Users\Alice\Downloads\payload.bin",
            enumeratedHardlinks:
            [
                @"C:\Users\Alice\Downloads\payload.bin",
                @"C:\Users\Alice\Downloads\evil.exe"
            ],
            IsOwnInstall);
        var singleNonExeLink = Assert.Single(nonExeToExeLinks);
        Assert.Equal(@"C:\Users\Alice\Downloads\evil.exe", singleNonExeLink);

        // 3. Hardlinking a Windows system binary into Downloads where OpenFileById resolves to System32
        //    MUST filter out System32 and return the external Downloads .exe alias!
        var sysToDownloadsLinks = PreEmptiveSandboxScopeEvaluator.SelectCandidateExeLinks(
            resolvedCanonicalPath: @"C:\Windows\System32\notepad.exe",
            enumeratedHardlinks:
            [
                @"C:\Windows\System32\notepad.exe",
                @"C:\Users\Alice\Downloads\notepad_alias.exe",
                @"C:\Program Files\CoreGuard\Service\CoreGuard.Service.exe"
            ],
            IsOwnInstall);
        var singleSysLink = Assert.Single(sysToDownloadsLinks);
        Assert.Equal(@"C:\Users\Alice\Downloads\notepad_alias.exe", singleSysLink);

        // 4. Plain non-.exe file (or hardlinked non-.exe files with zero .exe aliases) MUST return empty (never sandbox .bin/.tmp).
        Assert.Empty(PreEmptiveSandboxScopeEvaluator.SelectCandidateExeLinks(
            @"C:\Users\Alice\Downloads\payload.bin",
            enumeratedHardlinks: null,
            IsOwnInstall));
        Assert.Empty(PreEmptiveSandboxScopeEvaluator.SelectCandidateExeLinks(
            @"C:\Users\Alice\Downloads\payload.bin",
            enumeratedHardlinks: [@"C:\Users\Alice\Downloads\payload.bin", @"C:\Users\Alice\Downloads\payload.dat"],
            IsOwnInstall));

        // 5. Case-insensitive deduplication and normal single .exe path.
        var dedupLinks = PreEmptiveSandboxScopeEvaluator.SelectCandidateExeLinks(
            @"C:\Users\Alice\Downloads\App.exe",
            enumeratedHardlinks: [@"C:\Users\Alice\Downloads\App.exe", @"c:\users\alice\downloads\app.exe", @"C:\Users\Alice\Desktop\App2.exe"],
            IsOwnInstall);
        Assert.Equal(2, dedupLinks.Count);
    }

    [Fact]
    public void Regression9_InstallWindowPreExistingSandbox_BrowserQuoteEscape_ExtensionlessPeImport_AndCoalescedRenameDelete()
    {
        // 1. Install Window MUST NOT un-sandbox an already-running process started BEFORE the Install Window opened!
        var windowStart = T0;
        var activeWindow = new InstallWindowState
        {
            StartedAtUtc = windowStart,
            ActiveUntilUtc = windowStart.AddMinutes(15),
            DurationMinutes = 15
        };

        var startedBeforeWindow = windowStart.AddMinutes(-2).ToFileTime();
        var startedAtWindow = windowStart.ToFileTime();
        var startedDuringWindow = windowStart.AddSeconds(30).ToFileTime();

        Assert.False(ProcessPolicyEvaluator.IsProcessLaunchedDuringInstallWindow(
            activeWindow, windowStart.AddMinutes(1), isPolicyLocked: false, startedBeforeWindow, isAlreadySandboxed: true));
        Assert.False(ProcessPolicyEvaluator.IsProcessLaunchedDuringInstallWindow(
            activeWindow, windowStart.AddMinutes(1), isPolicyLocked: false, startedBeforeWindow, isAlreadySandboxed: false));
        Assert.False(ProcessPolicyEvaluator.IsProcessLaunchedDuringInstallWindow(
            activeWindow, windowStart.AddMinutes(1), isPolicyLocked: false, processCreateFileTimeUtc: 0, isAlreadySandboxed: true));

        Assert.True(ProcessPolicyEvaluator.IsProcessLaunchedDuringInstallWindow(
            activeWindow, windowStart.AddMinutes(1), isPolicyLocked: false, startedAtWindow, isAlreadySandboxed: true));
        Assert.True(ProcessPolicyEvaluator.IsProcessLaunchedDuringInstallWindow(
            activeWindow, windowStart.AddMinutes(1), isPolicyLocked: false, startedDuringWindow, isAlreadySandboxed: false));
        Assert.False(ProcessPolicyEvaluator.IsProcessLaunchedDuringInstallWindow(
            activeWindow, windowStart.AddMinutes(1), isPolicyLocked: true, startedDuringWindow, isAlreadySandboxed: false));
        Assert.False(ProcessPolicyEvaluator.IsProcessLaunchedDuringInstallWindow(
            activeWindow, windowStart.AddMinutes(20), isPolicyLocked: false, startedDuringWindow, isAlreadySandboxed: false));

        // 2. BrowserLaunchFlagGuard Win32 \" backslash-quote escape bypass & Firefox post-"--" switch bypass.
        var browserCfg = new PolicyConfiguration
        {
            BrowserHardening = new BrowserHardeningPolicy
            {
                ManagedBrowsersEnabled = true,
                BlockInternalBrowserEscapeRoutes = true,
                BlockUnapprovedExtensions = true
            }
        };

        // Win32 CommandLineToArgvW parses \" as a literal quote (not entering quote mode), so --proxy-server is a real switch!
        var chromeEscapedQuote = new ProcessInspectionInfo(
            4101, "chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            CommandLine: "\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\" --foo=\\\" --proxy-server=http://127.0.0.1:8080",
            ParentExecutablePath: @"C:\Windows\explorer.exe");
        var chromeVerdict = BrowserLaunchFlagGuard.Evaluate(chromeEscapedQuote, browserCfg);
        Assert.NotNull(chromeVerdict);
        Assert.True(chromeVerdict!.ShouldTerminate);
        Assert.Equal(ProcessRuleId.Tier3BrowserLaunchFlagBypass, chromeVerdict.MatchedRule);

        // Even backslashes before quote: \\" DOES enter quote mode, then closing " ends it, leaving --disable-extensions exposed!
        var chromeEvenBackslash = new ProcessInspectionInfo(
            4102, "chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            CommandLine: "\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\" --arg=\\\\\"hello\" --disable-extensions",
            ParentExecutablePath: @"C:\Windows\explorer.exe");
        Assert.NotNull(BrowserLaunchFlagGuard.Evaluate(chromeEvenBackslash, browserCfg));

        // Legitimate Chromium URL after "--" still allowed.
        var chromeSafeAfterDoubleDash = new ProcessInspectionInfo(
            4103, "chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            CommandLine: "\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\" -- https://example.com/?x=--proxy-server",
            ParentExecutablePath: @"C:\Windows\explorer.exe");
        Assert.Null(BrowserLaunchFlagGuard.Evaluate(chromeSafeAfterDoubleDash, browserCfg));

        // Firefox CheckArg scans switches past "--": must still block -safe-mode and -marionette!
        var ffSafeModePastDash = new ProcessInspectionInfo(
            4104, "firefox", @"C:\Program Files\Mozilla Firefox\firefox.exe",
            CommandLine: "\"C:\\Program Files\\Mozilla Firefox\\firefox.exe\" -- -safe-mode",
            ParentExecutablePath: @"C:\Windows\explorer.exe");
        var ffVerdict = BrowserLaunchFlagGuard.Evaluate(ffSafeModePastDash, browserCfg);
        Assert.NotNull(ffVerdict);
        Assert.Equal(ProcessRuleId.Tier3BrowserLaunchFlagBypass, ffVerdict!.MatchedRule);

        var ffMarionettePastDash = new ProcessInspectionInfo(
            4105, "firefox", @"C:\Program Files\Mozilla Firefox\firefox.exe",
            CommandLine: "\"C:\\Program Files\\Mozilla Firefox\\firefox.exe\" -- --marionette",
            ParentExecutablePath: @"C:\Windows\explorer.exe");
        Assert.NotNull(BrowserLaunchFlagGuard.Evaluate(ffMarionettePastDash, browserCfg));

        // 3. StaticDllSideloadGate.NormalizePeImportFileName: matches Windows LdrpLoadDll extensionless ".dll" append & blocks traversal.
        Assert.Equal("version.dll", StaticDllSideloadGate.NormalizePeImportFileName("version"));
        Assert.Equal("myhelper.dll", StaticDllSideloadGate.NormalizePeImportFileName("  myhelper  "));
        Assert.Equal("winspool.drv", StaticDllSideloadGate.NormalizePeImportFileName("winspool.drv"));
        Assert.Equal("sqlite3.dll", StaticDllSideloadGate.NormalizePeImportFileName("sqlite3.dll"));
        Assert.Null(StaticDllSideloadGate.NormalizePeImportFileName(@"..\evil.dll"));
        Assert.Null(StaticDllSideloadGate.NormalizePeImportFileName(@"sub/evil.dll"));
        Assert.Null(StaticDllSideloadGate.NormalizePeImportFileName(@"C:\evil.dll"));
        Assert.Null(StaticDllSideloadGate.NormalizePeImportFileName("payload.exe"));
        Assert.Null(StaticDllSideloadGate.NormalizePeImportFileName(".dll"));

        // 4. Coalesced RENAME_NEW_NAME | FILE_DELETE | CLOSE on a tracked FileId (even with non-.exe final name) MUST ReleaseAllPaths.
        Assert.Equal(
            TrackedFileIdUsnAction.ReleaseAllPaths,
            PreEmptiveSandboxScopeEvaluator.ClassifyTrackedFileIdUsnAction(
                UsnReasonFlags.RenameNewName | UsnReasonFlags.FileDelete | UsnReasonFlags.Close));
        Assert.Equal(
            TrackedFileIdUsnAction.ReleaseAllPaths,
            PreEmptiveSandboxScopeEvaluator.ClassifyTrackedFileIdUsnAction(
                UsnReasonFlags.FileDelete | UsnReasonFlags.Close));
        Assert.Equal(
            TrackedFileIdUsnAction.PruneMissingPaths,
            PreEmptiveSandboxScopeEvaluator.ClassifyTrackedFileIdUsnAction(
                UsnReasonFlags.HardLinkChange | UsnReasonFlags.Close));
        Assert.Equal(
            TrackedFileIdUsnAction.PruneMissingPaths,
            PreEmptiveSandboxScopeEvaluator.ClassifyTrackedFileIdUsnAction(
                UsnReasonFlags.RenameNewName | UsnReasonFlags.Close));
        Assert.Equal(
            TrackedFileIdUsnAction.None,
            PreEmptiveSandboxScopeEvaluator.ClassifyTrackedFileIdUsnAction(
                UsnReasonFlags.DataExtend | UsnReasonFlags.Close));
    }

    [Fact]
    public void LiveArm64Regression_PostUsnBaselineGc_TreatsNullMotwAsCleanAndRejectsMotwHardlinksAndLiveMeta()
    {
        // Regression for nullable int? bug (`motw.ZoneId < 3` evaluated to false when motw.ZoneId == null!).
        // Normal pre-existing unmodified Windows files have NO :Zone.Identifier ADS (motwZoneId == null) -> MUST release.
        Assert.True(PreEmptiveSandboxScopeEvaluator.ShouldReleaseOnPostUsnBaselineGc(
            isPreEmptive: true,
            hasRuntimeMeta: false,
            motwZoneId: null,
            hasMultipleHardlinks: false,
            isPreBaselineVerified: true));

        // Local/intranet zones (0, 1, 2) also qualify when pre-baseline verified and single-link.
        Assert.True(PreEmptiveSandboxScopeEvaluator.ShouldReleaseOnPostUsnBaselineGc(
            isPreEmptive: true, hasRuntimeMeta: false, motwZoneId: 0, hasMultipleHardlinks: false, isPreBaselineVerified: true));
        Assert.True(PreEmptiveSandboxScopeEvaluator.ShouldReleaseOnPostUsnBaselineGc(
            isPreEmptive: true, hasRuntimeMeta: false, motwZoneId: 2, hasMultipleHardlinks: false, isPreBaselineVerified: true));

        // Internet/Restricted MOTW (ZoneId >= 3) MUST retain Sublayer-2 filters.
        Assert.False(PreEmptiveSandboxScopeEvaluator.ShouldReleaseOnPostUsnBaselineGc(
            isPreEmptive: true, hasRuntimeMeta: false, motwZoneId: 3, hasMultipleHardlinks: false, isPreBaselineVerified: true));
        Assert.False(PreEmptiveSandboxScopeEvaluator.ShouldReleaseOnPostUsnBaselineGc(
            isPreEmptive: true, hasRuntimeMeta: false, motwZoneId: 4, hasMultipleHardlinks: false, isPreBaselineVerified: true));

        // Hardlinked files (NumberOfLinks > 1), launched apps (hasRuntimeMeta), non-pre-emptive, or post-watermark files MUST NOT be GC'd.
        Assert.False(PreEmptiveSandboxScopeEvaluator.ShouldReleaseOnPostUsnBaselineGc(
            isPreEmptive: true, hasRuntimeMeta: false, motwZoneId: null, hasMultipleHardlinks: true, isPreBaselineVerified: true));
        Assert.False(PreEmptiveSandboxScopeEvaluator.ShouldReleaseOnPostUsnBaselineGc(
            isPreEmptive: true, hasRuntimeMeta: true, motwZoneId: null, hasMultipleHardlinks: false, isPreBaselineVerified: true));
        Assert.False(PreEmptiveSandboxScopeEvaluator.ShouldReleaseOnPostUsnBaselineGc(
            isPreEmptive: false, hasRuntimeMeta: false, motwZoneId: null, hasMultipleHardlinks: false, isPreBaselineVerified: true));
        Assert.False(PreEmptiveSandboxScopeEvaluator.ShouldReleaseOnPostUsnBaselineGc(
            isPreEmptive: true, hasRuntimeMeta: false, motwZoneId: null, hasMultipleHardlinks: false, isPreBaselineVerified: false));
    }

    [Fact]
    public void LiveArm64Regression_ZombieProcessLiveness_RejectsNonZeroExitTimeAndPidReuse()
    {
        const long createTicks = 134417606241884432L;

        // Still-running process (exitTimeTicks == 0) matching expected creation time -> alive.
        Assert.True(PreEmptiveSandboxScopeEvaluator.IsLiveProcessMatchingCreateTime(
            createTimeTicks: createTicks,
            exitTimeTicks: 0,
            expectedCreateTimeTicks: createTicks));

        // Terminated zombie process still open in PspCidTable due to a parent/debugger handle (exitTimeTicks > 0) -> NOT alive!
        Assert.False(PreEmptiveSandboxScopeEvaluator.IsLiveProcessMatchingCreateTime(
            createTimeTicks: createTicks,
            exitTimeTicks: createTicks + 50_000_000L,
            expectedCreateTimeTicks: createTicks));

        // PID reuse (different create time) or invalid zero ticks -> NOT alive.
        Assert.False(PreEmptiveSandboxScopeEvaluator.IsLiveProcessMatchingCreateTime(
            createTimeTicks: createTicks + 1,
            exitTimeTicks: 0,
            expectedCreateTimeTicks: createTicks));
        Assert.False(PreEmptiveSandboxScopeEvaluator.IsLiveProcessMatchingCreateTime(
            createTimeTicks: 0,
            exitTimeTicks: 0,
            expectedCreateTimeTicks: createTicks));
        Assert.False(PreEmptiveSandboxScopeEvaluator.IsLiveProcessMatchingCreateTime(
            createTimeTicks: createTicks,
            exitTimeTicks: 0,
            expectedCreateTimeTicks: 0));
    }

    [Fact]
    public void AdversarialReview_IntegrityLevelGate_RejectsMediumPlusUiAccessAndAbove()
    {
        // Untrusted (0x0000), Low/AppContainer (0x1000), Medium (0x2000) -> non-elevated.
        Assert.False(PreEmptiveSandboxScopeEvaluator.IsIntegrityLevelElevated(0x0000));
        Assert.False(PreEmptiveSandboxScopeEvaluator.IsIntegrityLevelElevated(0x1000));
        Assert.False(PreEmptiveSandboxScopeEvaluator.IsIntegrityLevelElevated(0x2000));

        // MediumPlus/UIAccess (0x2100), High (0x3000), System (0x4000), Protected (0x5000) -> elevated (disqualified fail-closed).
        Assert.True(PreEmptiveSandboxScopeEvaluator.IsIntegrityLevelElevated(0x2100));
        Assert.True(PreEmptiveSandboxScopeEvaluator.IsIntegrityLevelElevated(0x3000));
        Assert.True(PreEmptiveSandboxScopeEvaluator.IsIntegrityLevelElevated(0x4000));
        Assert.True(PreEmptiveSandboxScopeEvaluator.IsIntegrityLevelElevated(0x5000));
    }

    [Fact]
    public void AdversarialReview_PeImportExtractor_HandlesZeroImportDirSizeDelayImportsAndMalformedStreams()
    {
        // Build a minimal valid PE32+ image with 1 section (.rdata at RVA 0x2000, raw offset 0x200)
        // containing 2 static imports ("version", "custom_helper.dll") and 1 delay-load import ("winhttp.dll").
        static byte[] BuildSyntheticPe64(uint importDirSize, uint delayDirSize)
        {
            var buf = new byte[0x600];
            // DOS header: "MZ" + e_lfanew = 0x80
            buf[0] = (byte)'M';
            buf[1] = (byte)'Z';
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(0x3C), 0x80);

            // PE signature "PE\0\0"
            buf[0x80] = (byte)'P';
            buf[0x81] = (byte)'E';

            // COFF File Header (20 bytes at 0x84): Machine=ARM64(0xAA64), NumberOfSections=1, SizeOfOptionalHeader=0xF0
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(0x84), 0xAA64);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(0x86), 1);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(0x94), 0xF0);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(0x96), 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

            // Optional Header PE32+ (240 bytes at 0x98..0x188)
            var opt = 0x98;
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(opt + 0), 0x020B); // PE32+
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(opt + 32), 0x1000); // SectionAlignment
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(opt + 36), 0x200);  // FileAlignment
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(opt + 56), 0x3000); // SizeOfImage
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(opt + 60), 0x200);  // SizeOfHeaders
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(opt + 108), 16);    // NumberOfRvaAndSizes

            // DataDirectory[1] = Import Table (opt + 112 + 8): RVA = 0x2000, Size = importDirSize
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(opt + 120), 0x2000);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(opt + 124), importDirSize);

            // DataDirectory[13] = Delay Import Table (opt + 112 + 13*8 = opt + 216): RVA = 0x2080, Size = delayDirSize
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(opt + 216), 0x2080);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(opt + 220), delayDirSize);

            // Section Header #1 at 0x188 (40 bytes): ".rdata", VirtualSize=0x400, VirtualAddress=0x2000, SizeOfRawData=0x400, PointerToRawData=0x200
            var sec = 0x188;
            System.Text.Encoding.ASCII.GetBytes(".rdata").CopyTo(buf, sec);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(sec + 8), 0x400);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(sec + 12), 0x2000);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(sec + 16), 0x400);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(sec + 20), 0x200);

            // Section raw data starts at 0x200 (mapped to RVA 0x2000).
            // Strings at offset 0x300 (RVA 0x2100), 0x320 (RVA 0x2120), 0x340 (RVA 0x2140).
            System.Text.Encoding.ASCII.GetBytes("version\0").CopyTo(buf, 0x300);
            System.Text.Encoding.ASCII.GetBytes("custom_helper.dll\0").CopyTo(buf, 0x320);
            System.Text.Encoding.ASCII.GetBytes("winhttp.dll\0").CopyTo(buf, 0x340);

            // Static import descriptor 0 at 0x200 (RVA 0x2000): Name RVA = 0x2100
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x200 + 12), 0x2100);
            // Static import descriptor 1 at 0x214 (RVA 0x2014): Name RVA = 0x2120
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x214 + 12), 0x2120);
            // Descriptor 2 at 0x228 is all zeros (null terminator).

            // Delay import descriptor 0 at 0x280 (RVA 0x2080): grAttrs=1 (dlattrRva), rvaDLLName=0x2140
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x280 + 0), 1);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x280 + 4), 0x2140);
            // Descriptor 1 at 0x2A0 is all zeros (null terminator).

            return buf;
        }

        // Standard non-zero directory sizes:
        using (var ms = new MemoryStream(BuildSyntheticPe64(importDirSize: 60, delayDirSize: 64)))
        {
            var found = StaticDllSideloadGate.ExtractPeImportedDllNames(ms);
            Assert.Contains("version", found);
            Assert.Contains("custom_helper.dll", found);
            Assert.Contains("winhttp.dll", found);
            Assert.Equal(3, found.Count);
        }

        // Adversarial bypass attempt: ImportTableDirectory.Size == 0 & DelayImportTableDirectory.Size == 0!
        // Windows loader ignores Size and still loads all descriptors until null terminator -> MUST STILL EXTRACT ALL 3!
        using (var msZero = new MemoryStream(BuildSyntheticPe64(importDirSize: 0, delayDirSize: 0)))
        {
            var foundZero = StaticDllSideloadGate.ExtractPeImportedDllNames(msZero);
            Assert.Contains("version", foundZero);
            Assert.Contains("custom_helper.dll", foundZero);
            Assert.Contains("winhttp.dll", foundZero);
            Assert.Equal(3, foundZero.Count);
        }

        // Malformed / truncated streams return empty cleanly without throwing.
        using var garbage = new MemoryStream([0x00, 0x01, 0x02, 0x03]);
        Assert.Empty(StaticDllSideloadGate.ExtractPeImportedDllNames(garbage));
    }
}
