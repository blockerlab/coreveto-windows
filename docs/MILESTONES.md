# CoreGuard for Windows — Milestone Plan

Use this phased plan to build from a fully tested cross-platform core up to a hardened Windows 11 release.

## Milestone 1 — `CoreGuard.Core` Parity & Tests *(Runs natively on macOS / Linux / Windows)*
- [x] Solution skeleton (`CoreGuard.sln`, `Directory.Build.props`, `Directory.Packages.props`).
- [x] Full `PolicyEngine`, asymmetric two-tier cooldowns, `PasscodeDigest`, `MonotonicClockAnchor`, and `coredpc` 14-feed catalog.
- [x] Full port of `PolicyConfiguration` sections (`DNS`, `WebFilter`, `RemoteLists`, `BrowserHardening`, `AppBlocker`, `FocusSchedules`, `Shields`, `ResourceProtection`).
- [x] `KeywordMatcher`, `SearchEngineCatalog`, `RuleEvaluator`, `BrowserExtensionParser`, `DailyAllowance`, `CoreGuardBackupPayload`, `ProfileRecoveryCardCrypto` (AES-256-GCM), and `ReleaseSignature` (Ed25519 + monotonic semver).
- [x] Cross-platform xUnit test suite covering all `CoreGuard.Core` subsystems.

## Milestone 2 — `CoreGuard.Service` Baseline, IPC, Browser Policies & Loopback DNS
- [x] Hardened Named Pipe server (`\\.\pipe\CoreGuard.IPC`) with ACLs + `GetNamedPipeClientProcessId` binary verification and matching client in `CoreGuard.App`.
- [x] Atomic `state.json` persistence in `C:\ProgramData\CoreGuard` with `SYSTEM`-only NTFS ACLs.
- [x] `BrowserPolicyWriter`: Chrome / Edge / Brave `HKLM\SOFTWARE\Policies\*` (respecting 1,000-entry `URLBlocklist` cap, `ExtensionSettings` JSON, Store-hosted uBlock Origin Lite / Plucky Lite) + Firefox `distribution\policies.json`.
- [x] `HostsFileManager` (`C:\Windows\System32\drivers\etc\hosts`) + `DnsFlushResolverCache` + `RemoteBlocklistSyncManager` (14 `coredpc` feeds + HaGeZi DoH IPs).
- [x] Built-in C# dual-stack loopback DoH DNS server (`127.0.0.1:53` & `[::1]:53`, UDP+TCP) with `coredpc` feed matching, SafeSearch VIP/CNAME enforcement, and live block callbacks.
- [x] Disable `Smart Multi-Homed Name Resolution` (`DisableSmartNameResolution = 1`).

## Milestone 3 — WFP Firewall, Process Enforcer & WPF-UI Dashboard
- [x] WFP Engine via `Microsoft.Windows.CsWin32`: Provider + high-weight Sublayer (`0xFFFF`), paired `FWPM_FILTER_FLAG_BOOTTIME` + `FWPM_FILTER_FLAG_PERSISTENT`, IPv4 + IPv6, `ALE_APP_ID` scoping, HaGeZi DoH bypass IP blocking with active-upstream self-block protection.
- [x] Captive Portal NCSI Detector (`www.msftconnecttest.com/connecttest.txt`, 300s grace + 10m reprobe cooldown) + loopback/DHCP exemptions.
- [x] Process Enforcer + PE VersionInfo metadata inspector (catches renamed unmanaged browsers, VPN/proxy clients, admin shells, scheduled apps, and Smart Quarantine while protecting Windows & CoreGuard processes).
- [x] Interactive 12-tab Fluent WPF-UI dashboard in `CoreGuard.App` wired to `NamedPipeIpcClient`, live `RuleEvaluator`, `BrowserExtensionParser`, and folder safety validation.

## Milestone 4 — `CoreGuard.Agent`, Settings Guard & Hybrid Clock Defense
- [x] Session 0 -> Session 1+ agent lifecycle watchdog (`WTSQueryUserToken` + `DuplicateTokenEx` + `CreateProcessAsUser`) + 30s heartbeat monitoring.
- [x] `SettingsPageVisibility` native registry hardening (`WindowsSettingsVisibilityWriter` + `SettingsGuardRules`).
- [x] Native COM UI Automation (`IUIAutomation` via `CsWin32`) foreground window/keyword scanner and screen-point Element Picker inspection.
- [x] `SetWindowsHookEx` (`WH_MOUSE_LL` / `WH_KEYBOARD_LL`) 0ms Settings input interceptor with `Block`, `LockOn`, `LockOff`, `LockValue`, and `TrapClose` modes.
- [x] Hybrid Clock-Tamper Defense (`GetTickCount64` + boot ID + high-water mark + multi-source HTTPS `Date` header consensus via `OnlineClockVerifier`).

## Milestone 5 — Hardening, Admin Demotion & Signed Installer *(Test ONLY on snapshotted Win11 VM)*
- [x] Service DACL hardening (`ServiceDaclHardener` via `SetServiceObjectSecurity`) + `sc failure` recovery + `SYSTEM` Scheduled Task watchdog + Safe Mode `SafeBoot` (`Minimal`/`Network`) registration.
- [x] `TamperWatcherService` (`FileSystemWatcher` + `RegNotifyChangeKeyValue` ~150ms self-heal).
- [x] `NtfsResourceProtector` (NTFS Deny-Delete/Write ACLs + safe-path validation + Authenticode thumbprint inspection + uninstall restoration).
- [x] Temporary Standard-User Demotion (`WindowsAdminDemotionManager` + `AdminDemotionPlanner` resolving SID `S-1-5-32-544`, protecting built-in RID-500, auto-restoring on uninstall/override/temporary admin window).
- [x] Inno Setup 6 1-click `.exe` installer (`installer/CoreGuard.iss`), Windows release builder (`scripts/package-release.ps1`), Ed25519 `ReleaseSignature` verification, and `.gitlab-ci.yml` release job (live Win11 VM + SignPath Foundation onboarding remaining for public v1.0 release).
