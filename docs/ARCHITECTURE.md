# CoreGuard for Windows — Architecture Specification

This document defines the Windows architecture for CoreGuard and maps every major subsystem to its counterpart in `coreguard-mac` so macOS, Android (`coredpc`), and Windows stay aligned.

---

## 1. Process Topology & Session 0 Isolation

Windows enforces **Session 0 Isolation**: a `LocalSystem` Windows Service cannot interact with the user desktop (`WinSta0\Default`), call UI Automation, attach input hooks, or render tray UI.

```text
+-------------------------------------------------------------------+
| Interactive User Session (Session 1+)                             |
|                                                                   |
|  +------------------------+      +-----------------------------+  |
|  | CoreGuard.App (WPF-UI) |      | CoreGuard.Agent (Hidden)    |  |
|  | 12-tab Fluent GUI      |      | - COM UIA Window/KW Scanner |  |
|  | Thin IPC client        |      | - Element Picker            |  |
|  +-----------+------------+      | - WH_MOUSE_LL/KB_LL Guard   |  |
|              |                   | - System Tray & Toasts      |  |
|              | Named Pipe        +--------------+--------------+  |
|              | (\\.\pipe\CoreGuard.IPC)         | Heartbeat &     |
+--------------+----------------------------------+-----------------+
               |   ACL-hardened + Caller PID/Path | Block Reports
+--------------+----------------------------------+-----------------+
| Session 0 — LocalSystem (NT AUTHORITY\SYSTEM)                     |
|                                                                   |
|  +-------------------------------------------------------------+  |
|  | CoreGuard.Service (Windows Worker Service)                  |  |
|  | - PolicyEngine & state.json (SYSTEM-only NTFS ACL)          |  |
|  | - WFP Engine (fwpuclnt.dll via CsWin32, Boot + Persistent)  |  |
|  | - Built-in Loopback DoH/DoT/SafeSearch DNS (:53 IPv4+IPv6)  |  |
|  | - Browser Policy Writer (HKLM Policies + Firefox JSON)      |  |
|  | - Hosts File Manager + Captive Portal NCSI Grace (300s)     |  |
|  | - Process Enforcer + App/Folder NTFS Protector              |  |
|  | - Admin Demotion Manager (SID S-1-5-32-544)                 |  |
|  | - Hybrid Clock-Tamper Defense (GetTickCount64 + Online)     |  |
|  | - Agent Watchdog (WTSQueryUserToken / Scheduled Task)       |  |
|  +-------------------------------------------------------------+  |
+-------------------------------------------------------------------+
```

---

## 2. Subsystem Parity Map (`coreguard-mac` -> `coreguard-windows`)

| macOS Subsystem (`coreguard-mac`) | Windows Subsystem (`coreguard-windows`) | Key Windows Engineering Constraints |
| :--- | :--- | :--- |
| `CorePolicy` (`PolicyEngine`, `CooldownModels`, `PendingChange`, `PasscodeDigest`, `RemoteBlocklistModels`, `BackupModels`) | `CoreGuard.Core` (`net10.0`) | Keep exact asymmetric two-tier cooldown rules (`0m–48h`, Standard `15m`, Critical floor `4h`, `30m` confirm window), salted SHA-256 emergency passcode, and secret-free JSON backup format. |
| `PFAnchorManager` + `DoHBypassIPSyncManager` | `CoreGuard.Service/Network` (`fwpuclnt.dll` via `CsWin32`) | Dedicated WFP Provider + high-weight Sublayer (`0xFFFF`). Install both `FWPM_FILTER_FLAG_BOOTTIME` and `FWPM_FILTER_FLAG_PERSISTENT` rules for **IPv4 + IPv6**. Use `FWPM_CONDITION_ALE_APP_ID` so only `CoreGuard.Service.exe` can reach upstream DNS/DoH. |
| `NetworkSetupManager` + `coreguard-dns.mobileconfig` | Built-in C# loopback DNS (`127.0.0.1:53` & `[::1]:53`) + interface DNS config | Set `DisableSmartNameResolution = 1` under `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` to stop SMHNR leaks. Enforce SafeSearch CNAME/VIP overrides in-process for all browsers (especially Firefox). |
| `CaptivePortalDetector` (`captive.apple.com`) | Windows NCSI Captive Portal Detector (`www.msftconnecttest.com/connecttest.txt`) | Always exempt loopback (`127.0.0.1`, `::1`) and DHCP (UDP 67/68, 546/547); grant capped 300s grace window for captive portal sign-in. |
| `HostsFileManager` (`/etc/hosts`) | `C:\Windows\System32\drivers\etc\hosts` (`# BEGIN/END COREGUARD HOSTS`) | Spare domains that have sub-path website exceptions so browser `URLAllowlist` handles them. Flush Windows DNS cache (`DnsFlushResolverCache`). |
| `BrowserPolicyWriter` (`/Library/Managed Preferences` + Firefox `policies.json`) | `HKLM\SOFTWARE\Policies\{Google\Chrome, Microsoft\Edge, BraveSoftware\Brave}` + `C:\Program Files\Mozilla Firefox\distribution\policies.json` | 1) Chromium `URLBlocklist` hard cap is **1,000 entries**—bulk lists stay in local DNS/`hosts`. 2) Non-domain Windows blocks off-store `ExtensionInstallForcelist`—use official Store IDs + `ExtensionSettings` JSON. 3) Force **uBlock Origin Lite** (MV3) on Chrome/Edge; full uBlock on Firefox/Brave. 4) Firefox reloads `policies.json` on startup only and requires DNS-level SafeSearch. |
| `ProcessEnforcer` + `AppBundleInspector` | `CoreGuard.Service` Process Enforcer + PE Version/Authenticode Inspector | Inspect PE metadata & signer (not just `.exe` filename) to catch renamed unmanaged browsers and VPN clients. Pair with WFP `ALE_APP_ID` blocking. |
| `ContentKeywordScanner` + `SettingsInputInterceptor` (`CGEventTap`) | `CoreGuard.Agent` (COM `Interop.UIAutomationClient` + `WH_MOUSE_LL`/`WH_KEYBOARD_LL`) + `SettingsPageVisibility` | Hide critical Windows Settings pages natively via `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\SettingsPageVisibility`; use COM UIA + hooks for Element Picker and keyword scanning. |
| `AdminPrivilegeManager` (`dseditgroup`) | `CoreGuard.Service` Admin Demotion (`NetLocalGroupDelMembers` / `NetLocalGroupAddMembers`) | Resolve Administrators group by well-known SID **`S-1-5-32-544`** (never English `"Administrators"`). Persist demoted user **SIDs**. Kill existing elevated shells and require/prompt sign-out so cached admin logon tokens clear. Auto-restore on unlock/override/uninstall and support timed `15m/30m` admin windows. Test on Win11 24H2/25H2 with Administrator Protection ON & OFF. |
| `DaemonStateActor` (`mach_continuous_time` + `bootsessionuuid`) | Hybrid Clock-Tamper Defense (`GetTickCount64` + boot ID + high-water mark + HTTPS `Date`/NTS) | Never use `QueryUnbiasedInterruptTime` (pauses during sleep). Lock Date & Time via `SettingsPageVisibility` + Standard User demotion; verify suspicious cross-reboot jumps online. |
| `ResourceProtectorManager` (`chflags schg` + APFS ACLs + Team ID) | NTFS Deny-Delete/Write ACLs (`SYSTEM`-owned) + Authenticode Publisher Pinning | Save original owner/DACL metadata before locking so restoration is deterministic. |
| `FileTamperWatcher` (`kqueue`) | `ReadDirectoryChangesW` + `RegNotifyChangeKeyValue` | Detect modifications to `hosts`, Firefox `policies.json`, `HKLM\SOFTWARE\Policies\*`, and service keys and self-heal within ~150ms. |
| `UnixSocketServer` (`LOCAL_PEERPID` + `SecCodeCheckValidity`) | Named Pipe `\\.\pipe\CoreGuard.IPC` + `GetNamedPipeClientProcessId` | Verify client executable path is inside installed `Program Files\CoreGuard` and validate Authenticode/SHA-256 parity with `CoreGuard.Service`. |
| `ReleaseSignature.swift` (Ed25519 + monotonic semver) | Same Ed25519 `ReleaseSignature.json` + SignPath Foundation (open-source Authenticode) | Prevents downgrade attacks and removes Windows SmartScreen warnings on public releases. |

---

## 3. Data & Persistence Layout (`C:\ProgramData\CoreGuard`)

Directory ACL: `NT AUTHORITY\SYSTEM` = Full Control; `BUILTIN\Administrators` = Read/Execute only (or none while hardened); `Users` = None.

- `C:\ProgramData\CoreGuard\state.json` — `PolicyEngine` state (cooldowns, pending changes, passcode digest, demoted SIDs, monotonic clock anchor, audit log, stats).
- `C:\ProgramData\CoreGuard\recovery-lockbox.json` — Sensitive lockbox data kept separate from backups.
- `C:\ProgramData\CoreGuard\remote-lists\` — Cached `coredpc` 14 `.txt` feeds, `doh_bypass_ips.txt`, and `manifest.json`.
- `C:\ProgramData\CoreGuard\logs\` — Rotating structured service/agent logs.

---

## 4. Anti-Tamper Reality & Defense in Depth

1. **Service DACL (`SetServiceObjectSecurity`)** denies `SERVICE_STOP`, `SERVICE_PAUSE_CONTINUE`, `DELETE`, `WRITE_DAC`, and `WRITE_OWNER` to non-SYSTEM callers.
2. **Recovery & Watchdog:** `sc failure CoreGuardService reset= 86400 actions= restart/1000/restart/1000/restart/5000` + a `SYSTEM`-owned Scheduled Task watchdog + Safe Mode registration under `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\{Minimal,Network}\CoreGuardService`.
3. **True Admin Boundary:** Because a Windows Administrator retains `SeTakeOwnershipPrivilege`, Service DACLs alone only stop casual tampering. **Temporary Standard-User Demotion** (`S-1-5-32-544`) is the hard boundary that makes CoreGuard unbypassable during active locks.
4. **No Kernel Driver in v1 (and No WinDivert):** Avoids paid EV/WHQL driver signing, Windows 11 HVCI/Memory Integrity conflicts, and kernel anti-cheat bans. For v2 Pluckeye-style media/MIME blocking inside browsers, ship a signed MV3 CoreGuard extension rather than `WinDivert`.
