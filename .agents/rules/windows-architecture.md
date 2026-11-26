# CoreGuard for Windows — Project Architecture Rules

Always obey these invariants when editing or extending `coreguard-windows`:

## 1. License Hygiene (Apache 2.0 Only)
- This repository is **Apache License 2.0** (matching `coreguard-mac` and `coredpc`).
- **NEVER** copy, translate verbatim, or embed GPLv3/AGPL code (including from `simplewall`, `portmaster`, or `AdGuardHome`).
- Use Microsoft's official Win32/WFP APIs via `Microsoft.Windows.CsWin32` (MIT) and clean-room C# implementations.
- Do **not** add `WinDivert` or custom kernel drivers; v1 relies purely on user-mode WFP (`fwpuclnt.dll`) and enterprise browser policies.

## 2. Strict 3-Process + Shared Core Boundaries
- `src/CoreGuard.Core` (`net10.0`): Must remain **100% cross-platform** (no `Windows.*`, no `Microsoft.Win32`, no WPF) so unit tests run natively on macOS, Linux, and Windows.
- `src/CoreGuard.Service` (`LocalSystem`, **Session 0**): Owns `state.json`, WFP, local DNS, HKLM browser policies, `hosts`, Admin Demotion, NTFS locks, Process Enforcer, and Named Pipe IPC (`\\.\pipe\CoreGuard.IPC`). **NEVER** call UI Automation, `System.Windows.Automation`, or desktop input hooks from `CoreGuard.Service`.
- `src/CoreGuard.Agent` (**Session 1+**): Owns COM UI Automation (`Interop.UIAutomationClient`—not legacy `System.Windows.Automation`), Element Picker, Keyword/Window Scanner, `SetWindowsHookEx` (`WH_MOUSE_LL`/`WH_KEYBOARD_LL`), and tray/toast notifications.
- `src/CoreGuard.App` (**Session 1+**): Thin WPF + WPF-UI (`CommunityToolkit.Mvvm`) dashboard communicating solely via `\\.\pipe\CoreGuard.IPC`.

## 3. Windows Security & Anti-Tamper Invariants
- **Win32 Interop:** Always declare Win32/WFP/SCM/NetAPI functions in `NativeMethods.txt` (`Microsoft.Windows.CsWin32`) rather than hand-writing error-prone `DllImport` structs.
- **WFP Filters:** Always register a dedicated WFP Provider + high-weight Sublayer (`0xFFFF`), install both `FWPM_FILTER_FLAG_BOOTTIME` and `FWPM_FILTER_FLAG_PERSISTENT`, cover **both IPv4 and IPv6**, scope upstream DNS/DoH via `FWPM_CONDITION_ALE_APP_ID`, and exempt loopback (`127.0.0.1`, `::1`), DHCP, and NCSI captive portal grace (`300s`).
- **Browser Policies:**
  - Respect Chromium's **1,000-entry hard limit** on `URLBlocklist` / `URLAllowlist`; keep bulk `coredpc`/HaGeZi lists in the local C# loopback DNS server + `hosts`.
  - On non-domain Windows PCs, only force-install **official Store-hosted extensions** (Chrome Web Store / Edge Add-ons); use **uBlock Origin Lite** (MV3) on Chrome/Edge and full uBlock Origin on Firefox/Brave.
  - Firefox uses `C:\Program Files\Mozilla Firefox\distribution\policies.json` (`WebsiteFilter`, `DNSOverHTTPS`, `DisablePrivateBrowsing`, `BlockAboutConfig`) and relies on local DNS for SafeSearch.
- **Admin Demotion:** Always resolve the local Administrators group by well-known SID **`S-1-5-32-544`** (never the English string `"Administrators"`), persist demoted accounts by **User SID**, and always preserve automatic recovery/restoration paths.
- **Clock-Tamper Defense:** Use **`GetTickCount64()`** (includes sleep/hibernate, matching macOS `mach_continuous_time()`), **never** `QueryUnbiasedInterruptTime()`, paired with boot-session tracking and high-water-mark / online verification.
- **IPC Security:** `NamedPipeIpcServer` must validate caller PID (`GetNamedPipeClientProcessId`), installed executable directory, and binary integrity before executing mutations.

## 4. Verification
- After changes, always run `bash ./scripts/audit-source.sh` and `bash ./scripts/test.sh` (when `.NET 10 SDK` is available).
- Any change to Admin Demotion, Service DACLs, SafeBoot keys, or boot-time WFP filters MUST be tested on a **snapshotted Windows 11 VM** before merging.
