# CoreGuard for Windows

Open-source native Windows self-control, DNS/WFP firewall enforcement, browser hardening, and Pluckeye-style asymmetric cooldown locker—part of the **CoreDPC / CoreGuard** ecosystem alongside [CoreDPC (Android)](https://gitlab.com/blockerguy/coredpc) and [CoreGuard for macOS](https://gitlab.com/blockerguy/coreguard-mac).

Licensed under the **Apache License 2.0**.

## Supported Operating Systems

- **Supported:** **Windows 10 (version 2004 / Build 19041 or newer)** and **Windows 11** (`x64` and `arm64`, Home / Pro / Education / Enterprise — non-"N" editions recommended).
  - Core HKLM policies (`DisableTaskMgr`, `DisableRegistryTools`, `DisableCMD`, `SettingsPageVisibility`, Chrome/Edge/Brave policies), WFP firewall locks, loopback DNS (`127.0.0.1:53` & `[::1]:53`), and Admin Demotion work across **Home, Pro, and Enterprise**.
  - Optional kernel pre-launch **AppLocker** enforcement is automatically enabled on **Pro / Enterprise / Education** and gracefully skipped on **Home** (where the 1s PE-inspecting `WindowsProcessEnforcer` handles enforcement).
- **Not Supported (Windows 7 / 8 / 8.1 / Vista / XP):**
  - **.NET 10 LTS** requires Windows 10+; Microsoft dropped Windows 7 and 8/8.1 support after .NET 6.
  - Modern WFP `ALE_APP_ID`, `SettingsPageVisibility`, `SetInterfaceDnsSettings`, WPF-UI Fluent/Mica controls, and actively patched Chromium/Firefox policy engines also require Windows 10/11.

## Architecture at a Glance

CoreGuard for Windows uses a strict **3-process + shared core** architecture on **.NET 10 (LTS)** so kernel-level network enforcement, interactive desktop guards, and the Fluent UI stay cleanly isolated across Windows' **Session 0** boundary:

| Project | Target | Role |
| :--- | :--- | :--- |
| `src/CoreGuard.Core` | `net10.0` | Cross-platform policy engine, asymmetric two-tier cooldowns, salted SHA-256 passcode verifier, clock-tamper defense, shared `coredpc` 14-feed catalog, and Named Pipe IPC DTOs. |
| `src/CoreGuard.Service` | `net10.0-windows10.0.19041.0` | Privileged `LocalSystem` Windows Service (Session 0): WFP boot-time & persistent filters (`CsWin32`), built-in loopback DoH/SafeSearch DNS server (`127.0.0.1:53` & `[::1]:53`), HKLM browser policies + Firefox `policies.json`, `hosts`, Process Enforcer, Admin Demotion (`S-1-5-32-544`), NTFS App/Folder protection, and Named Pipe IPC server. |
| `src/CoreGuard.Agent` | `net10.0-windows10.0.19041.0` | Interactive user-session background agent (Session 1+): COM UI Automation (`Interop.UIAutomationClient`) window/keyword scanner, Element Picker, `WH_MOUSE_LL`/`WH_KEYBOARD_LL` Settings input guard, and system tray/toasts. Monitored by `CoreGuard.Service`. |
| `src/CoreGuard.App` | `net10.0-windows10.0.19041.0` | WPF + WPF-UI (Windows 11 Fluent Design) dashboard talking to `CoreGuard.Service` over a hardened Named Pipe. |
| `tests/CoreGuard.Core.Tests` | `net10.0` | xUnit test suite covering `CoreGuard.Core`—runs natively on macOS, Linux, and Windows. |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MILESTONES.md](docs/MILESTONES.md) for the full design and implementation roadmap.

## Development Workflow (macOS + Windows 11 VM)

You can develop and unit-test `CoreGuard.Core` natively on macOS (or Linux), and cross-compile the Windows projects via `<EnableWindowsTargeting>true</EnableWindowsTargeting>`. Live service, WFP, HKLM browser policy, UI Automation, and Admin Demotion testing **must** run inside a **snapshotted Windows 11 VM** (Parallels, VMware Fusion, or UTM).

```bash
# 1. Install .NET 10 SDK (macOS)
brew install --cask dotnet-sdk

# 2. Run source/license audit and cross-platform Core unit tests
bash ./scripts/audit-source.sh
bash ./scripts/test.sh

# 3. Build the full solution (on Windows, or cross-check compilation on macOS)
dotnet build CoreGuard.sln -c Release
```

## Shared Blocklist Ecosystem

CoreGuard for Windows shares the live plain-text feeds maintained in:
`https://gitlab.com/blockerguy/coredpc/-/raw/main/lists`

Plus HaGeZi's DoH bypass IP feed (`https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/doh.txt`) for strict WFP anti-bypass mode.

## Security & License Boundary

- Every file in this repository is **Apache License 2.0**.
- Do **not** copy GPLv3 code from reference projects (`simplewall`, `portmaster`, `AdGuardHome`). Use Microsoft's official WFP / Win32 APIs via `Microsoft.Windows.CsWin32` (MIT) and clean-room implementations.
