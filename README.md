# CoreVeto for Windows *(formerly CoreGuard for Windows)*

**Local-first, zero-telemetry self-control, DNS-over-HTTPS firewall, browser hardening, and tamper-resistant commitment locker for Windows 10 & Windows 11.**

CoreVeto for Windows runs as a native Windows system service (`LocalSystem` in Session 0, service name `CoreGuardService` for seamless upgrades) paired with a Fluent Design desktop dashboard and Session 1 UI Guard—giving you strong, bypass-resistant filtering and cooldown-gated locks with **zero cloud accounts, zero subscriptions, and zero telemetry**.

Part of the open-source **Blocker Lab** ecosystem alongside [CoreDPC for Android](https://gitlab.com/blockerlab/coredpc), [CoreVeto for macOS](https://gitlab.com/blockerlab/coreguard-mac), and the official **CoreVeto** browser extension ([Microsoft Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/coreveto/ojggippnioiklpoieenpbgkndnnmobel), [Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/coreveto/), Chrome Web Store), licensed under the **Apache License 2.0**.

Docs: [blockerlab.com/windows/coreveto](https://blockerlab.com/windows/coreveto/) · Privacy Policy: [blockerlab.com/privacy](https://blockerlab.com/privacy/) · Support: `support@blockerlab.com`

## Download & Install

- **Official Releases (`win-x64`, `win-arm64`, `win-x86`):** [GitLab Releases](https://gitlab.com/blockerlab/coreguard-windows/-/releases)
- Run the `.exe` installer as Administrator (or download the self-contained `.zip` package for your Windows architecture, extract it, and double-click **`Install-CoreGuard.cmd`** / run `install-local-vm.ps1` as Administrator). No separate `.NET` runtime installation is required.
- Upgrading from CoreGuard? Stage 1 keeps the existing `CoreGuardService`, `C:\Program Files\CoreGuard`, `C:\ProgramData\CoreGuard`, and installer `AppId` intact so all rules, locks, and cooldown timers carry over automatically.

### Older Windows (XP SP3, Vista, 7, 8 & 8.1) — **CoreVeto Classic**

Windows XP, Vista, 7, 8, and 8.1 cannot run `.NET 10`, so CoreVeto ships **`CoreVeto Classic`** under `legacy/` — a tiny, zero-dependency native Win32 (C11) build with **bundled Apache-2.0 mbedTLS 3.6 (TLS 1.2/1.3) + Mozilla Root CAs** and an NSIS installer (`CoreVeto-Classic-win-x86-Setup-*.exe` / `win-x64`):

- **Zero external prerequisites:** No `.NET`, no `vcredist`, no retired Microsoft KB downloads needed.
- **Automatic legacy fixups (`--install-legacy-prereqs`):** Imports missing Mozilla Root CAs offline into `LocalMachine\ROOT` (XP SP3–Win 8.1) and enables `Schannel` TLS 1.1/1.2 + WinHTTP + `.NET` `SchUseStrongCrypto` registry keys on Windows 7/8/8.1.
- **Graceful capability detection:** Uses **WFP (`fwpuclnt.dll`)** on Vista/7/8/8.1 (including **per-app offline sandboxing** via `FwpmGetAppIdFromFileName0`) and native **IPSec Static Policy (`netsh ipsec`)** on Windows XP SP3; `GetTickCount64` on Vista+ and a wrap-safe 64-bit accumulator on XP; hardens Chrome, Edge, Brave, Supermium, Thorium, Firefox, r3dfox, and Mypal 68 with **CoreVeto extension `3rdparty` managed policy** (9 distraction presets, per-site media/CSS rules, block page styles), **Extension Tamper Watchdog**, **Independent Block Sets & Rolling Hourly Budgets**, **Frozen Screen Lock**, **4 Starter Profiles**, **Local 24h Habit Insights**, and **Ed25519 + SHA-256 verified update downloader**.
- **Reproducible build:** `bash ./legacy/scripts/build-classic.sh 1.6.0` inside `debian:bookworm-slim` (runs host C unit tests + `check-xp-imports.py` verifying zero Vista+/Win7+/Win10+ static imports).

---

## Key Features (Product Overview)

### 1. Loopback Encrypted DNS & Anti-Bypass System Firewall (WFP)
- **Built-in Encrypted DNS-over-HTTPS (DoH) Server:** Runs locally on `127.0.0.1:53` and `[::1]:53` across **both Windows 10 (1607+) and Windows 11**—bringing encrypted CleanBrowsing, AdGuard Family, Cloudflare Family, Control D Family, Quad9, NextDNS, and custom DoH providers even to editions without native Windows DoH.
- **Kernel Boot-Time & Persistent Firewall (Windows Filtering Platform):** Blocks outbound port `53`/`853` DNS leaks, blocks QUIC (`UDP/443`) so browsers cannot smuggle uninspected traffic around policy filters, optionally blocks VPN tunnel ports, and blocks 1,000+ known public DoH bypass IPs while scoping upstream DoH port `443` traffic strictly to `CoreGuardService.exe` (stopping shared-host DoH path bypasses like custom/adult CleanBrowsing URLs inside browsers or `curl`).
- **Safe Captive-Portal Handling & Automatic Interface Binding:** Keeps Wi-Fi/Ethernet adapters bound to CoreGuard without breaking captive portal login detection or LAN printers/file shares.
- **DNS Modes & Overrides:** Switch between **Standard**, **Strict Anti-Bypass**, **Allowlist-Only**, or **Scheduled Internet Blackout**, plus per-domain DNS CNAME / SafeSearch / hosts overrides.

### 2. Managed Browser Hardening & Forced Extensions
- **System Enterprise Policies (`HKLM` + Firefox `policies.json`):** Hardens Google Chrome, Microsoft Edge, Brave, and Mozilla Firefox directly through native enterprise policies.
- **Anti-Escape Controls:** Disable Incognito / InPrivate / Private Browsing, block clearing browsing history, disable Guest mode & new profile creation, lock out Developer Tools, block internal escape URLs (`chrome://extensions`, `chrome://flags`, `about:config`), block executable installer downloads (`.exe`, `.msi`, `.msix`), enforce YouTube Restricted Mode (Moderate or Strict), force SafeSearch URL parameters, and enable Text-Only No-Images browsing.
- **Unmanaged Browser & WebView Guard:** Optionally block Tor Browser, Opera, Vivaldi, and unsigned/unmanaged Chromium/Gecko forks, allow only checked managed browsers, and restrict third-party embedded WebView2/Electron apps while automatically sparing verified built-in Microsoft apps (Widgets, Copilot) and Approved Apps.
- **1-Click Forced Extensions + Auto Metadata Lookup:** Force-install and lock extensions (including our Apache 2.0 **[CoreVeto](https://microsoftedge.microsoft.com/addons/detail/coreveto/ojggippnioiklpoieenpbgkndnnmobel)** companion extension, **uBlock Origin**, **uBlock Origin Lite**, **AdGuard AdBlocker**, **BlockSite**, **Blocksi AI Web Filter**, or any Chrome Web Store / Edge Add-ons / Firefox AMO URL) with block-unapproved-extensions mode and read-only policy file locking (keeping internal extension profile storage unlocked so extension updates and settings keep working).

### 3. Web, Hosts & Live Keyword Filter
- **14 Auto-Syncing Plain-Text Community Blocklists + Hosts File Mirror:** Syncs adult, proxy, AI NSFW, anonymous viewer, search engine, and unmanaged browser lists plus HaGeZi DoH bypass IPs, mirrored directly into `C:\Windows\System32\drivers\etc\hosts` and browser URL policies.
- **Custom Domains, Category Packs & Mixed-Service Switches:** Block websites by category (Adult, Social Media, Video Streaming, Gaming, VPNs/Proxies, Unmoderated AI) or per-platform web/app switches (Telegram, Reddit, Discord, X, Instagram, TikTok, Snapchat, Tumblr) with path-level allowlist exceptions (`reddit.com/r/dotnet`).
- **Search Engine Control & SafeSearch:** Force strict SafeSearch across Google, Bing, DuckDuckGo, Yahoo, Brave, Ecosia, and Qwant, or block unsupported search engines.
- **Flexible Keyword Filtering:** Scans browser URLs, tab titles, and desktop window titles/content with word-boundary matching, noisy-term hygiene, custom Ignored Keywords, trusted-app exemptions, and an **optional "Scan Live Text Fields While Typing" toggle** so you can choose whether CoreGuard reacts mid-typing in search boxes or only on committed titles and URLs.

### 4. Tamper-Proof App Blocker, Focus Schedules & Smart Quarantine
- **Multi-Factor Identity Matching (Immune to `.exe` Renames):** Matches blocked or approved apps by verified Authenticode publisher signature, exact SHA-256 hash, install directory path, and original PE metadata (`AutoSmartIdentity`), plus an option to block unsigned or tampered binaries.
- **24/7 Blocklist, One-Click Timed Focus Locks & Daily Allowances:** Block distracting apps permanently, lock a Focus session for 1h–30d, schedule daily blocked windows or full internet blackout hours, or grant finite **Daily Allowance** break budgets for specific apps.
- **New-App Guard (Quarantine & Approve):** Automatically hold newly installed or unknown programs until you review them and either approve or wait out cooldown.

### 5. Settings, System Locks & Anti-Tampering Self-Protection
- **Two-Tier Asymmetric Cooldown + Emergency Passcode:** Tightening restrictions applies immediately (`PermitDirectTightening`); weakening rules, removing blocks, or scheduling uninstalls waits out configurable **Standard** and **Critical** cooldown delays—or unlocks via an optional salted SHA-256 Emergency Override Passcode (with multi-select Shift-click batch confirmation on the Dashboard).
- **Monotonic Clock-Tamper & Auto-Time / Timezone Guard:** Detects forward/backward system clock jumps using monotonic uptime tracking and keeps Automatic Time (`W32Time`) and Automatic Time Zone (`tzautoupdate`) active when locked.
- **Admin Privilege Guard (Smart Standard-User Demotion):** Temporarily demote your Windows account to Standard User while locked (blocking UAC bypasses) with one-click timed **Temporary Admin Windows** (`5–60 min`) that automatically re-demote when finished.
- **OS & CLI Hardening:** Lock CoreGuard Service permissions (`SYSTEM` protection), Safe Mode (`SafeBoot Minimal & Network`) registration, hosts & Firefox policy immutability, shells & admin tools with **Allowed Developer Tools** path/publisher detection, **Balanced / Strict** CLI argument inspection, optional HKLM tamper locks (Task Manager, Regedit, Run dialog, Control Panel, CMD modes), optional enterprise **AppLocker** enforcement (Pro/Enterprise/Education), Virtualization/WSL/Emulator blocking, USB boot-tool & removable storage write/execute blocking, Safe Recovery guards (`bcdedit` / `reagentc` / `shutdown /o`), and live UEFI/TPM/BitLocker/HVCI firmware auditing.

### 6. Live Element Picker (`F8`) & Settings Control Locks
- **Point-and-Lock Any Control on Screen:** Click Start, hover over any switch, slider, button, or tab inside Windows Settings or a desktop app, and press **`F8`** (or `Ctrl+Shift+Click`) to open a confirmation popup immediately.
- **Granular Modes Without Breaking Whole Pages:** Choose `LockOn`, `LockOff`, `LockValue` (automatically snaps drifted switches back even if changed in the background), `Block`, or `TrapClose`, or use **1-Click Presets** (such as locking *Set time automatically ON*, locking *SmartScreen ON*, or hiding specific Settings pages like Proxy, VPN, Other Users, Recovery, Defender, or Date & Time).

### 7. App & Folder Protector
- **Non-Destructive File & Folder Locks (`SYSTEM` + Read-Only / Strict Vault ACLs):** Protect other safety tools, game directories, or static folders against deletion or tampering (`ReadOnlyContents`), or deny all access (`StrictVault`).
- **Signed App Binary Pinning & Timed Update Windows:** Pin an executable's code-signing certificate thumbprint and publisher, with **15-minute cooldown-gated Update Windows** that verify and re-pin legitimate vendor updates automatically.

### 8. Encrypted Portable Backups & Full UI Usability
- **PBKDF2 + AES-GCM Encrypted Policy Backups:** Export your configuration safely and store backups locally or inside a synced cloud folder (OneDrive, Google Drive, Dropbox, iCloud Drive).
- **Dashboard Quick Search, Customizable Block Notifications & Onboarding:** Built-in settings search bar across all 10 tabs, customizable toast alerts (`Compact` / `Detailed` / `Off`), guided starter setup where you pick which protections to enable, and zero-restart Fluent dark/light UI.

---

## Privacy & Zero-Telemetry Guarantee

- **100% Local Enforcement:** All DNS filtering, packet rules, browser policies, process checks, and UI scans run offline on your machine.
- **No Accounts, Analytics, or Crash Uploaders:** Only optional user-initiated or user-enabled URLs are contacted:
  - Your chosen DoH filtering DNS provider
  - CoreGuard's public GitLab plain-text filter lists (`https://gitlab.com/blockerlab/coredpc/-/raw/main/lists`) and HaGeZi's public DoH bypass IP list (only when Remote Blocklists are enabled)
  - Official Chrome Web Store / Edge Add-ons / Mozilla Add-ons endpoints (only when you look up or force-install an extension)

---

## Supported Operating Systems

- **Supported:** **Windows 10 (version 1607 / Build 14393 or newer, including LTSC 2016/2019/2021)**, **Windows 11**, and **Windows Server 2016–2025** (`win-x64`, `win-arm64`, and native 32-bit `win-x86` for 32-bit Windows 10; Home / Pro / Education / Enterprise — non-"N" editions recommended).
  - Core HKLM/HKU policies, WFP firewall locks, loopback DoH DNS, Element Picker, and Admin Demotion work across **Home, Pro, and Enterprise**.
  - Enterprise **AppLocker** pre-launch policies automatically engage on **Pro / Enterprise / Education** and gracefully defer to the 1s PE-inspecting `WindowsProcessEnforcer` on **Home**.
  - Native architecture required: install `win-x86` only on native 32-bit Windows 10 (never under WoW64 on 64-bit Windows); `CoreGuard.iss` enforces both `MinVersion=10.0.14393` and native architecture checks.
- **Not Supported:** Windows 7 / 8 / 8.1 / Vista / XP (requires **.NET 10 LTS**, modern Schannel TLS, `SettingsPageVisibility`, and actively supported Chromium/Firefox policy engines).

---

## Architecture at a Glance

CoreGuard for Windows uses a strict **3-process + shared core** architecture on **.NET 10 (LTS)** across Windows' **Session 0** security boundary:

| Project | Target | Role |
| :--- | :--- | :--- |
| `src/CoreGuard.Core` | `net10.0` | Cross-platform policy engine, asymmetric two-tier cooldowns, salted SHA-256 passcode verifier, monotonic clock-tamper defense, shared `coredpc` 14-feed catalog, extension parser, and Named Pipe IPC DTOs. |
| `src/CoreGuard.Service` | `net10.0-windows` (`10.0.14393+`) | Privileged `LocalSystem` Windows Service (Session 0): WFP boot-time & persistent filters (`CsWin32`), built-in loopback DoH/SafeSearch DNS server (`127.0.0.1:53` & `[::1]:53`), HKLM browser policies + Firefox `policies.json`, `hosts`, Process Enforcer, Admin Demotion (`S-1-5-32-544`), NTFS App/Folder protection, and Named Pipe IPC server. |
| `src/CoreGuard.Agent` | `net10.0-windows` (`10.0.14393+`) | Interactive user-session background agent (Session 1+): COM UI Automation (`CsWin32` `IUIAutomation`) window/keyword scanner, active Settings control re-enforcement, Live Screen Picker overlay, and `WH_MOUSE_LL`/`WH_KEYBOARD_LL` Settings input guard. Monitored by `CoreGuard.Service`. |
| `src/CoreGuard.App` | `net10.0-windows` (`10.0.14393+`) | WPF + WPF-UI Fluent Design dashboard hosting quick search, interactive starter setup, Live Screen Element Picker capture popup, tray icon, and block toast alerts talking to `CoreGuard.Service` over a hardened Named Pipe. |
| `tests/CoreGuard.Core.Tests` | `net10.0` | xUnit test suite covering `CoreGuard.Core`—runs natively on macOS, Linux, and Windows. |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MILESTONES.md](docs/MILESTONES.md) for full architecture notes.

---

## Build, Audit & Verification

You can develop and unit-test `CoreGuard.Core` natively on macOS, Linux, or Windows, and cross-compile all Windows targets cleanly via `<EnableWindowsTargeting>true</EnableWindowsTargeting>`. Live service, WFP, HKLM browser policy, UI Automation, and Admin Demotion verification runs inside a snapshotted Windows 11 VM.

```bash
# 1. Install .NET 10 SDK
brew install --cask dotnet-sdk   # macOS

# 2. Run automated source/transparency/URL audit and unit tests
bash ./scripts/audit-source.sh
bash ./scripts/test.sh

# 3. Build Release binaries across x64, ARM64, and 32-bit x86
dotnet build CoreGuard.sln -c Release
dotnet build src/CoreGuard.App/CoreGuard.App.csproj -c Release -r win-x86
```

---

## License

Every file in this repository is licensed under the **Apache License 2.0**. All WFP, Win32, UI Automation, and NTFS security integrations are clean-room implementations using official Microsoft APIs via `Microsoft.Windows.CsWin32` (MIT).
