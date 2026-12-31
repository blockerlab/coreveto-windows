# CoreVeto for Windows *(formerly CoreGuard for Windows)*

[![CI](https://github.com/blockerlab/coreveto-windows/actions/workflows/ci.yml/badge.svg)](https://github.com/blockerlab/coreveto-windows/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/blockerlab/coreveto-windows?label=Release&color=brightgreen)](https://gitlab.com/blockerlab/coreguard-windows/-/releases)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero%20%7C%20100%25%20Local-brightgreen.svg)](SECURITY.md)
[![Signed Releases](https://img.shields.io/badge/Updates-Ed25519%20%2B%20SHA--256-brightgreen.svg)](SECURITY.md)
[![Platform](https://img.shields.io/badge/Windows-10%2F11%20%28Classic%20XP%E2%80%938.1%29-informational.svg)](#supported-operating-systems)

**CoreVeto for Windows** is a free, open-source, zero-telemetry self-control app, loopback DNS-over-HTTPS server, kernel WFP firewall, browser hardener, and tamper-resistant commitment locker for Windows 10 & Windows 11. Built on **.NET 10 LTS** (`LocalSystem` service in Session 0 + Session 1 UI Guard + Fluent Design WPF app) with a zero-dependency **C11 Win32** Classic edition for Windows XP SP3 – Windows 8.1.

No cloud accounts. No subscriptions. No analytics. Every DNS filter, process guard, and cooldown timer runs locally on your PC.

| Official Links | URL |
| :--- | :--- |
| **Primary Releases (GitLab)** | [gitlab.com/blockerlab/coreguard-windows/-/releases](https://gitlab.com/blockerlab/coreguard-windows/-/releases) |
| **Automatic Mirror (GitHub)** | [github.com/blockerlab/coreveto-windows/releases](https://github.com/blockerlab/coreveto-windows/releases) |
| **Website & Docs** | [blockerlab.com/windows/coreveto](https://blockerlab.com/windows/coreveto/) |
| **AI / Machine Summary** | [`llms.txt`](llms.txt) |
| **Security & Verification** | [`SECURITY.md`](SECURITY.md) · [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |

---

## Download & Install

- **Windows 10 (1607+) & Windows 11 (`win-x64`, `win-arm64`):** Download the `.exe` installer or self-contained `.zip` from [GitLab Releases](https://gitlab.com/blockerlab/coreguard-windows/-/releases) or [GitHub Mirror](https://github.com/blockerlab/coreveto-windows/releases). Run as Administrator — no separate `.NET` installation required. (32-bit Windows 10 is supported by **CoreVeto Classic** `win-x86`.)
- **Upgrading from CoreGuard?** Service name `CoreGuardService`, `C:\Program Files\CoreGuard`, `C:\ProgramData\CoreGuard`, and installer `AppId` are preserved so all rules, locks, and cooldown timers carry over automatically.
- **Older Windows (XP SP3, Vista, 7, 8 & 8.1) — `CoreVeto Classic`:** Native Win32 C11 build under `legacy/` with bundled Apache-2.0 **mbedTLS 3.6 (TLS 1.2/1.3)**, offline Mozilla Root CAs, WFP (Vista–8.1) or IPSec Static Policy (XP SP3), and zero external prerequisites.

---

## Objective Comparison

| Capability | CoreVeto Windows | Cold Turkey | Freedom | NextDNS | Microsoft Family Safety |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Open Source (Apache 2.0)** | Yes | No | No | Client partial | No |
| **Cost** | Free | Paid Pro | Subscription | Freemium | Account / M365 |
| **Zero Cloud Account / Zero Telemetry** | Yes | Local | Cloud | Cloud | Microsoft Account |
| **Unified Cooldown Delay (`0m`–`48h`)** | Yes | Paid timers | Session only | No | Parent |
| **Loopback DoH + Kernel WFP Anti-Bypass** | Yes | No | VPN | DNS only | No |
| **Managed Browser Policies & Forced Extensions** | Yes | Partial | No | No | Edge only |
| **Live Element Picker (`F8`) for Settings** | Yes | No | No | No | No |
| **Portable Web-Rules JSON (Mac/Win/Android)** | Yes | No | No | No | No |
| **GitLab → GitHub Auto-Fallback Updates** | Yes | No | No | No | OS |

---

## Key Features

### 1. Loopback Encrypted DNS & Kernel WFP Firewall
- Built-in local DNS-over-HTTPS server (`127.0.0.1:53` & `[::1]:53`) across **both Windows 10 and Windows 11** supporting CleanBrowsing, AdGuard Family, Cloudflare Family, Control D Family, Quad9, NextDNS, and custom HTTPS DoH.
- Kernel **Windows Filtering Platform (WFP)** blocks port `53`/`853` leaks, QUIC (`UDP/443`), optional VPN ports, and 1,000+ known public DoH bypass IPs while scoping upstream DoH port `443` traffic strictly to `CoreGuardService.exe`.
- Safe captive-portal handling and **Standard**, **Strict Anti-Bypass**, **Allowlist-Only**, or **Scheduled Internet Blackout** modes.

### 2. Managed Browser Hardening & Forced Extensions
- Native `HKLM` enterprise policies + Firefox `policies.json` for **Google Chrome**, **Microsoft Edge**, **Brave**, and **Mozilla Firefox**.
- Disables Incognito/InPrivate, history clearing, Guest mode, DevTools, internal escape URLs, and executable installer downloads (`.exe`, `.msi`, `.msix`).
- 3-Way **YouTube Restricted Mode** (Unrestricted, Moderate, Strict), SafeSearch locks, **uBlock Origin**, **uBlock Origin Lite**, **[CoreVeto](https://microsoftedge.microsoft.com/addons/detail/coreveto/ojggippnioiklpoieenpbgkndnnmobel)**, **AdGuard**, **BlockSite**, **Blocksi**, and cross-store extension ID normalization.

### 3. Web, Hosts, Keyword Filter & Portable Web-Rules JSON v1
- Syncs 14 plain-text blocklists from **GitLab** with **automatic GitHub mirror fallback** (`raw.githubusercontent.com/blockerlab/coredpc/main/lists`), mirrored into `hosts` and browser policies.
- Category packs, Mixed Web + App switches (Telegram, Reddit, Discord, X, Instagram, TikTok, Snapchat, Tumblr), path allowlists, and word-boundary keyword scanning.
- **Portable Web-Rules JSON v1 (`coreveto-web-rules`)**: Export/import web rules, allowlists, keywords, SafeSearch, YouTube mode, DNS preset, and category packs seamlessly across Mac, Windows, and Android.

### 4. Tamper-Resistant App Blocker, Smart Quarantine & App Inbox
- Multi-factor identity matching (Authenticode signature, SHA-256 hash, install directory, PE metadata) immune to `.exe` renames.
- **Smart Protection Scope**: Quarantine **All New Apps** or strictly **Web, In-App Browsers & Downloaders** (including Electron `app.asar`, WebView2, and media/CLI downloaders) so ordinary offline utilities run freely.
- Review blocked apps inside **App Inbox** (`Allow App` or `Keep Blocked`).

### 5. Single Unified Cooldown Delay (`0m`–`48h`), Live Element Picker (`F8`) & Admin Guard
- **One simple Cooldown Delay** applies uniformly across all protections: tightening applies immediately; loosening waits out your chosen delay (with 24h confirmation window and optional salted SHA-256 Emergency Override Passcode).
- Optional **0s–60s Unlock Pause** scoped to *Core Shields & Uninstall Only*, plus 1-click **ntfy.sh**, Discord, or Slack accountability webhook notifications.
- **Live Element Picker (`F8`)** locks individual Windows Settings switches (`LockOn`, `LockOff`, `LockValue`, `Block`, `TrapClose`).
- **Admin Privilege Guard** (temporary Standard-User demotion with timed Admin windows), monotonic clock-tamper defense, OS/CLI hardening, and NTFS **App & Folder Protector**.

---

## Transparency: Outbound Network Inventory

CoreVeto contains **zero** telemetry, analytics, or crash uploaders. Verify locally anytime via `bash ./scripts/audit-source.sh`.

| Destination | Purpose | When Contacted |
| :--- | :--- | :--- |
| Your chosen DoH filtering resolver | Encrypted DNS resolution | When DNS enforcement is enabled |
| `gitlab.com/blockerlab/coredpc` & `raw.githubusercontent.com/blockerlab/coredpc` | 14 plain-text community blocklist feeds (GitLab primary, GitHub fallback) | Only when Remote Blocklists sync is enabled |
| `cdn.jsdelivr.net/gh/hagezi/...` & `raw.githubusercontent.com/hagezi/...` | Public DoH bypass IP list | Only when DoH bypass IP sync is enabled |
| Chrome Web Store / Edge Add-ons / Mozilla AMO | Official browser extension metadata & install | Only when managing forced extensions |
| `gitlab.com/blockerlab/coreguard-windows` & `github.com/blockerlab/coreveto-windows` | Signed release updates (`SHA256SUMS.txt` + Ed25519 `ReleaseSignature.json`) | Only on update checks |
| User-configured webhook URL (e.g. `ntfy.sh`, Discord, Slack) | Optional unlock/tamper alert | Only if you explicitly enable webhooks |

---

## Supported Operating Systems

- **Windows 10 (1607 / Build 14393+)**, **Windows 11**, and **Windows Server 2016–2025** (`win-x64`, `win-arm64`).
- **Windows XP SP3, Vista, 7, 8, 8.1 & 32-bit Windows 10** — **`CoreVeto Classic`** (`win-x86` / `win-x64`) under `legacy/`.

---

## Blocker Lab Cross-Platform Ecosystem

| Platform | Project | License | Links |
| :--- | :--- | :--- | :--- |
| **Windows** | **CoreVeto for Windows** | Apache 2.0 | [GitLab](https://gitlab.com/blockerlab/coreguard-windows) · [GitHub](https://github.com/blockerlab/coreveto-windows) |
| **macOS** | **CoreVeto for macOS** | Apache 2.0 | [GitLab](https://gitlab.com/blockerlab/coreguard-mac) · [GitHub](https://github.com/blockerlab/coreveto-mac) |
| **Android** | **CoreDPC for Android** | Apache 2.0 | [GitLab](https://gitlab.com/blockerlab/coredpc) · [GitHub](https://github.com/blockerlab/coredpc) |
| **Browser** | **CoreVeto Extension** | Apache 2.0 | [Edge](https://microsoftedge.microsoft.com/addons/detail/coreveto/ojggippnioiklpoieenpbgkndnnmobel) · [Firefox](https://addons.mozilla.org/en-US/firefox/addon/coreveto/) |

---

## Build, Audit & Verification

```bash
git clone https://github.com/blockerlab/coreveto-windows.git
cd coreveto-windows
bash ./scripts/audit-source.sh
bash ./scripts/test.sh
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MILESTONES.md](docs/MILESTONES.md) for architecture details.

---

## FAQ

**Is CoreVeto for Windows free and local-first?**
Yes. It is Apache 2.0 open source with zero accounts, subscriptions, or telemetry.

**Does it work on Windows 10 Home without Group Policy Editor?**
Yes. CoreVeto writes directly to `HKLM` policies, WFP kernel filters, and loopback DoH DNS on Home, Pro, Education, and Enterprise editions.

**Can I share rules between Windows, Mac, and Android?**
Yes. Click **Generate Portable Web Rules (Mac / Android)** to export a `coreveto-web-rules` JSON v1 file and import it on any other Blocker Lab app.

**How does GitHub CI work alongside GitLab?**
GitLab hosts primary releases; free public **GitHub Actions** runs `audit-source.sh` and `test.sh` (`.NET 10` build + xUnit suite) on every push to `main` and `v*` tag with zero GitLab compute usage.

---

## License

Open-source software licensed under the [Apache License 2.0](LICENSE).
