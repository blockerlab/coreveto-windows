# CoreGuard Cross-Platform Security & Feature Parity Contract

> **Rule:** Every security fix, anti-bypass hardening, protocol change, or major UX improvement
> shipped in `coreguard-windows` or `coreguard-mac` MUST be logged here before tagging a release,
> mapped to the strongest **native** OS primitive on the sibling platform, and tracked to parity.

## Locked macOS Architecture Decision (Track B — Pure Open-Source SwiftPM Forever)
- `coreguard-mac` remains a **100% pure open-source SwiftPM build** (`Package.swift` + `LocalMachineSigner` / optional Apple Developer ID signing only later for Gatekeeper/notarization).
- Zero Apple System Extension / Network Extension entitlement lock-in (`NEFilterDataProvider` / `NEDNSProxyProvider` are **not** required).
- For Batch M2 DNS/Firewall parity, macOS uses **Track B**: a local `127.0.0.1:53` / `[::1]:53` DoH proxy inside `coreguardd` + hardened `pf` rules/tables, with Kill / Audit Learning for unknown signed apps.

## Native Platform Primitive Mapping
| Capability | Windows Native Primitive | macOS Native Primitive |
|---|---|---|
| Binary / Code Integrity | 4-state `WinVerifyTrust` (`WTD_REVOKE_WHOLECHAIN \| WtdCacheOnlyUrlRetrieval`), multi-catalog, MSIX `AppxSignature.p7x` | 4-state `SecStaticCodeCheckValidity` (`kSecCSCheckTrustedAnchors`, Apple / MAS `.9` / DevID `.13` / pinned local signer) + `SecTrust` cache-only revocation + `csops` |
| Process Event & Identity | ETW Kernel-Process + `(Pid, CreateTimeUtc)` + NTFS `(FileId, FileUsn)` | `sysctl(KERN_PROC_ALL)` + `(pid, startSec, startUsec)` + `(dev, ino, mtime, CDHash)` |
| IPC Client Auth | Named Pipe `PipeSecurity` ACL + `GetNamedPipeClientProcessId` + full image path + role RBAC | Unix socket + `LOCAL_PEERTOKEN` (`kSecGuestAttributeAudit`) + pinned Team ID / leaf cert SHA-256 (no on-disk fallback) |
| Resource Protection | `NtfsResourceProtector` (`SetOwner(SYSTEM)` + child ACL reset + ancestor reparse check on lock & unlock) | `ResourceProtectorManager` (`openat(O_NOFOLLOW)` + `fchmod`/`fchown`/`fchflags`/`lchflags` + `chmod -h`) |
| Origin / Download Marking | NTFS MFT-USN (`NtfsUsnOriginTracker`) + MOTW `Zone.Identifier` ADS | `com.apple.quarantine` xattr + APFS `st_birthtime` + `FSEvents` + `CDHash` pre-baseline |
| Offline App Sandboxing | WFP Sublayer-2 (`ALE_APP_ID`, loopback-only) + `FwpmNetEventSubscribe` | Track B: Kill / Audit Learning under `pf` (pure SwiftPM, zero paid entitlements) |
| DNS & Firewall | Local `127.0.0.1:53`/`[::1]:53` DoH proxy + WFP (IPv4/IPv6/ULA/NDP/DHCPv6/DoQ/VPN) | Native `.mobileconfig` DoH + local `127.0.0.1:53`/`[::1]:53` DoH proxy (`LocalDNSProxyServer`) + `pf` anchor (`784`/`8853` DoQ, VPN ports, ICMPv6 NDP, DHCPv6, SNTP 123, `<coreguard_allowlist>`) |
| Browser Enforcement | HKLM Policies + Firefox `policies.json` + `BrowserLaunchFlagGuard` | Password-locked `.mobileconfig` MCX + `/Library/Managed Preferences` + symlink-safe Firefox `policies.json` + `KERN_PROCARGS2` flag guard + Safari AX |
| Clock-Tamper Defense | `GetTickCount64` + `HighestObservedUtc` + 3-source HTTPS + RFC 4330 SNTP fallback | `mach_continuous_time` + `highestObservedUtc` + 3-source HTTPS + RFC 4330 SNTP fallback (`pf` `user root` UDP 123 permit) |
| Anti-Brick Safety | `BootHealthCircuitBreaker` (90s grace, `explorer`/`sihost`) + `WTSINFOEXW` lock gate | `BootHealthCircuitBreaker` (90s grace, `WindowServer`/`Finder`/`Dock`/`loginwindow`) + `CGSSessionScreenIsLocked` |

## Release Gate Checklist (Mandatory Before Tagging)
- [ ] **Cryptographic identity:** No path-suffix or bare-name exemptions (`isProtected`, `TrustedScanner`, `ElementGuardExempt`); managed browsers pinned by vendor Team ID / CN + canonical path on all verification paths.
- [ ] **Zero privileged filesystem/IPC escapes:** Every root/`SYSTEM` file write, `chmod`/`chown`/`chflags`, ACL apply/clear, and staged updater swap verifies all ancestors (`O_NOFOLLOW` / `IsSafeNonReparseTarget`), transfers ownership (`root`/`SYSTEM`), uses handle-based ops, uses `LOCAL_PEERTOKEN`/Named Pipe ACLs, and never passes secrets on CLI args.
- [ ] **Cooldown & Commitment-Lock invariants:** `.protectApp`, `.approveInboxApp`, `.approveNewApp`, `.addAppTrustRule`, and `ImportBackup` cannot weaken active shields/blocklists or bypass Commitment Lock; custom delays clamped; cross-reboot clock tamper + SNTP fallback active.
- [ ] **Browser & DNS/Firewall parity:** Chromium (`QuicAllowed`, `ECH`, `BuiltInDnsClientEnabled`, `ProxyMode`, `RemoteDebuggingAllowed`, extensions, Brave/Edge) & Firefox (`Proxy`, `DisableSafeMode`, `DisableProfileRefresh`, `BlockAbout*`, `Fallback=false`, locked `Preferences`, `WebsiteFilter`); IPv4+IPv6+ULA+NDP+DHCPv6+DoQ+VPN+domain `AllowlistOnly`+SafeSearch+YouTube split+SNTP permit.
- [ ] **Updater, Watchdog & Sync resilience:** Async non-timeout IPC, disk streaming, 30s read-inactivity timeout, redirect allowlist, privileged watchdog mutex/locks, monotonic clocks (`TickCount64`/`systemUptime`), persisted HTTP 429 backoff + `ETag`/`If-Modified-Since`.
- [ ] **Sibling issue/PR logged** for any intentional OS divergence in the Live Parity Ledger below.

## Live Parity Ledger
| ID | Category | Feature / Fix | Windows (`v1.4.2`) | macOS (`v1.4.2`) | Priority | Notes / Native Trade-off |
|---|---|---|---|---|---|---|
| `SEC-01` | Integrity | 4-state sigs + anchor + cache-only revocation | Shipped | Shipped (M1) | P0 | Support Apple + MAS (`.9`) + DevID (`.13`) + pinned local signer |
| `SEC-02` | Integrity | Browser Team/CN pinning + remove path-suffix `isProtected` | Shipped | Shipped (M1) | P0 | Enforce Team ID on normal valid path |
| `SEC-03` | Integrity | Standalone binaries + tamper/unsigned + `DYLD_*`/script guard | Shipped (W1) | Shipped (M1) | P0 | Non-`.app` Mach-O + `csops` + `KERN_PROCARGS2` |
| `SEC-04` | Integrity | Writable OS drop-zone exclusion & symlink/hardlink checks | Shipped | Shipped (M1) | P0 | Exclude `/usr/local/`, remove `_bazel_` substring |
| `SEC-05` | PrivEsc | Symlink-safe Resource Protector + owner transfer (`root`/`SYSTEM`) | Shipped (W1) | Shipped (M1) | P0 | Fix `NtfsResourceProtector` & `ResourceProtectorManager` |
| `SEC-06` | PrivEsc | Privileged staged updater + IPC peer auth (`LOCAL_PEERTOKEN`) | Shipped (W1) | Shipped (M1) | P0 | Root-only staging + pin cert + remove CLI passwords |
| `SEC-07` | Policy | Cooldown/Commitment-Lock invariants (`.protectApp`, Inbox, `ImportBackup`) | Shipped (W1) | Shipped (M1) | P0 | Isolate `protectedApps`; clamp & complete `ImportBackup` |
| `SEC-08` | Clock | Cross-reboot high-water + HTTPS + RFC 4330 SNTP fallback | Shipped | Shipped (M1) | P0 | Add `pf` `user root` UDP 123 permit |
| `SEC-09` | Browsers | Launch-flag guard + `ProxyMode`/`QUIC`/`ECH` + Firefox escape locks | Shipped | Shipped (M1) | P0 | `KERN_PROCARGS2` + `BrowserPolicyWriter` |
| `SEC-10` | Browsers | Firefox history/accounts/text-only prefs & URL `WebsiteFilter` | Shipped (W1) | Shipped | P1 | Backported to `BrowserPolicyPayloadBuilder.cs` |
| `SEC-11` | Agent | Cryptographic identity for UI scanner & element-guard exemptions | Shipped (W1) | Shipped (M2) | P1 | `AgentProcessTrustVerifier` (`WinVerifyTrust` + catalog) on Windows; `AppProcessTrustInspector` (`SecCode`/`SecStaticCode` + 60s cache) on macOS |
| `NET-01` | DNS/FW | Domain `AllowlistOnly`, CNAME chasing, `HTTPS`/`SVCB`, YT split, IPv6/NDP | Shipped | Shipped (M2) | P1 | Track B `LocalDNSProxyServer` (`127.0.0.1:53`/`[::1]:53`) + hardened `pf` (`784`/`8853` DoQ, VPN ports, NDP, DHCPv6, `<coreguard_allowlist>`) |
| `NET-02` | Sandbox | Per-app Offline Sandbox for unknown signed apps | Shipped | Track B Divergent (Kill/Audit) | P1 | Open-source SwiftPM uses Kill/Audit instead of `NEFilterDataProvider` |
| `REL-01` | Anti-Brick | `BootHealthCircuitBreaker` + lockscreen active-time gate | Shipped | Shipped (M2) | P1 | `WindowServer`/`loginwindow`/`Finder`/`Dock`/`SystemUIServer` + `CGSSession` unlock gate + Tier-6-only audit demotion |
| `REL-02` | Updater | Async streaming updater (30s read timeout, live progress, retry) | Shipped (`v1.4.1`) | Shipped (M2) | P1 | Windows (`v1.4.1`): Dashboard Software Updates card, live numeric progress bar + 750ms active polling, repeat-click lockout, and 5-minute cache sliding-window fix (`bypassCache` on manual checks; cache hits never refresh `LastCheckedUtc`). macOS: disk streaming + 30s inactivity timeout + 1 retry + non-blocking polling. |
| `REL-03` | Sync | Persisted exponential HTTP 429 backoff + updater 429 cache + `ETag` | Shipped (W2) | Shipped (M2) | P2 | Persisted `manifest.json` + `update-check-cache.json` `ETag`/`304`/exponential 429 backoff on Windows (`W2`) & macOS (`M2`) |
| `UX-01` | App Guard | 3-Mode UI + Install Window + SafeSelfUpdate + Dev Workspaces + Toast | Shipped | Shipped (M3) | P1 | 3-Mode plain-English `AppProtectionMode`, `InstallWindowState` (auto-registers signed apps), `SafeSelfUpdateEvaluator`, `com.apple.quarantine`, opt-in `DeveloperWorkspaces`, PBKDF2+AES-GCM `CloudBackupCrypto` |
| `UX-02` | Tray/HUD | Rich Tray Flyout + Floating Keyword HUD + Quick Setup + OS Locks | Shipped (W2) | Shipped | P2 | Rich `TrayFlyoutWindow`, top-center `KeywordWarningHudWindow`, 4-Pillar Guided Quick Setup, and tray lock transition alerts |
| `SEC-12` | Keywords | Deep SPA / Edge & native chat visible keyword scan & URL-restricted allowlist | Shipped (`v1.4.2`) | Shipped (`v1.4.2`) | P1 | Windows (`v1.4.2`): direct `Chrome_RenderWidgetHostHWND` Edge discovery, single-call 128 KB `DocumentRange` + viewport/tail on >128 KB pages, `\uFFFC` sanitization + alphanumeric gate, joined Telegram `@handle`/`t.me/` matching, remote-keyword sync retry fix, live scanner status bar, `height >= 200px` focused container walk, `SelectViewportRangeIndices`, and non-browser Electron/WebView2/Unigram scanning (password-node skip). Note: Qt `Telegram.exe` custom-paints bubbles without UIA text nodes. macOS: multi-`AXWebArea` ranking, `AXStringForTextMarkerRange`, tail-first chat walk, native chat AX scanning, PWA shims, and `restrictAllowlistToBrowserURL`. |
| `UX-03` | UX / Parity | `v1.4.x` Simplification: 1-Click DNS + NextDNS + YT Split-DNS, QUIC opt-out, ProxyDirect, Unified Cooldown, Tamper Tiers & Sidebar | Shipped (`v1.4.0`) | Shipped (`v1.4.1`) | P1 | Windows: `DnsProvider.CreateNextDns` (6-char hex/`dns.nextdns.io` URL), `AdGuardFamily` → `CloudflareFamily` YouTube Split-DNS fix + WFP upstream exemption, `AllowQuicCompatibilityOptOut` (locked during `AllowlistOnly`/`InternetBlackout`/schedule blackout), `LockBrowserProxyDirect` (`ProxyMode="direct"` / Firefox `Mode="none"`), `SetDnsProtectionBundle`, `SetUnifiedCooldownDelay` + `TamperProtectionTier`, 9 Primary + 2 collapsed Advanced sidebar tabs, full-row clickable `Expander`s, and inline pending cards/active-state highlights. |
