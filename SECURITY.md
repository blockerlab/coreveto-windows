# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| Latest `CoreVeto` release (`Windows 10/11`) | Yes |
| Latest `CoreVeto Classic` release (`XP SP3 – Windows 8.1`) | Yes |
| Older releases | Upgrade to latest |

## Zero-Telemetry & Source Transparency

CoreVeto for Windows is open source under the **Apache License 2.0** and makes **zero** analytics, advertising, crash-reporting, or tracking connections.

Run the automated source, architecture, and dependency audit locally anytime:

```bash
bash ./scripts/audit-source.sh
```

`CoreGuard.Core` is strictly free of Windows UI/Registry namespaces, and `CoreGuard.Service` runs in Session 0 without UI Automation dependencies.

## Official Distribution Channels & Verification

Only download CoreVeto from official Blocker Lab repositories:
- **Primary (GitLab):** https://gitlab.com/blockerlab/coreguard-windows/-/releases
- **Mirror (GitHub):** https://github.com/blockerlab/coreveto-windows/releases

All release packages include:
- `SHA256SUMS.txt` — SHA-256 digests for every installer and ZIP
- `ReleaseManifest.json` & `ReleaseSignature.json` — Offline **Ed25519** signature verified automatically before staged upgrades (including GitLab → GitHub mirror fallback)

## Threat Model & Non-Goals

- **In scope:** Preventing impulsive browser/DNS/app/Settings bypasses, clock-tamper rollback, unauthorized service tampering during cooldowns, supply-chain tampering during updates, and secret exposure in backups.
- **Out of scope:** Defending against an attacker with unrestricted physical access who wipes the drive or boots external recovery media without BitLocker/firmware protections.

## Reporting a Vulnerability

Please report security issues privately before public disclosure:
- Email: `support@blockerlab.com`
- Or open a **confidential issue** on [GitLab](https://gitlab.com/blockerlab/coreguard-windows/-/issues)
