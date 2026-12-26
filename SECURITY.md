# Security Policy

## Project Scope & Transparency

**CoreVeto for Windows** (formerly CoreGuard for Windows) is an **Apache License 2.0**, 100% local, voluntary self-control and parental-control utility for Windows published by **Blocker Lab** (https://blockerlab.com).

- **Zero telemetry, zero analytics, zero cloud accounts:** All enforcement runs locally on the user's PC.
- **Reproducible source transparency:** Run `bash ./scripts/audit-source.sh` at any time to audit outbound URLs, privileged helper surfaces, and license headers.
- **Verified updates:** Official release archives include `SHA256SUMS.txt`, `ReleaseManifest.json`, and an offline Ed25519 signature manifest (`ReleaseSignature.json`) verified before applying upgrades.

## Official Distribution Mirrors

- **Primary Source & Releases (GitLab):** https://gitlab.com/blockerlab/coreguard-windows
- **Official Mirror (GitHub):** https://github.com/blockerlab/coreveto-windows

Releases are built, signed, and checksummed locally and mirrored identically to both repositories.

## Reporting a Vulnerability

Please report security vulnerabilities or tamper-bypass bugs privately to **support@blockerlab.com** (or open a confidential issue on GitLab: https://gitlab.com/blockerlab/coreguard-windows/-/issues).
