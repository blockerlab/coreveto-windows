# Contributing to CoreVeto for Windows

Thank you for contributing to CoreVeto! All contributions are licensed under the **Apache License 2.0**.

## Local Verification (Required Before Opening a PR)

```bash
bash ./scripts/audit-source.sh
bash ./scripts/test.sh
```

Requires **.NET 10 SDK** (works natively on Windows, macOS, and Linux for `CoreGuard.Core`, `CoreGuard.Core.Tests`, and cross-compiled targets).

## Engineering Principles

1. **Zero Telemetry:** Never add analytics, crash uploaders, or cloud dependencies.
2. **Clean Architecture:** Keep `src/CoreGuard.Core/` free of `Microsoft.Win32`, `System.Windows`, and `Windows.Win32` namespaces; keep UIA strictly in `CoreGuard.Agent`.
3. **Anti-Bloat UX Law:** Single primary home per control, live triage Dashboard, collapsed Advanced sections, and calm neutral copy.
4. **Local-Only Release Security:** Free GitHub Actions CI validates every PR and push (`audit-source.sh` + `test.sh`). Release binaries are built, checksummed, and Ed25519-signed locally.
5. **Cross-Platform Parity:** Keep `coreveto-web-rules` JSON v1 compatible across Windows, macOS, and Android.

## Submitting Changes

Open a pull request against `main` on [GitHub](https://github.com/blockerlab/coreveto-windows) or merge request on [GitLab](https://gitlab.com/blockerlab/coreguard-windows), including xUnit tests for logic changes.
