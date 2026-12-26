# CoreVeto Windows — Agent Rules

## Local-Only CI & Zero GitLab Compute
- Run all audits, tests, builds, signing, and release packaging locally:
  - Source audit: `bash ./scripts/audit-source.sh`
  - Unit tests: `bash ./scripts/test.sh`
  - Local full release build (Win 10/11 ZIPs + Inno Setup `.exe` + CoreVeto Classic XP–8.1 via local Docker/OrbStack + Ed25519 manifest): `bash ./scripts/build-release-local.sh`
  - Local GitLab release publishing (macOS Keychain token, zero CI): `bash ./scripts/publish-release-local.sh`
- Keep `.gitlab-ci.yml` guarded by `workflow: rules:` so branch pushes, tag pushes, and merge requests never trigger GitLab pipelines automatically. Only allow explicit manual Web UI runs with `COREGUARD_ALLOW_GITLAB_CI="true"`.
- Never add untagged jobs or `saas-*` runner tags.
- Do **not** pass `-o ci.skip` when pushing to GitLab (it creates grey "skipped" pipeline entries). GitLab CI/CD Pipelines are disabled at the project level (`builds_access_level: disabled`) and `.gitlab-ci.yml` already blocks automatic runs cleanly; continuous integration runs for free on GitHub Actions (`.github/workflows/ci.yml`).
- Publish releases locally by building, signing, checksumming, and uploading assets via API/CLI directly.

## 2. CoreVeto UX & Information Architecture Anti-Bloat Law
1. **Single Home Rule:** Every screen, action, or counter has one primary entry point. Never duplicate sidebar destinations as Dashboard cards, hero shortcut chips, or duplicate banners.
2. **Dashboard = Live Triage, Not a Launcher:** Dashboard contains only (a) a compact status/active-timer header, (b) `Needs Attention` / active cards (hidden when empty), and (c) `Recent Activity` with drill-down to `Activity Log`.
3. **Subtraction Before Addition:** When adding UI, explicitly state what existing UI it replaces or merges into, or place power controls inside a collapsed `Expander` / `Advanced` section.
4. **Progressive Disclosure & Neutral Copy:** Keep default screens effortless (1–2 clicks for the 90% case) while collapsing advanced, raw, and override controls until opened. Keep all UI, strings, and docs calm, neutral, and free of stigmatizing recovery jargon.
