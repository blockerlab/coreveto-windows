# CoreVeto Windows — Agent Rules

## Local-Only CI & Zero GitLab Compute
- Run all audits, tests, builds, signing, and release packaging locally:
  - Source audit: `bash ./scripts/audit-source.sh`
  - Unit tests: `bash ./scripts/test.sh`
  - Local full release build (Win 10/11 ZIPs + Inno Setup `.exe` + CoreVeto Classic XP–8.1 via local Docker/OrbStack + Ed25519 manifest): `bash ./scripts/build-release-local.sh`
  - Local GitLab release publishing (macOS Keychain token, zero CI): `bash ./scripts/publish-release-local.sh`
- Keep `.gitlab-ci.yml` guarded by `workflow: rules:` so branch pushes, tag pushes, and merge requests never trigger GitLab pipelines automatically. Only allow explicit manual Web UI runs with `COREGUARD_ALLOW_GITLAB_CI="true"`.
- Never add untagged jobs or `saas-*` runner tags.
- Always pass `-o ci.skip` when pushing branches or tags to GitLab (`git push -o ci.skip ...`) unless explicitly asked to trigger CI.
- Publish releases locally by building, signing, checksumming, and uploading assets via API/CLI directly.
