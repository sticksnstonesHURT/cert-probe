# Cert Probe DevSecOps guide

For each Phase 3, 4 or 6 change, update this guide when trust boundaries,
architecture, failure handling, exceptions or verification procedures change.
Keep consumer commands current. Record settings as active only after readback.

## Governance baseline

Repository baseline for `sticksnstonesHURT/cert-probe` on 2026-12-15 at
`3a27c09d69f85e8a63ab7c7045abd44045550109` on `main`.
The owner confirmed branch protection, Dependabot, Actions permissions and
tag ruleset status through GitHub API readback on 2026-12-16.

| Control | Verified state |
| --- | --- |
| Public repository, default branch `main` | PRs require the four checks below and zero approvals. Branches need not be up to date. Force pushes and deletion are disabled. |
| Administrator enforcement | Off (`enforce_admins: false`). Administrators can bypass branch protection. |
| Tag ruleset `Protect release tags` (27465969) | Active on `refs/tags/v*`. Blocks updates, non-fast-forward changes and deletion. No bypass actors or creation restriction. |
| Dependabot | Alerts enabled. Security updates enabled and unpaused. The owner reviews resulting PRs. |
| Secret scanning, push protection and private vulnerability reporting | All enabled. |
| Actions | Enabled, all actions allowed, default token read-only, workflow PR approval disabled. |
| Public fork workflow approval | First-time contributors. Treat all PR code as untrusted. |
| Full SHA enforcement | Enabled. All 20 external action references use full commit SHAs. Both reusable workflow calls are local. |

## Checks and trust boundaries

All four GitHub Actions checks passed on [PR #22](https://github.com/sticksnstonesHURT/cert-probe/actions/runs/49644971950).
Branch protection requires these exact checks from GitHub Actions (app ID `15368`).

- `Pipeline / Lint, types, tests`
- `Pipeline / Integration tests (TLS + reverse proxy)`
- `Pipeline / Build and smoke test (amd64)`
- `Pipeline / Build and smoke test (arm64)`

- **Pull requests.** `pr.yml` calls `_pipeline.yml` with read-only access
  and `publish: false`. Keep publication credentials out of PR jobs.
- **Publication.** `publish.yml` grants package write access for GHCR.
  Main pushes update the image's `main` tag. Manual dispatch can publish
  SHA-tagged images, so select a trusted ref. It does not move `main`.
  The [baseline publication](https://github.com/sticksnstonesHURT/cert-probe/actions/runs/49645731234) succeeded.
- **Releases.** A `v*` tag triggers `release.yml`. The owner verifies the
  target commit and successful publication before tagging. Native Linux CLI
  builds feed a privileged job that promotes the image and publishes archives
  and checksums. Tag protection alone cannot prevent asset replacement.

## Consumer verification today

In an empty directory, check both Linux archives before extraction.
For a single architecture follow the [CLI installation guide](cli.md#installation).

```bash
gh release download v0.3.1 --repo sticksnstonesHURT/cert-probe \
  --pattern 'cert-probe-0.3.1-linux-*.tar.gz' --pattern SHA256SUMS
sha256sum --check SHA256SUMS
```

Require both archives to report `OK`. Stop on failure. Checksums detect
corruption but cannot authenticate a publisher if the manifest is replaced.

## Planned controls

- **Phase 3.** Keep locked quality checks. Add dependency and infrastructure
  scans using Trivy by default, SAST and selected Ruff security rules. Check
  for gaps in native secret detection. In 3F review permissions and pins,
  then require new checks only after verifying stable names on PRs.
- **Phase 4.** Decide where evidence lives and how to trust it. Protect
  artifact identity, test final images and CLI archives on both architectures,
  scan images and artifact SBOMs, and verify signatures and provenance before
  promotion. Publish consumer verification steps with the evidence.
- **Phase 6.** Define proxy and host boundaries, deploy verified images by
  digest with least privilege, monitor health, smoke-test and rehearse rollback.

## Triage and exceptions

The owner reviews failures and alerts, assesses exposure and blocks affected
merges or releases until resolved or explicitly accepted. Retry transient
failures after checking the logs. Record any exception with evidence, scope,
mitigation, owner and expiry. Reassess before expiry and remove stale exceptions.
Use [private reporting](../SECURITY.md) for sensitive findings. Keep exploit
details and secrets out of public issues and logs.
