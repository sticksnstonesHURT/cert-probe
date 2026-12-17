# Cert Probe DevSecOps guide

## Governance baseline

GitHub API readback for `sticksnstonesHURT/cert-probe` on 2026-12-17.
The workflow descriptions cover the v0.4.0 checkpoint source. Publication
requires a separate release run.

| Control | Verified state |
| --- | --- |
| Public repository, default branch `main` | PRs require the eight checks below and zero approvals. Branches need not be up to date. Force pushes and deletion are disabled. |
| Administrator enforcement | Off (`enforce_admins: false`). Administrators can bypass classic branch protection. |
| Branch ruleset `CodeQL merge protection` (29707382) | Active on `main`. Requires CodeQL results and blocks deletion and force pushes. Repository administrators have an always-allow bypass. |
| Tag ruleset `Protect release tags` (27465969) | Active on `refs/tags/v*`. Blocks updates, non-fast-forward changes and deletion. No bypass actors or creation restriction. |
| Dependabot | Alerts enabled. Security updates enabled and unpaused. The owner reviews resulting PRs. |
| Secret scanning, push protection and private vulnerability reporting | All enabled. |
| Actions | Enabled, all actions allowed, default token read-only, workflow PR approval disabled. |
| Public fork workflow approval | First-time contributors. Treat all PR code as untrusted. |
| Full SHA enforcement | Enabled. External actions use full commit SHAs. Both reusable workflow calls are local. |

## Checks and trust boundaries

Branch protection requires all eight from GitHub Actions (app ID `15368`).

| Exact check name | Main branch protection |
| --- | --- |
| `Pipeline / Lint, types, tests` | Required |
| `Pipeline / Integration tests (TLS + reverse proxy)` | Required |
| `Pipeline / Build and smoke test (amd64)` | Required |
| `Pipeline / Build and smoke test (arm64)` | Required |
| `Pipeline / Dependency vulnerability scan` | Required |
| `Pipeline / IaC security scan` | Required |
| `Analyze (python)` | Required |
| `Analyze (actions)` | Required |

- **Pull requests.** `pr.yml` calls `_pipeline.yml` with read-only access
  and `publish: false`. Scans, quality, both builds and integration
  explicitly request only contents read access.
  CodeQL separately requests contents read and security events write for
  uploads. No workflow uses `pull_request_target` or persists checkout credentials.
- **Publication.** `publish.yml` grants package write access for GHCR.
  Main pushes update the image's `main` tag. Manual dispatch can publish
  SHA-tagged images, so select a trusted ref. It does not move `main`.
  The index job consumes digests from its own successful pipeline.
- **Releases.** A `v*` tag triggers `release.yml`. The owner verifies the
  target commit and successful publication before tagging. Native Linux CLI
  builds use contents read access. Only the release job can write both
  contents and packages. Tag protection alone cannot prevent asset replacement.

### Workflow maintenance

Weekly Dependabot groups cover `uv` and `github-actions`. Review external
action updates as full commit SHAs. Check inline image digests separately,
including both Trivy references and both manylinux builders. Python and uv
production bases and proxy test images use digests. The Dockerfile frontend
and test fixture Python base still use tags. Local `:dev` tags identify builds.

Keep `queue: max` for publication and release serialization. GitHub queues
by arrival at the concurrency group, so check for newer publications before
retrying an older run. Only release promotion manages `latest`.

## Release qualification and recovery

- Each native build smoke-tests its image, checks runtime hardening and
  verifies the `org.opencontainers.image.licenses=Apache-2.0` label and
  readable `/licenses/LICENSE` against the repository. Integration loads
  the saved AMD64 image, checks the loaded and running image IDs against
  the build output and runs TLS and proxy tests without rebuilding.
- Publication waits for both native builds and integration. Separate push
  jobs inherit package write access, load the saved images and verify
  each ID before login. They push `sha-<40-hex>-amd64` and
  `sha-<40-hex>-arm64` and check the registry digests. The publication
  workflow assembles the `sha-<40-hex>` index. These tags use the full
  source commit for lookup. SHA-256 digests identify the registry content.
- On a version tag, native AMD64 and ARM64 jobs build from a read-only
  allowlist in pinned manylinux containers with locked runtime dependencies.
  Each job extracts the final archive outside the checkout and checks its
  layout, launcher, byte-identical Apache-2.0 `probe/LICENSE`, version,
  help, invalid input and a verified offline loopback TLS probe. Both
  archives must qualify before release promotion.
- The release job checks the tag commit and project version, validates
  both distinct Linux child manifests and copies the original index by
  digest. It checks every destination against the original bytes.
  For v0.4.0 the exact GHCR tag is `0.4.0`. The `0.4` and `latest`
  aliases move only if eligible under the stable version history.
  GitHub's Latest designation follows the same latest decision.
- The workflow verifies asset names, upload state, sizes and SHA-256
  digests before publishing the draft. It never overwrites assets.
  Review the draft and any already-promoted registry tags before rerunning
  failed jobs. Only an unpublished draft on a subsequent workflow attempt
  can resume missing uploads. The attempt counter applies to the entire
  workflow. Manually remove only an interrupted `starter` asset from a
  reviewed draft. Use a new version for conflicting uploaded bytes or an
  incomplete published release. Registry and release writes are separate.

## Consumer verification for v0.4.0

**Unsigned checkpoint.** No artifact signatures, SBOMs or provenance
attestations are supplied. The [accepted trust model](adr/0001-supply-chain-trust-model.md)
describes the separate v0.5.0 design.

After publication, run in an empty directory with authenticated GitHub CLI
access. Require both archives to report `OK` before extraction.

```bash
set -eu
gh release download v0.4.0 --repo sticksnstonesHURT/cert-probe \
  --pattern 'cert-probe-0.4.0-linux-*.tar.gz' --pattern SHA256SUMS
sha256sum --check --strict SHA256SUMS
```

Inspect the GHCR index and both Linux platforms. Compare the top-level
digest with the release job summary before using the digest-qualified image.

```bash
image=ghcr.io/sticksnstoneshurt/cert-probe
docker buildx imagetools inspect "$image:0.4.0"
digest=$(docker buildx imagetools inspect --format '{{.Manifest.Digest}}' "$image:0.4.0")
docker buildx imagetools inspect "$image@$digest"
```

Stop on any mismatch. Checksums and digests detect changed bytes. They
cannot authenticate the publisher if the reference evidence is replaced.

## Locked dependencies and quality

CI runs `uv sync --locked` before the same Ruff formatting and lint checks,
mypy and pytest as `make check`. We omit `pytest-cov` because no coverage
report or threshold is required. Dependabot monitors advisories and opens
update PRs. The read-only `Pipeline / Dependency vulnerability scan` checks each
PR and publication lockfile alongside quality. Both jobs and IaC must pass before
either architecture builds or pushes.

From the repository root with Docker and Python 3, run in a subshell.
Only the lockfile and then the JSON report enter the respective containers.
Both commands disable repository configuration and ignore files.

```bash
(
export RUNNER_TEMP="$(mktemp -d)" || exit 1
echo "Report directory: $RUNNER_TEMP"
set -eu
image=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
test -f uv.lock && test ! -L uv.lock || { echo "Expected a regular uv.lock" >&2; exit 1; }
report="$RUNNER_TEMP/trivy-uv.json"
docker run --rm -v "$PWD/uv.lock:/uv.lock:ro" "$image" fs \
  --config="" --ignorefile="" --scanners vuln --include-dev-deps \
  --no-progress --format json --list-all-pkgs /uv.lock > "$report"
python3 -c '
import json, sys
with open(sys.argv[1]) as report:
    results = json.load(report).get("Results") or []
if not any(r.get("Type") == "uv" and r.get("Packages") for r in results):
    sys.exit("Trivy found no uv packages in uv.lock")
' "$report"
docker run --rm -v "$report:/report.json:ro" "$image" convert \
  --config="" --ignorefile="" --format table \
  --severity HIGH,CRITICAL --exit-code 1 /report.json
echo "uv.lock: no HIGH or CRITICAL vulnerabilities found"
)
```

Trivy checks locked runtime, development and transitive packages against
known advisories. The JSON retains all severities. Conversion blocks HIGH
and CRITICAL findings even without fixes. Missing input, zero discovered
packages, database download errors and scanner failures also block builds.
This scan cannot establish reachability or cover OS packages and final
artifacts. When upgrading, verify the official release and multi-platform
index digest with `docker buildx imagetools inspect aquasec/trivy:<version>`,
update the workflow and local pins together and retest discovery and failure cases.

For an unfixed transitive or development finding, first try upgrading or
removing the dependency. If unavoidable, the owner must review a separate PR
documenting the advisory, affected package and version, exposure, mitigation,
owner and expiry. Any temporary exception must match only that finding,
expire automatically and retain the original report. The gate stays closed
until an explicit exception is implemented and tested. Never disable a whole
severity or suppress all unfixed findings.

## Static application security testing

Ruff's full `S` rule family runs in `make check` and the blocking CI quality
job. Only `tests/**/*.py` exempts `S101` for pytest assertions. Intentional
test addresses, fixture binds and subprocess calls use line-specific
`S104`, `S603` or `S607` exemptions with reasons. The archive qualifier uses narrow `S603` exemptions for the
extracted launcher and the fixed OpenSSL command.

`codeql.yml` analyzes Python and GitHub Actions separately with
`security-extended` and no build. It runs on PRs targeting `main`, pushes
to `main`, Wednesdays at 03:23 UTC and manual dispatch. Only superseded
runs for the same PR are cancelled. Each job reads source and uploads
results to GitHub Code Scanning without publication permissions.

Confirm both language uploads and review alerts in
GitHub Security. The owner traces each finding to its source, checks
reachability and impact, and fixes confirmed issues or records evidence
for a false positive or time-limited exception. Investigate missing uploads
as scan failures. A successful analysis can still report alerts. Static
checks cannot establish runtime safety.

PR #27 also produced a separate `CodeQL` result from GitHub Advanced
Security (app ID `57789`). It is outside the eight workflow checks.
The two required analysis jobs check execution. The separate ruleset
blocks merges for new CodeQL security alerts rated High or Critical
and other alerts rated Error. Review lower-severity alerts manually.

## Secret detection

On 2026-12-17, GitHub reported secret scanning and repository push protection
enabled, with non-provider patterns and validity checks disabled. Scanning
checks published history for supported patterns. Push protection can block
a subset during push. These controls do not inspect local commits before push
and can miss arbitrary high-entropy strings. Review staged changes before committing.

Keep credentials outside the checkout. Local `.env` variants are ignored
except the tracked, credential-free `.env.example`. Integration setup generates
disposable CA and server keys under ignored `tests/fixture/certs/`. Never reuse
them for deployment. Verify the origin of any fixture alert before dismissal.
The workflows use GitHub's job token. Reassess coverage before introducing
custom credentials or Phase 6 deployment secrets, or after a confirmed miss.
Evaluate a supplementary scanner such as Gitleaks against that specific gap.

If a push is blocked, remove the secret from every affected outgoing commit
before retrying. If exposure is suspected, take the following steps.

1. Revoke or rotate the credential immediately. Check access logs and replace
   affected credentials in consuming systems.
2. Notify the owner through [private disclosure](../SECURITY.md) without
   copying the secret. Check commits, logs and artifacts for other copies.
3. Remove exposed material and record remediation in the alert. Deleting a
   file leaves history intact. Coordinate any necessary rewrite with the owner
   and affected contributors. Force pushes are restricted and cannot erase
   copies in forks or clones.

## Infrastructure-as-code scanning

`Pipeline / IaC security scan` gates both architecture builds on PRs and
publication. Check the table above for current merge enforcement.
Trivy checks the production `Dockerfile`. Scan `compose.yaml` and the
security-sensitive `compose.trusted-proxy.yaml` command overlay separately.
The latter is currently used for integration tests, not enabled by default.
Exclude `compose.test.yaml`, `compose.proxy-test.yaml` and
`tests/fixture/Dockerfile` because they provide disposable TLS fixtures,
proxy peers and isolated test networking.

Trivy 0.77.0 has no native Docker Compose scanner. Its YAML scanner runs
the repository's CP001 Rego policy on each file. It requires a cert-probe
service and flags explicit privileged mode, writable root filesystems,
added capabilities, device mappings, host network/PID/IPC modes, Docker
socket mounts, explicit root users and explicit `:latest` image tags.
Omitted settings may be inherited. This does not validate the merged
Compose model, interpolation, proxy trust addresses or runtime state.

Run from the repository root with Bash, Python 3 and Docker. Only the three
targets are mounted. The policy enters through stdin. The JSON report
retains passing checks so missing coverage fails even on a clean scan.

```bash
(
RUNNER_TEMP=$(mktemp -d) || exit 1
echo "Report directory: $RUNNER_TEMP"
set -eu
image=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
policy=.github/trivy/compose.rego
for file in Dockerfile compose.yaml compose.trusted-proxy.yaml "$policy"; do
  if [ ! -f "$file" ] || [ -L "$file" ] || [ ! -r "$file" ] || [ ! -s "$file" ]; then
    echo "Expected readable non-empty regular file: $file" >&2
    exit 1
  fi
done
report="$RUNNER_TEMP/trivy-iac.json"
docker run --rm -i --entrypoint sh \
  -v "$PWD/Dockerfile:/iac/Dockerfile:ro" \
  -v "$PWD/compose.yaml:/iac/compose.yaml:ro" \
  -v "$PWD/compose.trusted-proxy.yaml:/iac/compose.trusted-proxy.yaml:ro" \
  "$image" -ec '
    cat > /tmp/compose.rego
    exec trivy config --quiet --config="" --ignorefile="" --format json \
      --misconfig-scanners dockerfile,yaml --include-non-failures \
      --config-check /tmp/compose.rego --check-namespaces certprobe /iac
  ' < "$policy" > "$report"
python3 - "$report" <<'PY'
import json
import sys

with open(sys.argv[1]) as report:
    results = json.load(report).get("Results") or []
expected = {"Dockerfile": "dockerfile", "compose.yaml": "yaml", "compose.trusted-proxy.yaml": "yaml"}
blocked = False
for result in results:
    path = result["Target"]
    checks = result.get("Misconfigurations") or []
    evaluated = [c for c in checks if c["Status"] in ("PASS", "FAIL")]
    if expected.pop(path, None) != result["Type"] or not evaluated:
        sys.exit(f"Unexpected or unevaluated target: {path}")
    if result["Type"] == "yaml" and not any(c["ID"] == "CP001" for c in evaluated):
        sys.exit(f"Compose policy did not run on {path}")
    print(f"{path}: evaluated {len(evaluated)}")
    for check in evaluated:
        if check["Status"] == "FAIL":
            print(path, check["Severity"], check["ID"], check["Message"])
            blocked |= check["Severity"] in ("HIGH", "CRITICAL")
if expected:
    sys.exit(f"Missing scan targets: {sorted(expected)}")
sys.exit(int(blocked))
PY
)
```

HIGH and CRITICAL findings block builds. Review lower severities in the
job log. No findings are suppressed. LOW DS-0026 remains visible because
the image has no built-in health check. Compose probes `/health` already.
Standalone deployments must configure their own probe.

## Triage and exceptions

The owner reviews failures and alerts, assesses exposure and blocks affected
merges or releases until resolved or explicitly accepted. Retry transient
failures after checking the logs. Record any exception with evidence, scope,
mitigation, owner and expiry. Reassess before expiry and remove stale exceptions.
Use [private reporting](../SECURITY.md) for sensitive findings. Keep exploit
details and secrets out of public issues and logs.
