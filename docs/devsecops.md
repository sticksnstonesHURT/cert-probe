# Cert Probe DevSecOps guide

## Governance baseline

Branch protection and rulesets checked on 2026-12-18. Other settings
reflect the previous governance review. The latest published release is signed v0.5.3.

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

Weekly Dependabot groups cover `uv`, `github-actions` and `docker`. Docker updates
ignore Python major and minor jumps. Review external
action updates as full commit SHAs. Check inline image digests separately,
including Trivy references and both manylinux builders. Python and uv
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
  For v0.5.3, promotion updated GHCR tags `0.5.3`, `0.5` and `latest`.
  The aliases move only when eligible under the stable version history.
  GitHub's Latest designation follows the same latest decision.
- The workflow verifies asset names, upload state, sizes and SHA-256
  digests before publishing the draft. It never overwrites assets.
  Review the draft and any already-promoted registry tags before rerunning
  failed jobs. Only an unpublished draft on a subsequent workflow attempt
  can resume missing uploads. The attempt counter applies to the entire
  workflow. Manually remove only an interrupted `starter` asset from a
  reviewed draft. Use a new version for conflicting uploaded bytes or an
  incomplete published release. Registry and release writes are separate.

## Shutdown readiness

Uvicorn closes its listening sockets before lifespan shutdown sets `ready = False`.
A proxy may see connection refusal immediately after the last successful `/ready`
probe. Do not wait for a draining 503 before removing an instance from rotation.
Phase 6 will define how the proxy stops routing new traffic before deployment
sends SIGTERM and lets in-flight inspections finish.

## Container scanning and Python compatibility

Each native AMD64 and ARM64 build scans its saved `image.tar` using pinned
Trivy with a read-only file mount, no Docker socket and `--config="" --ignorefile=""`.
Fixable HIGH/CRITICAL findings block publication. Unfixed Debian findings
at these severities remain visible. Unfixed application findings still block.
Review exact CVE-, GHSA- or PYSEC- exceptions in
`.github/trivy/image-exceptions.json` with the owner. Maximum lifetime is 90 days.

Weekly Docker Dependabot updates ignore Python major and minor changes.
Review 3.12 digest and uv changes independently. The Dockerfile uses
`uv sync --no-python-downloads --python-preference only-system` with locked
inputs. After `USER app`, Python must resolve to the application virtual
environment and import uvicorn and the application successfully.

## Inventory and recurring analysis

The `0.5.1` patch adds dnspython (pure Python, ISC,
`>=2.8.0`, locked at `2.9.2`) to the API and CLI. The frozen CLI uses
UDP/TCP DNS and ASCII targets. Its PyInstaller spec excludes the web stack
and unused optional `anyio` and third-party `idna` packages.
`packaging/cli_sbom.py` checks the dnspython distribution and requires
`IN.A`, `IN.AAAA`, `ANY.CNAME`, `ANY.SOA` and `ANY.OPT` under `dns.rdtypes`
in the final PYZ archive. Missing modules fail qualification before upload.

- `container-amd64.cdx.json` and `container-arm64.cdx.json` describe the
  saved images. Check the image ID, Debian architecture and installed
  application environment against the locked production dependency closure.
  Publication matches each image ID to its child manifest's config digest.
- `cli-amd64.cdx.json` and `cli-arm64.cdx.json` describe the extracted
  release archives. Reconcile file hashes, PyInstaller analysis, frozen
  modules, bootloader and installed package ownership against lock and
  build pins. Exclude the API-only web stack. Record CPython's OpenSSL
  separately from the OpenSSL linked into cryptography. Distinguish bundled
  ELF libraries from dependencies supplied by the host. Static code, frozen
  modules and dynamic loading can escape scanner detection. Upstream Rust
  inventories can include build dependencies.
- Trivy scans CLI inventories before upload. Weekly and manual read-only
  `.github/workflows/sbom-scan.yml` runs download published evidence,
  resolve the tag commit and index children, verify bundles and compare
  raw SBOM bytes against deterministically serialized signed predicates.
  Only then do scans use a fresh database and group remediation hints by
  source. The default latest-release scan skips pre-v0.5.0 releases without
  SBOMs with a notice. Explicit requests require complete evidence.

## Signing and release evidence

The dedicated `publish.yml` job `attest` runs only on pushes to main.
It reads contents and packages and has `id-token: write` and
`attestations: write`. GitHub OIDC and Sigstore provide keyless signatures.
GitHub Artifact Attestations stores three container attestations (SLSA v1
index provenance and two child-manifest CycloneDX predicates). The signed
index binds each platform to its digest. No registry attachment is required.

After native qualification, `release.yml` signs provenance and a CycloneDX
predicate for each final archive. Before moving release tags or publishing
the draft, verify all seven attestations against repository, exact signer
workflow, main or release tag ref, peeled commit SHA and subject digest.
Require `--deny-self-hosted-runners`, `runnerEnvironment == "github-hosted"`
and `buildTrigger == "push"`. Recover container inventories from verified
API predicates without rebuilding. Reuse prior draft bundles only when
verified evidence matches the uploaded digest.

The 15 assets comprise two archives, four raw SBOMs, `subjects.json` mapping
them to subjects, seven bundles (index, two archives and four SBOMs) and
`SHA256SUMS` covering those 14 files, uploaded last. See
[ADR 0001](adr/0001-supply-chain-trust-model.md).

## Consumer verification

**Verify the signed [v0.5.3 release](https://github.com/sticksnstonesHURT/cert-probe/releases/tag/v0.5.3).** The runner flag first appears in the [hidden gh 2.47.0 command](https://github.com/cli/cli/blob/v2.47.0/pkg/cmd/attestation/verify/verify.go).
The minimum public release for this flag is [GitHub CLI 2.49.0](https://github.com/cli/cli/releases/tag/v2.49.0). Use gh 2.107.0 or newer for this full
recipe, which also needs signer and source constraints. Save as
`verify.sh` and run in a clean directory. Supply an independently trusted
full release commit in `COMMIT`. Set `ARCH=arm64` or use the AMD64 default.
Stop on any error before extracting or executing the archive.

Cross-check these v0.5.3 values independently before use. Only online mode
verifies the container index.

- `COMMIT=69833e7d108b156ea4c44dc502a65711b8631e54`
- `INDEX=sha256:a34e2dd15435278a3332824071135df913b0d9caea02d8f3eb16276274551e45`

- Online, authenticate gh and Docker to GHCR, set `INDEX` to the expected
  release index digest and run `bash verify.sh online`.
- Run `bash verify.sh anonymous` for CLI verification without GitHub login.
  Trust root retrieval may still use the network.
- For an air gap, provision `gh attestation trusted-root > trusted_root.jsonl`
  independently on a trusted connected system. Transfer that trusted file,
  the archive and both CLI bundles. Set `ROOT` to the trusted file path and
  run `bash verify.sh offline`. Bundle modes check identity at signing time
  without checking current repository ownership.

```bash
#!/usr/bin/env bash
# Run from a clean directory, with independently trusted COMMIT and INDEX.
# Usage: bash verify.sh online | anonymous | offline
# For offline use, transfer the archive and both bundles in advance.
# Provision ROOT independently on a trusted online system:
# gh attestation trusted-root > trusted_root.jsonl
set -euo pipefail
repo=sticksnstonesHURT/cert-probe
image=ghcr.io/sticksnstoneshurt/cert-probe
tag=v0.5.3
arch=${ARCH:-amd64}
[[ $arch == amd64 || $arch == arm64 ]]
file="cert-probe-${tag#v}-linux-$arch.tar.gz"
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]]
cli=(--repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml"
     --source-ref "refs/tags/$tag" --source-digest "$COMMIT")
pub=(--repo "$repo" --signer-workflow "$repo/.github/workflows/publish.yml"
     --source-ref refs/heads/main --source-digest "$COMMIT")
cdx=(--predicate-type https://cyclonedx.org/bom)
verify() {
  gh attestation verify "$@" --deny-self-hosted-runners --format json |
    jq -e 'any(.[]; .verificationResult.signature.certificate.buildTrigger == "push")'
}
case "${1:?online, anonymous or offline}" in
  online)
    # Authenticate with gh and log in to ghcr.io for read access first.
    [[ $INDEX =~ ^sha256:[0-9a-f]{64}$ ]]
    verify "oci://$image@$INDEX" "${pub[@]}"
    docker buildx imagetools inspect --raw "$image@$INDEX" > index.json
    echo "${INDEX#sha256:}  index.json" | sha256sum -c -
    jq -er '.manifests | select(length == 2 and
      (map(.platform.os + "/" + .platform.architecture) | sort == ["linux/amd64","linux/arm64"])
      and (map(.digest) | unique | length == 2)) | .[].digest' index.json |
      while read -r child; do
        [[ $child =~ ^sha256:[0-9a-f]{64}$ ]]
        verify "oci://$image@$child" "${pub[@]}" "${cdx[@]}"
      done
    gh release download "$tag" -R "$repo" -p "$file"
    verify "$file" "${cli[@]}"
    verify "$file" "${cli[@]}" "${cdx[@]}"
    ;;
  anonymous|offline)
    roots=()
    if [[ $1 == anonymous ]]; then
      for name in "$file" "$file.sigstore.json" "cli-$arch.cdx.json.sigstore.json"; do
        curl -fsSL "https://github.com/$repo/releases/download/$tag/$name" -o "$name"
      done
    else
      roots=(--custom-trusted-root "${ROOT:?set an independently trusted root file}")
    fi
    verify "$file" "${cli[@]}" "${roots[@]}" --bundle "$file.sigstore.json"
    verify "$file" "${cli[@]}" "${roots[@]}" "${cdx[@]}" --bundle "cli-$arch.cdx.json.sigstore.json"
    ;;
  *) exit 2 ;;
esac
```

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
`S104`, `S603` or `S607` exemptions with reasons. Additional line-specific exemptions cover
`S108` in `packaging/capture.py` for disposable builder paths and `S603`
in `packaging/qualify-cli.py` (launcher and OpenSSL), `packaging/cli_sbom.py`
(readelf), `.github/trivy/evidence.py` (gh verification) and
`.github/trivy/fetch_sboms.py` (gh API and Docker inspection).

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
