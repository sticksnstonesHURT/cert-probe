# CI/CD pipeline

How a commit becomes a published multi-architecture image, and how a tag becomes a
versioned GitHub Release with standalone CLI binaries attached.

This describes `.github/workflows/` as it is. It deliberately cites no commit hash: the
workflow files are the source of truth and a hash here only rots.

**If a workflow changes, this document should change with it.**

---

## Release history

The latest signed release is [v0.5.3](https://github.com/sticksnstonesHURT/cert-probe/releases/tag/v0.5.3)
(`69833e7`). Both TLS paths now check the remaining deadline after SSL context
setup. Release waits up to 10 minutes for Publish to succeed on the exact tagged
commit before promotion. CI, Docker and CLI packaging use uv 0.14.0.
The published SBOM vulnerability rescan passed for v0.5.3.

[v0.5.2](https://github.com/sticksnstonesHURT/cert-probe/releases/tag/v0.5.2)
(`bc82381`). It updates Python dependencies and Docker build inputs without changing API v1 schemas.

[v0.5.1](https://github.com/sticksnstonesHURT/cert-probe/releases/tag/v0.5.1)
(`a1dfaf0`). It introduces the shared cancellable DNS resolver. Both native CLI
jobs enforce [DNS inventory checks](devsecops.md#inventory-and-recurring-analysis).
The published SBOM vulnerability scan passed for v0.5.1.

[v0.5.0](https://github.com/sticksnstonesHURT/cert-probe/releases/tag/v0.5.0)
(`e1b7ec4`) was the first signed release. It followed the unsigned
[v0.4.0 API v1 checkpoint](https://github.com/sticksnstonesHURT/cert-probe/releases/tag/v0.4.0).

The annotated tag `v0.3.0` (`a2f1f5e`) remains in Git without a GitHub Release.
[Release run 3](https://github.com/sticksnstonesHURT/cert-probe/actions/runs/46178606103)
built the CLI archives but failed before image promotion. Version validation read
`APP_VERSION` from `app/main.py` after the literal had moved to `app/version.py`.
Commit `bc44f5b` corrected the lookup and added a regression test.
[Release run 4](https://github.com/sticksnstonesHURT/cert-probe/actions/runs/46181016421)
published v0.3.1 with both CLI archives and `SHA256SUMS`. Preserve the protected
v0.3.0 tag and use a fresh version for future releases.

## 1. The short version

```text
PR / main push / publication dispatch
  quality + dependency scan + IaC scan
    -> native builds, smoke tests, image scans and SBOM reconciliation
    -> integration against the saved AMD64 image
    -> publication only: push both images -> verify and publish index
    -> main push only: sign and verify index and child SBOMs

Version tag
  native CLI builds -> offline qualification -> SBOM scans
    -> sign archives and inventories -> verify seven attestations
    -> check asset conflicts -> promote exact index -> complete and publish draft
```

## 2. Build and release workflow files

`pr.yml` and `publish.yml` call `_pipeline.yml`. Only publication enables
registry writes. `release.yml` handles version tags. `codeql.yml` analyzes
Python and Actions independently. `sbom-scan.yml` verifies published
evidence before weekly or manual vulnerability analysis.

## 3. What happens on a pull request

1. `quality` — checkout, uv + Python 3.12, `uv sync --locked`, `ruff format --check`,
   `ruff check`, `mypy`, `pytest`.

2. Dependency and IaC scans gate the native builds alongside quality.

3. `build` — matrix of `amd64` on `ubuntu-24.04` and `arm64` on `ubuntu-24.04-arm`,
   running in parallel, `fail-fast: false`.
<br>

Each build job:

- Builds locally with Buildx (`load: true`, `push: false`), tagged `sha-<40-hex>-<arch>`.
- Aliases it to `cert-probe:dev`.
- Runs `make up`, `make smoke`, then the runtime-hardening assertions.
- Checks the license label and file and scans each saved image before upload.
  AMD64 integration reuses those bytes. On failure the build prints Compose
  status, the last 200 service log lines and selected container state,
  restart count, OOM, error and health data including each retained probe's
  exit code and output. It avoids dumping the container environment.

### The integration job

On PRs and publication runs, `integration` waits for both native builds.
It loads the AMD64 artifact on an AMD64 runner, verifies the image ID and
runs `make integration` with `IT_IMAGE_PREPARED=1` and the expected ID.
The Makefile checks the running container before pytest starts. PRs skip the push jobs.

`make integration` owns the whole stack lifecycle: it refuses to start if a container named
`cert-probe` already exists, generates certificates if absent, brings up the four-file
Compose stack with `--wait`, runs `uv run pytest -m integration -q`, dumps Compose logs on
failure, and tears down through an `EXIT` trap.

Cleanup is deliberately belt-and-braces: the `EXIT` trap covers local use and normal CI
runs, and the workflow adds `Container logs on failure` (`if: failure()`) plus
`Tear down integration stack` (`if: always()`), so even a step killed by the job timeout
leaves no containers or networks behind.

What the suite asserts, and its limitations, are in `docs/integration-testing.md`.

---

## 4. What happens on a push to `main`

After integration, push jobs verify the saved image IDs, push by architecture
and compare registry digests. The index job checks SBOM hashes and image
config identities before publishing. Only a main push updates `main` and
runs `attest` to sign and verify index provenance and two platform SBOMs.
Manual dispatch can publish SHA tags but cannot sign a release candidate.

## 5. What happens on a tag push

A stable `vX.Y.Z` tag must match the project and application versions.
Native manylinux jobs build and qualify both final archives and gate their
reconciled inventories with Trivy. The release job verifies four CLI and
three container attestations before promoting any tag. See the
[signing policy](devsecops.md#signing-and-release-evidence).

Publish two archives, four raw CycloneDX inventories, seven Sigstore bundles,
`subjects.json` and finally `SHA256SUMS`. Check names, sizes, upload states
and digests. Only a reviewed unpublished draft on a later workflow attempt
can resume missing uploads using matching verified prior signatures.
Never overwrite an asset. Follow [draft recovery](devsecops.md#release-qualification-and-recovery)
for interrupted uploads. Conflicts or partial published releases require a new version.

## 6. Image tags

| Tag | Written by | Moves | Meaning |
|---|---|---|---|
| `sha-<40-hex>-amd64`, `-arm64` | publish | no | one platform manifest each; these are the children |
| `sha-<40-hex>` | publish | no | index for that commit |
| `main` | publish | yes, every main push | newest `main` build |
| `X.Y.Z` | release | **no** — write-once | exact release |
| `X.Y` | release | yes | newest release within that minor |
| `X` | release | yes | newest within that major; only created when major ≥ 1, so no `0` tag |
| `latest` | release | yes | newest release overall |

`latest` tracks releases, not `main`. 

A normal push therefore moves `sha-<40-hex>` and `main` while leaving `latest` where it is.

---

## 7. How promotion works, and why the image is never rebuilt

```
sha-<40-hex>            index
├── linux/amd64  sha256:aaa…   ← immutable manifest, already smoke-tested
└── linux/arm64  sha256:bbb…

release copies the index by digest for each eligible tag:
docker buildx imagetools create -t …:X.Y.Z ghcr.io/owner/repo@sha256:<index-digest>
```

Promotion verifies the original index bytes and both child manifests.
Every promoted tag must resolve to the original index digest.

The CLI binaries are the exception to "nothing is rebuilt": they are not part of any image,
so `cli-binaries` compiles them from the tagged commit before promotion. Their glibc floor
and contents are asserted in that job, which is why the release does not need to rebuild the
image to ship them.

---

## 8. Guard rails

**Digest handling in the push job** — four gates, all fatal:

1. exactly one `RepoDigests` entry for this repository (filters out other repos);

2. it matches `^sha256:[0-9a-f]{64}$` — a manifest digest, not an image ID or config digest;

3. the registry agrees when queried back;

4. only then is it written to `digest-<arch>.txt`.
<br>

**Digest handling in the publish job**

a fifth gate on receipt: exactly two files, one line each, valid digest format, and **amd64 ≠ arm64** (two builds cannot be the same manifest). 

Nothing is stitched until all five pass.
<br>

**Retries** are bounded and only applied where propagation is plausible:

| Where | Attempts | Interval |
|---|---|---|
| push: registry digest agreement | 6 | 5 s |
| publish: digests resolve | 6 | 5 s |
| publish: index readable | 6 | 5 s |
| publish: `main` digest matches | 6 | 5 s |
| release: source index (`404` only) | 3 | 5 s |
| release: release tags readable | 3 | 5 s |
<br>

**404 versus error.** 

Every "does this exist?" check distinguishes a confirmed absence from an authentication, rate-limit or network failure. 

Only a genuine 404 is treated as "absent" or retried; anything else fails the run. An empty version history would make every alias eligible, which is precisely the failure this prevents.
<br>

**Alias monotonicity.** 

`release.yml` reads all published tags, keeps only `vX.Y.Z`, and writes an alias only if the candidate is the maximum for that alias:

- `latest` — maximum of all versions
- `X.Y` — maximum within that minor
- `X` — maximum within that major

So a late `v0.1.5` after `v0.2.0` still gets its exact tag and its Release, and can move `0.1`, but cannot move `latest` backwards. 

Version history comes from **Git tags**, not GitHub Releases, because a tag exists even if `gh release create` failed.

---

## 9. Permissions model

| Workflow and job | Effective token permissions |
|---|---|
| PR caller and reusable quality, dependency, IaC, build and integration jobs | contents read |
| Publication caller's pipeline job, inherited push jobs and index job | contents read, packages write |
| Publication `attest` | contents and packages read, id-token and attestations write |
| Release `cli-binaries` | contents read |
| Release `release` | contents, packages, id-token and attestations write |
| SBOM rescan | contents and packages read |
| CodeQL analyses | contents read, security-events write subject to GitHub fork restrictions |

## 10. Concurrency

| Workflow | Group | Behaviour |
|---|---|---|
| `pr.yml` | `pr-<number>` | `cancel-in-progress: true` — a new push to the same PR cancels the old run |
| `publish.yml` | `publish-<event>-<ref>` | `queue: max` — FIFO, up to 100 pending, nothing cancelled |
| `release.yml` | `release` | `queue: max`, single global group |
<br>

`queue: max` and `cancel-in-progress: true` cannot be combined — that is a workflow validation error, which is why PRs and publishing are separate entry workflows.

Two consequences worth remembering:

- Main runs queue by arrival. Check the commit before retrying older runs.

- Releases are serialised globally, so two versions can never interleave on `latest`.
	Beyond 100 pending runs, extra runs are cancelled.

---

## 11. Cutting a release

1. Review [SECURITY.md](../SECURITY.md) for supported versions, disclosure
   instructions and artifact integrity claims. Choose an unused stable `X.Y.Z`. Check Git tags as well as GitHub Releases.
   Set `project.version` in `pyproject.toml` and `APP_VERSION` in `app/version.py`
   to the same number without the leading `v`.
2. Run `uv lock` **even for a version-only bump**. The editable `cert-probe` entry
   in `uv.lock` records the project version. Review its diff for the expected
   metadata change and investigate unrelated dependency changes. Then regenerate
   the canonical OpenAPI snapshot so `info.version` matches the new version. Do not
   edit `docs/openapi.json` manually. For a pure version bump with unchanged
   dependencies, the expected snapshot difference is limited to `info.version`;
   unexpected schema changes require review before release.

```bash
uv lock

make openapi

git diff -- \
  app/version.py \
  pyproject.toml \
  uv.lock \
  docs/openapi.json

uv lock --check

uv run pytest -q \
  tests/test_app_version.py \
  tests/test_openapi.py

make check
make integration
```

3. Include all four files (`app/version.py`, `pyproject.toml`, `uv.lock` and
   `docs/openapi.json`) in the release preparation commit. Document client
   compatibility changes in the release notes. For the first v1 release, include
   the [failure-body migration](api-v1.md#migrating-from-v031).
4. After the commit reaches `main`, wait for **Publish** to succeed for that exact
   commit. Confirm the `sha-<40-hex>` index exists for its full 40-character SHA
   and includes both platforms before creating and pushing the annotated `vX.Y.Z`
   tag on that commit. Release promotes the exact existing index.
5. After **Release** succeeds, enter the version and resolve the tagged commit
   in Bash and check the published artifacts.

```bash
read -rp 'Release version (X.Y.Z): ' version
commit=$(git rev-parse --verify "refs/tags/v${version}^{commit}") || exit 1
image=ghcr.io/sticksnstoneshurt/cert-probe
docker buildx imagetools inspect "$image:sha-$commit"
docker buildx imagetools inspect "$image:$version"
gh release view "v$version" --json assets --jq '.assets[].name'
```

Require the version tag and source index digests to match. Compare the `linux/amd64` and `linux/arm64` child digests with the source index by
platform. Inspect each alias eligible under §8 the same way. Tags created together
must share an index digest. Check all 15 assets (§5) and repeat [consumer verification](devsecops.md#consumer-verification) for both architectures.

---

## 12. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `Missing manifest: …:sha-<40-hex>` | tag placed before Publish finished, or on a commit that never reached `main` | wait for Publish, or tag the right commit |
| `startup_failure` / `requesting 'packages: write', but is only allowed 'packages: none'` | a called job requests more than the caller grants | fix the caller's job permissions; this fails before any job starts |
| `<tag> already exists with different content` | the exact version tag is write-once and content differs | do not reuse a version; cut a new one |
| `does not map the expected manifests to the expected platforms` | index children do not match the tested digests | investigate the publish run for that commit |
| `Artifact not found for name: digest-amd64` | digest artifact missing (build skipped the push, or retention expired) | rerun the publish workflow |
| `queue: max` rejected at validation | combined with `cancel-in-progress: true` | keep them in separate workflows |
| actionlint: `unexpected key "queue"` | the linter's schema predates the `queue` property | run with `-ignore 'unexpected key "queue"'`; do not delete the key |
| `ABORT: a container named 'cert-probe' already exists.` | the integration target found a container using the fixed `container_name` | stop it (`make down`, or `docker rm -f cert-probe`); a `-p` project name cannot isolate that name |
| integration job fails with no obvious cause | the stack or the reverse proxy did not come up | the job prints Compose logs on failure; reproduce with `make integration` locally |

---

## 13. Known limitations

- **Prereleases are not supported.** Only `X.Y.Z`; `v1.0.0-rc.1` is rejected.

- **Detached evidence.** BuildKit provenance stays disabled. Verify GitHub attestations separately.

- **Release notes reflect merged PRs only.** Work pushed straight to `main` appears in the "Full Changelog" link but not in "What's Changed".

- **A tag on an unmerged branch still counts** towards alias maxima.

- **Per-architecture tags accumulate.** Every main push leaves `sha-…-amd64` and `sha-…-arm64`; there is no retention policy yet.

- **`queue: max` caps at 100 pending runs.**

- **actionlint lags behind** on `queue` (latest release v1.7.12, March 2026).

- **Integration tests run on AMD64 only**, and only against the local TLS fixture — never
  against external hosts. `pytest -m live` covers those, opt-in.

- **A failed CLI binary build blocks the Release.** Promotion waits on `cli-binaries`, so a
  PyInstaller or glibc-floor failure delays a release even though the image itself is already
  built and tested. That is the safe direction: no partial release.

- **The two integration-test images are pinned by hand** (Caddy, curl); review these separately from weekly Dockerfile updates. See `docs/integration-testing.md` §9.

---

## 14. Where to look

| Concern | File |
|---|---|
| tests, builds, smoke, hardening, digest capture | `.github/workflows/_pipeline.yml` |
| integration tests, stack lifecycle, Compose overlays | `.github/workflows/_pipeline.yml`, `Makefile`, `compose.proxy-test.yaml`, `compose.trusted-proxy.yaml` |
| what the integration suite asserts | `docs/integration-testing.md` |
| CLI binary build, glibc floor, release assets | `.github/workflows/release.yml`, `packaging/` |
| PR triggers and cancellation | `.github/workflows/pr.yml` |
| index stitching, `main` tag, publish concurrency | `.github/workflows/publish.yml` |
| version validation, alias rules, release creation | `.github/workflows/release.yml` |
| action pin updates | `.github/dependabot.yml` |

Actions are pinned by commit SHA with the version in a comment. 

Dependabot updates them in grouped PRs; each bumped PR runs the PR workflow before merge.
