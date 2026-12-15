# CI/CD pipeline

How a commit becomes a published multi-architecture image, and how a tag becomes a
versioned GitHub Release with standalone CLI binaries attached.

This describes `.github/workflows/` as it is. It deliberately cites no commit hash: the
workflow files are the source of truth and a hash here only rots.

**If a workflow changes, this document should change with it.**

---

## Release history

The latest published release is [v0.3.1](https://github.com/sticksnstonesHURT/cert-probe/releases/tag/v0.3.1)
(`28b7ddf`). It predates [API v1 on main](api-v1.md#migrating-from-v031).
A push to `main` can publish newer functionality without moving `latest`.

The annotated tag `v0.3.0` (`a2f1f5e`) remains in Git without a GitHub Release.
[Release run 3](https://github.com/sticksnstonesHURT/cert-probe/actions/runs/46178606103)
built the CLI archives but failed before image promotion. Version validation read
`APP_VERSION` from `app/main.py` after the literal had moved to `app/version.py`.
Commit `bc44f5b` corrected the lookup and added a regression test.
[Release run 4](https://github.com/sticksnstonesHURT/cert-probe/actions/runs/46181016421)
published v0.3.1 with both CLI archives and `SHA256SUMS`. Preserve the protected
v0.3.0 tag and use a fresh version for future releases.

## 1. The short version

| What you do | What runs | What ends up in GHCR |
|---|---|---|
| Open a pull request | quality, integration tests, build both architectures, smoke tests | nothing |
| Push to `main` | the same, then publish | `sha-<short>`, `main` |
| Push a `vX.Y.Z` tag | build CLI binaries, then promote the existing `sha-<short>` manifests | `X.Y.Z`, `X.Y`, `latest` + GitHub Release with the binaries |
<br>
 
 The important property: **a release never rebuilds the container image.**

It re-points tags at the manifests that already passed smoke tests on `main`.

The one thing a release does build is the standalone `probe` CLI: those executables are
release assets rather than images, so they do not exist for a `main` push and are compiled
from the tagged commit.

```mermaid
flowchart LR
    A[push to main] --> B[quality]
    B --> C[integration]
    B --> D[build amd64]
    B --> E[build arm64]
    D --> F[publish-index]
    E --> F
    F --> G["sha-short, main"]

    H["tag vX.Y.Z"] --> I[cli-binaries amd64 + arm64]
    I --> J[release: promote and attach assets]
    G -. reads child digests .-> J
    J --> K["X.Y.Z, X.Y, latest<br/>GitHub Release + probe binaries"]
```

---

## 2. The four workflow files

| File | Trigger | Concurrency | Permissions | Purpose |
|---|---|---|---|---|
| `pr.yml` | `pull_request` | `pr-<number>`, cancels in progress | `contents: read` | validate a PR |
| `publish.yml` | push to `main`, `workflow_dispatch` | `publish-<event>-<ref>`, `queue: max` | `contents: read`, `packages: write` | publish `main` |
| `_pipeline.yml` | `workflow_call` only | none — the caller owns queueing | none at workflow level | shared quality, integration and build jobs |
| `release.yml` | push of a `v*` tag | `release`, `queue: max` | `contents: write`, `packages: write` | build CLI binaries, promote, create the Release |
<br>

`_pipeline.yml` never runs on its own. `pr.yml` and `publish.yml` both call it, with `publish: false` and `publish: true` respectively.

Status checks appear under the **caller**, for example `PR / Lint, types, tests` or `Publish / Build and smoke test (arm64)`. 

Nothing is reported under `_pipeline.yml`.

---

## 3. What happens on a pull request

1. `quality` — checkout, uv + Python 3.12, `uv sync --locked`, `ruff format --check`,
   `ruff check`, `mypy`, `pytest`.

2. `integration` — see below. Depends on `quality`, runs beside `build`.

3. `build` — matrix of `amd64` on `ubuntu-24.04` and `arm64` on `ubuntu-24.04-arm`,
   running in parallel, `fail-fast: false`.
<br>

Each build job:

- Builds locally with Buildx (`load: true`, `push: false`), tagged `sha-<short>-<arch>`.
- Aliases it to `cert-probe:dev`.
- Runs `make up`, `make smoke`, then the runtime-hardening assertions.
- Skips login, push and digest steps, because `publish` is false.

There is no publishing job in a PR run at all. `publish-index` lives in `publish.yml`.

### The integration job

`integration` lives in `_pipeline.yml`, so it runs on **both** pull requests and publishing
runs — there is no separate opt-in workflow.

| Property | Value |
|---|---|
| Depends on | `quality` — it costs minutes, so it waits for lint, types and unit tests first |
| Runner | one `ubuntu-24.04`, `timeout-minutes: 20`, `permissions: contents: read` |
| Runs beside | `build` — it does not wait for either architecture build |
| Architecture | AMD64 only |

It builds **the production image for AMD64** — the same Dockerfile that ships — rather than
running the application from the source tree, so the thing under test is the thing users
receive. It does not duplicate `build`'s work: there is no ARM64 leg, no smoke run and no
hardening assertions, because `build` already covers those on both architectures.

The image comes from the same GHA cache scope the AMD64 build job writes
(`cache-from: type=gha,scope=amd64`). The integration job reads that cache and never writes
it: `build` owns the scope, and two concurrent writers can evict each other's entries.

Sequence: checkout → uv 0.13.6 + Python 3.12 → `uv sync --locked` →
`bash tests/fixture/generate.sh` (the fixture certificates are gitignored, and this is the
only job that needs them) → Buildx → cached AMD64 build loaded as `cert-probe:dev` →
`make integration` with `IT_IMAGE_PREPARED=1`, so the prepared image is reused rather than
built twice.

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

Same `quality` and `build` jobs, and the same `integration` job, with `publish: true`,
so each build job additionally:

- Logs in to GHCR.
- Pushes its single-architecture manifest as `sha-<short>-<arch>`.
- Captures the registry manifest digest (see §7) and uploads it as the artifact
  `digest-amd64` / `digest-arm64`, retained one day.

Then `publish-index` in `publish.yml`:

- Downloads both digest artifacts.
- Validates them and confirms both manifests resolve.
- Creates one index from those two child digests, tagged `sha-<short>` and `main`.

`main` is only written when the event is a push to the default branch; a manual dispatch produces `sha-<short>` alone. **`latest` is deliberately not touched here.**

---

## 5. What happens on a tag push

`release.yml` runs two jobs. `cli-binaries` builds the standalone `probe` executables;
`release` promotes the image and creates the GitHub Release.

**`cli-binaries`** — matrix of AMD64 on `ubuntu-24.04` and ARM64 on `ubuntu-24.04-arm`,
`timeout-minutes: 25`, `permissions: contents: read`. Each leg exports the locked runtime
requirements with `uv export`, builds inside a digest-pinned `manylinux_2_28` container so
the glibc floor stays at 2.28 rather than the runner's 2.39, asserts that floor across every
ELF file, smoke-runs the binary with `--version`, and uploads one tarball artifact.

**`release`** — `needs: cli-binaries`, `timeout-minutes: 10`, with these steps:

| Step | What it does |
|---|---|
| Check out repository | `fetch-depth: 0` so the annotated tag and its commit are present |
| Resolve commit and validate version | `git rev-parse "${GITHUB_REF}^{commit}"`; asserts tag = `v` + `pyproject` version = `APP_VERSION`, read from `app/version.py`; rejects anything that is not `X.Y.Z` |
| Log in to GHCR | needed to read and write tags |
| Inspect published index and existing release tag | reads `sha-<short>`, extracts both child digests, and classifies `X.Y.Z` as `absent`, `identical` or conflicting |
| Compute alias eligibility | decides which moving aliases may be written (§8) |
| Create release tags | one `imagetools create` from the two child digests |
| Verify release tags | children, platforms, and digest equality |
| Download CLI binaries | fetches both architecture artifacts from `cli-binaries` |
| Generate SHA256SUMS | one checksum file covering both tarballs |
| Create GitHub Release | attaches both tarballs and `SHA256SUMS`; `--generate-notes` when creating |
| Write job summary | tags written, digests, and why any alias was skipped |

Because `release` needs `cli-binaries`, a failed binary build blocks promotion: the tag is
not re-pointed and no partial Release is created.

If the exact `X.Y.Z` tag already exists with identical content the step is skipped rather
than rewritten; if it exists with *different* content the run fails. If the **Release object**
already exists, the assets are uploaded with `gh release upload --clobber` instead of the job
exiting, so a rerun repairs a release whose asset upload failed.

---

## 6. Image tags

| Tag | Written by | Moves | Meaning |
|---|---|---|---|
| `sha-<short>-amd64`, `-arm64` | publish | no | one platform manifest each; these are the children |
| `sha-<short>` | publish | no | index for that commit |
| `main` | publish | yes, every main push | newest `main` build |
| `X.Y.Z` | release | **no** — write-once | exact release |
| `X.Y` | release | yes | newest release within that minor |
| `X` | release | yes | newest within that major; only created when major ≥ 1, so no `0` tag |
| `latest` | release | yes | newest release overall |

`latest` tracks releases, not `main`. 

A normal push therefore moves `sha-<short>` and `main` while leaving `latest` where it is.

---

## 7. How promotion works, and why the image is never rebuilt

```
sha-<short>            index
├── linux/amd64  sha256:aaa…   ← immutable manifest, already smoke-tested
└── linux/arm64  sha256:bbb…

release reads those two digests and runs:
docker buildx imagetools create -t …:X.Y.Z -t …:X.Y -t …:latest \
    ghcr.io/owner/repo@sha256:aaa… ghcr.io/owner/repo@sha256:bbb…
```

The result is a **new index object pointing at the same two manifests**. 

Layers and configs are untouched, so the child digests are identical to the tested ones. 

Only the index wrapper is new, in practice it hashes identically when the inputs are identical, but that is not relied upon: verification compares child digests, never the wrapper.

The CLI binaries are the exception to "nothing is rebuilt": they are not part of any image,
so `cli-binaries` compiles them from the tagged commit before promotion. Their glibc floor
and contents are asserted in that job, which is why the release does not need to rebuild the
image to ship them.

---

## 8. Guard rails

**Digest handling in the build job** — four gates, all fatal:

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
| build: registry digest agreement | 6 | 5 s |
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

The caller grants; a called workflow can only narrow. 

Declaring *any* permission in a `permissions:` block resets every unlisted scope to `none`, which is why the build job has no such block at all.

| Job | Declared | Effective on a PR | Effective on publish |
|---|---|---|---|
| `quality` | `contents: read` | read | read |
| `integration` | `contents: read` | read | read |
| `build` | *(none — inherits)* | `contents: read` | `contents: read`, `packages: write` |
| `publish-index` | `contents: read`, `packages: write` | not present | read + write |
| `cli-binaries` | `contents: read` | not present | read |
| `release` | `contents: write`, `packages: write` | not present | read + write |

Adding `permissions: contents: read` to `build` would silently set `packages: none` and break `docker push` on the publish path — the comment in the file says so.

Fork and Dependabot PRs get a read-only token regardless of what the workflow declares.

---

## 10. Concurrency

| Workflow | Group | Behaviour |
|---|---|---|
| `pr.yml` | `pr-<number>` | `cancel-in-progress: true` — a new push to the same PR cancels the old run |
| `publish.yml` | `publish-<event>-<ref>` | `queue: max` — FIFO, up to 100 pending, nothing cancelled |
| `release.yml` | `release` | `queue: max`, single global group |
<br>

`queue: max` and `cancel-in-progress: true` cannot be combined — that is a workflow validation error, which is why PRs and publishing are separate entry workflows.

Two consequences worth remembering:

- Main runs are serialised, so `main` cannot be overtaken by an older commit.

- Releases are serialised globally, so two versions can never interleave on `latest`.
	Beyond 100 pending runs, extra runs are cancelled.

---

## 11. Cutting a release

1. Choose an unused stable `X.Y.Z`. Check Git tags as well as GitHub Releases.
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
   commit. Confirm the `sha-<short>` index exists for its first seven SHA characters
   and includes both platforms before creating and pushing the annotated `vX.Y.Z`
   tag on that commit. Release promotes the existing index children.
5. After **Release** succeeds, enter the version and resolve the tagged commit
   in Bash and check the published artifacts.

```bash
read -rp 'Release version (X.Y.Z): ' version
commit=$(git rev-parse --verify "refs/tags/v${version}^{commit}") || exit 1
image=ghcr.io/sticksnstoneshurt/cert-probe
docker buildx imagetools inspect "$image:sha-${commit:0:7}"
docker buildx imagetools inspect "$image:$version"
gh release view "v$version" --json assets --jq '.assets[].name'
```

Compare the `linux/amd64` and `linux/arm64` child digests with the source index by
platform. Inspect each alias eligible under §8 the same way. Tags created together
must share an index digest. Expect both versioned Linux archives and `SHA256SUMS`.

---

## 12. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `no published index for commit <short>` | tag placed before Publish finished, or on a commit that never reached `main` | wait for Publish, or tag the right commit |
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

- **No signing or provenance.** `provenance: false` throughout, no SBOM, no cosign.

- **Release notes reflect merged PRs only.** Work pushed straight to `main` appears in the "Full Changelog" link but not in "What's Changed".

- **A tag on an unmerged branch still counts** towards alias maxima.

- **Per-architecture tags accumulate.** Every main push leaves `sha-…-amd64` and `sha-…-arm64`; there is no retention policy yet.

- **`queue: max` caps at 100 pending runs.**

- **actionlint lags behind** on `queue` (latest release v1.7.12, March 2026).

- **The integration job is not a required check yet.** It runs on every pull request and
  publishing run, but blocking a merge needs a branch protection rule, which is repository
  configuration rather than a workflow file.

- **Integration tests run on AMD64 only**, and only against the local TLS fixture — never
  against external hosts. `pytest -m live` covers those, opt-in.

- **A failed CLI binary build blocks the Release.** Promotion waits on `cli-binaries`, so a
  PyInstaller or glibc-floor failure delays a release even though the image itself is already
  built and tested. That is the safe direction: no partial release.

- **The two integration-test images are pinned by hand** (Caddy, curl); there is no `docker`
  Dependabot ecosystem. See `docs/integration-testing.md` §9.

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
