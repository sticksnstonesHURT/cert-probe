# ADR 0001 — Supply-chain storage and trust model

Accepted · 2026-12-16 · Baseline `38632c8541a683b4d9bcbffc1a38e38b23561143`

## 1. Context and release checkpoints

Today `_pipeline.yml` builds and smoke-tests native images, pushes
`sha-<7>-<arch>`, compares Docker RepoDigests with GHCR and uploads two
digest files. Integration builds AMD64 separately. `publish.yml` checks
distinct, resolvable children and verifies the two-platform index at
`sha-<7>` and, on default-branch pushes, `main`. `release.yml` reconstructs
an index from the children and can overwrite CLI assets with `--clobber`.

- **v0.4.0**, after 4A–4C and 5C/5D, is an unsigned checkpoint. Publish
  tested archives and SHA256SUMS. Checksums detect corruption but cannot
  authenticate a replaced manifest. Make no SBOM or provenance claims.
- **v0.5.0**, after 4D–4F and release qualification, requires verified
  provenance, signed SBOMs and tested consumer verification. Missing or
  mismatched evidence blocks promotion. Never silently downgrade.

## 2. Evidence storage model

Use [GitHub Artifact Attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)
with Sigstore keyless signing. Store detached SLSA v1 provenance for the
final index and each CLI tarball. Bind CycloneDX JSON SBOM attestations to
each platform manifest and each tarball. The signed index authenticates the
platform-to-digest mapping. Publish the four raw SBOMs, their subject digest
mapping and downloadable attestation bundles as versioned GitHub Release
assets. Preserve image evidence from publication through the attestation
API, independent of Actions artifact retention. Re-scan verified SBOM
predicates with fresh vulnerability data, checking raw copies against them.

Keep BuildKit attestations disabled to preserve exactly two runnable index
entries. Start with `push-to-registry: false`. No duplicate Cosign signing
stack unless a demonstrated verification gap requires one.

- **Observed:** GHCR `main` returned a two-child Docker manifest list,
  `sha256:d0440984677a9a483aed70a9b4d8c9142f3a5a3baa3c585de1f89c21842e024e`.
  Its referrers GET returned 404 `MANIFEST_UNKNOWN`. The corresponding
  `sha256-<hex>` tag was absent. Neither observation tests writes.
- **Source evidence:** [provenance v4.2.2](https://github.com/actions/attest-build-provenance/blob/v4.2.2/action.yml)
  and [SBOM v4.1.0](https://github.com/actions/attest-sbom/blob/v4.1.0/action.yml)
  delegate to `actions/attest`. Their `@sigstore/oci` versions 0.7.1 and
  0.6.0 can update a fallback index at `sha256-<hex>` when native referrers
  are unavailable. [gh v2.107.0](https://github.com/cli/cli/blob/v2.107.0/pkg/cmd/attestation/artifact/oci/client.go)
  uses [go-containerregistry](https://github.com/google/go-containerregistry/blob/v0.22.1/pkg/v1/remote/referrers.go)
  with tag fallback enabled.
- **Unverified:** require a disposable GHCR round trip for both predicates
  before offering OCI copies. Verify both remain discoverable and the
  subject digest stays unchanged. Keep GitHub primary even if this succeeds.

## 3. Build-to-release trust chain

1. Use the full 40-hex commit for source identity and lookup tags. SHA-256
   identifies artifact bytes. Resolve tags once, then work by digest.
2. Only a successful `push` to `refs/heads/main` may sign the verified final
   index in `publish.yml`. Dispatches cannot sign release candidates.
   Use the lowercase GHCR name without tag and the index digest. Keep
   signing outside `_pipeline.yml`: a reusable workflow executing the
   signing step becomes the signer, even when the caller supplies the source.
3. In `release.yml`, peel the version tag to the expected commit. Before
   any promotion, verify the exact index with section 4, require the verified
   certificate's build trigger to be `push`, and match each Linux architecture to its
   distinct tested child and verified SBOM. Reject missing or extra entries.
   Copy the original index bytes by digest to eligible tags. Re-read every
   destination and require the same index digest. Rebuilding from identical
   children can invalidate the signature. Abort on conflicting assets.
4. `release.yml` signs the final tested archive bytes for each architecture
   under the release tag. Verify before publishing and again after download.
   Do not repack or replace signed outputs.

Use full-SHA-pinned actions. Signing jobs get `contents: read`,
`id-token: write` and `attestations: write`. Give verification jobs
`contents: read` and `attestations: read`, with `packages: read` for
authenticated GHCR pulls. Grant `packages: write` and registry login only
for pushes, promotion or optional OCI attachment, and `contents: write`
only for release publication. Disable optional storage records where
supported. No organization artifact-metadata grant is needed. Keep
signing permissions out of PRs and untrusted build steps.

## 4. Consumer verification contract

Proposed v0.5.0 commands, pending 4F acceptance. Use Bash, a current
[GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) with
these flags, and an independently trusted release commit. Set `COMMIT`
to its full SHA and `INDEX` to the published `sha256:<hex>` index digest.
Use a clean directory. Stop on failure before extracting or running anything.

```bash
set -euo pipefail
repo=sticksnstonesHURT/cert-probe
image=ghcr.io/sticksnstoneshurt/cert-probe
tag=v0.5.0
arch=amd64  # or arm64
file="cert-probe-${tag#v}-linux-$arch.tar.gz"
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]]
cli=(--repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml"
     --source-ref "refs/tags/$tag" --source-digest "$COMMIT")
```

Authenticated path: sign into GitHub CLI and GHCR with read access.
Use the GitHub API for evidence. The release gate uses the same index
check with the tag's peeled commit and candidate digest.

```bash
[[ $INDEX =~ ^sha256:[0-9a-f]{64}$ ]]
pub=(--repo "$repo" --signer-workflow "$repo/.github/workflows/publish.yml"
     --source-ref refs/heads/main --source-digest "$COMMIT")
gh attestation verify "oci://$image@$INDEX" "${pub[@]}" --format json |
  jq -e 'any(.[]; .verificationResult.signature.certificate.buildTrigger == "push")'
docker buildx imagetools inspect --raw "$image@$INDEX" |
  jq -er '.manifests[].digest' |
  while read -r child; do
    gh attestation verify "oci://$image@$child" "${pub[@]}" --predicate-type https://cyclonedx.org/bom
  done
gh release download "$tag" -R "$repo" -p "$file"
gh attestation verify "$file" "${cli[@]}"
gh attestation verify "$file" "${cli[@]}" --predicate-type https://cyclonedx.org/bom
```

Anonymous CLI path: run the common setup, then download the public archive
and the provenance action's `bundle-path` output published under this name.

```bash
base="https://github.com/$repo/releases/download/$tag"
for asset in "$file" "$file.sigstore.json"; do
  curl -fsSL "$base/$asset" -o "$asset"
done
gh attestation verify "$file" "${cli[@]}" --bundle "$file.sigstore.json"
```

`--bundle` skips GitHub login. Trust-root retrieval can still need network
access. For offline use supply an independently provisioned
`--custom-trusted-root`. For conditional OCI retrieval add
`--bundle-from-oci` to the authenticated index command. Keep registry
credentials and GitHub CLI authentication available. Both bundle modes
check certificate names at signing time, without the API's current
repository ownership check.

## 5. PyInstaller SBOM completeness

For each architecture extract the final tarball, hash its files and compare
scanner output with PyInstaller Analysis/PYZ/COLLECT inventories, the
resolved build environment and locked runtime versions. Reconcile exclusions
such as FastAPI rather than listing every lock entry as shipped.

Both v0.3.1 archive listings showed `probe/probe`, `libpython3.12.so.1.0`,
cryptography's `_rust.abi3.so` and only cryptography and pydantic
`.dist-info` directories. No separate libssl or libcrypto was visible.
Metadata alone misses frozen Python modules and the executable's bootloader.
Record the managed CPython patch, PyInstaller version and bootloader source
hash. Inspect ELF dependencies and distinguish bundled libraries from host
requirements. Record cryptography's linked OpenSSL version from the exact
build environment and corroborate against the packaged extension. Track
CPython TLS separately. Never infer a static library's absence from filenames.
Enrich missing components with evidence and fail qualification on unexplained
inventory gaps. Document residual scanner blind spots.

## 6. Alternatives considered

| Model | Decision |
| --- | --- |
| GitHub Attestations + keyless Sigstore | Adopt. One identity policy, digest lookup and downloadable bundles. |
| Standalone Cosign + OCI | Defer. Adds distribution and verification maintenance without a proven gap. |
| Embedded BuildKit evidence | Defer. Changes index layout and does not cover CLI archives. |

## 7. Implementation contract

- **4A** Replace short source tags throughout. Preserve index bytes. Remove
  blind `--clobber`. Resume only missing assets after owner review and
  digest comparison. Conflicts require a new version.
- **4B** Test the exact AMD64 image published. Keep native ARM64 checks.
  Include LICENSE and the Apache-2.0 OCI label.
- **4C** Control packaging inputs, include LICENSE, extract and functionally
  test both final archives before the unsigned checkpoint.
- **4D** Scan both images by digest. Block fixable HIGH/CRITICAL findings.
  Report unfixed OS findings, time-limit exceptions and define base updates.
- **4E** Generate and reconcile four artifact SBOMs. Scan CLI SBOMs and
  schedule read-only rescans of published evidence with current databases.
- **4F** Implement signing and pre-promotion verification. Test authenticated
  and clean anonymous consumers, wrong signer/ref/commit, dispatch, tampering,
  missing evidence and digest substitution. Qualify optional OCI separately.
