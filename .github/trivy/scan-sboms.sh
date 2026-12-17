#!/usr/bin/env bash
# A fresh, job-private database cache is shared only within this invocation.
set -euo pipefail
image=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
cache=$(mktemp -d)
trap 'rm -rf -- "$cache"' EXIT
failed=0
test "$#" -gt 0
for bom in "$@"; do
  test -s "$bom" && test ! -L "$bom" || exit 1
  report=$(mktemp "$RUNNER_TEMP/$(basename "$bom").scan.XXXXXXXX")
  docker run --rm --user "$(id -u):$(id -g)" -v "$cache:/cache" -v "$bom:/sbom.json:ro" \
    "$image" sbom --cache-dir /cache --timeout 12m --format json --config="" --ignorefile="" \
    --no-progress --list-all-pkgs /sbom.json > "$report"
  python3 -I .github/trivy/image_gate.py "$report" "$bom" || failed=1
done
exit "$failed"
