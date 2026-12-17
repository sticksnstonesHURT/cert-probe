"""Verify signed subjects before publication, promotion or release rescanning."""

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO = os.environ["GITHUB_REPOSITORY"]
IMAGE = f"ghcr.io/{REPO.lower()}"
ARCHES = ("amd64", "arm64")
SLSA = "https://slsa.dev/provenance/v1"
CDX = "https://cyclonedx.org/bom"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def encode(value):
    # The action signs a JSON object. Define exactly one raw release representation.
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def verify(target, subject, checksum, commit, ref, predicate, bundle=None):
    workflow = "publish" if ref == "refs/heads/main" else "release"
    signer = f"{REPO}/.github/workflows/{workflow}.yml"
    args = [
        "/usr/bin/gh",
        "attestation",
        "verify",
        target,
        "--deny-self-hosted-runners",
        "--repo",
        REPO,
        "--signer-workflow",
        signer,
        "--source-ref",
        ref,
        "--source-digest",
        commit,
        "--predicate-type",
        predicate,
        "--format",
        "json",
    ]
    if bundle is not None:
        args.extend(["--bundle", str(bundle)])
    results = json.loads(subprocess.check_output(args))  # noqa: S603 - fixed gh verification policy
    for result in results:
        verified = result["verificationResult"]
        cert = verified["signature"]["certificate"]
        statement = verified["statement"]
        if (
            cert.get("buildTrigger") == "push"
            and cert.get("runnerEnvironment") == "github-hosted"
            and cert.get("buildSignerURI") == f"https://github.com/{signer}@{ref}"
            and cert.get("sourceRepositoryDigest") == commit
            and cert.get("sourceRepositoryRef") == ref
            and statement["predicateType"] == predicate
            and statement["subject"] == [{"name": subject, "digest": {"sha256": checksum[7:]}}]
        ):
            yield result["attestation"]["bundle"], statement["predicate"]


def evidence(folder, commit, index, children, tag=None, *, rescan=False, prior=None):
    """Publish checks local bundles. Release retrieves image evidence by digest.
    Rescans verify detached bundles with no attestation API permissions.
    """
    if not re.fullmatch("[0-9a-f]{40}", commit) or set(children) != set(ARCHES):
        sys.exit("Invalid source commit or architecture set")
    if len({index, *children.values()}) != 3 or not all(
        re.fullmatch("sha256:[0-9a-f]{64}", d) for d in [index, *children.values()]
    ):
        sys.exit("Invalid or duplicate OCI digest")
    prior = prior or {}
    files = {}
    mapping = {"commit": commit, "image": IMAGE, "index": index, "subjects": {}}

    def check(name, checksum, *, archive=None, bom=None):
        path = folder / name
        target = str(archive) if archive else f"oci://{IMAGE}@{checksum}"
        ref = f"refs/tags/{tag}" if archive else "refs/heads/main"
        # The release job retrieves image evidence and any previously uploaded
        # signatures from the API. Other checks use the exact downloaded bundle.
        local = rescan or not tag or (archive is not None and name not in prior)
        candidates = verify(
            target,
            archive.name if archive else IMAGE,
            checksum,
            commit,
            ref,
            CDX if bom else SLSA,
            path if local else None,
        )
        for bundle, predicate in candidates:
            if name in prior and digest(encode(bundle)) != prior[name]:
                continue
            if bom:
                raw = encode(predicate)
                if bom in prior and digest(raw) != prior[bom]:
                    continue
                if predicate.get("bomFormat") != "CycloneDX":
                    continue
                if (local or archive) and (folder / bom).read_bytes() != raw:
                    continue
                if not local and not archive:
                    (folder / bom).write_bytes(raw)
                mapping["subjects"][bom] = checksum
                files[bom] = digest(raw)
            if tag and not rescan:
                path.write_bytes(encode(bundle))
            files[name] = digest(path.read_bytes())
            print(f"Verified {name} for {checksum}")
            return
        sys.exit(f"No matching push attestation or exact predicate for {name}")

    check("container-index.sigstore.json", index)
    for arch in ARCHES:
        bom = f"container-{arch}.cdx.json"
        check(bom + ".sigstore.json", children[arch], bom=bom)
        if tag:
            archive = folder / f"cert-probe-{tag[1:]}-linux-{arch}.tar.gz"
            checksum = digest(archive.read_bytes())
            files[archive.name] = checksum
            bom = f"cli-{arch}.cdx.json"
            component = json.loads((folder / bom).read_bytes())["metadata"]["component"]
            if component["name"] != archive.name or component["hashes"] != [
                {"alg": "SHA-256", "content": checksum[7:]}
            ]:
                sys.exit("CLI SBOM does not describe the final archive")
            check(archive.name + ".sigstore.json", checksum, archive=archive)
            check(bom + ".sigstore.json", checksum, archive=archive, bom=bom)
    if not tag:
        return
    manifest = folder / "subjects.json"
    if rescan:
        if manifest.read_bytes() != encode(mapping):
            sys.exit("Release mapping differs from verified subjects")
        return
    manifest.write_bytes(encode(mapping))
    files[manifest.name] = digest(manifest.read_bytes())
    sums = folder / "SHA256SUMS"
    sums.write_text("".join(f"{files[n][7:]}  {n}\n" for n in sorted(files)))
    return [*sorted(files), sums.name]


if __name__ == "__main__":
    evidence(
        Path("sboms"),
        os.environ["GITHUB_SHA"],
        os.environ["INDEX"],
        {arch: os.environ[arch.upper()] for arch in ARCHES},
    )
