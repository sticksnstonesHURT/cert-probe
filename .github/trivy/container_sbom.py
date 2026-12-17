"""Reconcile the native image with the locked, target-specific runtime closure."""

import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


def runtime(tree):
    packages = {
        p["name"]: p["version"]
        for p in tree["resolution"].values()
        if p["kind"] == "package" and p["name"] != "cert-probe"
    }
    if not {"fastapi", "cryptography", "uvicorn"} <= packages.keys():
        sys.exit("Incomplete uv runtime resolution")
    return packages


def check(bom, expected, arch, image_id):
    if bom["bomFormat"] != "CycloneDX" or not bom["specVersion"] or not bom["version"]:
        sys.exit("Invalid CycloneDX header")
    root = bom["metadata"]["component"]
    props = {p["name"]: p["value"] for p in root["properties"]}
    if root["type"] != "container" or props["aquasecurity:trivy:ImageID"] != image_id:
        sys.exit("Image config digest mismatch")
    debian = 0
    python = {}
    for component in bom["components"]:
        purl = component.get("purl", "")
        if purl.startswith("pkg:deb/debian/"):
            target = parse_qs(urlsplit(purl).query)["arch"][0]
            if target not in ("all", arch):
                sys.exit(f"Unexpected architecture {target}")
            debian += target == arch
        if purl.startswith("pkg:pypi/"):
            paths = [
                p["value"].lstrip("/")
                for p in component.get("properties", [])
                if p["name"] == "aquasecurity:trivy:FilePath"
            ]
            if any(path.startswith("app/.venv/") for path in paths):
                name = re.sub(r"[-_.]+", "-", component["name"].lower())
                if name in python:
                    sys.exit(f"Duplicate venv package {name}")
                python[name] = component["version"]
    if not debian or not expected or python != expected:
        sys.exit(f"{arch}: Debian={debian}, venv mismatch {python.items() ^ expected.items()}")
    print(f"{arch}: verified Debian inventory and all {len(python)} locked application packages")


if __name__ == "__main__":
    if sys.argv[1] == "runtime":
        print(json.dumps(runtime(json.load(sys.stdin)), sort_keys=True))
    else:
        path = Path(sys.argv[1])
        bom = json.loads(path.read_text())
        check(
            bom,
            json.loads(os.environ["RUNTIME"]),
            os.environ["ARCH"],
            json.loads(Path(sys.argv[2]).read_text())["Metadata"]["ImageID"],
        )
        path.write_text(json.dumps(bom, indent=2, sort_keys=True, allow_nan=False) + "\n")
