"""Fetch a complete stable release inventory, failing on API or asset errors."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

repo = os.environ["GITHUB_REPOSITORY"]
tag = os.environ.get("TAG", "")


def version(value):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", value):
        sys.exit("Expected a stable vX.Y.Z release")
    return tuple(map(int, value[1:].split(".")))


def api(path, *args):
    return subprocess.check_output(  # noqa: S603 - fixed gh api, validated tag and numeric asset IDs
        ["/usr/bin/gh", "api", f"repos/{repo}/releases/{path}", *args]
    )


if tag:
    version(tag)
release = json.loads(api(f"tags/{tag}" if tag else "latest"))
current = version(release["tag_name"])
if release["draft"] or release["prerelease"] or (tag and tag != release["tag_name"]):
    sys.exit("Expected a published stable release")
assets = {a["name"]: a for a in release["assets"] if a["name"].endswith(".cdx.json")}
if not tag and current < (0, 5, 0) and not assets:
    print(f"::notice::{release['tag_name']} predates SBOM publication. No scans due.")
    sys.exit(0)
expected = {
    f"{kind}-{arch}.cdx.json" for kind in ("cli", "container") for arch in ("amd64", "arm64")
}
if assets.keys() != expected:
    sys.exit(f"Incomplete or unexpected release SBOMs: {sorted(expected ^ assets.keys())}")
folder = Path(os.environ["RUNNER_TEMP"]) / "sboms"
folder.mkdir()
for name, asset in assets.items():
    raw = api(f"assets/{int(asset['id'])}", "-H", "Accept: application/octet-stream")
    if len(raw) != asset["size"] or asset["state"] != "uploaded":
        sys.exit(f"Incomplete asset: {name}")
    (folder / name).write_bytes(raw)
with open(os.environ["GITHUB_OUTPUT"], "a") as output:
    print("ready=true", file=output)
