"""Gate native image and CycloneDX reports and list actionable and deferred findings."""

import json
import os
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        sys.exit("Duplicate field in image exception")
    return fields


def exceptions(path):
    today = datetime.now(UTC).date()
    if path.is_symlink() or not path.is_file():
        sys.exit("Expected a regular exception file")
    entries = json.loads(path.read_text(), object_pairs_hook=unique_fields)
    if not isinstance(entries, list):
        sys.exit("Expected a list of image exceptions")
    active = {}
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or entry.keys() != {"cve", "package", "reason", "expires"}
            or not all(isinstance(v, str) and v.strip() for v in entry.values())
            or not any(c.isalnum() for c in entry["reason"])
            or not re.fullmatch(
                r"CVE-[0-9]{4}-[0-9]{4,}|GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2}|PYSEC-[0-9]{4}-[0-9]+",
                entry["cve"],
            )
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.+_-]*", entry["package"])
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", entry["expires"])
        ):
            sys.exit(
                "Invalid image exception: require exact advisory ID, package, reason and YYYY-MM-DD"
            )
        key = entry["cve"], entry["package"]
        try:
            expiry = datetime.strptime(entry["expires"], "%Y-%m-%d").date()
        except ValueError:
            sys.exit(f"Invalid expiry date for {key}")
        if key in active or not today < expiry <= today + timedelta(days=90):
            sys.exit(f"Duplicate, expired or over-90-day image exception: {key}")
        active[key] = entry
    return active


def coverage(scan, bom, cli):
    if not bom and scan["ArtifactType"] != "container_image":
        sys.exit("Expected a Trivy container image report")
    python = set()
    debian = set()
    cargo = set()
    for result in scan["Results"]:
        packages = result.get("Packages") or []
        if not isinstance(packages, list) or not all(p["Name"] for p in packages):
            sys.exit("Invalid package inventory")
        if result["Type"] == "cargo":
            cargo.update((p["Name"], p["Version"]) for p in packages)
        if result["Class"] == "os-pkgs" and result["Type"] == "debian":
            debian.update(p["Name"] for p in packages)
        if result["Class"] == "lang-pkgs" and result["Type"] == "python-pkg":
            python.update(
                (p["Name"], p.get("Version"))
                for p in packages
                if bom or (p.get("FilePath") or "").lstrip("/").startswith("app/.venv/")
            )
    names = {name for name, _ in python}
    if not {"cryptography", "pydantic" if cli else "fastapi"} <= names or (not cli and not debian):
        sys.exit("Incomplete Trivy package discovery")
    if bom:
        if scan["ArtifactType"] != "cyclonedx":
            sys.exit("Expected a CycloneDX scan")
        document = json.loads(bom.read_text())
        if document["bomFormat"] != "CycloneDX" or not document["specVersion"]:
            sys.exit("Invalid CycloneDX document")
        packages = document["components"]
        expected = {
            (c["name"], c["version"]) for c in packages if c.get("purl", "").startswith("pkg:pypi/")
        }
        if cli:
            rust = {
                (c["name"], c["version"])
                for c in packages
                if c.get("purl", "").startswith("pkg:cargo/")
            }
            if not rust or rust != cargo:
                sys.exit("Incomplete CLI Rust coverage")
        else:
            os_names = {
                c["name"] for c in packages if c.get("purl", "").startswith("pkg:deb/debian/")
            }
            if not os_names or os_names != debian:
                sys.exit("Incomplete Debian coverage")
        if not expected or expected != python:
            sys.exit(f"Incomplete SBOM Python coverage: {expected - python}")
    return len(debian), len(python)


def main(report, policy, bom=None):
    active = exceptions(policy)
    scan = json.loads(report.read_text())
    cli = bool(bom and bom.name.startswith("cli-"))
    os_count, python_count = coverage(scan, bom, cli)
    groups = {"BLOCK": [], "UNFIXED OS": [], "EXCEPTION": []}
    hints = (
        {"CLI artifact → update uv.lock or packaging/build-cli.sh"}
        if cli
        else {
            "Debian OS → check python:3.12-slim digest or Dockerfile",
            "Container Python → update uv.lock for /app/.venv or check base tooling",
        }
    )
    for result in scan["Results"]:
        kind = result["Type"]
        os_package = not cli and result["Class"] == "os-pkgs" and kind == "debian"
        for vuln in result.get("Vulnerabilities") or []:
            severity = vuln["Severity"]
            if severity in {"UNKNOWN", "LOW", "MEDIUM"}:
                continue
            if severity not in {"HIGH", "CRITICAL"}:
                sys.exit("Invalid vulnerability severity")
            key = vuln["VulnerabilityID"], vuln["PkgName"]
            fix = (vuln.get("FixedVersion") or "").strip()
            line = f"{severity} {kind} {key[0]} {key[1]} {vuln['InstalledVersion']} fix={fix or 'none'}"
            if os_package and not fix:
                groups["UNFIXED OS"].append(line)
            elif key in active:
                entry = active[key]
                groups["EXCEPTION"].append(
                    f"NOTICE: {line} until {entry['expires']}: {entry['reason']}"
                )
            else:
                groups["BLOCK"].append(line)

    label = bom.name if bom else "Container image"
    lines = [f"### {label}", f"Debian packages: {os_count}, Python packages: {python_count}"]
    for group, items in groups.items():
        lines.append(f"#### {group} ({len(items)})")
        lines.extend(f"    {item}" for item in items)
    lines.append("#### Remediation by source")
    lines.extend(f"- {hint}" for hint in sorted(hints))
    summary = "\n".join(lines)
    print(summary)
    if path := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(path, "a") as output:
            print(summary, file=output)
    return int(bool(groups["BLOCK"]))


if __name__ == "__main__":
    sys.exit(
        main(
            Path(sys.argv[1]),
            Path(__file__).with_name("image-exceptions.json"),
            Path(sys.argv[2]) if len(sys.argv) == 3 else None,
        )
    )
