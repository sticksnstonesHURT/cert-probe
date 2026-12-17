"""Gate a Trivy image report and list actionable and deferred findings."""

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
            or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", entry["cve"])
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.+_-]*", entry["package"])
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", entry["expires"])
        ):
            sys.exit("Invalid image exception: require exact CVE, package, reason and YYYY-MM-DD")
        key = entry["cve"], entry["package"]
        try:
            expiry = datetime.strptime(entry["expires"], "%Y-%m-%d").date()
        except ValueError:
            sys.exit(f"Invalid expiry date for {key}")
        if key in active or not today < expiry <= today + timedelta(days=90):
            sys.exit(f"Duplicate, expired or over-90-day image exception: {key}")
        active[key] = entry
    return active


def main(report, policy):
    active = exceptions(policy)
    scan = json.loads(report.read_text())
    if scan["ArtifactType"] != "container_image":
        sys.exit("Expected a Trivy container image report")
    results = scan["Results"]
    os_count = 0
    python = set()
    findings = []
    for result in results:
        packages = result.get("Packages", [])
        if not isinstance(packages, list) or not all(p["Name"] for p in packages):
            sys.exit("Invalid package inventory")
        if result["Class"] == "os-pkgs" and result["Type"] == "debian":
            os_count += len(packages)
        if result["Class"] == "lang-pkgs" and result["Type"] == "python-pkg":
            python.update(
                p["Name"] for p in packages if p["FilePath"].lstrip("/").startswith("app/.venv/")
            )
        for vuln in result.get("Vulnerabilities", []):
            if vuln["Severity"] not in {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                sys.exit("Invalid vulnerability severity")
            if vuln["Severity"] in {"HIGH", "CRITICAL"}:
                findings.append((result["Type"], vuln))
    if not os_count or not {"fastapi", "cryptography"} <= python:
        sys.exit("Incomplete image scan: require Debian and /app/.venv fastapi and cryptography")

    lines = [f"Debian packages: {os_count}, /app/.venv packages: {len(python)}"]
    blocked = 0
    for kind, vuln in findings:
        key = vuln["VulnerabilityID"], vuln["PkgName"]
        fix = vuln.get("FixedVersion", "").strip()
        if kind == "debian" and not fix:
            status = "UNFIXED OS"
        elif key in active:
            entry = active[key]
            status = f"NOTICE: EXCEPTION until {entry['expires']}: {entry['reason']}"
        else:
            status = "BLOCK"
            blocked += 1
        lines.append(
            f"{vuln['Severity']} {kind} {key[0]} {key[1]} {vuln['InstalledVersion']} "
            f"fix={fix or 'none'} {status}"
        )
    lines.append(f"HIGH/CRITICAL: {len(findings)}, blocking: {blocked}")
    summary = "\n".join(lines)
    print(summary)
    if path := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(path, "a") as output:
            print(f"### Container vulnerability scan\n\n```text\n{summary}\n```", file=output)
    return int(blocked > 0)


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(__file__).with_name("image-exceptions.json")))
