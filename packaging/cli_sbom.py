"""Reconcile Trivy's unpacked inventory with the native PyInstaller build."""

import hashlib
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def props(**values):
    return [{"name": f"cert-probe:{k}", "value": str(v)} for k, v in sorted(values.items())]


def library(name, version, ref, **details):
    return {"type": "library", "bom-ref": ref, "name": name, "version": version, **details}


def native(tree, files, arch):
    libraries = []
    needed = set()
    bundled = set()
    for name, digest in sorted(files.items()):
        path = tree / name
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
        info = subprocess.check_output(  # noqa: S603 - fixed readelf, validated archive paths
            ["/usr/bin/readelf", "-hd", path], text=True, env={"LC_ALL": "C"}
        )
        if {"amd64": "X86-64", "arm64": "AArch64"}[arch] not in info:
            sys.exit(f"Wrong ELF architecture: {name}")
        deps = sorted(re.findall(r"\(NEEDED\).*?\[(.*?)\]", info))
        needed.update(deps)
        bundled.add(path.name)
        libraries.append(
            {
                "type": "file",
                "name": name,
                "bom-ref": f"file:{name}",
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "properties": props(needed=json.dumps(deps)),
            }
        )
    return libraries, sorted(needed - bundled)


def build(tree, archive, inventory, raw, locked, arch):
    files = {str(p.relative_to(tree)): sha(p) for p in tree.rglob("*") if p.is_file()}
    if inventory["files"] != files:
        sys.exit("Final archive differs from PyInstaller output")
    packages = {re.sub(r"[-_.]+", "-", k.lower()): v for k, v in inventory["packages"].items()}
    excluded = {"anyio", "idna", "fastapi", "uvicorn", "starlette"}
    modules = inventory["modules"]
    roots = {name.split(".")[0] for name in modules}
    if excluded & (packages.keys() | roots):
        sys.exit("Excluded optional or web package in frozen inventory")
    records = {"IN.A", "IN.AAAA", "ANY.CNAME", "ANY.SOA", "ANY.OPT"}
    missing = {f"dns.rdtypes.{record}" for record in records} - set(modules)
    if missing:
        sys.exit(f"Missing frozen DNS record modules: {sorted(missing)}")
    required = {
        "dns",
        "annotated_types",
        "pydantic",
        "pydantic_core",
        "cryptography",
        "typing_extensions",
        "typing_inspection",
        "cli",
        "app",
    }
    if not required <= roots:
        sys.exit(f"Missing PYZ modules: {required - roots}")
    pins = dict(
        line.split("==")
        for line in Path(__file__).with_name("freeze-requirements.txt").read_text().splitlines()
        if line and not line.startswith("#")
    )
    if inventory["pyinstaller"] != pins.pop("pyinstaller"):
        sys.exit("Unexpected bootloader version")
    if not pins.keys() <= packages.keys():
        sys.exit("Frozen build-tool inventory changed")
    expected = locked | pins
    if not {"cffi", "annotated-types", "typing-extensions", "typing-inspection"} <= packages.keys():
        sys.exit("Missing frozen support package")
    if not {"dnspython", "cryptography", "pydantic", "pydantic-core"} <= packages.keys():
        sys.exit("Missing required frozen packages")
    if any(expected.get(k) != v for k, v in packages.items()):
        sys.exit(f"Unexplained frozen packages: {packages.items() - expected.items()}")
    if raw["bomFormat"] != "CycloneDX" or any(c["name"] in excluded for c in raw["components"]):
        sys.exit("Unexpected scanner inventory")
    detected = {
        re.sub(r"[-_.]+", "-", c["name"].lower()): c["version"]
        for c in raw["components"]
        if c.get("purl", "").startswith("pkg:pypi/")
    }
    if not {"cryptography", "pydantic"} <= detected.keys() or detected.items() - packages.items():
        sys.exit(f"Unexpected Trivy Python inventory: {detected}")
    components = []
    for name, version in sorted(packages.items()):
        ref = f"pkg:pypi/{name}@{version}"
        components.append(
            library(
                name,
                version,
                ref,
                purl=ref,
                properties=props(
                    evidence="PyInstaller + Trivy" if name in detected else "PyInstaller"
                ),
            )
        )
    libraries, host = native(tree, files, arch)
    components.extend(libraries)
    (rust,) = tree.glob("_internal/cryptography/hazmat/bindings/_rust*.so")
    (python,) = tree.glob("_internal/libpython*.so*")
    # Host-supplied libraries can vary by architecture. Require the actual
    # launcher and interpreter/extensions, not a fixed number of ELF files.
    elf = {tree / item["name"] for item in libraries}
    (cffi,) = tree.glob("_internal/_cffi_backend*.so")
    (core,) = tree.glob("_internal/pydantic_core/_pydantic_core*.so")
    if not {tree / "probe", rust, python, cffi, core} <= elf:
        sys.exit("Incomplete native library inventory")
    if not re.fullmatch(r"[0-9a-f]{64}", inventory["bootloader"]):
        sys.exit("Missing bootloader source hash")
    for key, binary in (("crypto", rust), ("tls", python)):
        text = inventory[key]
        if not text.startswith("OpenSSL ") or text.encode() not in binary.read_bytes():
            sys.exit(f"Cannot corroborate {text} in {binary}")
        version = text.split()[1]
        components.append(
            library(
                "openssl",
                version,
                f"openssl:{key}",
                purl=f"pkg:generic/openssl@{version}",
                properties=props(linked_into=binary.name, version_text=text),
            )
        )
    if inventory["python"].encode() not in python.read_bytes():
        sys.exit("CPython patch version mismatch")
    components.append(library("CPython", inventory["python"], "cpython"))
    components.append(
        library(
            "PyInstaller bootloader",
            inventory["pyinstaller"],
            "bootloader",
            properties=props(source_sha256=inventory["bootloader"]),
        )
    )
    (rust_bom,) = tree.glob(
        "_internal/cryptography-*.dist-info/sboms/cryptography-rust.cyclonedx.json"
    )
    crates = json.loads(rust_bom.read_text())["components"]
    if not crates:
        sys.exit("Empty cryptography Rust inventory")
    for crate in crates:
        ref = crate["purl"]
        components.append(
            library(
                crate["name"],
                crate["version"],
                ref,
                purl=ref,
                properties=props(evidence=rust_bom.name),
            )
        )
    if len({c["bom-ref"] for c in components}) != len(components):
        sys.exit("Duplicate component reference")
    print(
        f"{arch}: {len(packages)} frozen packages, {len(libraries)} ELF files, {len(crates)} upstream Rust components"
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": uuid.uuid5(uuid.NAMESPACE_URL, "sha256:" + sha(archive)).urn,
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": archive.name,
                "bom-ref": "probe",
                "hashes": [{"alg": "SHA-256", "content": sha(archive)}],
                "properties": props(
                    arch=arch,
                    host_needed=json.dumps(host),
                    rust_sbom_sha256=sha(rust_bom),
                    locked_not_frozen=json.dumps(sorted(locked.keys() - packages.keys())),
                    pyz_modules=json.dumps(modules),
                    scanner="Trivy 0.77.0 rootfs",
                    files=json.dumps(files, sort_keys=True),
                    limits="Trivy may miss frozen modules, static OpenSSL, CPython, bootloader and ELF files. "
                    "Rust inventory comes from the wheel and may include build-only crates. "
                    "DT_NEEDED excludes dynamic loads. Host libraries are not bundled.",
                ),
            }
        },
        "components": components,
    }


if __name__ == "__main__":
    work, archive, arch = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    bom = build(
        work / "probe",
        archive,
        json.loads((archive.parent / "inventory.json").read_text()),
        json.loads((work / "raw.json").read_text()),
        json.loads((work / "runtime.json").read_text()),
        arch,
    )
    (work / f"cli-{arch}.cdx.json").write_text(json.dumps(bom, sort_keys=True, indent=2) + "\n")
