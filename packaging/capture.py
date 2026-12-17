"""Capture PyInstaller inputs while the native build interpreter still exists."""

import hashlib
import json
import platform
import ssl
import sys
from importlib import metadata
from pathlib import Path

from cryptography.hazmat.backends.openssl.backend import backend
from PyInstaller.archive.readers import CArchiveReader


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


inventory = json.loads(Path("/tmp/pyi-inventory.json").read_text())  # noqa: S108 - disposable builder, fixed spec output
owners = {}
for dist in metadata.distributions():
    for file in dist.files or []:
        owners[str(dist.locate_file(file))] = dist.metadata["Name"]

packages = {}
for path in inventory["sources"]:
    if "/site-packages/" in path:
        name = owners[path]
        packages[name] = metadata.version(name)

tree = Path("/tmp/pyi-dist/probe")  # noqa: S108 - isolated PyInstaller distpath
boot = Path(inventory["bootloader"])
archive = CArchiveReader(str(tree / "probe"))
(pyz,) = (name for name, entry in archive.toc.items() if entry[-1] == "z")
modules = sorted(archive.open_embedded_archive(pyz).toc)
if not modules:
    sys.exit("Empty PyInstaller PYZ")
print("Collected distributions:", packages, "bootloader:", boot)
evidence = {
    "packages": packages,
    "modules": modules,
    "python": platform.python_version(),
    "tls": ssl.OPENSSL_VERSION,
    "crypto": backend.openssl_version_text(),
    "pyinstaller": metadata.version("pyinstaller"),
    "bootloader": digest(boot),
    "files": {str(p.relative_to(tree)): digest(p) for p in sorted(tree.rglob("*")) if p.is_file()},
}
Path(sys.argv[1]).write_text(json.dumps(evidence, sort_keys=True))
