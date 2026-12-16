"""Qualify a native Linux release archive with system Python 3.12 and OpenSSL."""

import json
import os
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def extract(archive: Path, work: Path) -> Path:
    if archive.is_symlink() or not archive.is_file():
        raise SystemExit("Expected a regular release archive")
    layout = {"probe": True, "probe/_internal": True, "probe/probe": False, "probe/LICENSE": False}
    seen = set()
    with tarfile.open(archive, "r:gz") as bundle:
        for member in bundle.getmembers():
            name = member.name
            if (
                name in seen
                or any(part in {"", ".", ".."} for part in name.split("/"))
                or not (member.isfile() or member.isdir())
                or (name not in layout and not name.startswith("probe/_internal/"))
                or (name in layout and member.isdir() != layout[name])
                or (name == "probe/LICENSE" and member.mode != 0o644)
                or (name == "probe/probe" and member.mode != 0o755)
            ):
                raise SystemExit(f"Unexpected archive entry: {name!r}")
            seen.add(name)
        if missing := layout.keys() - seen:
            raise SystemExit(f"Missing archive entries: {sorted(missing)}")
        bundle.extractall(work, filter="data")

    binary = work / "probe/probe"
    license_file = work / "probe/LICENSE"
    if not os.access(binary, os.X_OK):
        raise SystemExit("Launcher is not executable")
    if license_file.read_bytes() != (ROOT / "LICENSE").read_bytes():
        raise SystemExit("Expected a 0644 copy of LICENSE")
    print(f"PASS {len(seen)} archive entries, executable and matching LICENSE (0644)")
    return binary


def probe(binary: Path, *args: str, expected: int = 0) -> str:
    work = binary.parents[1]
    result = subprocess.run(  # noqa: S603 - run only the qualified release launcher
        [binary, *args],
        cwd=work,
        env={"HOME": str(work), "PATH": "/usr/bin:/bin", "SSL_CERT_FILE": str(work / "cert.pem")},
        capture_output=True,
        text=True,
        timeout=15,
    )
    if result.returncode != expected or "Traceback" in result.stdout + result.stderr:
        raise SystemExit(f"{args}: exit {result.returncode}: {result.stdout} {result.stderr}")
    print(f"PASS {' '.join(args)} (exit {expected})")
    return result.stderr if expected else result.stdout


def check_tls(binary: Path, work: Path) -> None:
    # Trust this ephemeral certificate only in the child process. No test-mode bypass.
    subprocess.run(  # noqa: S603 - fixed system OpenSSL command
        [
            "/usr/bin/openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ],
        cwd=work,
        check=True,
        timeout=10,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(work / "cert.pem", work / "key.pem")
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(15)

        def handshake() -> None:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(10)
                with context.wrap_socket(conn, server_side=True):
                    pass

        with ThreadPoolExecutor(max_workers=1) as pool:
            listener = pool.submit(handshake)
            port = str(server.getsockname()[1])
            body = json.loads(
                probe(binary, "--json", "--allow-private", "--port", port, "localhost")
            )
            listener.result()
    if (
        body["hostname"] != "localhost"
        or body["verified"] is not True
        or body["hostname_verified"] is not True
        or body["subject"] != "CN=localhost"
        or not body["not_after"]
        or body["error"] is not None
    ):
        raise SystemExit(f"Unexpected TLS result: {body}")
    print("PASS verified loopback TLS, hostname and parsed certificate metadata")


def main() -> None:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        binary = extract(Path(sys.argv[1]), work)
        if probe(binary, "--version").strip() != f"probe (cert-probe) {version}":
            raise SystemExit("Wrong packaged version")
        print(f"PASS packaged version matches pyproject.toml ({version})")
        if "--allow-private" not in probe(binary, "--help"):
            raise SystemExit("Incomplete help")
        if "hostname" not in probe(binary, "invalid/target", expected=2):
            raise SystemExit("Expected hostname validation error")
        check_tls(binary, work)


if __name__ == "__main__":
    main()
