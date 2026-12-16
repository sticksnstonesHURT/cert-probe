"""Setup for the integration suite.

The Compose lifecycle belongs to ``make integration``, not to pytest. These tests
assume a running stack and only *reconfigure* individual services when a case needs
different behaviour:

* a different fixture certificate (the fixture server loads its chain once at
  startup, so the container has to be recreated),
* a tighter rate limit,
* the default, untrusted-proxy configuration.

Every reconfiguration is restored afterwards, so tests do not depend on execution
order.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

PROJECT = os.environ.get("CERT_PROBE_IT_PROJECT", "cert-probe-it")
API_URL = os.environ.get("CERT_PROBE_API_URL", "http://127.0.0.1:8000")
PROXY_URL = os.environ.get("CERT_PROBE_PROXY_URL", "http://127.0.0.1:8080")

#: Files that make up the integration stack, mirroring the Makefile's IT_COMPOSE.
COMPOSE_FILES = ("compose.yaml", "compose.test.yaml", "compose.proxy-test.yaml")
#: Added only for the trusted-proxy cases.
TRUST_OVERLAY = "compose.trusted-proxy.yaml"

FIXTURE_CERT_DIR = "/certs"

#: The overlay's defaults for ordinary functional tests; used when restoring state.
DEFAULT_BURST = 10_000
DEFAULT_PER_MINUTE = 100_000
#: One token per minute: nothing refills while a tight-limit test runs.
TIGHT_BURST = 1
TIGHT_PER_MINUTE = 1

STARTUP_TIMEOUT_SECONDS = 90.0
HTTP_TIMEOUT_SECONDS = 30.0


def _compose(
    args: list[str],
    *,
    files: tuple[str, ...] = COMPOSE_FILES,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    command = ["docker", "compose", "-p", PROJECT]
    for name in files:
        command += ["-f", name]
    command += args
    return subprocess.run(  # noqa: S603  # Test-owned Compose arguments, no shell.
        command,
        cwd=REPO_ROOT,
        env={**os.environ, **(env or {})},
        capture_output=True,
        text=True,
        check=check,
    )


def _container_id(service: str) -> str | None:
    result = _compose(["ps", "-q", service], check=False)
    for line in result.stdout.splitlines():
        if line.strip():
            return line.strip()
    return None


def _wait_healthy(service: str, timeout: float = STARTUP_TIMEOUT_SECONDS) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        container = _container_id(service)
        if container is not None:
            status = subprocess.run(  # noqa: S603  # Compose supplies the container ID as one argument.
                ["docker", "inspect", "--format", "{{.State.Health.Status}}", container],  # noqa: S607  # Use Docker from the test runner PATH.
                capture_output=True,
                text=True,
            )
            if status.returncode == 0 and status.stdout.strip() == "healthy":
                return
        time.sleep(0.5)
    raise AssertionError(f"{service} did not become healthy within {timeout:.0f}s")


def _recreate_api(*, trusted: bool, burst: int, per_minute: int) -> None:
    files = COMPOSE_FILES + ((TRUST_OVERLAY,) if trusted else ())
    _compose(
        ["up", "-d", "--force-recreate", "--no-deps", "cert-probe"],
        files=files,
        env={
            "IT_RATE_LIMIT_BURST": str(burst),
            "IT_RATE_LIMIT_PER_MINUTE": str(per_minute),
        },
    )
    _wait_healthy("cert-probe")


@contextmanager
def _api_configured(*, trusted: bool, burst: int, per_minute: int) -> Iterator[None]:
    _recreate_api(trusted=trusted, burst=burst, per_minute=per_minute)
    try:
        yield
    finally:
        _recreate_api(trusted=True, burst=DEFAULT_BURST, per_minute=DEFAULT_PER_MINUTE)


def _wait_for_http(url: str, label: str, timeout: float = STARTUP_TIMEOUT_SECONDS) -> None:
    deadline = time.monotonic() + timeout
    last = "no attempt made"
    while time.monotonic() < deadline:
        try:
            response = httpx.get(url, timeout=5.0)
            if response.status_code == 200:
                return
            last = f"HTTP {response.status_code}"
        except httpx.HTTPError as exc:  # connection refused while starting, etc.
            last = str(exc)
        time.sleep(1.0)
    raise AssertionError(
        f"{label} is not reachable at {url} ({last}). "
        "The integration stack is owned by 'make integration'; start it that way."
    )


@pytest.fixture(scope="session", autouse=True)
def require_stack() -> None:
    """Fail early, and legibly, when the stack was never started."""
    _wait_for_http(f"{API_URL}/health", "API")
    _wait_for_http(f"{PROXY_URL}/health", "reverse proxy")


@pytest.fixture(scope="session")
def api() -> Iterator[httpx.Client]:
    """HTTP client for the API directly, bypassing the proxy."""
    with httpx.Client(base_url=API_URL, timeout=HTTP_TIMEOUT_SECONDS) as client:
        yield client


@pytest.fixture(scope="session")
def proxy() -> Iterator[httpx.Client]:
    """HTTP client for the reverse proxy."""
    with httpx.Client(base_url=PROXY_URL, timeout=HTTP_TIMEOUT_SECONDS) as client:
        yield client


@pytest.fixture(scope="session")
def set_fixture_cert() -> Callable[[str], None]:
    """Return a helper that swaps the fixture certificate and waits for health."""

    def apply(filename: str) -> None:
        _compose(
            ["up", "-d", "--force-recreate", "--no-deps", "tls-fixture"],
            env={"FIXTURE_CERT_FILE": f"{FIXTURE_CERT_DIR}/{filename}"},
        )
        _wait_healthy("tls-fixture")

    return apply


@pytest.fixture(scope="session")
def client_request() -> Callable[[str, dict[str, Any]], int]:
    """Return a helper that POSTs from the second client container.

    It reaches the proxy over the shared test network, so its client identity differs
    from traffic that arrives through the published port.
    """

    def request(path: str, payload: dict[str, Any]) -> int:
        result = _compose(
            [
                "exec",
                "-T",
                "client",
                "/usr/bin/curl",
                "-sS",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "-X",
                "POST",
                "-H",
                "Content-Type: application/json",
                "-d",
                json.dumps(payload),
                f"http://proxy:8080{path}",
            ]
        )
        return int(result.stdout.strip())

    return request


@pytest.fixture
def trusted_api_tight() -> Iterator[None]:
    """API with an explicit trusted proxy and one token per client per minute."""
    with _api_configured(trusted=True, burst=TIGHT_BURST, per_minute=TIGHT_PER_MINUTE):
        yield


@pytest.fixture
def untrusted_api_tight() -> Iterator[None]:
    """API on its default configuration: no trusted-proxy arguments at all."""
    with _api_configured(trusted=False, burst=TIGHT_BURST, per_minute=TIGHT_PER_MINUTE):
        yield
