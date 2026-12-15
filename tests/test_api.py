"""API tests using Starlette's TestClient (backed by httpx)."""

from __future__ import annotations

import re
import socket
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app import netguard
from app.abuse import CONCURRENCY_RETRY_AFTER_SECONDS
from app.checker import CERTIFICATE_ERROR_KINDS, CheckError, CheckResult, ErrorKind
from app.config import ConfigError, Settings, get_settings
from app.main import MAX_BODY_SIZE_BYTES, create_app


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(create_app(Settings())) as test_client:
        yield test_client


def test_health_returns_ok(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_check_returns_success_payload(client: TestClient) -> None:
    fake = CheckResult(
        hostname="example.com",
        verified=True,
        hostname_verified=True,
        subject="CN=example.com",
        issuer="CN=Test CA",
        not_before=datetime(2025, 1, 1, tzinfo=UTC),
        not_after=datetime(2035, 12, 31, 23, 59, 59, tzinfo=UTC),
        days_remaining=3000,
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post("/check", json={"hostname": "example.com"})
    assert response.status_code == 200
    body = response.json()
    assert body["verified"] is True
    assert body["hostname_verified"] is True
    assert body["error"] is None
    assert body["not_after"].startswith("2035-12-31")


def test_check_normalises_case_and_trailing_dot(client: TestClient) -> None:
    fake = CheckResult(hostname="example.com", verified=True, hostname_verified=True)
    with patch("app.main.check_certificate", return_value=fake) as mock_check:
        response = client.post("/check", json={"hostname": "Example.COM."})
    assert response.status_code == 200
    assert mock_check.call_args.args[0] == "example.com"


@pytest.mark.parametrize(
    "bad_hostname",
    ["", "https://example.com", "example.com:443", "127.0.0.1", "exa mple.com"],
)
def test_check_rejects_invalid_hostname(client: TestClient, bad_hostname: str) -> None:
    response = client.post("/check", json={"hostname": bad_hostname})
    assert response.status_code == 422
    assert response.json()["error"]["details"][0]["loc"] == ["body", "hostname"]


def test_check_rejects_unknown_fields(client: TestClient) -> None:
    assert client.post("/check", json={"hostname": "example.com", "port": 443}).status_code == 422


def test_check_rejects_non_string_hostname(client: TestClient) -> None:
    assert client.post("/check", json={"hostname": 2130706433}).status_code == 422


@pytest.mark.parametrize(
    ("kind", "expected_status"),
    [
        ("dns_failure", 502),
        ("dns_timeout", 504),
        ("dns_capacity_exceeded", 503),
        ("connection_failure", 502),
        ("blocked_destination", 403),
        ("connection_timeout", 504),
        ("tls_timeout", 504),
        ("expired", 200),
        ("hostname_mismatch", 200),
        ("certificate_invalid", 200),
        ("unknown_error", 500),
    ],
)
def test_error_kind_maps_to_status_and_body_shape(
    client: TestClient, kind: ErrorKind, expected_status: int
) -> None:
    """Status *and* body shape are pinned for every kind.

    Findings are 200 and keep ``CheckResponse``; every other kind is the error
    envelope. Asserting only ``error.kind`` would pass for both shapes, which is
    how the original inconsistency stayed invisible.
    """
    fake = CheckResult(
        hostname="example.com", verified=False, error=CheckError(kind=kind, message="x")
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post("/v1/check", json={"hostname": "example.com"})

    assert response.status_code == expected_status
    body = response.json()
    assert body["error"]["kind"] == kind
    if expected_status == 200:
        assert "hostname" in body
    else:
        assert set(body) == {"error"}
        assert set(body["error"]) == {"kind", "message", "details"}


def test_create_app_does_not_read_environment_until_startup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TLS_CHECKER_OVERALL_DEADLINE", "not-a-number")
    get_settings.cache_clear()
    try:
        create_app()  # must not raise here
    finally:
        get_settings.cache_clear()


def test_startup_fails_on_invalid_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TLS_CHECKER_OVERALL_DEADLINE", "not-a-number")
    get_settings.cache_clear()
    application = create_app()
    try:
        with pytest.raises(ConfigError):
            with TestClient(application):
                pytest.fail("lifespan startup completed despite invalid configuration")
    finally:
        get_settings.cache_clear()


def test_lifespan_stores_injected_settings() -> None:
    injected = Settings(connect_timeout_seconds=1.5)
    application = create_app(injected)
    with TestClient(application):
        assert application.state.settings is injected


# --- DNS executor lifecycle (process-level resource) ---


def test_lifespan_does_not_shut_down_dns_executor() -> None:
    """Executor is a process-level resource; lifespan teardown must not replace it.

    Canary: fails if anyone re-introduces shutdown_dns_executor (or any
    executor-identity-changing call) into the FastAPI lifespan.
    """
    netguard.reset_dns_executor_for_tests()
    original = netguard._executor
    try:
        with TestClient(create_app(Settings())):
            pass
        assert netguard._executor is original, (
            "lifespan teardown must not replace netguard._executor"
        )
    finally:
        netguard.reset_dns_executor_for_tests()


def test_check_endpoint_works_after_sequential_lifespans() -> None:
    """Endpoint and DNS executor remain usable after sequential lifespans."""
    netguard.reset_dns_executor_for_tests()
    fake = CheckResult(hostname="example.com", verified=True, hostname_verified=True)

    try:
        with TestClient(create_app(Settings())):
            pass

        with TestClient(create_app(Settings())) as client:
            with patch("app.main.check_certificate", return_value=fake):
                response = client.post("/check", json={"hostname": "example.com"})

        assert response.status_code == 200
        body = response.json()
        assert body["hostname"] == "example.com"
        assert body["verified"] is True
        assert body["error"] is None

        # Prove the shared DNS executor still accepts work after both lifespans.
        dns_result = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))
        ]

        with patch("app.netguard.socket.getaddrinfo", return_value=dns_result):
            addresses = netguard.resolve_and_validate(
                "example.com",
                443,
                Settings(),
                time.monotonic() + 5,
            )

        assert len(addresses) == 1
        assert str(addresses[0].ip) == "93.184.216.34"

    finally:
        netguard.reset_dns_executor_for_tests()


# --- API v1 contract (docs/api-v1.md) ---


def test_v1_check_returns_check_response(client: TestClient) -> None:
    fake = CheckResult(hostname="example.com", verified=True, hostname_verified=True)
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post("/v1/check", json={"hostname": "example.com"})

    assert response.status_code == 200
    body = response.json()
    assert body["verified"] is True
    assert body["hostname"] == "example.com"
    assert body["error"] is None


@pytest.mark.parametrize("kind", sorted(CERTIFICATE_ERROR_KINDS))
def test_every_certificate_finding_stays_200(client: TestClient, kind: ErrorKind) -> None:
    """A finding is a successful answer: 200 with verified=false, never an error."""
    fake = CheckResult(
        hostname="example.com", verified=False, error=CheckError(kind=kind, message="x")
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post("/v1/check", json={"hostname": "example.com"})

    assert response.status_code == 200
    body = response.json()
    assert body["verified"] is False
    assert body["error"]["kind"] == kind


def test_infrastructure_failure_uses_the_error_envelope(client: TestClient) -> None:
    fake = CheckResult(
        hostname="example.com",
        error=CheckError(kind="dns_failure", message="DNS resolution failed"),
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post("/v1/check", json={"hostname": "example.com"})

    assert response.status_code == 502
    assert response.json() == {
        "error": {
            "kind": "dns_failure",
            "message": "DNS resolution failed",
            "details": None,
        }
    }


def test_legacy_alias_matches_the_canonical_path(client: TestClient) -> None:
    fake = CheckResult(hostname="example.com", verified=True, hostname_verified=True)
    with patch("app.main.check_certificate", return_value=fake):
        canonical = client.post("/v1/check", json={"hostname": "example.com"})
        legacy = client.post("/check", json={"hostname": "example.com"})

    assert canonical.status_code == legacy.status_code == 200
    assert canonical.json() == legacy.json()


def test_legacy_alias_uses_the_error_envelope_on_failure(client: TestClient) -> None:
    fake = CheckResult(
        hostname="localhost",
        error=CheckError(kind="blocked_destination", message="loopback"),
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post("/check", json={"hostname": "localhost"})

    assert response.status_code == 403
    assert set(response.json()) == {"error"}


def test_cache_control_is_no_store_on_inspection_responses(client: TestClient) -> None:
    verified = CheckResult(hostname="example.com", verified=True, hostname_verified=True)
    blocked = CheckResult(
        hostname="localhost",
        error=CheckError(kind="blocked_destination", message="loopback"),
    )
    with patch("app.main.check_certificate", return_value=verified):
        ok = client.post("/v1/check", json={"hostname": "example.com"})
    with patch("app.main.check_certificate", return_value=blocked):
        failed = client.post("/v1/check", json={"hostname": "localhost"})
    invalid = client.post("/v1/check", json={"hostname": "127.0.0.1"})

    # Certificate state is time-sensitive: neither a result nor a failure is cacheable.
    assert ok.headers["cache-control"] == "no-store"
    assert failed.headers["cache-control"] == "no-store"
    assert invalid.headers["cache-control"] == "no-store"


def test_openapi_documents_the_envelope_for_every_failure_status(
    client: TestClient,
) -> None:
    """Generated clients must be able to describe a failure, not just a success."""
    spec = client.get("/openapi.json").json()
    assert "ErrorEnvelope" in spec["components"]["schemas"]

    for path in ("/v1/check", "/check"):
        responses = spec["paths"][path]["post"]["responses"]
        success = responses["200"]["content"]["application/json"]["schema"]
        assert success["$ref"].endswith("/CheckResponse")
        for status in ("403", "404", "405", "413", "422", "429", "500", "502", "503", "504"):
            ref = responses[status]["content"]["application/json"]["schema"]["$ref"]
            assert ref.endswith("/ErrorEnvelope"), f"{path} {status} documents {ref}"
        assert str(MAX_BODY_SIZE_BYTES) in responses["413"]["description"]
        for status in ("429", "503"):
            header = responses[status]["headers"]["Retry-After"]
            assert header["schema"]["type"] == "integer"
            assert header["schema"]["minimum"] == 1
            assert "suggested retry delay" in header["description"].lower()
        for status in ("403", "404", "405", "413", "422", "500", "502", "504"):
            assert "Retry-After" not in responses[status].get("headers", {})


@pytest.mark.parametrize("path", ["/v1/check", "/check"])
def test_dns_capacity_exceeded_returns_capacity_retry_after(client: TestClient, path: str) -> None:
    message = "DNS subsystem at capacity (32 concurrent calls); try again shortly"
    fake = CheckResult(
        hostname="example.com",
        error=CheckError(kind="dns_capacity_exceeded", message=message),
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post(path, json={"hostname": "example.com"})

    assert response.status_code == 503
    assert response.json() == {
        "error": {
            "kind": "dns_capacity_exceeded",
            "message": message,
            "details": None,
        }
    }
    assert response.headers["cache-control"] == "no-store"
    retry_after = response.headers["retry-after"]
    assert re.fullmatch(r"[1-9][0-9]*", retry_after)
    assert retry_after == str(CONCURRENCY_RETRY_AFTER_SECONDS)


@pytest.mark.parametrize("path", ["/v1/check", "/check"])
@pytest.mark.parametrize(
    ("kind", "expected_status"),
    [
        ("dns_failure", 502),
        ("connection_failure", 502),
        ("dns_timeout", 504),
        ("connection_timeout", 504),
        ("tls_timeout", 504),
    ],
)
def test_non_capacity_inspection_failures_omit_retry_after(
    client: TestClient, path: str, kind: ErrorKind, expected_status: int
) -> None:
    message = f"{kind} stub"
    fake = CheckResult(
        hostname="example.com",
        error=CheckError(kind=kind, message=message),
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post(path, json={"hostname": "example.com"})

    assert response.status_code == expected_status
    assert response.json() == {"error": {"kind": kind, "message": message, "details": None}}
    assert response.headers["cache-control"] == "no-store"
    assert "retry-after" not in response.headers


def test_openapi_marks_only_the_legacy_path_deprecated(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    assert spec["paths"]["/check"]["post"].get("deprecated") is True
    assert not spec["paths"]["/v1/check"]["post"].get("deprecated", False)
