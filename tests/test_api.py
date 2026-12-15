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

EXPECTED_PUBLIC_MESSAGES: dict[ErrorKind, str] = {
    "blocked_destination": "destination is not permitted",
    "dns_failure": "DNS resolution failed",
    "dns_timeout": "DNS resolution timed out",
    "dns_capacity_exceeded": "DNS resolution capacity exhausted; retry shortly",
    "connection_failure": "connection to the destination failed",
    "connection_timeout": "connection to the destination timed out",
    "tls_timeout": "TLS handshake timed out",
    "unknown_error": "certificate inspection could not be completed",
    "expired": "certificate has expired",
    "hostname_mismatch": "certificate does not match the requested hostname",
    "certificate_invalid": "certificate verification failed",
}
SYNTHETIC_RAW_DIAGNOSTIC = (
    "hostname 'example.com' resolves to a loopback address (10.23.45.67); "
    "internal-host resolver.internal.example network_classification=loopback "
    "socket.gaierror: connection refused resolver_exception=DNSInternalError "
    "workers=32/32 timeout=4.25s openssl_error=SSL_R_INTERNAL "
    "parser_error=DER_PARSE_INTERNAL path=/srv/internal/app/checker.py"
)
RAW_DIAGNOSTIC_MARKERS = (
    "example.com",
    "10.23.45.67",
    "resolver.internal.example",
    "network_classification=loopback",
    "socket.gaierror",
    "DNSInternalError",
    "workers=32/32",
    "timeout=4.25s",
    "SSL_R_INTERNAL",
    "DER_PARSE_INTERNAL",
    "/srv/internal/app/checker.py",
)
SYNTHETIC_FINDING_DIAGNOSTIC = (
    "SSL_CERT_VERIFY_INTERNAL 10.23.45.67 resolver.internal.example "
    "OpenSSL=X509_VERIFY_FAILED parser=DER_PARSE_INTERNAL /srv/internal/app/checker.py"
)
FINDING_DIAGNOSTIC_MARKERS = (
    "10.23.45.67",
    "resolver.internal.example",
    "SSL_CERT_VERIFY_INTERNAL",
    "X509_VERIFY_FAILED",
    "DER_PARSE_INTERNAL",
    "/srv/internal/app/checker.py",
)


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
    body = response.json()
    assert body["error"]["message"] == "request body is invalid"
    detail = body["error"]["details"][0]
    assert set(detail) == {"loc", "type", "msg"}
    assert detail["loc"] == ["body", "hostname"]


def test_check_rejects_unknown_fields(client: TestClient) -> None:
    response = client.post(
        "/check", json={"hostname": "example.com", "secret_extra_field": "value"}
    )
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["message"] == "request body is invalid"
    details = body["error"]["details"]
    assert all(set(detail) == {"loc", "type", "msg"} for detail in details)
    assert any(
        detail["loc"] == ["body", "secret_extra_field"] and detail["type"] == "extra_forbidden"
        for detail in details
    )


def test_check_rejects_non_string_hostname(client: TestClient) -> None:
    response = client.post("/check", json={"hostname": 2130706433})
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["kind"] == "validation_error"
    assert body["error"]["message"] == "request body is invalid"
    assert all(set(detail) == {"loc", "type", "msg"} for detail in body["error"]["details"])


@pytest.mark.parametrize("path", ["/v1/check", "/check"])
@pytest.mark.parametrize(
    ("kind", "expected_status"),
    [
        ("blocked_destination", 403),
        ("dns_failure", 502),
        ("dns_timeout", 504),
        ("dns_capacity_exceeded", 503),
        ("connection_failure", 502),
        ("connection_timeout", 504),
        ("tls_timeout", 504),
        ("unknown_error", 500),
    ],
)
def test_error_kind_maps_to_status_and_body_shape(
    client: TestClient, path: str, kind: ErrorKind, expected_status: int
) -> None:
    """Non-2xx engine failures use the fixed public message and safe envelope."""
    assert "example.com" in SYNTHETIC_RAW_DIAGNOSTIC
    assert "10.23.45.67" in SYNTHETIC_RAW_DIAGNOSTIC
    fake = CheckResult(
        hostname="example.com",
        verified=None,
        error=CheckError(kind=kind, message=SYNTHETIC_RAW_DIAGNOSTIC),
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post(path, json={"hostname": "example.com"})

    assert response.status_code == expected_status
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body == {
        "error": {
            "kind": kind,
            "message": EXPECTED_PUBLIC_MESSAGES[kind],
            "details": None,
        }
    }
    assert set(body) == {"error"}
    assert set(body["error"]) == {"kind", "message", "details"}
    assert body["error"]["details"] is None
    for marker in RAW_DIAGNOSTIC_MARKERS:
        assert marker not in response.text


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


@pytest.mark.parametrize("path", ["/v1/check", "/check"])
@pytest.mark.parametrize(
    ("kind", "expected_hostname_verified"),
    [
        ("expired", None),
        ("hostname_mismatch", False),
        ("certificate_invalid", None),
    ],
)
def test_every_certificate_finding_stays_200(
    client: TestClient,
    path: str,
    kind: ErrorKind,
    expected_hostname_verified: bool | None,
) -> None:
    """Findings keep CheckResponse, metadata and tri-state, with public wording."""
    assert set(sorted(CERTIFICATE_ERROR_KINDS)) == {
        "certificate_invalid",
        "expired",
        "hostname_mismatch",
    }
    fake = CheckResult(
        hostname="example.com",
        verified=False,
        hostname_verified=expected_hostname_verified,
        subject="CN=STRUCTURED_SUBJECT",
        issuer="O=STRUCTURED_ISSUER",
        not_before=datetime(2020, 1, 1, tzinfo=UTC),
        not_after=datetime(2021, 1, 1, tzinfo=UTC),
        days_remaining=-1800,
        error=CheckError(kind=kind, message=SYNTHETIC_FINDING_DIAGNOSTIC),
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post(path, json={"hostname": "example.com"})

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert set(body) == {
        "hostname",
        "verified",
        "hostname_verified",
        "subject",
        "issuer",
        "not_before",
        "not_after",
        "days_remaining",
        "error",
    }
    assert body["hostname"] == "example.com"
    assert body["verified"] is False
    assert body["hostname_verified"] is expected_hostname_verified
    assert body["subject"] == "CN=STRUCTURED_SUBJECT"
    assert body["issuer"] == "O=STRUCTURED_ISSUER"
    assert body["not_before"].startswith("2020-01-01T00:00:00")
    assert body["not_after"].startswith("2021-01-01T00:00:00")
    assert body["days_remaining"] == -1800
    assert body["error"] == {
        "kind": kind,
        "message": EXPECTED_PUBLIC_MESSAGES[kind],
    }
    assert "details" not in body["error"]
    assert SYNTHETIC_FINDING_DIAGNOSTIC not in response.text
    for marker in FINDING_DIAGNOSTIC_MARKERS:
        assert marker not in response.text
    assert fake.error is not None
    assert fake.error.kind == kind
    assert fake.error.message == SYNTHETIC_FINDING_DIAGNOSTIC


def test_infrastructure_failure_uses_the_error_envelope(client: TestClient) -> None:
    fake = CheckResult(
        hostname="example.com",
        error=CheckError(kind="dns_failure", message=SYNTHETIC_RAW_DIAGNOSTIC),
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post("/v1/check", json={"hostname": "example.com"})

    assert response.status_code == 502
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "error": {
            "kind": "dns_failure",
            "message": "DNS resolution failed",
            "details": None,
        }
    }
    for marker in RAW_DIAGNOSTIC_MARKERS:
        assert marker not in response.text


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
        error=CheckError(kind="blocked_destination", message=SYNTHETIC_RAW_DIAGNOSTIC),
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post("/check", json={"hostname": "localhost"})

    assert response.status_code == 403
    assert response.json() == {
        "error": {
            "kind": "blocked_destination",
            "message": "destination is not permitted",
            "details": None,
        }
    }
    assert set(response.json()) == {"error"}


def test_cache_control_is_no_store_on_inspection_responses(client: TestClient) -> None:
    verified = CheckResult(hostname="example.com", verified=True, hostname_verified=True)
    blocked = CheckResult(
        hostname="localhost",
        error=CheckError(kind="blocked_destination", message=SYNTHETIC_RAW_DIAGNOSTIC),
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
        for status in (
            "400",
            "403",
            "404",
            "405",
            "413",
            "422",
            "429",
            "500",
            "502",
            "503",
            "504",
        ):
            ref = responses[status]["content"]["application/json"]["schema"]["$ref"]
            assert ref.endswith("/ErrorEnvelope"), f"{path} {status} documents {ref}"
        assert str(MAX_BODY_SIZE_BYTES) in responses["413"]["description"]
        for status in ("429", "503"):
            header = responses[status]["headers"]["Retry-After"]
            assert header["schema"]["type"] == "integer"
            assert header["schema"]["minimum"] == 1
            assert "suggested retry delay" in header["description"].lower()
        for status in ("400", "403", "404", "405", "413", "422", "500", "502", "504"):
            assert "Retry-After" not in responses[status].get("headers", {})


@pytest.mark.parametrize("path", ["/v1/check", "/check"])
def test_invalidly_encoded_json_body_returns_400_http_error(client: TestClient, path: str) -> None:
    with patch("app.main.check_certificate") as mock_check:
        response = client.post(
            path,
            content=b"\xff",
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == 400
    assert response.json() == {
        "error": {
            "kind": "http_error",
            "message": "request failed",
            "details": None,
        }
    }
    assert response.headers.get_list("cache-control") == ["no-store"]
    assert response.headers.get_list("retry-after") == []
    assert mock_check.call_count == 0


@pytest.mark.parametrize("path", ["/v1/check", "/check"])
def test_dns_capacity_exceeded_returns_capacity_retry_after(client: TestClient, path: str) -> None:
    message = (
        "DNS subsystem at capacity (32 concurrent calls); resolver.internal.example 10.23.45.67"
    )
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
            "message": "DNS resolution capacity exhausted; retry shortly",
            "details": None,
        }
    }
    assert response.headers["cache-control"] == "no-store"
    retry_after = response.headers["retry-after"]
    assert re.fullmatch(r"[1-9][0-9]*", retry_after)
    assert retry_after == str(CONCURRENCY_RETRY_AFTER_SECONDS)
    assert "32 concurrent calls" not in response.text
    assert "10.23.45.67" not in response.text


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
    message = f"SYNTHETIC_{kind}_INTERNAL 10.23.45.67 resolver.internal.example"
    fake = CheckResult(
        hostname="example.com",
        error=CheckError(kind=kind, message=message),
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post(path, json={"hostname": "example.com"})

    assert response.status_code == expected_status
    assert response.json() == {
        "error": {
            "kind": kind,
            "message": EXPECTED_PUBLIC_MESSAGES[kind],
            "details": None,
        }
    }
    assert response.headers["cache-control"] == "no-store"
    assert "retry-after" not in response.headers
    assert message not in response.text


def test_openapi_marks_only_the_legacy_path_deprecated(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    assert spec["paths"]["/check"]["post"].get("deprecated") is True
    assert not spec["paths"]["/v1/check"]["post"].get("deprecated", False)
