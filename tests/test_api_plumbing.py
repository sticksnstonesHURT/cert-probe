"""Phase 2 request plumbing: CORS, body limit, request ID, headers, readiness, docs."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Iterator
from unittest.mock import patch
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from starlette.datastructures import Headers
from starlette.requests import ClientDisconnect
from starlette.types import Message, Receive, Scope, Send

from app.abuse import CONCURRENCY_RETRY_AFTER_SECONDS
from app.checker import CheckError, CheckResult, ErrorKind
from app.config import Settings
from app.main import MAX_BODY_SIZE_BYTES, create_app
from app.middleware import REQUEST_ID_HEADER, SECURITY_HEADERS, RequestContextMiddleware

SYNTHETIC_PLUMBING_FINDING_DIAGNOSTIC = (
    "SSL_PLUMBING_INTERNAL 10.23.45.67 resolver.internal.example "
    "OpenSSL=X509_VERIFY_FAILED /srv/internal/app/checker.py"
)
VERIFIED = CheckResult(hostname="example.com", verified=True, hostname_verified=True)
EXPIRED_FINDING = CheckResult(
    hostname="expired.example.com",
    verified=False,
    error=CheckError(kind="expired", message=SYNTHETIC_PLUMBING_FINDING_DIAGNOSTIC),
)
HOSTNAME_MISMATCH_FINDING = CheckResult(
    hostname="example.com",
    verified=False,
    hostname_verified=False,
    error=CheckError(kind="hostname_mismatch", message=SYNTHETIC_PLUMBING_FINDING_DIAGNOSTIC),
)
CERTIFICATE_INVALID_FINDING = CheckResult(
    hostname="example.com",
    verified=False,
    hostname_verified=None,
    error=CheckError(kind="certificate_invalid", message=SYNTHETIC_PLUMBING_FINDING_DIAGNOSTIC),
)
ALLOWED_ORIGIN = "https://app.example.com"
DENIED_ORIGIN = "https://denied.example"
EXPECTED_EXPOSED_HEADERS = "Retry-After, X-Request-ID"
CHECK_PATHS = ("/v1/check", "/check")
INTERNAL_ERROR_BODY = {
    "error": {
        "kind": "internal_error",
        "message": "internal server error; see server logs",
        "details": None,
    }
}


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(create_app(Settings())) as test_client:
        yield test_client


@pytest.fixture
def client_no_raise() -> Iterator[TestClient]:
    with TestClient(create_app(Settings()), raise_server_exceptions=False) as test_client:
        yield test_client


@pytest.fixture
def cors_client() -> Iterator[TestClient]:
    with TestClient(create_app(Settings(cors_origins=(ALLOWED_ORIGIN,)))) as test_client:
        yield test_client


@pytest.fixture
def cors_client_no_raise() -> Iterator[TestClient]:
    with TestClient(
        create_app(Settings(cors_origins=(ALLOWED_ORIGIN,))),
        raise_server_exceptions=False,
    ) as test_client:
        yield test_client


@pytest.fixture
def cors_strict_client() -> Iterator[TestClient]:
    settings = Settings(
        cors_origins=(ALLOWED_ORIGIN,),
        rate_limit_per_minute=1,
        rate_limit_burst=1,
        max_concurrent_inspections=1,
    )
    with TestClient(create_app(settings)) as test_client:
        yield test_client


@pytest.fixture
def cors_capacity_client() -> Iterator[TestClient]:
    settings = Settings(cors_origins=(ALLOWED_ORIGIN,), max_concurrent_inspections=1)
    with TestClient(create_app(settings)) as test_client:
        yield test_client


def _assert_single_header(response: Response, name: str, expected: str) -> None:
    assert response.headers.get_list(name) == [expected]


def _assert_cors_exposure(response: Response, allowed: bool) -> None:
    if allowed:
        _assert_single_header(response, "Access-Control-Allow-Origin", ALLOWED_ORIGIN)
        _assert_single_header(response, "Access-Control-Expose-Headers", EXPECTED_EXPOSED_HEADERS)
    else:
        assert response.headers.get_list("Access-Control-Allow-Origin") == []
        assert response.headers.get_list("Access-Control-Expose-Headers") == []


def _assert_single_application_headers(
    response: Response, request_id: str, origin_allowed: bool | None
) -> None:
    _assert_single_header(response, REQUEST_ID_HEADER, request_id)
    _assert_single_header(response, "Cache-Control", "no-store")
    for name, value in SECURITY_HEADERS.items():
        _assert_single_header(response, name, value)
    if origin_allowed is None:
        assert response.headers.get_list("Access-Control-Allow-Origin") == []
        assert response.headers.get_list("Access-Control-Expose-Headers") == []
    else:
        _assert_cors_exposure(response, origin_allowed)


def _assert_positive_retry_after(response: Response, expected: str) -> None:
    retry_after = response.headers["Retry-After"]
    assert re.fullmatch(r"[1-9][0-9]*", retry_after)
    assert response.headers.get_list("Retry-After") == [expected]


# --- security headers ---


def test_security_headers_are_set_on_success(client: TestClient) -> None:
    with patch("app.main.check_certificate", return_value=VERIFIED):
        response = client.post("/v1/check", json={"hostname": "example.com"})

    for name, value in SECURITY_HEADERS.items():
        assert response.headers[name] == value


def test_security_headers_are_set_on_errors_and_probes(client: TestClient) -> None:
    error = client.post("/v1/check", json={"hostname": "127.0.0.1"})
    probe = client.get("/health")

    for response in (error, probe):
        for name, value in SECURITY_HEADERS.items():
            assert response.headers[name] == value


# --- request ID ---


def test_request_id_is_generated_when_absent(client: TestClient) -> None:
    response = client.get("/health")

    generated = response.headers[REQUEST_ID_HEADER]
    assert UUID(generated).version == 4


def test_safe_client_request_id_is_echoed(client: TestClient) -> None:
    response = client.get("/health", headers={REQUEST_ID_HEADER: "trace-1234.ab_c"})

    assert response.headers[REQUEST_ID_HEADER] == "trace-1234.ab_c"


@pytest.mark.parametrize(
    "supplied",
    [
        "contains a space",
        "semicolon;injection",
        "with/slash",
        "x" * 129,  # over the length bound
        "x" * 5000,
    ],
)
def test_unsafe_client_request_id_is_replaced(client: TestClient, supplied: str) -> None:
    """A client must not be able to choose what lands in the log line."""
    response = client.get("/health", headers={REQUEST_ID_HEADER: supplied})

    echoed = response.headers[REQUEST_ID_HEADER]
    assert echoed != supplied
    assert UUID(echoed).version == 4


def test_trailing_newline_in_request_id_is_replaced(client: TestClient) -> None:
    """A ``$``-anchored regex matches before a trailing newline; fullmatch does not.

    "abc\\n" would otherwise be echoed into the response header and written to the
    log line, which is log injection.
    """
    response = client.get("/health", headers={REQUEST_ID_HEADER: "abc\n"})

    echoed = response.headers[REQUEST_ID_HEADER]
    assert echoed != "abc\n"
    assert UUID(echoed).version == 4  # a generated UUID4, not the supplied value


def test_request_id_is_present_on_error_responses(client: TestClient) -> None:
    response = client.post("/v1/check", json={"hostname": "127.0.0.1"})

    assert response.status_code == 422
    assert len(response.headers[REQUEST_ID_HEADER]) == 32


def test_request_id_is_logged_with_the_check(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="app.main")
    with patch("app.main.check_certificate", return_value=VERIFIED):
        client.post(
            "/v1/check",
            json={"hostname": "example.com"},
            headers={REQUEST_ID_HEADER: "abc-123"},
        )

    messages = [r.getMessage() for r in caplog.records if r.getMessage().startswith("check ")]
    assert len(messages) == 1
    assert "request_id=abc-123" in messages[0]


# --- request body limit ---


def _assert_payload_too_large(response: Response) -> None:
    assert response.status_code == 413
    assert response.json() == {
        "error": {
            "kind": "payload_too_large",
            "message": f"request body must not exceed {MAX_BODY_SIZE_BYTES} bytes",
            "details": None,
        }
    }
    # The 413 is a normal API response, so it carries the same instrumentation.
    assert response.headers["cache-control"] == "no-store"
    assert "retry-after" not in response.headers
    assert REQUEST_ID_HEADER in response.headers
    for name, value in SECURITY_HEADERS.items():
        assert response.headers[name] == value


@pytest.mark.parametrize("path", ["/v1/check", "/check"])
def test_oversized_body_returns_the_error_envelope(client: TestClient, path: str) -> None:
    payload = b'{"hostname":"example.com","pad":"' + b"x" * (MAX_BODY_SIZE_BYTES + 1) + b'"}'
    response = client.post(path, content=payload, headers={"Content-Type": "application/json"})

    _assert_payload_too_large(response)


@pytest.mark.parametrize("path", ["/v1/check", "/check"])
def test_chunked_body_over_the_limit_is_rejected(client: TestClient, path: str) -> None:
    """No Content-Length, so the limit must be enforced while streaming."""
    chunk = b"x" * (MAX_BODY_SIZE_BYTES // 2 + 1)
    response = client.post(
        path,
        content=iter([chunk, chunk, chunk, chunk]),
        headers={"Content-Type": "application/json"},
    )

    _assert_payload_too_large(response)


def test_body_within_the_limit_reaches_the_route(client: TestClient) -> None:
    with patch("app.main.check_certificate", return_value=VERIFIED):
        response = client.post("/v1/check", json={"hostname": "example.com"})

    assert response.status_code == 200
    assert response.json()["verified"] is True


# --- readiness ---


def test_ready_reports_ready_while_running(client: TestClient) -> None:
    response = client.get("/ready")

    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_ready_reports_draining_once_shutdown_starts(client: TestClient) -> None:
    client.app.state.ready = False  # type: ignore[attr-defined]

    response = client.get("/ready")

    assert response.status_code == 503
    assert response.json() == {"status": "draining"}
    assert "retry-after" not in response.headers


def test_health_is_unchanged(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


# --- documentation endpoints ---


@pytest.mark.parametrize("path", ["/docs", "/redoc"])
def test_interactive_docs_are_disabled_by_default(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 404


def test_openapi_schema_stays_available_when_docs_are_disabled(client: TestClient) -> None:
    assert client.get("/openapi.json").status_code == 200


@pytest.mark.parametrize("path", ["/docs", "/redoc"])
def test_interactive_docs_can_be_enabled(path: str) -> None:
    with TestClient(create_app(Settings(enable_docs=True))) as enabled:
        assert enabled.get(path).status_code == 200


# --- CORS ---


def test_cors_is_absent_when_not_configured(client: TestClient) -> None:
    response = client.get("/health", headers={"Origin": ALLOWED_ORIGIN})

    assert response.headers.get_list("access-control-allow-origin") == []
    assert response.headers.get_list("access-control-expose-headers") == []


def test_preflight_is_answered_for_an_allowed_origin(cors_client: TestClient) -> None:
    with patch("app.main.check_certificate") as mock_check:
        response = cors_client.options(
            "/v1/check",
            headers={
                "Origin": ALLOWED_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type, x-request-id",
            },
        )

    assert mock_check.call_count == 0
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert response.text == "OK"
    assert response.headers.get_list("access-control-allow-origin") == [ALLOWED_ORIGIN]
    assert set(response.headers["access-control-allow-methods"].split(", ")) == {
        "GET",
        "POST",
        "OPTIONS",
    }
    assert "Content-Type" in response.headers["access-control-allow-headers"]
    assert "X-Request-ID" in response.headers["access-control-allow-headers"]
    assert response.headers.get_list("access-control-max-age") == ["600"]
    # No cookies or credentials are used, so the browser must not send any.
    assert "access-control-allow-credentials" not in response.headers
    assert response.headers.get_list("access-control-expose-headers") == []
    assert response.headers.get_list(REQUEST_ID_HEADER) == []
    for name in SECURITY_HEADERS:
        assert response.headers.get_list(name) == []


def test_actual_request_carries_cors_headers(cors_client: TestClient) -> None:
    with patch("app.main.check_certificate", return_value=VERIFIED):
        response = cors_client.post(
            "/v1/check",
            json={"hostname": "example.com"},
            headers={"Origin": ALLOWED_ORIGIN},
        )

    assert response.headers.get_list("access-control-allow-origin") == [ALLOWED_ORIGIN]
    assert response.headers.get_list("access-control-expose-headers") == [EXPECTED_EXPOSED_HEADERS]


def test_preflight_for_a_disallowed_origin_grants_nothing(cors_client: TestClient) -> None:
    with patch("app.main.check_certificate") as mock_check:
        response = cors_client.options(
            "/v1/check",
            headers={"Origin": DENIED_ORIGIN, "Access-Control-Request-Method": "POST"},
        )

    assert mock_check.call_count == 0
    assert response.status_code == 400
    assert response.headers["content-type"].startswith("text/plain")
    assert response.headers.get_list("access-control-allow-origin") == []
    assert response.headers.get_list("access-control-expose-headers") == []
    assert response.headers.get_list(REQUEST_ID_HEADER) == []
    for name in SECURITY_HEADERS:
        assert response.headers.get_list(name) == []


def test_ordinary_options_without_preflight_headers_follows_normal_routing(
    cors_client: TestClient,
) -> None:
    with patch("app.main.check_certificate") as mock_check:
        response = cors_client.options("/v1/check", headers={"Origin": ALLOWED_ORIGIN})

    assert mock_check.call_count == 0
    assert response.status_code == 405
    assert response.json()["error"]["kind"] == "method_not_allowed"
    _assert_cors_exposure(response, True)
    assert len(response.headers.get_list(REQUEST_ID_HEADER)) == 1
    for name in SECURITY_HEADERS:
        assert response.headers.get_list(name) == [SECURITY_HEADERS[name]]


@pytest.mark.parametrize(
    ("origin", "allowed"),
    [
        (ALLOWED_ORIGIN, True),
        (DENIED_ORIGIN, False),
        (ALLOWED_ORIGIN + ".evil", False),
        ("https://APP.example.com", False),
        (ALLOWED_ORIGIN + "/", False),
        (None, False),
    ],
)
def test_origin_allowlist_is_exact(
    cors_client: TestClient, origin: str | None, allowed: bool
) -> None:
    headers = {} if origin is None else {"Origin": origin}
    with patch("app.main.check_certificate", return_value=VERIFIED):
        response = cors_client.post("/v1/check", json={"hostname": "example.com"}, headers=headers)

    assert response.status_code == 200
    _assert_cors_exposure(response, allowed)
    assert response.headers.get_list("Retry-After") == []


@pytest.mark.parametrize(
    ("first", "second", "allowed"),
    [(ALLOWED_ORIGIN, DENIED_ORIGIN, True), (DENIED_ORIGIN, ALLOWED_ORIGIN, False)],
)
def test_duplicate_origin_headers_use_first_value_consistently(
    cors_client: TestClient, first: str, second: str, allowed: bool
) -> None:
    with patch("app.main.check_certificate", return_value=VERIFIED):
        response = cors_client.post(
            "/v1/check",
            json={"hostname": "example.com"},
            headers=[
                ("Origin", first),
                ("Origin", second),
                (REQUEST_ID_HEADER, "dup-origin"),
            ],
        )

    assert response.status_code == 200
    _assert_single_application_headers(response, "dup-origin", allowed)


def test_oversized_request_is_still_visible_to_cors(cors_client: TestClient) -> None:
    """The body limit sits inside CORS, so the 413 keeps its CORS headers."""
    payload = b"x" * (MAX_BODY_SIZE_BYTES + 1)
    response = cors_client.post(
        "/v1/check",
        content=payload,
        headers={"Content-Type": "application/json", "Origin": ALLOWED_ORIGIN},
    )

    assert response.status_code == 413
    assert response.headers["access-control-allow-origin"] == ALLOWED_ORIGIN
    assert response.headers.get_list("access-control-expose-headers") == [EXPECTED_EXPOSED_HEADERS]


# --- unexpected application 500 ---


@pytest.mark.parametrize("path", CHECK_PATHS)
def test_unexpected_500_has_generic_envelope_and_application_headers(
    client_no_raise: TestClient, path: str
) -> None:
    with patch("app.main.check_certificate", side_effect=RuntimeError("boom-secret")):
        response = client_no_raise.post(
            path,
            json={"hostname": "example.com"},
            headers={REQUEST_ID_HEADER: "trace-500"},
        )

    assert response.status_code == 500
    assert response.json() == INTERNAL_ERROR_BODY
    assert "boom-secret" not in response.text
    assert "RuntimeError" not in response.text
    assert "Traceback" not in response.text
    _assert_single_application_headers(response, "trace-500", None)
    assert response.headers.get_list("Retry-After") == []


@pytest.mark.parametrize("path", CHECK_PATHS)
@pytest.mark.parametrize("supplied", [None, "bad id", "x" * 129])
def test_unexpected_500_replaces_missing_or_invalid_request_id(
    client_no_raise: TestClient, path: str, supplied: str | None
) -> None:
    headers = {} if supplied is None else {REQUEST_ID_HEADER: supplied}
    with patch("app.main.check_certificate", side_effect=RuntimeError("boom")):
        response = client_no_raise.post(
            path,
            json={"hostname": "example.com"},
            headers=headers,
        )

    assert response.status_code == 500
    assert response.json() == INTERNAL_ERROR_BODY
    echoed = response.headers[REQUEST_ID_HEADER]
    if supplied is not None:
        assert echoed != supplied
    assert UUID(echoed).version == 4
    _assert_single_application_headers(response, echoed, None)


@pytest.mark.parametrize("path", CHECK_PATHS)
@pytest.mark.parametrize(
    ("origin", "allowed"),
    [(ALLOWED_ORIGIN, True), (DENIED_ORIGIN, False)],
)
def test_unexpected_500_cors_allowed_and_denied_headers(
    cors_client_no_raise: TestClient, path: str, origin: str, allowed: bool
) -> None:
    with patch("app.main.check_certificate", side_effect=RuntimeError("boom-secret")):
        response = cors_client_no_raise.post(
            path,
            json={"hostname": "example.com"},
            headers={"Origin": origin, REQUEST_ID_HEADER: "trace-500-cors"},
        )

    assert response.status_code == 500
    assert response.json() == INTERNAL_ERROR_BODY
    assert "boom-secret" not in response.text
    _assert_single_application_headers(response, "trace-500-cors", allowed)
    assert response.headers.get_list("Retry-After") == []


# --- CORS exposure and retry visibility ---


@pytest.mark.parametrize("path", CHECK_PATHS)
@pytest.mark.parametrize(
    ("origin", "allowed"),
    [(ALLOWED_ORIGIN, True), (DENIED_ORIGIN, False)],
)
def test_rate_limit_response_exposes_retry_headers_only_for_allowed_origin(
    cors_strict_client: TestClient, path: str, origin: str, allowed: bool
) -> None:
    headers = {"Origin": origin}
    with patch("app.main.check_certificate", return_value=VERIFIED):
        first = cors_strict_client.post(path, json={"hostname": "example.com"}, headers=headers)
        limited = cors_strict_client.post(path, json={"hostname": "example.com"}, headers=headers)

    assert first.status_code == 200
    assert limited.status_code == 429
    assert limited.json() == {
        "error": {"kind": "rate_limited", "message": "too many requests", "details": None}
    }
    _assert_cors_exposure(limited, allowed)
    _assert_positive_retry_after(limited, "60")


@pytest.mark.parametrize("path", CHECK_PATHS)
@pytest.mark.parametrize(
    ("origin", "allowed"),
    [(ALLOWED_ORIGIN, True), (DENIED_ORIGIN, False)],
)
def test_dns_capacity_response_exposes_retry_headers_only_for_allowed_origin(
    cors_client: TestClient, path: str, origin: str, allowed: bool
) -> None:
    message = "SYNTHETIC_DNS_CAPACITY 32 concurrent calls 10.23.45.67 resolver.internal.example"
    fake = CheckResult(
        hostname="example.com",
        error=CheckError(kind="dns_capacity_exceeded", message=message),
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = cors_client.post(
            path, json={"hostname": "example.com"}, headers={"Origin": origin}
        )

    assert response.status_code == 503
    assert response.json() == {
        "error": {
            "kind": "dns_capacity_exceeded",
            "message": "DNS resolution capacity exhausted; retry shortly",
            "details": None,
        }
    }
    assert message not in response.text
    _assert_cors_exposure(response, allowed)
    _assert_positive_retry_after(response, str(CONCURRENCY_RETRY_AFTER_SECONDS))


@pytest.mark.parametrize("path", CHECK_PATHS)
@pytest.mark.parametrize(
    ("origin", "allowed"),
    [(ALLOWED_ORIGIN, True), (DENIED_ORIGIN, False)],
)
def test_inspection_capacity_response_exposes_retry_headers_only_for_allowed_origin(
    cors_capacity_client: TestClient, path: str, origin: str, allowed: bool
) -> None:
    guard = cors_capacity_client.app.state.concurrency  # type: ignore[attr-defined]
    assert guard.try_acquire() is True
    try:
        with patch("app.main.check_certificate", return_value=VERIFIED):
            response = cors_capacity_client.post(
                path, json={"hostname": "example.com"}, headers={"Origin": origin}
            )
    finally:
        guard.release()

    assert response.status_code == 503
    assert response.json() == {
        "error": {
            "kind": "capacity_exceeded",
            "message": "inspection capacity exhausted; retry shortly",
            "details": None,
        }
    }
    _assert_cors_exposure(response, allowed)
    _assert_positive_retry_after(response, str(CONCURRENCY_RETRY_AFTER_SECONDS))


@pytest.mark.parametrize("path", CHECK_PATHS)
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
def test_non_retry_failures_preserve_no_retry_after_with_allowed_origin(
    cors_client: TestClient, path: str, kind: ErrorKind, expected_status: int
) -> None:
    fake = CheckResult(hostname="example.com", error=CheckError(kind=kind, message="x"))
    with patch("app.main.check_certificate", return_value=fake):
        response = cors_client.post(
            path,
            json={"hostname": "example.com"},
            headers={"Origin": ALLOWED_ORIGIN},
        )

    assert response.status_code == expected_status
    assert response.headers.get_list("Retry-After") == []
    _assert_cors_exposure(response, True)


def test_draining_readiness_preserves_no_retry_after_with_allowed_origin(
    cors_client: TestClient,
) -> None:
    cors_client.app.state.ready = False  # type: ignore[attr-defined]
    response = cors_client.get("/ready", headers={"Origin": ALLOWED_ORIGIN})

    assert response.status_code == 503
    assert response.json() == {"status": "draining"}
    assert response.headers.get_list("Retry-After") == []
    _assert_cors_exposure(response, True)


# --- duplicate header prevention ---


@pytest.mark.parametrize("path", CHECK_PATHS)
@pytest.mark.parametrize(
    ("origin", "allowed"),
    [(ALLOWED_ORIGIN, True), (DENIED_ORIGIN, False)],
)
@pytest.mark.parametrize(
    ("result", "expected_message"),
    [
        (VERIFIED, None),
        (EXPIRED_FINDING, "certificate has expired"),
        (HOSTNAME_MISMATCH_FINDING, "certificate does not match the requested hostname"),
        (CERTIFICATE_INVALID_FINDING, "certificate verification failed"),
    ],
    ids=["verified", "expired-finding", "hostname-mismatch", "certificate-invalid"],
)
def test_single_headers_on_successful_inspection(
    cors_client: TestClient,
    path: str,
    origin: str,
    allowed: bool,
    result: CheckResult,
    expected_message: str | None,
) -> None:
    with patch("app.main.check_certificate", return_value=result):
        response = cors_client.post(
            path,
            json={"hostname": "example.com"},
            headers={"Origin": origin, REQUEST_ID_HEADER: "trace-200"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["verified"] is result.verified
    if result.error is None:
        assert expected_message is None
        assert body["error"] is None
    else:
        assert body["error"] == {"kind": result.error.kind, "message": expected_message}
        assert SYNTHETIC_PLUMBING_FINDING_DIAGNOSTIC not in response.text
    _assert_single_application_headers(response, "trace-200", allowed)
    assert response.headers.get_list("Retry-After") == []


@pytest.mark.parametrize("path", CHECK_PATHS)
@pytest.mark.parametrize(
    ("origin", "allowed"),
    [(ALLOWED_ORIGIN, True), (DENIED_ORIGIN, False)],
)
def test_single_headers_on_fixed_length_413(
    cors_client: TestClient, path: str, origin: str, allowed: bool
) -> None:
    payload = b'{"hostname":"example.com","pad":"' + b"x" * (MAX_BODY_SIZE_BYTES + 1) + b'"}'
    response = cors_client.post(
        path,
        content=payload,
        headers={
            "Content-Type": "application/json",
            "Origin": origin,
            REQUEST_ID_HEADER: "trace-413-fixed",
        },
    )

    _assert_payload_too_large(response)
    _assert_single_application_headers(response, "trace-413-fixed", allowed)


@pytest.mark.parametrize("path", CHECK_PATHS)
@pytest.mark.parametrize(
    ("origin", "allowed"),
    [(ALLOWED_ORIGIN, True), (DENIED_ORIGIN, False)],
)
def test_single_headers_on_streamed_413(
    cors_client: TestClient, path: str, origin: str, allowed: bool
) -> None:
    chunk = b"x" * (MAX_BODY_SIZE_BYTES // 2 + 1)
    response = cors_client.post(
        path,
        content=iter([chunk, chunk, chunk, chunk]),
        headers={
            "Content-Type": "application/json",
            "Origin": origin,
            REQUEST_ID_HEADER: "trace-413-chunked",
        },
    )

    _assert_payload_too_large(response)
    _assert_single_application_headers(response, "trace-413-chunked", allowed)


# --- ASGI response and cancellation safety ---


def _http_scope(
    *,
    method: str = "POST",
    path: str = "/v1/check",
    headers: list[tuple[bytes, bytes]] | None = None,
) -> Scope:
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "root_path": "",
        "headers": headers or [],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }


def test_request_context_before_start_sends_one_generic_500_and_propagates() -> None:
    async def downstream(scope: Scope, receive: Receive, send: Send) -> None:
        raise RuntimeError("original failure")

    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    middleware = RequestContextMiddleware(downstream)
    with pytest.raises(RuntimeError, match="original failure"):
        asyncio.run(
            middleware(_http_scope(headers=[(b"x-request-id", b"trace-asgi")]), receive, send)
        )

    starts = [m for m in messages if m["type"] == "http.response.start"]
    assert len(starts) == 1
    assert starts[0]["status"] == 500
    headers = Headers(raw=starts[0]["headers"])
    assert headers.getlist(REQUEST_ID_HEADER) == ["trace-asgi"]
    for name, value in SECURITY_HEADERS.items():
        assert headers.getlist(name) == [value]
    assert headers.getlist("Cache-Control") == ["no-store"]
    assert headers.getlist("Retry-After") == []
    bodies = [m for m in messages if m["type"] == "http.response.body"]
    assert len(bodies) == 1
    assert json.loads(bodies[0]["body"]) == INTERNAL_ERROR_BODY


def test_request_context_after_start_propagates_without_replacement_response() -> None:
    async def downstream(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        raise RuntimeError("after start")

    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    middleware = RequestContextMiddleware(downstream)
    with pytest.raises(RuntimeError, match="after start"):
        asyncio.run(middleware(_http_scope(), receive, send))

    assert len(messages) == 1
    assert messages[0]["type"] == "http.response.start"
    assert messages[0]["status"] == 200


def test_request_context_send_start_failure_propagates_without_replacement() -> None:
    async def downstream(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})

    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    send_calls: list[Message] = []

    async def failing_send(message: Message) -> None:
        send_calls.append(message)
        raise OSError("transport gone")

    middleware = RequestContextMiddleware(downstream)
    with pytest.raises(OSError, match="transport gone"):
        asyncio.run(middleware(_http_scope(), receive, failing_send))

    assert len(send_calls) == 1
    assert send_calls[0]["type"] == "http.response.start"


def test_request_context_propagates_cancellation_without_500() -> None:
    async def downstream(scope: Scope, receive: Receive, send: Send) -> None:
        raise asyncio.CancelledError()

    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    middleware = RequestContextMiddleware(downstream)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(middleware(_http_scope(), receive, send))

    assert messages == []


def test_request_context_preserves_client_disconnect_without_500() -> None:
    async def downstream(scope: Scope, receive: Receive, send: Send) -> None:
        raise ClientDisconnect()

    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    middleware = RequestContextMiddleware(downstream)
    with pytest.raises(ClientDisconnect):
        asyncio.run(middleware(_http_scope(), receive, send))

    assert messages == []


def test_full_stack_emits_one_response_when_outer_exception_handler_runs() -> None:
    settings = Settings(cors_origins=(ALLOWED_ORIGIN,))
    application = create_app(settings)
    application.state.settings = settings
    body = b'{"hostname":"example.com"}'
    sent = False

    async def receive() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    scope = _http_scope(
        headers=[
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"origin", ALLOWED_ORIGIN.encode("ascii")),
            (b"x-request-id", b"stack-500"),
        ]
    )
    with patch("app.main.check_certificate", side_effect=RuntimeError("stack boom")):
        with pytest.raises(RuntimeError, match="stack boom"):
            asyncio.run(application(scope, receive, send))

    starts = [m for m in messages if m["type"] == "http.response.start"]
    assert len(starts) == 1
    assert starts[0]["status"] == 500
    headers = Headers(raw=starts[0]["headers"])
    assert headers.getlist(REQUEST_ID_HEADER) == ["stack-500"]
    for name, value in SECURITY_HEADERS.items():
        assert headers.getlist(name) == [value]
    assert headers.getlist("Cache-Control") == ["no-store"]
    assert headers.getlist("Access-Control-Allow-Origin") == [ALLOWED_ORIGIN]
    assert headers.getlist("Access-Control-Expose-Headers") == [EXPECTED_EXPOSED_HEADERS]
    bodies = [m for m in messages if m["type"] == "http.response.body"]
    assert len(bodies) == 1
    assert json.loads(bodies[0]["body"]) == INTERNAL_ERROR_BODY
