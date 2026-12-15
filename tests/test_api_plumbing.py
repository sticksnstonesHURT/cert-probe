"""Phase 2 request plumbing: CORS, body limit, request ID, headers, readiness, docs."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from unittest.mock import patch
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from httpx import Response

from app.checker import CheckResult
from app.config import Settings
from app.main import MAX_BODY_SIZE_BYTES, create_app
from app.middleware import REQUEST_ID_HEADER, SECURITY_HEADERS

VERIFIED = CheckResult(hostname="example.com", verified=True, hostname_verified=True)
ALLOWED_ORIGIN = "https://app.example.com"


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(create_app(Settings())) as test_client:
        yield test_client


@pytest.fixture
def cors_client() -> Iterator[TestClient]:
    with TestClient(create_app(Settings(cors_origins=(ALLOWED_ORIGIN,)))) as test_client:
        yield test_client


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

    assert "access-control-allow-origin" not in response.headers


def test_preflight_is_answered_for_an_allowed_origin(cors_client: TestClient) -> None:
    response = cors_client.options(
        "/v1/check",
        headers={
            "Origin": ALLOWED_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == ALLOWED_ORIGIN
    assert "POST" in response.headers["access-control-allow-methods"]
    assert response.headers["access-control-max-age"] == "600"
    # No cookies or credentials are used, so the browser must not send any.
    assert "access-control-allow-credentials" not in response.headers


def test_actual_request_carries_cors_headers(cors_client: TestClient) -> None:
    with patch("app.main.check_certificate", return_value=VERIFIED):
        response = cors_client.post(
            "/v1/check",
            json={"hostname": "example.com"},
            headers={"Origin": ALLOWED_ORIGIN},
        )

    assert response.headers["access-control-allow-origin"] == ALLOWED_ORIGIN
    assert response.headers["access-control-expose-headers"] == "X-Request-ID"


def test_preflight_for_a_disallowed_origin_grants_nothing(cors_client: TestClient) -> None:
    response = cors_client.options(
        "/v1/check",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )

    # Starlette rejects the preflight; the browser treats this as a CORS failure.
    assert "access-control-allow-origin" not in response.headers
    assert response.status_code == 400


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
