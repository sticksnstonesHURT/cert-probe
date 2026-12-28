"""Tests for the structured error envelope and global exception handlers."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import cast, get_args
from unittest.mock import patch
from uuid import UUID

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.checker import CERTIFICATE_ERROR_KINDS, CheckError, CheckResult, ErrorKind
from app.config import Settings
from app.errors import (
    PUBLIC_ENGINE_MESSAGES,
    ErrorEnvelopeKind,
    InspectionErrorKind,
    public_engine_message,
)
from app.main import create_app

EXPECTED_PUBLIC_ENGINE_MESSAGES: dict[ErrorKind, str] = {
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
SYNTHETIC_FINDING_DIAGNOSTIC = (
    "SSL_INTERNAL_XYZ 10.23.45.67 resolver.internal.example "
    "OPENSSL_X509_INTERNAL /srv/internal/app/checker.py"
)
SYNTHETIC_UPSTREAM_DIAGNOSTIC = (
    "DNS_RESOLVER_INTERNAL 10.23.45.67 resolver.internal.example socket.gaierror"
)


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(create_app(Settings())) as c:
        yield c


@pytest.fixture
def client_no_raise() -> Iterator[TestClient]:
    with TestClient(create_app(Settings()), raise_server_exceptions=False) as c:
        yield c


# --- validation errors (422) ---


def test_validation_error_uses_envelope(client: TestClient) -> None:
    response = client.post("/check", json={"hostname": "not a hostname"})

    assert response.status_code == 422
    body = response.json()
    assert set(body.keys()) == {"error"}
    assert body["error"]["kind"] == "validation_error"
    assert body["error"]["message"] == "request body is invalid"
    details = body["error"]["details"]
    assert isinstance(details, list) and details
    for detail in details:
        assert set(detail.keys()) == {"loc", "type", "msg"}
    assert details[0]["loc"] == ["body", "hostname"]


def test_validation_error_strips_pydantic_prefix(client: TestClient) -> None:
    response = client.post("/check", json={"hostname": "https://example.com"})

    assert response.status_code == 422
    msg = response.json()["error"]["details"][0]["msg"]
    assert "Value error, " not in msg
    assert "URL scheme" in msg


def test_extra_field_produces_structured_detail(client: TestClient) -> None:
    response = client.post(
        "/check", json={"hostname": "example.com", "secret_extra_field": "value"}
    )

    assert response.status_code == 422
    body = response.json()
    assert body["error"]["message"] == "request body is invalid"
    details = body["error"]["details"]
    assert all(set(detail.keys()) == {"loc", "type", "msg"} for detail in details)
    assert any(
        detail["loc"] == ["body", "secret_extra_field"] and detail["type"] == "extra_forbidden"
        for detail in details
    )


def test_invalid_label_detail_preserves_caller_input_and_excludes_raw_fields(
    client: TestClient,
) -> None:
    response = client.post("/v1/check", json={"hostname": "-bad-.example.com"})

    assert response.status_code == 422
    body = response.json()
    assert body["error"]["kind"] == "validation_error"
    assert body["error"]["message"] == "request body is invalid"
    details = body["error"]["details"]
    assert len(details) == 1
    detail = details[0]
    assert set(detail.keys()) == {"loc", "type", "msg"}
    assert detail["loc"] == ["body", "hostname"]
    assert detail["type"] == "value_error"
    assert "-bad-" in detail["msg"]
    assert "input" not in detail and "ctx" not in detail


def test_malformed_json_is_a_validation_error_with_structured_detail(
    client: TestClient,
) -> None:
    response = client.post(
        "/check",
        content=b'{"hostname": ',
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 422
    body = response.json()
    assert body["error"]["kind"] == "validation_error"
    assert body["error"]["message"] == "request body is invalid"
    details = body["error"]["details"]
    assert len(details) == 1
    assert set(details[0].keys()) == {"loc", "type", "msg"}
    assert details[0]["loc"] == ["body", 13]
    assert details[0]["type"] == "json_invalid"


# --- routing errors (404, 405) ---


def test_not_found_uses_envelope(client: TestClient) -> None:
    response = client.get("/does-not-exist")

    assert response.status_code == 404
    assert response.json() == {
        "error": {
            "kind": "not_found",
            "message": "resource not found",
            "details": None,
        }
    }


def test_method_not_allowed_uses_envelope(client: TestClient) -> None:
    response = client.get("/check")

    assert response.status_code == 405
    body = response.json()
    assert body["error"]["kind"] == "method_not_allowed"
    assert body["error"]["message"] == "method not allowed"
    assert body["error"]["details"] is None


@pytest.mark.parametrize(
    ("status_code", "detail"),
    [
        (400, "SENSITIVE_INTERNAL_DETAIL host=internal.example 10.23.45.67"),
        (400, "plain detail"),
        (409, {"secret": "INTERNAL_DICT_DETAIL"}),
        (418, ["INTERNAL_LIST_DETAIL", "second item"]),
        (400, ""),
        (400, None),
    ],
)
def test_generic_http_exception_hides_detail(status_code: int, detail: object) -> None:
    application = create_app(Settings())

    @application.get("/test-generic-http-exception")
    def generic_http_exception() -> None:
        raise HTTPException(
            status_code=status_code,
            detail=detail,
            headers={"X-Test-Header": "preserved"},
        )

    with TestClient(application) as test_client:
        response = test_client.get("/test-generic-http-exception")

    assert response.status_code == status_code
    assert response.headers["x-test-header"] == "preserved"
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "error": {
            "kind": "http_error",
            "message": "request failed",
            "details": None,
        }
    }
    assert "SENSITIVE_INTERNAL_DETAIL" not in response.text
    assert "INTERNAL_DICT_DETAIL" not in response.text
    assert "INTERNAL_LIST_DETAIL" not in response.text


# --- unhandled exceptions (500) ---


def test_internal_error_hides_traceback(client_no_raise: TestClient) -> None:
    with patch("app.main.check_certificate", side_effect=RuntimeError("boom")):
        response = client_no_raise.post("/check", json={"hostname": "example.com"})

    assert response.status_code == 500
    assert response.json() == {
        "error": {
            "kind": "internal_error",
            "message": "internal server error; see server logs",
            "details": None,
        }
    }
    text = response.text
    assert "RuntimeError" not in text
    assert "boom" not in text
    assert "Traceback" not in text


def test_internal_error_is_logged_once_with_request_id_and_original_exception(
    client_no_raise: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.ERROR, logger="app.errors")
    with patch("app.main.check_certificate", side_effect=RuntimeError("boom-secret")):
        response = client_no_raise.post(
            "/check",
            json={"hostname": "example.com"},
            headers={"X-Request-ID": "trace-500"},
        )

    assert response.status_code == 500
    assert response.headers["x-request-id"] == "trace-500"
    records = [r for r in caplog.records if r.name == "app.errors"]
    assert len(records) == 1
    message = records[0].getMessage()
    assert "unhandled exception" in message
    assert "POST" in message and "/check" in message
    assert "request_id=trace-500" in message
    exc_info = records[0].exc_info
    assert isinstance(exc_info, tuple)
    exc_type, exc_value, exc_tb = exc_info
    assert exc_type is RuntimeError
    assert isinstance(exc_value, RuntimeError)
    assert str(exc_value) == "boom-secret"
    assert exc_tb is not None


def test_invalid_request_id_is_replaced_and_not_copied_into_exception_log(
    client_no_raise: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    supplied = "not a valid request id"
    caplog.set_level(logging.ERROR, logger="app.errors")
    with patch("app.main.check_certificate", side_effect=RuntimeError("boom")):
        response = client_no_raise.post(
            "/v1/check",
            json={"hostname": "example.com"},
            headers={"X-Request-ID": supplied},
        )

    assert response.status_code == 500
    echoed = response.headers["x-request-id"]
    assert echoed != supplied
    assert UUID(echoed).version == 4
    records = [r for r in caplog.records if r.name == "app.errors"]
    assert len(records) == 1
    message = records[0].getMessage()
    assert f"request_id={echoed}" in message
    assert supplied not in message


def test_default_testclient_propagates_original_unexpected_exception(
    client: TestClient,
) -> None:
    with patch("app.main.check_certificate", side_effect=RuntimeError("propagate-me")):
        with pytest.raises(RuntimeError, match="propagate-me"):
            client.post("/check", json={"hostname": "example.com"})


# --- findings keep CheckResponse; every failure uses the envelope ---


@pytest.mark.parametrize("path", ["/v1/check", "/check"])
@pytest.mark.parametrize(
    ("kind", "expected_hostname_verified", "expected_message"),
    [
        ("expired", None, "certificate has expired"),
        ("hostname_mismatch", False, "certificate does not match the requested hostname"),
        ("certificate_invalid", None, "certificate verification failed"),
    ],
)
def test_certificate_finding_keeps_check_response_shape(
    client: TestClient,
    path: str,
    kind: ErrorKind,
    expected_hostname_verified: bool | None,
    expected_message: str,
) -> None:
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
    assert body["error"] == {"kind": kind, "message": expected_message}
    assert "details" not in body["error"]
    assert SYNTHETIC_FINDING_DIAGNOSTIC not in response.text
    assert fake.error is not None
    assert fake.error.kind == kind
    assert fake.error.message == SYNTHETIC_FINDING_DIAGNOSTIC


def test_upstream_failure_uses_error_envelope(client: TestClient) -> None:
    fake = CheckResult(
        hostname="example.com",
        verified=None,
        error=CheckError(kind="dns_failure", message=SYNTHETIC_UPSTREAM_DIAGNOSTIC),
    )
    with patch("app.main.check_certificate", return_value=fake):
        response = client.post("/check", json={"hostname": "example.com"})

    assert response.status_code == 502
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "error": {
            "kind": "dns_failure",
            "message": "DNS resolution failed",
            "details": None,
        }
    }
    assert SYNTHETIC_UPSTREAM_DIAGNOSTIC not in response.text


def test_public_engine_message_mapping_is_complete_and_exact() -> None:
    all_kinds = set(get_args(ErrorKind))
    assert set(PUBLIC_ENGINE_MESSAGES) == all_kinds
    assert set(EXPECTED_PUBLIC_ENGINE_MESSAGES) == all_kinds
    for kind in all_kinds:
        expected = EXPECTED_PUBLIC_ENGINE_MESSAGES[kind]
        assert expected.strip()
        assert PUBLIC_ENGINE_MESSAGES[kind] == expected
        assert public_engine_message(kind) == expected


def test_public_engine_message_does_not_fall_back_to_raw_diagnostic() -> None:
    with pytest.raises(KeyError):
        public_engine_message(cast(ErrorKind, "unsupported_kind"))


def test_envelope_kind_taxonomy_partitions_error_kind() -> None:
    """Every ErrorKind is either a finding (200) or an envelope kind.

    Adding an ErrorKind without deciding which side it belongs on fails here,
    instead of silently producing an undefined ``error.kind``.
    """
    all_kinds = set(get_args(ErrorKind))
    inspection = set(get_args(InspectionErrorKind))
    envelope = set(get_args(ErrorEnvelopeKind))

    assert inspection | CERTIFICATE_ERROR_KINDS == all_kinds
    assert inspection.isdisjoint(CERTIFICATE_ERROR_KINDS)
    assert envelope.isdisjoint(all_kinds)
