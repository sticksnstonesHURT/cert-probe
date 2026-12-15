"""Phase 3 abuse controls: token-bucket rate limiting and inspection concurrency."""

from __future__ import annotations

import re
from collections.abc import Iterator
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.abuse import (
    CONCURRENCY_RETRY_AFTER_SECONDS,
    ConcurrencyGuard,
    TokenBucketLimiter,
)
from app.checker import CheckResult
from app.config import Settings
from app.main import create_app
from app.middleware import SECURITY_HEADERS

VERIFIED = CheckResult(hostname="example.com", verified=True, hostname_verified=True)
PAYLOAD = {"hostname": "example.com"}


# --- token bucket ---


def test_burst_is_consumed_then_requests_are_rejected() -> None:
    limiter = TokenBucketLimiter(per_minute=60, burst=3)

    allowed = [limiter.check("ip", now=0.0).allowed for _ in range(3)]

    assert allowed == [True, True, True]
    rejected = limiter.check("ip", now=0.0)
    assert rejected.allowed is False
    assert rejected.retry_after >= 1


def test_tokens_refill_at_the_configured_rate() -> None:
    limiter = TokenBucketLimiter(per_minute=60, burst=1)  # one token per second

    assert limiter.check("ip", now=0.0).allowed is True
    assert limiter.check("ip", now=0.0).allowed is False
    assert limiter.check("ip", now=1.0).allowed is True


def test_retry_after_reflects_the_refill_rate() -> None:
    limiter = TokenBucketLimiter(per_minute=6, burst=1)  # 0.1 tokens per second
    limiter.check("ip", now=0.0)

    assert limiter.check("ip", now=0.0).retry_after == 10


def test_keys_have_independent_buckets() -> None:
    limiter = TokenBucketLimiter(per_minute=60, burst=1)

    assert limiter.check("first", now=0.0).allowed is True
    assert limiter.check("first", now=0.0).allowed is False
    assert limiter.check("second", now=0.0).allowed is True


def test_a_backwards_clock_does_not_mint_tokens() -> None:
    limiter = TokenBucketLimiter(per_minute=60, burst=1)
    limiter.check("ip", now=10.0)

    assert limiter.check("ip", now=0.0).allowed is False


def test_tracked_clients_are_bounded() -> None:
    limiter = TokenBucketLimiter(per_minute=60, burst=1, max_clients=2)

    for key in ("a", "b", "c"):
        limiter.check(key, now=0.0)

    assert limiter.tracked_clients == 2


# --- concurrency guard ---


def test_guard_refuses_beyond_the_limit() -> None:
    guard = ConcurrencyGuard(2)

    assert guard.try_acquire() is True
    assert guard.try_acquire() is True
    assert guard.try_acquire() is False


def test_guard_releases_slots() -> None:
    guard = ConcurrencyGuard(1)

    assert guard.try_acquire() is True
    assert guard.in_flight == 1
    guard.release()
    assert guard.in_flight == 0
    assert guard.try_acquire() is True


def test_guard_refuses_to_release_a_slot_it_does_not_hold() -> None:
    """An unpaired release must raise, not drive the counter negative."""
    guard = ConcurrencyGuard(2)

    with pytest.raises(RuntimeError, match="without a matching acquire"):
        guard.release()

    assert guard.in_flight == 0


def test_guard_only_raises_once_the_held_slots_are_exhausted() -> None:
    guard = ConcurrencyGuard(2)
    guard.try_acquire()
    guard.release()

    with pytest.raises(RuntimeError, match="without a matching acquire"):
        guard.release()

    assert guard.in_flight == 0


# --- endpoint behaviour ---


@pytest.fixture
def strict_client() -> Iterator[TestClient]:
    """One token of burst and one inspection slot, so request two trips either control."""
    settings = Settings(
        rate_limit_per_minute=1,
        rate_limit_burst=1,
        max_concurrent_inspections=1,
    )
    with TestClient(create_app(settings)) as client:
        yield client


@pytest.mark.parametrize("path", ["/v1/check", "/check"])
def test_rate_limit_rejection_uses_the_error_envelope(strict_client: TestClient, path: str) -> None:
    with patch("app.main.check_certificate", return_value=VERIFIED):
        first = strict_client.post(path, json=PAYLOAD)
        limited = strict_client.post(path, json=PAYLOAD)

    assert first.status_code == 200
    assert limited.status_code == 429
    assert limited.json() == {
        "error": {"kind": "rate_limited", "message": "too many requests", "details": None}
    }
    # 1 request/minute and a one-token bucket: the wait is a whole minute.
    assert limited.headers["retry-after"] == "60"
    assert re.fullmatch(r"[1-9][0-9]*", limited.headers["retry-after"])
    # The Phase 1 and Phase 2 guarantees still hold on this response.
    assert limited.headers["cache-control"] == "no-store"
    assert len(limited.headers["x-request-id"]) == 32
    assert limited.headers["x-content-type-options"] == "nosniff"
    assert limited.headers["x-frame-options"] == "DENY"


def test_legacy_alias_is_rate_limited_too(strict_client: TestClient) -> None:
    with patch("app.main.check_certificate", return_value=VERIFIED):
        strict_client.post("/v1/check", json=PAYLOAD)
        limited = strict_client.post("/check", json=PAYLOAD)

    assert limited.status_code == 429
    assert limited.json()["error"]["kind"] == "rate_limited"


def test_probes_are_not_rate_limited(strict_client: TestClient) -> None:
    with patch("app.main.check_certificate", return_value=VERIFIED):
        strict_client.post("/v1/check", json=PAYLOAD)
        blocked = strict_client.post("/v1/check", json=PAYLOAD)

    assert blocked.status_code == 429
    assert strict_client.get("/health").status_code == 200
    assert strict_client.get("/ready").status_code == 200
    assert strict_client.get("/openapi.json").status_code == 200


@pytest.mark.parametrize("path", ["/v1/check", "/check"])
def test_capacity_rejection_uses_the_error_envelope(strict_client: TestClient, path: str) -> None:
    guard: ConcurrencyGuard = strict_client.app.state.concurrency  # type: ignore[attr-defined]
    assert guard.try_acquire() is True  # stand in for an inspection already running
    try:
        with patch("app.main.check_certificate", return_value=VERIFIED):
            response = strict_client.post(path, json=PAYLOAD)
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
    assert re.fullmatch(r"[1-9][0-9]*", response.headers["retry-after"])
    assert response.headers["retry-after"] == str(CONCURRENCY_RETRY_AFTER_SECONDS)
    assert response.headers["cache-control"] == "no-store"


def test_slot_is_released_after_a_successful_inspection() -> None:
    """With a single slot, sequential requests can only pass if release happens."""
    settings = Settings(rate_limit_burst=10, max_concurrent_inspections=1)
    with TestClient(create_app(settings)) as client:
        with patch("app.main.check_certificate", return_value=VERIFIED):
            statuses = [client.post("/v1/check", json=PAYLOAD).status_code for _ in range(3)]
        assert statuses == [200, 200, 200]
        assert client.app.state.concurrency.in_flight == 0  # type: ignore[attr-defined]


@pytest.mark.parametrize("path", ["/v1/check", "/check"])
def test_slot_is_released_when_the_inspection_raises(path: str) -> None:
    """The finally block must run when the handler fails, not only when it returns."""
    settings = Settings(rate_limit_burst=10, max_concurrent_inspections=1)
    app = create_app(settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        with patch("app.main.check_certificate", side_effect=RuntimeError("boom")):
            failed = client.post(path, json=PAYLOAD, headers={"X-Request-ID": "slot-500"})
        assert failed.status_code == 500
        assert failed.json() == {
            "error": {
                "kind": "internal_error",
                "message": "internal server error; see server logs",
                "details": None,
            }
        }
        assert failed.headers.get_list("x-request-id") == ["slot-500"]
        assert failed.headers.get_list("cache-control") == ["no-store"]
        for name, value in SECURITY_HEADERS.items():
            assert failed.headers.get_list(name) == [value]
        assert client.app.state.concurrency.in_flight == 0  # type: ignore[attr-defined]

        with patch("app.main.check_certificate", return_value=VERIFIED):
            recovered = client.post(path, json=PAYLOAD)
        assert recovered.status_code == 200
        assert client.app.state.concurrency.in_flight == 0  # type: ignore[attr-defined]


def test_forwarded_for_header_does_not_earn_a_second_bucket(
    strict_client: TestClient,
) -> None:
    """The header is never parsed by the application; the peer address is used.

    (uvicorn's proxy-header middleware is what may rewrite the peer address, and only
    for listed trusted proxies.)
    """
    with patch("app.main.check_certificate", return_value=VERIFIED):
        strict_client.post("/v1/check", json=PAYLOAD)
        spoofed = strict_client.post(
            "/v1/check",
            json=PAYLOAD,
            headers={"X-Forwarded-For": "203.0.113.9"},
        )

    assert spoofed.status_code == 429


def test_distinct_peers_get_independent_buckets() -> None:
    settings = Settings(rate_limit_per_minute=1, rate_limit_burst=1)
    app = create_app(settings)
    with patch("app.main.check_certificate", return_value=VERIFIED):
        with TestClient(app, client=("198.51.100.7", 5000)) as first_peer:
            assert first_peer.post("/v1/check", json=PAYLOAD).status_code == 200
            assert first_peer.post("/v1/check", json=PAYLOAD).status_code == 429

        with TestClient(app, client=("198.51.100.8", 5000)) as second_peer:
            assert second_peer.post("/v1/check", json=PAYLOAD).status_code == 200
