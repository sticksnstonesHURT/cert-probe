"""Integration: HTTP contract and reverse-proxy behaviour through Caddy.

Three kinds of assertion live here:

* the contract holds end to end through a real proxy (status, envelope, headers);
* with an explicitly trusted proxy, two distinct clients get separate rate-limit
  buckets and a spoofed ``X-Forwarded-For`` earns nothing;
* on the default configuration, forwarded headers from an untrusted peer are ignored,
  so both clients collapse onto the proxy's address.

The two identity tests are the same experiment under different trust settings, which
is what makes the pair meaningful: the default case proves the header is not blindly
trusted, and the trusted case proves it is read from the right place.
"""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest

pytestmark = pytest.mark.integration

FIXTURE_HOSTNAME = "tls-fixture"
VALID_CERTIFICATE = "valid.pem"
PAYLOAD = {"hostname": FIXTURE_HOSTNAME}
SPOOFED_CLIENT = "203.0.113.9"


@pytest.fixture(scope="module")
def valid_certificate(set_fixture_cert: Callable[[str], None]) -> None:
    """Leave the fixture presenting a certificate that verifies."""
    set_fixture_cert(VALID_CERTIFICATE)


# --- contract through the proxy ---


def test_valid_certificate_through_the_proxy(proxy: httpx.Client, valid_certificate: None) -> None:
    response = proxy.post("/v1/check", json=PAYLOAD)

    assert response.status_code == 200
    body = response.json()
    assert body["verified"] is True
    assert body["hostname_verified"] is True
    assert body["error"] is None
    assert body["hostname"] == FIXTURE_HOSTNAME
    assert response.headers["cache-control"] == "no-store"
    assert len(response.headers["x-request-id"]) == 32
    assert response.headers["x-frame-options"] == "DENY"


def test_deprecated_alias_matches_the_canonical_path(
    proxy: httpx.Client, valid_certificate: None
) -> None:
    canonical = proxy.post("/v1/check", json=PAYLOAD)
    legacy = proxy.post("/check", json=PAYLOAD)

    assert canonical.status_code == legacy.status_code == 200
    assert canonical.json() == legacy.json()


def test_private_destination_is_still_blocked_through_the_proxy(
    proxy: httpx.Client, valid_certificate: None
) -> None:
    """PUBLIC_ONLY must survive the proxy hop as well as the direct path."""
    response = proxy.post("/v1/check", json={"hostname": "localhost"})

    assert response.status_code == 403
    body = response.json()
    assert set(body) == {"error"}
    assert body["error"]["kind"] == "blocked_destination"
    assert body["error"]["details"] is None


def test_oversized_body_is_rejected_through_the_proxy(
    proxy: httpx.Client, valid_certificate: None
) -> None:
    oversized = b'{"hostname":"' + FIXTURE_HOSTNAME.encode() + b'","pad":"' + b"x" * 9216 + b'"}'

    response = proxy.post(
        "/v1/check", content=oversized, headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 413
    assert response.json()["error"]["kind"] == "payload_too_large"
    assert response.headers["cache-control"] == "no-store"


# --- client identity ---


def test_trusted_proxy_separates_client_identity(
    proxy: httpx.Client,
    client_request: Callable[[str, dict[str, str]], int],
    trusted_api_tight: None,
    valid_certificate: None,
) -> None:
    """One token per client: the second client must still be served."""
    assert proxy.post("/v1/check", json=PAYLOAD).status_code == 200

    limited = proxy.post("/v1/check", json=PAYLOAD)
    assert limited.status_code == 429
    assert limited.json()["error"]["kind"] == "rate_limited"
    assert int(limited.headers["retry-after"]) >= 1

    # Reaches the proxy from the client container, so the API derives a different
    # identity from the proxy's X-Forwarded-For and the request is not limited.
    assert client_request("/v1/check", PAYLOAD) == 200


def test_spoofed_forwarded_for_does_not_earn_a_new_identity(
    proxy: httpx.Client, trusted_api_tight: None, valid_certificate: None
) -> None:
    assert proxy.post("/v1/check", json=PAYLOAD).status_code == 200

    spoofed = proxy.post("/v1/check", json=PAYLOAD, headers={"X-Forwarded-For": SPOOFED_CLIENT})

    # Verified against the pinned image: with no trusted_proxies configured, Caddy
    # discards client-supplied forwarding headers and sets X-Forwarded-For to the
    # immediate peer address, so the spoofed value never reaches the application.
    # The request therefore arrives as the same client and is still limited.
    # See docs/integration-testing.md section 6.
    assert spoofed.status_code == 429
    assert spoofed.json()["error"]["kind"] == "rate_limited"


def test_untrusted_proxy_collapses_client_identity(
    proxy: httpx.Client,
    client_request: Callable[[str, dict[str, str]], int],
    untrusted_api_tight: None,
    valid_certificate: None,
) -> None:
    """Default configuration: forwarded headers from an untrusted peer are ignored.

    Both peers therefore look like the proxy, and the second one is already limited.
    This is the negative control for the trusted test above.
    """
    assert proxy.post("/v1/check", json=PAYLOAD).status_code == 200
    assert client_request("/v1/check", PAYLOAD) == 429
