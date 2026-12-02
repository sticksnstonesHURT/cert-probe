"""Integration: the four certificate scenarios through the real TLS engine.

Each case swaps the fixture certificate, which means recreating the fixture
container: ``tests/fixture/server.py`` loads its chain once, before the accept loop.
All cases use the single hostname/IP pair the test-mode SSRF exemption allows.
"""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest

pytestmark = pytest.mark.integration

FIXTURE_HOSTNAME = "tls-fixture"

#: certificate file, verified, error.kind, hostname_verified
SCENARIOS = [
    pytest.param("valid.pem", True, None, True, id="valid"),
    pytest.param("expired.pem", False, "expired", None, id="expired"),
    pytest.param("wrong-cn.pem", False, "hostname_mismatch", False, id="wrong-hostname"),
    pytest.param("self-signed.pem", False, "certificate_invalid", None, id="self-signed"),
]

CHECK_RESPONSE_FIELDS = {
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


@pytest.mark.parametrize(("certificate", "verified", "error_kind", "hostname_verified"), SCENARIOS)
def test_certificate_scenario(
    api: httpx.Client,
    set_fixture_cert: Callable[[str], None],
    certificate: str,
    verified: bool,
    error_kind: str | None,
    hostname_verified: bool | None,
) -> None:
    set_fixture_cert(certificate)

    response = api.post("/v1/check", json={"hostname": FIXTURE_HOSTNAME})

    # A finding is a successful answer, so every scenario is 200 (docs/api-v1.md 5.2).
    assert response.status_code == 200
    body = response.json()
    assert set(body) == CHECK_RESPONSE_FIELDS
    assert body["hostname"] == FIXTURE_HOSTNAME
    assert body["verified"] is verified
    assert body["hostname_verified"] is hostname_verified
    if error_kind is None:
        assert body["error"] is None
        assert body["subject"] is not None
        assert body["not_after"] is not None
        assert isinstance(body["days_remaining"], int)
    else:
        assert body["error"]["kind"] == error_kind
        assert body["error"]["message"]

    # Phase 1 and Phase 2 guarantees hold through the real stack.
    assert response.headers["cache-control"] == "no-store"
    assert len(response.headers["x-request-id"]) == 32
    assert response.headers["x-content-type-options"] == "nosniff"


def test_finding_reports_negative_days_remaining(
    api: httpx.Client, set_fixture_cert: Callable[[str], None]
) -> None:
    """The expired fixture is genuinely in the past, not merely unverified."""
    set_fixture_cert("expired.pem")

    body = api.post("/v1/check", json={"hostname": FIXTURE_HOSTNAME}).json()

    assert body["error"]["kind"] == "expired"
    assert body["days_remaining"] is not None
    assert body["days_remaining"] < 0


def test_production_ssrf_policy_is_unchanged_in_the_overlay(api: httpx.Client) -> None:
    """The fixture exemption must not have widened the destination policy.

    Run against the overlay that mounts the fixture CA, so a regression that relaxed
    the policy for everything would fail here.
    """
    response = api.post("/v1/check", json={"hostname": "localhost"})

    assert response.status_code == 403
    body = response.json()
    assert set(body) == {"error"}
    assert body["error"]["kind"] == "blocked_destination"
    assert body["error"]["details"] is None
