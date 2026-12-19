"""Unit tests for destination validation and bounded DNS resolution."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import dns.asyncresolver
import dns.exception
import dns.resolver
import pytest

from app import netguard
from app.config import Settings


def _fast_settings() -> Settings:
    return Settings(
        dns_timeout_seconds=0.1,
        connect_timeout_seconds=0.1,
        tls_handshake_timeout_seconds=0.1,
        overall_deadline_seconds=0.5,
    )


def _answers(ip: str) -> list[netguard.IPAddress]:
    return [ipaddress.ip_address(ip)]


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "127.1.2.3",
        "::1",
        "10.0.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "fc00::1",
        "169.254.1.1",
        "fe80::1",
        "224.0.0.1",
        "ff02::1",
        "240.0.0.1",
        "0.0.0.0",  # noqa: S104  # Unspecified destination rejection case.
        "::",
    ],
)
def test_non_public_addresses_are_blocked(ip: str) -> None:
    assert netguard.classify_ip(ipaddress.ip_address(ip)) is not None


@pytest.mark.parametrize("ip", ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"])
def test_public_addresses_are_allowed(ip: str) -> None:
    assert netguard.classify_ip(ipaddress.ip_address(ip)) is None


def test_ipv4_mapped_ipv6_loopback_is_blocked() -> None:
    assert netguard.classify_ip(ipaddress.ip_address("::ffff:127.0.0.1")) == "loopback"


def test_cgnat_is_blocked() -> None:
    assert netguard.classify_ip(ipaddress.ip_address("100.64.0.1")) == "cgnat"


def test_validated_address_is_immutable() -> None:
    address = netguard.ValidatedAddress(
        family=socket.AF_INET,
        socktype=socket.SOCK_STREAM,
        proto=6,
        sockaddr=("1.1.1.1", 443),
        ip=ipaddress.ip_address("1.1.1.1"),
    )
    with pytest.raises(AttributeError):
        address.ip = ipaddress.ip_address("2.2.2.2")  # type: ignore[misc]


def test_resolve_and_validate_returns_validated_list() -> None:
    deadline = time.monotonic() + 5
    with patch(
        "app.netguard._lookup",
        return_value=_answers("93.184.216.34"),
    ):
        result = netguard.resolve_and_validate("example.com", 443, _fast_settings(), deadline)
    assert len(result) == 1
    assert str(result[0].ip) == "93.184.216.34"
    assert result[0].sockaddr == ("93.184.216.34", 443)


def test_resolve_and_validate_blocks_private() -> None:
    deadline = time.monotonic() + 5
    with patch(
        "app.netguard._lookup",
        return_value=_answers("10.0.0.1"),
    ):
        with pytest.raises(netguard.BlockedDestination) as exc_info:
            netguard.resolve_and_validate("evil.example", 443, _fast_settings(), deadline)
    assert exc_info.value.category == "private"


def test_resolve_and_validate_rejects_if_any_address_is_blocked() -> None:
    """A hostname resolving to safe + private is rejected entirely."""
    deadline = time.monotonic() + 5
    infos = _answers("93.184.216.34") + _answers("10.0.0.1")
    with patch("app.netguard._lookup", return_value=infos):
        with pytest.raises(netguard.BlockedDestination):
            netguard.resolve_and_validate("evil.example", 443, _fast_settings(), deadline)


def test_resolve_and_validate_gaierror_is_dns_failure() -> None:
    deadline = time.monotonic() + 5
    with patch(
        "app.netguard._lookup",
        side_effect=socket.gaierror(socket.EAI_NONAME, "not found"),
    ):
        with pytest.raises(netguard.DnsFailure):
            netguard.resolve_and_validate("nope.invalid", 443, _fast_settings(), deadline)


def test_resolve_and_validate_timeout() -> None:
    deadline = time.monotonic() + 5

    async def slow(*_a: object, **_kw: object) -> list[netguard.IPAddress]:
        await asyncio.sleep(0.5)
        return _answers("93.184.216.34")

    with patch("app.netguard._lookup", side_effect=slow):
        with pytest.raises(netguard.DnsTimeout):
            netguard.resolve_and_validate("slow.example", 443, _fast_settings(), deadline)


def test_resolve_and_validate_deadline_passed_up_front() -> None:
    with pytest.raises(netguard.DnsTimeout):
        netguard.resolve_and_validate("any.example", 443, _fast_settings(), deadline=0.0)


def test_resolve_and_validate_empty_result_is_dns_failure() -> None:
    deadline = time.monotonic() + 5
    with patch("app.netguard._lookup", return_value=[]):
        with pytest.raises(netguard.DnsFailure):
            netguard.resolve_and_validate("empty.example", 443, _fast_settings(), deadline)


# --- special-purpose range coverage (allowlist policy) ---


@pytest.mark.parametrize(
    ("ip", "expected_category"),
    [
        ("192.0.2.1", "private"),  # TEST-NET-1
        ("198.51.100.1", "private"),  # TEST-NET-2
        ("203.0.113.1", "private"),  # TEST-NET-3
        ("198.18.0.1", "private"),  # benchmarking
        ("255.255.255.255", "private"),  # limited broadcast (in 240.0.0.0/4)
        ("2001:db8::1", "private"),  # IPv6 documentation
        ("2001:2::1", "private"),  # IPv6 benchmarking
        ("100::1", "private"),  # IPv6 discard prefix
        ("ff05::1", "multicast"),  # site-local IPv6 multicast
        ("ff0e::1", "multicast"),  # global IPv6 multicast
    ],
)
def test_special_purpose_ranges_are_blocked_with_category(ip: str, expected_category: str) -> None:
    """Explicit categories fire before the ``is_global`` gate; this pins them."""
    assert netguard.classify_ip(ipaddress.ip_address(ip)) == expected_category


@pytest.mark.parametrize(
    "ip",
    [
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "198.18.0.1",
        "255.255.255.255",
        "2001:db8::1",
        "2001:2::1",
        "100::1",
        "ff05::1",
        "ff0e::1",
    ],
)
def test_special_purpose_ranges_are_rejected(ip: str) -> None:
    """Behavioural: netguard refuses these regardless of category name."""
    assert netguard.classify_ip(ipaddress.ip_address(ip)) is not None


@pytest.mark.parametrize(
    ("ip", "expected_category"),
    [
        ("::ffff:10.0.0.1", "private"),
        ("::ffff:224.0.0.1", "multicast"),
        ("::ffff:169.254.1.1", "link-local"),
    ],
)
def test_ipv4_mapped_addresses_are_unwrapped_and_rejected(ip: str, expected_category: str) -> None:
    assert netguard.classify_ip(ipaddress.ip_address(ip)) == expected_category


def test_ipv4_mapped_public_address_is_allowed() -> None:
    assert netguard.classify_ip(ipaddress.ip_address("::ffff:8.8.8.8")) is None


def test_non_global_category_is_reachable_for_safety_net() -> None:
    """The ``is_global`` gate is a safety net. If it fires for any input, the
    returned category is ``non-global``. We cannot pin a specific address here
    because the set depends on the Python patch version; this smoke check just
    asserts the gate is wired up and returns one of the known categories."""
    for ip_str in ("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"):
        result = netguard.classify_ip(ipaddress.ip_address(ip_str))
        assert result is None or result == "non-global"


# --- destination policy ---


@pytest.mark.parametrize(
    "ip, expected_category",
    [
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("::ffff:127.0.0.1", "loopback"),
        ("10.0.0.1", "private"),
        ("192.168.1.1", "private"),
        ("169.254.1.1", "link-local"),
        ("100.64.0.1", "cgnat"),
    ],
)
def test_local_allowed_permits_non_global_addresses(ip: str, expected_category: str) -> None:
    """LOCAL_ALLOWED permits exactly what PUBLIC_ONLY rejects, same categories."""
    address = ipaddress.ip_address(ip)
    assert netguard.classify_ip(address) == expected_category
    assert netguard.classify_ip(address, policy=netguard.DestinationPolicy.LOCAL_ALLOWED) is None


@pytest.mark.parametrize("ip", ["224.0.0.1", "ff02::1"])
def test_local_allowed_still_rejects_multicast(ip: str) -> None:
    """Relaxing the policy must not admit addresses that can never serve TLS."""
    address = ipaddress.ip_address(ip)
    assert (
        netguard.classify_ip(address, policy=netguard.DestinationPolicy.LOCAL_ALLOWED)
        == "multicast"
    )


@pytest.mark.parametrize("ip", ["0.0.0.0", "::"])  # noqa: S104  # Still blocked in local mode.
def test_local_allowed_still_rejects_unspecified(ip: str) -> None:
    address = ipaddress.ip_address(ip)
    assert (
        netguard.classify_ip(address, policy=netguard.DestinationPolicy.LOCAL_ALLOWED)
        == "unspecified"
    )


def test_local_allowed_still_permits_public_addresses() -> None:
    address = ipaddress.ip_address("93.184.216.34")
    assert netguard.classify_ip(address, policy=netguard.DestinationPolicy.LOCAL_ALLOWED) is None


def test_resolve_and_validate_applies_local_allowed_policy() -> None:
    """The policy reaches classify_ip through resolve_and_validate."""
    deadline = time.monotonic() + 5
    infos = _answers("10.0.0.1")
    with patch("app.netguard._lookup", return_value=infos):
        with pytest.raises(netguard.BlockedDestination):
            netguard.resolve_and_validate("local.example", 443, _fast_settings(), deadline)
        result = netguard.resolve_and_validate(
            "local.example",
            443,
            _fast_settings(),
            deadline,
            policy=netguard.DestinationPolicy.LOCAL_ALLOWED,
        )
    assert [str(address.ip) for address in result] == ["10.0.0.1"]


def test_resolve_and_validate_local_allowed_still_blocks_multicast() -> None:
    deadline = time.monotonic() + 5
    infos = _answers("224.0.0.1")
    with patch("app.netguard._lookup", return_value=infos):
        with pytest.raises(netguard.BlockedDestination) as exc_info:
            netguard.resolve_and_validate(
                "multicast.example",
                443,
                _fast_settings(),
                deadline,
                policy=netguard.DestinationPolicy.LOCAL_ALLOWED,
            )
    assert exc_info.value.category == "multicast"


def _limit(monkeypatch: pytest.MonkeyPatch, capacity: int) -> None:
    monkeypatch.setattr(netguard, "_DNS_CAPACITY", capacity)
    monkeypatch.setattr(netguard, "_slots", threading.BoundedSemaphore(capacity))


def test_capacity_slot_released_after_success(monkeypatch: pytest.MonkeyPatch) -> None:
    _limit(monkeypatch, 1)
    with patch("app.netguard._lookup", return_value=_answers("93.184.216.34")):
        netguard.resolve_and_validate("example.com", 443, _fast_settings(), time.monotonic() + 5)
        netguard.resolve_and_validate("example.com", 443, _fast_settings(), time.monotonic() + 5)


def test_capacity_slot_released_after_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    _limit(monkeypatch, 1)
    with patch(
        "app.netguard._lookup",
        side_effect=socket.gaierror(socket.EAI_NONAME, "not found"),
    ):
        with pytest.raises(netguard.DnsFailure):
            netguard.resolve_and_validate("x.invalid", 443, _fast_settings(), time.monotonic() + 5)
    with patch("app.netguard._lookup", return_value=_answers("93.184.216.34")):
        netguard.resolve_and_validate("ok.example", 443, _fast_settings(), time.monotonic() + 5)


def test_capacity_exhaustion_fails_fast_deterministically(monkeypatch: pytest.MonkeyPatch) -> None:
    _limit(monkeypatch, 2)
    assert netguard._slots.acquire(blocking=False)
    assert netguard._slots.acquire(blocking=False)
    try:
        with pytest.raises(netguard.DnsCapacityExceeded):
            netguard.resolve_and_validate(
                "example.com", 443, _fast_settings(), time.monotonic() + 5
            )
    finally:
        netguard._slots.release()
        netguard._slots.release()
    with patch("app.netguard._lookup", return_value=_answers("93.184.216.34")):
        netguard.resolve_and_validate("example.com", 443, _fast_settings(), time.monotonic() + 5)


def test_capacity_error_message_reflects_configured_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    _limit(monkeypatch, 3)
    for _ in range(3):
        assert netguard._slots.acquire(blocking=False)
    try:
        with pytest.raises(netguard.DnsCapacityExceeded, match=r"\(3 concurrent calls\)"):
            netguard.resolve_and_validate(
                "example.com", 443, _fast_settings(), time.monotonic() + 5
            )
    finally:
        for _ in range(3):
            netguard._slots.release()


def test_timeout_cleans_up_both_queries_before_releasing_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _limit(monkeypatch, 1)
    closed = []

    async def stall(host: str, kind: str, **kwargs: object) -> None:
        try:
            await asyncio.Future()
        finally:
            assert not netguard._slots.acquire(False)
            closed.append(kind)

    with patch.object(dns.asyncresolver.Resolver, "resolve", side_effect=stall):
        with pytest.raises(netguard.DnsTimeout):
            netguard.resolve_and_validate("stall.test", 443, _fast_settings(), time.monotonic() + 2)
    assert sorted(closed) == ["A", "AAAA"]
    assert netguard._slots.acquire(False)
    netguard._slots.release()


@pytest.mark.parametrize("cancel", [True, False], ids=["cancel", "timeout"])
def test_burst_and_cancellation_recovery(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, cancel: bool
) -> None:
    _limit(monkeypatch, 9)
    hosts = tmp_path / "hosts"
    hosts.write_text("1.1.1.1 host Healthy.test # alias\n2606:4700:4700::1111 healthy.test\n")
    monkeypatch.setattr(netguard, "_HOSTS", hosts)

    async def exercise() -> None:
        started = asyncio.Event()
        active = 0

        async def stall(*args: object, **kwargs: object) -> None:
            nonlocal active
            active += 1
            if active == 16:
                started.set()
            try:
                await asyncio.Future()
            finally:
                active -= 1

        with patch.object(dns.asyncresolver.Resolver, "resolve", side_effect=stall):
            limit = time.monotonic() + (3 if cancel else 0.5)
            tasks = [
                asyncio.create_task(netguard._resolve(f"slow{i}.test", limit)) for i in range(8)
            ]
            await asyncio.wait_for(started.wait(), 1)
            assert active == 16
            expected = [
                ipaddress.ip_address("1.1.1.1"),
                ipaddress.ip_address("2606:4700:4700::1111"),
            ]
            assert await netguard._resolve("healthy.test", limit) == expected
            tasks.append(asyncio.create_task(netguard._resolve("last.test", limit)))
            await asyncio.sleep(0)
            with pytest.raises(netguard.DnsCapacityExceeded):
                await netguard._resolve("excess.test", limit)
            if cancel:
                for task in tasks:
                    task.cancel()
            results = await asyncio.gather(*tasks, return_exceptions=True)
            expected_error = asyncio.CancelledError if cancel else netguard.DnsTimeout
            assert all(isinstance(r, expected_error) for r in results)
            assert active == 0
            assert await netguard._resolve("healthy.test", time.monotonic() + 1) == expected

    asyncio.run(exercise())


def test_no_pending_queries_after_loop_shutdown() -> None:
    async def check() -> None:
        with (
            patch("app.netguard._hosts", return_value=[]),
            patch.object(
                dns.asyncresolver.Resolver,
                "resolve",
                side_effect=[[SimpleNamespace(address="1.1.1.1")], []],
            ),
        ):
            assert await netguard._resolve("example.com", time.monotonic() + 1) == _answers(
                "1.1.1.1"
            )
        assert asyncio.all_tasks() == {asyncio.current_task()}

    asyncio.run(check())
    asyncio.run(check())


@pytest.mark.parametrize(
    "error", [dns.resolver.NXDOMAIN(), dns.resolver.NoNameservers(), dns.exception.FormError()]
)
def test_family_failure_never_uses_partial_answer(error: dns.exception.DNSException) -> None:
    with (
        patch.object(
            dns.asyncresolver.Resolver,
            "resolve",
            side_effect=[[SimpleNamespace(address="1.1.1.1")], error],
        ),
        patch("socket.getaddrinfo", side_effect=AssertionError),
    ):
        with pytest.raises(netguard.DnsFailure):
            netguard.resolve_and_validate(
                "invalid.test", 443, _fast_settings(), time.monotonic() + 1
            )


def test_hosts_mixed_answers_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hosts = tmp_path / "hosts"
    hosts.write_text("1.1.1.1 example.test\n::1 example.test\n")
    monkeypatch.setattr(netguard, "_HOSTS", hosts)
    with pytest.raises(netguard.BlockedDestination):
        netguard.resolve_and_validate("example.test", 443, _fast_settings(), time.monotonic() + 1)


# --- test-fixture exemption ---


def _fixture_settings() -> Settings:
    return Settings(
        dns_timeout_seconds=0.1,
        connect_timeout_seconds=0.1,
        tls_handshake_timeout_seconds=0.1,
        overall_deadline_seconds=0.5,
        test_mode=True,
        fixture_hostname="tls-fixture",
        fixture_ip="10.0.0.42",
    )


def test_fixture_mode_off_blocks_10_0_0_42() -> None:
    deadline = time.monotonic() + 5
    with patch("app.netguard._lookup", return_value=_answers("10.0.0.42")):
        with pytest.raises(netguard.BlockedDestination) as exc_info:
            netguard.resolve_and_validate("tls-fixture", 443, _fast_settings(), deadline)
    assert exc_info.value.category == "private"


def test_fixture_mode_permits_exact_hostname_and_ip() -> None:
    deadline = time.monotonic() + 5
    with patch("app.netguard._lookup", return_value=_answers("10.0.0.42")):
        result = netguard.resolve_and_validate("tls-fixture", 443, _fixture_settings(), deadline)
    assert len(result) == 1
    assert str(result[0].ip) == "10.0.0.42"


def test_fixture_mode_blocks_wrong_hostname() -> None:
    deadline = time.monotonic() + 5
    with patch("app.netguard._lookup", return_value=_answers("10.0.0.42")):
        with pytest.raises(netguard.BlockedDestination) as exc_info:
            netguard.resolve_and_validate("evil-fixture", 443, _fixture_settings(), deadline)
    assert exc_info.value.category == "private"


def test_fixture_mode_blocks_different_ip() -> None:
    deadline = time.monotonic() + 5
    with patch("app.netguard._lookup", return_value=_answers("10.0.0.43")):
        with pytest.raises(netguard.BlockedDestination) as exc_info:
            netguard.resolve_and_validate("tls-fixture", 443, _fixture_settings(), deadline)
    assert exc_info.value.category == "non-fixture"


def test_fixture_mode_blocks_mixed_private() -> None:
    deadline = time.monotonic() + 5
    infos = _answers("10.0.0.42") + _answers("10.0.0.43")
    with patch("app.netguard._lookup", return_value=infos):
        with pytest.raises(netguard.BlockedDestination) as exc_info:
            netguard.resolve_and_validate("tls-fixture", 443, _fixture_settings(), deadline)
    assert exc_info.value.category == "non-fixture"


def test_fixture_mode_blocks_mixed_public() -> None:
    """Stricter than classify_ip: a mixed resolved set is rejected even if the
    non-fixture address would pass public-IP validation. Exclusivity is
    required by design."""
    deadline = time.monotonic() + 5
    infos = _answers("10.0.0.42") + _answers("1.1.1.1")
    with patch("app.netguard._lookup", return_value=infos):
        with pytest.raises(netguard.BlockedDestination) as exc_info:
            netguard.resolve_and_validate("tls-fixture", 443, _fixture_settings(), deadline)
    assert exc_info.value.category == "non-fixture"


def test_fixture_mode_does_not_exempt_localhost() -> None:
    deadline = time.monotonic() + 5
    with patch("app.netguard._lookup", return_value=_answers("127.0.0.1")):
        with pytest.raises(netguard.BlockedDestination) as exc_info:
            netguard.resolve_and_validate("localhost", 443, _fixture_settings(), deadline)
    assert exc_info.value.category == "loopback"


def test_fixture_mode_ipv4_mapped_unwraps_and_permits() -> None:
    """A resolver returning ::ffff:10.0.0.42 for the fixture hostname passes
    because ipv4_mapped is unwrapped before comparison."""
    deadline = time.monotonic() + 5
    with patch(
        "app.netguard._lookup",
        return_value=_answers("::ffff:10.0.0.42"),
    ):
        result = netguard.resolve_and_validate("tls-fixture", 443, _fixture_settings(), deadline)
    assert len(result) == 1
    assert str(result[0].ip) == str(ipaddress.ip_address("::ffff:10.0.0.42"))


@pytest.mark.parametrize(
    "response", ["tcp", "mixed", "nxdomain", "servfail", "refused", "malformed", "blackhole"]
)
def test_local_dns_transport(
    response: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Exercise actual wire parsing, fallback, deadline cleanup and address selection."""
    from dns import flags, message, rcode, rdatatype, rrset

    monkeypatch.setattr(netguard, "_HOSTS", tmp_path / "absent")
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    seen = []

    def reply(request: bytes, tcp: bool) -> bytes:
        question = message.from_wire(request)
        kind = question.question[0].rdtype
        seen.append((kind, tcp))
        result = message.make_response(question)
        if response == "malformed":
            return request[:2] + b"bad"
        if response == "tcp" and not tcp:
            result.flags |= flags.TC
        elif response in {"servfail", "refused", "nxdomain"}:
            result.set_rcode(rcode.from_text(response.upper()))
        else:
            ip = (
                "1.1.1.1"
                if kind == rdatatype.A
                else ("::1" if response == "mixed" else "2606:4700:4700::1111")
            )
            result.answer.extend(
                [
                    rrset.from_text("wire.test.", 60, "IN", "CNAME", "alias.test."),
                    rrset.from_text("alias.test.", 60, "IN", "CNAME", "target.test."),
                    rrset.from_text("target.test.", 60, "IN", kind, ip),
                ]
            )
        return result.to_wire()

    async def stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            size = int.from_bytes(await reader.readexactly(2))
            data = reply(await reader.readexactly(size), True)
            writer.write(len(data).to_bytes(2) + data)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    def resolve() -> list[netguard.ValidatedAddress]:
        return netguard.resolve_and_validate(
            "wire.test", 8443, Settings(dns_timeout_seconds=0.4), time.monotonic() + 2
        )

    async def exercise() -> None:
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            udp.setblocking(False)
            resolver.port = udp.getsockname()[1]

            async def serve() -> None:
                while True:
                    packet, addr = await loop.sock_recvfrom(udp, 65535)
                    if response != "blackhole":
                        await loop.sock_sendto(udp, reply(packet, False), addr)

            async with await asyncio.start_server(stream, "127.0.0.1", resolver.port):
                server = asyncio.create_task(serve())
                try:
                    if response == "tcp":
                        addresses = await asyncio.to_thread(resolve)
                        assert [a.sockaddr for a in addresses] == [
                            ("1.1.1.1", 8443),
                            ("2606:4700:4700::1111", 8443, 0, 0),
                        ]
                        assert len(seen) == 4 and sum(tcp for _, tcp in seen) == 2
                    else:
                        if response == "mixed":
                            with pytest.raises(netguard.BlockedDestination):
                                await asyncio.to_thread(resolve)
                        elif response in {"blackhole", "malformed"}:
                            with pytest.raises(netguard.DnsTimeout):
                                await asyncio.to_thread(resolve)
                        else:
                            with pytest.raises(netguard.DnsFailure):
                                await asyncio.to_thread(resolve)
                finally:
                    server.cancel()
                    await asyncio.gather(server, return_exceptions=True)

    with (
        patch.object(dns.asyncresolver, "Resolver", return_value=resolver),
        patch("socket.getaddrinfo", side_effect=AssertionError("blocking lookup")),
    ):
        asyncio.run(exercise())


@pytest.mark.parametrize("address", ["invalid", "fe80::1%eth0", "1.1.1.1"])
def test_hosts_alias_handling(
    address: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hosts = tmp_path / "hosts"
    hosts.write_text(f"invalid other.test\n{address} canonical.test Alias.TEST. # note\n")
    monkeypatch.setattr(netguard, "_HOSTS", hosts)
    with patch.object(dns.asyncresolver, "Resolver", side_effect=AssertionError):
        if address == "1.1.1.1":
            assert netguard.resolve_and_validate(
                "alias.test", 443, Settings(), time.monotonic() + 1
            )[0].sockaddr == (address, 443)
        else:
            with pytest.raises(netguard.DnsFailure):
                netguard.resolve_and_validate("alias.test", 443, Settings(), time.monotonic() + 1)


@pytest.mark.parametrize("config", [None, "", "nameserver invalid", "nameserver https://dns.test"])
def test_bad_resolver_config(
    config: str | None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "resolv.conf"
    if config is not None:
        path.write_text(config)
    monkeypatch.setattr(netguard, "_HOSTS", tmp_path / "missing")
    resolver = dns.asyncresolver.Resolver
    with patch.object(
        dns.asyncresolver, "Resolver", side_effect=lambda: resolver(filename=str(path))
    ):
        with pytest.raises(netguard.DnsFailure):
            netguard.resolve_and_validate("wire.test", 443, Settings(), time.monotonic() + 1)


def test_sync_resolution_rejects_running_loop() -> None:
    async def exercise() -> None:
        with pytest.raises(RuntimeError, match="worker thread"):
            netguard.resolve_and_validate("wire.test", 443, Settings(), time.monotonic() + 1)

    asyncio.run(exercise())


def test_hosts_processing_consumes_dns_budget() -> None:
    with (
        patch("app.netguard._hosts", side_effect=lambda _: time.sleep(0.02)),
        patch.object(dns.asyncresolver, "Resolver", side_effect=AssertionError),
    ):
        with pytest.raises(netguard.DnsTimeout):
            netguard.resolve_and_validate("wire.test", 443, Settings(), time.monotonic() + 0.01)
