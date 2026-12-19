"""Destination validation and bounded DNS resolution (SSRF protection).

Every address resolved for a hostname is checked against policy *before* any
byte is sent. Connections then target the validated ``sockaddr`` directly, so a
later DNS change cannot redirect the request (TOCTOU defence). TLS SNI still
uses the original hostname, so certificate verification is unaffected.

Exact hosts aliases take precedence over absolute DNS queries. The synchronous
inspection entry point owns a short-lived asyncio loop for each DNS lookup.
No NSS plugins, search suffix expansion or background resolver workers.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import threading
import time
from dataclasses import dataclass
from enum import Enum
from ipaddress import IPv4Address, IPv4Network, IPv6Address
from pathlib import Path

import dns.asyncresolver
import dns.exception

from app.config import Settings

IPAddress = IPv4Address | IPv6Address
_CGNAT_IPV4 = IPv4Network("100.64.0.0/10")

SockAddr = tuple[str, int] | tuple[str, int, int, int]

_DNS_CAPACITY = 32
_slots = threading.BoundedSemaphore(_DNS_CAPACITY)
_HOSTS = Path("/etc/hosts")


class NetguardError(Exception):
    """Base class for destination-validation failures."""


class DnsFailure(NetguardError):
    """The hostname could not be resolved, or DNS execution is unavailable."""


class DnsTimeout(NetguardError):
    """Resolution exceeded the configured or remaining deadline."""


class DnsCapacityExceeded(NetguardError):
    """DNS subsystem is saturated; the caller should back off."""


class BlockedDestination(NetguardError):
    """At least one resolved address is prohibited by policy."""

    def __init__(self, hostname: str, address: IPAddress, category: str) -> None:
        super().__init__(f"hostname {hostname!r} resolves to a {category} address ({address})")
        self.hostname = hostname
        self.address = address
        self.category = category


@dataclass(frozen=True, slots=True)
class ValidatedAddress:
    """An address that has passed :func:`classify_ip`."""

    family: int
    socktype: int
    proto: int
    sockaddr: SockAddr
    ip: IPAddress


class DestinationPolicy(Enum):
    """How destinations are vetted before a byte is sent.

    ``PUBLIC_ONLY`` is the server default: only globally-routable addresses
    pass. ``LOCAL_ALLOWED`` exists for local inspection tools, where the
    operator owns the network being probed; it relaxes the allowlist but never
    admits a category that cannot be a TLS destination.

    This is a call-level choice, deliberately not an environment variable: an
    env var would let a misconfigured server widen its own SSRF policy.
    """

    PUBLIC_ONLY = "public_only"
    LOCAL_ALLOWED = "local_allowed"


# Categories no policy permits: multicast and unspecified addresses are never a
# valid TLS destination, so relaxing the policy must not admit them.
_NEVER_PERMITTED: frozenset[str] = frozenset({"multicast", "unspecified"})


def classify_ip(
    ip: IPAddress,
    *,
    policy: DestinationPolicy = DestinationPolicy.PUBLIC_ONLY,
) -> str | None:
    """Return a blocked category name, or ``None`` if ``ip`` is permitted.

    ``PUBLIC_ONLY`` (the default) allows only addresses that
    ``ipaddress.is_global`` reports as globally routable. ``LOCAL_ALLOWED``
    additionally permits loopback, private, link-local, CGNAT, reserved and
    other non-global addresses, but still rejects the categories in
    :data:`_NEVER_PERMITTED`, which can never be a TLS destination.

    Explicit category checks run first for message quality and as
    defence-in-depth against ``is_global``/``is_private`` regressions in
    individual Python patch versions (notably IPv6 multicast, which some
    ``is_global`` implementations have historically classified as global).

    IPv4-mapped IPv6 addresses are unwrapped first so ``::ffff:127.0.0.1``
    cannot slip past the IPv4 checks and cannot rely on ``is_global`` being
    correct for mapped addresses (a known regression in 3.12.x).
    """
    if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    category = _blocked_category(ip)
    if category is None:
        return None
    if policy is DestinationPolicy.LOCAL_ALLOWED and category not in _NEVER_PERMITTED:
        return None
    return category


def _blocked_category(ip: IPAddress) -> str | None:
    """Return the blocked category for ``ip``, or ``None`` if globally routable."""
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_unspecified:
        return "unspecified"
    if isinstance(ip, IPv4Address) and ip in _CGNAT_IPV4:
        return "cgnat"
    if ip.is_private:
        return "private"
    if ip.is_reserved:
        return "reserved"

    # Allowlist gate: only globally-routable destinations pass.
    if not ip.is_global:
        return "non-global"
    return None


def _hosts(hostname: str) -> list[IPAddress]:
    hostname = hostname.lower().rstrip(".")
    addresses: list[IPAddress] = []
    try:
        with _HOSTS.open(encoding="utf-8", errors="replace") as hosts:
            for line in hosts:
                fields = line.partition("#")[0].split()
                if any(alias.lower().rstrip(".") == hostname for alias in fields[1:]):
                    try:
                        if "%" in fields[0]:
                            raise DnsFailure("Scoped hosts addresses are unsupported")
                        addresses.append(ipaddress.ip_address(fields[0]))
                    except ValueError as exc:
                        raise DnsFailure("Invalid matching hosts entry") from exc
    except FileNotFoundError:
        pass
    return addresses


async def _lookup(hostname: str, deadline: float) -> list[IPAddress]:
    addresses = _hosts(hostname)
    if addresses:
        return addresses

    if time.monotonic() >= deadline:
        raise DnsTimeout("deadline exceeded before DNS query")
    try:
        resolver = dns.asyncresolver.Resolver()
        # Avoid optional DoH transports and implicit hostname bootstrap lookups.
        for server in resolver.nameservers:
            ipaddress.ip_address(str(server))
    except ValueError as exc:
        raise DnsFailure("Invalid DNS resolver configuration") from exc
    # Do not let dnspython's default five-second lifetime cap longer budgets.
    resolver.lifetime = max(0.0, deadline - time.monotonic())

    async def query(kind: str) -> list[IPAddress]:
        answer = await resolver.resolve(hostname, kind, search=False, raise_on_no_answer=False)
        return [ipaddress.ip_address(record.address) for record in answer]

    # A family failure must never allow an unchecked partial answer through.
    tasks = [asyncio.create_task(query(kind)) for kind in ("A", "AAAA")]
    try:
        v4, v6 = await asyncio.gather(*tasks)
        return v4 + v6
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _resolve(hostname: str, deadline: float) -> list[IPAddress]:
    if not _slots.acquire(blocking=False):
        raise DnsCapacityExceeded(
            f"DNS subsystem at capacity ({_DNS_CAPACITY} concurrent calls); try again shortly"
        )
    try:
        async with asyncio.timeout(deadline - time.monotonic()):
            addresses = await _lookup(hostname, deadline)
            if time.monotonic() >= deadline:
                raise TimeoutError
            return addresses
    except (TimeoutError, dns.exception.Timeout) as exc:
        raise DnsTimeout(f"DNS resolution for {hostname!r} timed out") from exc
    except (dns.exception.DNSException, OSError) as exc:
        raise DnsFailure(f"DNS resolution failed for {hostname!r}: {exc}") from exc
    finally:
        _slots.release()


def resolve_and_validate(
    hostname: str,
    port: int,
    settings: Settings,
    deadline: float,
    *,
    policy: DestinationPolicy = DestinationPolicy.PUBLIC_ONLY,
) -> list[ValidatedAddress]:
    """Resolve ``hostname`` once and validate every returned address.

    ``deadline`` is an absolute monotonic deadline; the effective DNS timeout
    is ``min(settings.dns_timeout_seconds, deadline - now)``.

    ``policy`` is passed to :func:`classify_ip` for every resolved address. It
    defaults to ``PUBLIC_ONLY``, so callers that do not opt in get the server
    policy.
    """
    now = time.monotonic()
    if deadline <= now:
        raise DnsTimeout("overall deadline exceeded before DNS resolution")
    cutoff = min(deadline, now + settings.dns_timeout_seconds)
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        pass
    else:
        raise RuntimeError("Run synchronous certificate inspection in a worker thread")
    try:
        with asyncio.Runner() as runner:
            infos = runner.run(_resolve(hostname, cutoff))
    except OSError as exc:
        raise DnsFailure("Cannot initialize DNS event loop") from exc
    if not infos:
        raise DnsFailure(f"DNS resolution for {hostname!r} returned no addresses")

    fixture_ip: IPv4Address | None = None
    if (
        settings.test_mode
        and settings.fixture_hostname == hostname
        and settings.fixture_ip is not None
    ):
        parsed = ipaddress.ip_address(settings.fixture_ip)
        if not isinstance(parsed, IPv4Address):
            raise DnsFailure(
                f"fixture configuration is invalid: {settings.fixture_ip!r} is not IPv4"
            )
        fixture_ip = parsed

    validated: list[ValidatedAddress] = []
    for ip in dict.fromkeys(infos):
        family = socket.AF_INET6 if isinstance(ip, IPv6Address) else socket.AF_INET
        sockaddr: SockAddr = (
            (str(ip), port, 0, 0) if isinstance(ip, IPv6Address) else (str(ip), port)
        )
        socktype, proto = socket.SOCK_STREAM, socket.IPPROTO_TCP

        if fixture_ip is not None:
            compare_ip = ip.ipv4_mapped if isinstance(ip, IPv6Address) and ip.ipv4_mapped else ip
            if compare_ip != fixture_ip:
                raise BlockedDestination(hostname, ip, "non-fixture")
            validated.append(ValidatedAddress(family, socktype, proto, sockaddr, ip))
            continue

        category = classify_ip(ip, policy=policy)
        if category is not None:
            raise BlockedDestination(hostname, ip, category)
        validated.append(ValidatedAddress(family, socktype, proto, sockaddr, ip))

    return validated
