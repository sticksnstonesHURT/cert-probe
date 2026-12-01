"""Runtime configuration for the Cert Probe.

Values come from environment variables and are validated once at startup.
Invalid configuration fails loudly: silently falling back to defaults hides
operator mistakes until they surface as mysterious timeouts in production.

Environment variables (seconds, plain decimal numbers; empty means unset):

    TLS_CHECKER_DNS_TIMEOUT            default 3.0
    TLS_CHECKER_CONNECT_TIMEOUT        default 5.0
    TLS_CHECKER_TLS_HANDSHAKE_TIMEOUT  default 5.0
    TLS_CHECKER_OVERALL_DEADLINE       default 10.0

Abuse controls (positive integers; upper bounds reject typo'd values):

    TLS_CHECKER_RATE_LIMIT_PER_MINUTE       default 60
    TLS_CHECKER_RATE_LIMIT_BURST            default 10
    TLS_CHECKER_MAX_CONCURRENT_INSPECTIONS  default 8

Browser and documentation settings:

    TLS_CHECKER_CORS_ORIGINS     comma-separated origin allowlist; unset disables CORS
    TLS_CHECKER_ENABLE_DOCS      "1" enables /docs and /redoc

Test-fixture variables (all optional; enabling any requires the trio):

    TLS_CHECKER_TEST_MODE              "1" enables; anything else is an error
    TLS_CHECKER_FIXTURE_HOSTNAME       exact hostname exempt from SSRF checks
    TLS_CHECKER_FIXTURE_IP             RFC1918 IPv4 the hostname must resolve to
    TLS_CHECKER_ADDITIONAL_CA_FILE     PEM file added to the trust store (test only)

Test mode fails closed: any fixture variable set without TEST_MODE=1 raises
ConfigError, and TEST_MODE=1 without both FIXTURE_HOSTNAME and FIXTURE_IP
raises ConfigError. Normal deployment sets none of these and the feature is
entirely absent.
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
import ssl
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import urlsplit

ENV_PREFIX = "TLS_CHECKER_"

DEFAULT_DNS_TIMEOUT_SECONDS = 3.0
DEFAULT_CONNECT_TIMEOUT_SECONDS = 5.0
DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECONDS = 5.0
DEFAULT_OVERALL_DEADLINE_SECONDS = 10.0

# Per-request wall-clock budget cap. Without it, a typo in
# TLS_CHECKER_OVERALL_DEADLINE could occupy a worker thread for a very long time.
MAX_OVERALL_DEADLINE_SECONDS = 30.0

DEFAULT_RATE_LIMIT_PER_MINUTE = 60
DEFAULT_RATE_LIMIT_BURST = 10
DEFAULT_MAX_CONCURRENT_INSPECTIONS = 8

# Defensive upper bounds, in the same spirit as MAX_OVERALL_DEADLINE_SECONDS: a
# typo with an extra zero should fail at startup rather than silently configure an
# effectively unlimited abuse control.
MAX_RATE_LIMIT_PER_MINUTE = 100_000
MAX_RATE_LIMIT_BURST = 10_000
MAX_ALLOWED_CONCURRENT_INSPECTIONS = 1_000

# Permitted ranges for TLS_CHECKER_FIXTURE_IP. Deliberately RFC1918 only;
# loopback, link-local, CGNAT, TEST-NET, ULA and public IPs are all rejected.
_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

# A DNS label: alphanumeric at both ends, hyphens only in between, at most 63
# characters. Applied with fullmatch() so the whole label must match.
_HOSTNAME_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_MAX_HOSTNAME_LENGTH = 253


class ConfigError(ValueError):
    """Raised when a configuration value is malformed or inconsistent."""


def _read_seconds(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number of seconds, got {raw!r}") from exc


def _read_bool_flag(env: Mapping[str, str], name: str) -> bool:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return False
    if raw.strip() == "1":
        return True
    raise ConfigError(f"{name} must be '1' (enabled) or empty/unset (disabled); got {raw!r}")


def _read_str_opt(env: Mapping[str, str], name: str) -> str | None:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return None
    return raw.strip()


def _read_positive_int(env: Mapping[str, str], name: str, default: int, maximum: int) -> int:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be a positive integer, got {raw!r}") from exc
    if not 1 <= value <= maximum:
        raise ConfigError(f"{name} must be between 1 and {maximum}, got {value}")
    return value


def _read_origins(env: Mapping[str, str], name: str) -> tuple[str, ...]:
    """Parse a comma-separated origin allowlist. Empty or unset disables CORS."""
    raw = env.get(name)
    if raw is None or not raw.strip():
        return ()
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def _validate_cors_hostname(hostname: str) -> None:
    """Reject malformed DNS names, while still allowing IP literals and single labels.

    ``localhost`` is a single label and stays valid. ``app..example.com`` (empty label),
    ``-app.example.com`` (leading hyphen) and ``app_.example.com`` (underscore) are not
    DNS names, and an origin containing one would never match a browser's ``Origin``
    header.
    """
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        return

    if len(hostname) > _MAX_HOSTNAME_LENGTH:
        raise ConfigError(
            "TLS_CHECKER_CORS_ORIGINS entry has a hostname longer than "
            f"{_MAX_HOSTNAME_LENGTH} characters: {hostname!r}"
        )
    for label in hostname.split("."):
        if not _HOSTNAME_LABEL.fullmatch(label):
            raise ConfigError(
                "TLS_CHECKER_CORS_ORIGINS entry has a malformed hostname label "
                f"{label!r}: {hostname!r}"
            )


def _validate_origin(origin: str) -> None:
    """Reject anything that is not an explicit absolute http(s) origin.

    The authority is validated rather than only scheme and netloc: a bad port, an empty
    port, userinfo, a missing host or whitespace in the host are all real configuration
    mistakes, and each one would otherwise be stored and silently never match a
    browser's ``Origin`` header.
    """
    if "*" in origin:
        raise ConfigError(
            "TLS_CHECKER_CORS_ORIGINS must list explicit origins; wildcards are not "
            f"permitted, got {origin!r}"
        )

    # urlsplit() raises for a malformed authority (an unclosed IPv6 bracket, for
    # example) and parts.port raises for a non-numeric or out-of-range port. Both are
    # configuration errors, so they surface as ConfigError rather than ValueError.
    try:
        parts = urlsplit(origin)
        port = parts.port
    except ValueError as exc:
        raise ConfigError(
            f"TLS_CHECKER_CORS_ORIGINS entry is not a valid origin: {origin!r} ({exc})"
        ) from exc

    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ConfigError(
            "TLS_CHECKER_CORS_ORIGINS entries must be absolute http(s) origins such as "
            f"'https://app.example.com'; got {origin!r}"
        )
    if parts.path or parts.query or parts.fragment:
        raise ConfigError(
            "TLS_CHECKER_CORS_ORIGINS entries must be origins only, with no path, query "
            f"or fragment; got {origin!r}"
        )
    if "@" in parts.netloc:
        raise ConfigError(
            "TLS_CHECKER_CORS_ORIGINS entries must not contain credentials or userinfo; "
            f"got {origin!r}"
        )
    if parts.netloc.endswith(":"):
        raise ConfigError(f"TLS_CHECKER_CORS_ORIGINS entry has an empty port: {origin!r}")

    hostname = parts.hostname
    if not hostname:
        raise ConfigError(f"TLS_CHECKER_CORS_ORIGINS entry has no host: {origin!r}")
    if any(character.isspace() for character in hostname):
        raise ConfigError(f"TLS_CHECKER_CORS_ORIGINS entry has whitespace in the host: {origin!r}")
    _validate_cors_hostname(hostname)
    if port is not None and not 1 <= port <= 65535:
        # urlsplit already rejects out-of-range ports; kept as an explicit guard.
        raise ConfigError(f"TLS_CHECKER_CORS_ORIGINS entry has an invalid port: {origin!r}")


@dataclass(frozen=True)
class Settings:
    """Validated, immutable runtime configuration."""

    dns_timeout_seconds: float = DEFAULT_DNS_TIMEOUT_SECONDS
    connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS
    tls_handshake_timeout_seconds: float = DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECONDS
    overall_deadline_seconds: float = DEFAULT_OVERALL_DEADLINE_SECONDS
    test_mode: bool = False
    fixture_hostname: str | None = None
    fixture_ip: str | None = None
    additional_ca_file: str | None = None
    cors_origins: tuple[str, ...] = ()
    enable_docs: bool = False
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE
    rate_limit_burst: int = DEFAULT_RATE_LIMIT_BURST
    max_concurrent_inspections: int = DEFAULT_MAX_CONCURRENT_INSPECTIONS

    def __post_init__(self) -> None:
        for name, value in (
            ("dns_timeout_seconds", self.dns_timeout_seconds),
            ("connect_timeout_seconds", self.connect_timeout_seconds),
            ("tls_handshake_timeout_seconds", self.tls_handshake_timeout_seconds),
            ("overall_deadline_seconds", self.overall_deadline_seconds),
        ):
            if not math.isfinite(value) or value <= 0:
                raise ConfigError(
                    f"{name} must be a finite, positive number of seconds; got {value!r}"
                )

        largest_phase = max(
            self.dns_timeout_seconds,
            self.connect_timeout_seconds,
            self.tls_handshake_timeout_seconds,
        )
        if self.overall_deadline_seconds < largest_phase:
            raise ConfigError(
                "overall_deadline_seconds must be at least the largest phase timeout "
                f"({largest_phase}s); got {self.overall_deadline_seconds}s"
            )
        if self.overall_deadline_seconds > MAX_OVERALL_DEADLINE_SECONDS:
            raise ConfigError(
                f"overall_deadline_seconds must not exceed {MAX_OVERALL_DEADLINE_SECONDS}s; "
                f"got {self.overall_deadline_seconds}s"
            )

        # --- abuse controls ---
        # Validated here as well as in from_env so direct construction (tests, the CLI)
        # is held to the same rules.
        for name, value, maximum in (
            ("rate_limit_per_minute", self.rate_limit_per_minute, MAX_RATE_LIMIT_PER_MINUTE),
            ("rate_limit_burst", self.rate_limit_burst, MAX_RATE_LIMIT_BURST),
            (
                "max_concurrent_inspections",
                self.max_concurrent_inspections,
                MAX_ALLOWED_CONCURRENT_INSPECTIONS,
            ),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ConfigError(f"{name} must be an integer, got {value!r}")
            if not 1 <= value <= maximum:
                raise ConfigError(f"{name} must be between 1 and {maximum}, got {value}")

        # --- CORS allowlist ---
        # Normalise a trailing slash so ordering of the configured value does not
        # matter, then validate; *_validate_origin* refuses wildcards and anything
        # that is not a bare origin.
        normalised_origins = tuple(origin.rstrip("/") for origin in self.cors_origins)
        if normalised_origins != self.cors_origins:
            object.__setattr__(self, "cors_origins", normalised_origins)
        for origin in normalised_origins:
            _validate_origin(origin)

        # --- test-fixture validation ---
        any_fixture_field = (
            self.fixture_hostname is not None
            or self.fixture_ip is not None
            or self.additional_ca_file is not None
        )
        if any_fixture_field and not self.test_mode:
            raise ConfigError(
                "TLS_CHECKER_FIXTURE_HOSTNAME, TLS_CHECKER_FIXTURE_IP and "
                "TLS_CHECKER_ADDITIONAL_CA_FILE are test-only and require "
                "TLS_CHECKER_TEST_MODE=1"
            )
        if self.test_mode:
            if not self.fixture_hostname:
                raise ConfigError("TLS_CHECKER_TEST_MODE=1 requires TLS_CHECKER_FIXTURE_HOSTNAME")
            if not self.fixture_ip:
                raise ConfigError("TLS_CHECKER_TEST_MODE=1 requires TLS_CHECKER_FIXTURE_IP")
            try:
                fixture_addr = ipaddress.ip_address(self.fixture_ip)
            except ValueError as exc:
                raise ConfigError(
                    f"TLS_CHECKER_FIXTURE_IP is not a valid IP literal: {self.fixture_ip!r}"
                ) from exc
            if not isinstance(fixture_addr, ipaddress.IPv4Address):
                raise ConfigError(
                    f"TLS_CHECKER_FIXTURE_IP must be an IPv4 address; got {fixture_addr!r}"
                )
            if not any(fixture_addr in net for net in _RFC1918_NETWORKS):
                raise ConfigError(
                    "TLS_CHECKER_FIXTURE_IP must be within RFC1918 private space "
                    f"(10/8, 172.16/12 or 192.168/16); got {fixture_addr}"
                )
        if self.additional_ca_file is not None:
            _validate_ca_file(self.additional_ca_file)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        """Build settings from ``environ``, defaulting to ``os.environ``."""
        env = os.environ if environ is None else environ
        return cls(
            dns_timeout_seconds=_read_seconds(
                env, f"{ENV_PREFIX}DNS_TIMEOUT", DEFAULT_DNS_TIMEOUT_SECONDS
            ),
            connect_timeout_seconds=_read_seconds(
                env, f"{ENV_PREFIX}CONNECT_TIMEOUT", DEFAULT_CONNECT_TIMEOUT_SECONDS
            ),
            tls_handshake_timeout_seconds=_read_seconds(
                env,
                f"{ENV_PREFIX}TLS_HANDSHAKE_TIMEOUT",
                DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECONDS,
            ),
            overall_deadline_seconds=_read_seconds(
                env, f"{ENV_PREFIX}OVERALL_DEADLINE", DEFAULT_OVERALL_DEADLINE_SECONDS
            ),
            test_mode=_read_bool_flag(env, f"{ENV_PREFIX}TEST_MODE"),
            fixture_hostname=_read_str_opt(env, f"{ENV_PREFIX}FIXTURE_HOSTNAME"),
            fixture_ip=_read_str_opt(env, f"{ENV_PREFIX}FIXTURE_IP"),
            additional_ca_file=_read_str_opt(env, f"{ENV_PREFIX}ADDITIONAL_CA_FILE"),
            cors_origins=_read_origins(env, f"{ENV_PREFIX}CORS_ORIGINS"),
            enable_docs=_read_bool_flag(env, f"{ENV_PREFIX}ENABLE_DOCS"),
            rate_limit_per_minute=_read_positive_int(
                env,
                f"{ENV_PREFIX}RATE_LIMIT_PER_MINUTE",
                DEFAULT_RATE_LIMIT_PER_MINUTE,
                MAX_RATE_LIMIT_PER_MINUTE,
            ),
            rate_limit_burst=_read_positive_int(
                env,
                f"{ENV_PREFIX}RATE_LIMIT_BURST",
                DEFAULT_RATE_LIMIT_BURST,
                MAX_RATE_LIMIT_BURST,
            ),
            max_concurrent_inspections=_read_positive_int(
                env,
                f"{ENV_PREFIX}MAX_CONCURRENT_INSPECTIONS",
                DEFAULT_MAX_CONCURRENT_INSPECTIONS,
                MAX_ALLOWED_CONCURRENT_INSPECTIONS,
            ),
        )


def _validate_ca_file(path: str) -> None:
    """Fail fast if the configured CA file is missing, unreadable, or not a PEM bundle."""
    if not os.path.isfile(path):
        raise ConfigError(f"TLS_CHECKER_ADDITIONAL_CA_FILE is not a regular file: {path!r}")
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        probe.load_verify_locations(cafile=path)
    except (ssl.SSLError, OSError) as exc:
        raise ConfigError(
            f"TLS_CHECKER_ADDITIONAL_CA_FILE could not be loaded as a CA bundle: {path!r}: {exc}"
        ) from exc


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings, read from the environment once."""
    return Settings.from_env()
