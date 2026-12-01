"""FastAPI application entry point for the Cert Probe."""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any, cast

from fastapi import Depends, FastAPI, Request, Response
from fastapi.responses import JSONResponse

from app.checker import (
    CERTIFICATE_ERROR_KINDS,
    DEFAULT_TLS_PORT,
    CheckResult,
    ErrorKind,
    check_certificate,
)
from app.config import Settings, get_settings
from app.errors import (
    ApiErrorKind,
    ErrorEnvelope,
    envelope_response,
    register_exception_handlers,
)
from app.logging import configure_logging
from app.netguard import DestinationPolicy
from app.render import to_response
from app.schemas import CheckRequest, CheckResponse
from app.version import APP_VERSION

APP_TITLE = "Cert Probe"
LEGACY_CHECK_PATH = "/check"
logger = logging.getLogger(__name__)
# Test seam: allows the request-duration test to patch an isolated
# symbol instead of the shared time.monotonic, which Starlette, AnyIO
# and httpx also call during the request lifecycle. Production path
# binds to the real clock and is behaviourally identical.
_clock = time.monotonic
_STATUS_BY_KIND: dict[ErrorKind, int] = {
    "dns_failure": 502,
    "dns_timeout": 504,
    "dns_capacity_exceeded": 503,
    "connection_failure": 502,
    "blocked_destination": 403,
    "connection_timeout": 504,
    "tls_timeout": 504,
    "expired": 200,
    "hostname_mismatch": 200,
    "certificate_invalid": 200,
    "unknown_error": 500,
}


def _settings_from_app(request: Request) -> Settings:
    return cast(Settings, request.app.state.settings)


# Every non-2xx response on the inspection routes is the same envelope, so the
# contract the client parses depends only on `response.ok`. Declaring them here
# also puts ErrorEnvelope in the OpenAPI components, which is what makes
# generated clients able to describe a failure at all.
_ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    403: {"model": ErrorEnvelope, "description": "Destination rejected by the SSRF policy."},
    422: {"model": ErrorEnvelope, "description": "Request body or hostname is invalid."},
    500: {
        "model": ErrorEnvelope,
        "description": "Inspection could not be completed, or an unexpected error occurred.",
    },
    502: {"model": ErrorEnvelope, "description": "DNS resolution or TCP connection failed."},
    503: {"model": ErrorEnvelope, "description": "DNS or inspection capacity is exhausted."},
    504: {
        "model": ErrorEnvelope,
        "description": "DNS resolution, TCP connect or TLS handshake budget was exhausted.",
    },
}


def _status_for(result: CheckResult) -> int:
    """HTTP status for an inspection result.

    A certificate finding is a successful answer, so it is 200 regardless of
    which finding it is. Only failures that prevented an answer are non-2xx.
    """
    if result.error is None or result.error.kind in CERTIFICATE_ERROR_KINDS:
        return 200
    return _STATUS_BY_KIND.get(result.error.kind, 500)


def _api_error_kind(kind: ErrorKind) -> ApiErrorKind:
    """Narrow an ErrorKind to the subset an envelope may carry.

    The caller excludes certificate findings first, so certificate kinds never
    reach here; tests/test_errors.py pins the partition this relies on.
    """
    return cast(ApiErrorKind, kind)


def _deprecation_headers(request: Request) -> dict[str, str]:
    """Signal the deprecated alias; the canonical /v1/check sends nothing.

    No ``Sunset`` header yet: the removal date is still undecided
    (docs/api-v1.md, item O1).
    """
    return {"Deprecation": "true"} if request.url.path == LEGACY_CHECK_PATH else {}


def create_app(settings: Settings | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        configure_logging()
        resolved = settings if settings is not None else get_settings()
        application.state.settings = resolved
        logger.info(
            "configuration loaded dns_timeout=%s connect_timeout=%s "
            "tls_handshake_timeout=%s overall_deadline=%s",
            resolved.dns_timeout_seconds,
            resolved.connect_timeout_seconds,
            resolved.tls_handshake_timeout_seconds,
            resolved.overall_deadline_seconds,
        )
        yield

    api = FastAPI(title=APP_TITLE, version=APP_VERSION, lifespan=lifespan)
    register_exception_handlers(api)

    @api.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @api.post(
        "/v1/check",
        response_model=CheckResponse,
        responses=_ERROR_RESPONSES,
        summary="Inspect the TLS certificate of a hostname",
    )
    @api.post(
        "/check",
        response_model=CheckResponse,
        responses=_ERROR_RESPONSES,
        deprecated=True,
        summary="Inspect the TLS certificate of a hostname (deprecated)",
        description=(
            "Deprecated alias for `/v1/check`, kept for compatibility while clients "
            "migrate. Identical request and response contract."
        ),
    )
    def check(
        payload: CheckRequest,
        response: Response,
        request: Request,
        resolved_settings: Annotated[Settings, Depends(_settings_from_app)],
    ) -> CheckResponse | JSONResponse:
        started = _clock()
        # Port and policy are pinned here rather than left to the engine
        # defaults, so the server's restrictions are visible at the call site.
        # Exposing arbitrary ports would turn this route into a TCP-connect
        # scanner, and the server must never widen its own SSRF policy. See
        # docs/cli.md sections 6.2 and 6.4.
        result = check_certificate(
            payload.hostname,
            resolved_settings,
            port=DEFAULT_TLS_PORT,
            policy=DestinationPolicy.PUBLIC_ONLY,
        )
        duration_ms = int((_clock() - started) * 1000)
        status_code = _status_for(result)
        outcome = result.error.kind if result.error is not None else "ok"
        # One INFO line per inspection. Deliberately omits error.message,
        # resolved IP addresses, request body, client address and certificate
        # subject/issuer so operational logs stay machine-readable.
        logger.info(
            "check hostname=%s outcome=%s verified=%s status=%s duration_ms=%s "
            "address_count=%s dns_duration_ms=%s method=%s path=%s",
            result.hostname,
            outcome,
            result.verified,
            status_code,
            duration_ms,
            result.address_count,
            result.dns_duration_ms,
            request.method,
            request.url.path,
        )
        deprecation = _deprecation_headers(request)
        if status_code != 200 and result.error is not None:
            return envelope_response(
                status_code,
                _api_error_kind(result.error.kind),
                result.error.message,
                headers=deprecation,
            )
        # Findings and verified answers both land here: the body is CheckResponse.
        response.headers["Cache-Control"] = "no-store"
        response.headers.update(deprecation)
        return to_response(result)

    return api


app = create_app()
