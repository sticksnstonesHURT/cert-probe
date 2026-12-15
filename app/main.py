"""FastAPI application entry point for the Cert Probe."""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import Annotated, Any, cast

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.cors import CORSMiddleware

from app.abuse import (
    CONCURRENCY_RETRY_AFTER_SECONDS,
    UNKNOWN_CLIENT,
    ConcurrencyGuard,
    TokenBucketLimiter,
)
from app.checker import (
    CERTIFICATE_ERROR_KINDS,
    DEFAULT_TLS_PORT,
    CheckResult,
    ErrorKind,
    check_certificate,
)
from app.config import Settings, get_settings
from app.errors import (
    CAPACITY_EXCEEDED_MESSAGE,
    RATE_LIMITED_MESSAGE,
    ApiErrorKind,
    ErrorEnvelope,
    envelope_response,
    public_engine_message,
    register_exception_handlers,
)
from app.logging import configure_logging
from app.middleware import BodyLimitMiddleware, RequestContextMiddleware
from app.netguard import DestinationPolicy
from app.render import to_response
from app.schemas import CheckRequest, CheckResponse
from app.version import APP_VERSION

APP_TITLE = "Cert Probe"
# The agreed limit (docs/api-v1.md section 12). The only route that accepts a body
# expects a JSON object containing one hostname, so this is generous.
MAX_BODY_SIZE_BYTES = 8 * 1024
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
_RETRY_AFTER_HEADER: dict[str, Any] = {
    "description": (
        "Suggested retry delay in whole seconds; a hint, not a guarantee that "
        "capacity will be available when it elapses."
    ),
    "schema": {"type": "integer", "minimum": 1},
}
_ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    400: {"model": ErrorEnvelope, "description": "Request body could not be parsed."},
    403: {"model": ErrorEnvelope, "description": "Destination rejected by the SSRF policy."},
    404: {"model": ErrorEnvelope, "description": "No such route."},
    405: {"model": ErrorEnvelope, "description": "HTTP method not allowed on this route."},
    413: {
        "model": ErrorEnvelope,
        "description": f"Request body exceeds the {MAX_BODY_SIZE_BYTES}-byte limit.",
    },
    422: {"model": ErrorEnvelope, "description": "Request body or hostname is invalid."},
    429: {
        "model": ErrorEnvelope,
        "description": "Per-client rate limit exceeded; see Retry-After.",
        "headers": {"Retry-After": _RETRY_AFTER_HEADER},
    },
    500: {
        "model": ErrorEnvelope,
        "description": "Inspection could not be completed, or an unexpected error occurred.",
    },
    502: {"model": ErrorEnvelope, "description": "DNS resolution or TCP connection failed."},
    503: {
        "model": ErrorEnvelope,
        "description": "DNS or inspection capacity is exhausted.",
        "headers": {"Retry-After": _RETRY_AFTER_HEADER},
    },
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


def _client_key(request: Request) -> str:
    """Identity used for rate limiting: the peer address as reported by the ASGI server.

    ``X-Forwarded-For`` is deliberately not parsed here. uvicorn's proxy-header
    middleware rewrites ``scope["client"]`` from that header only when the immediate
    peer is a trusted proxy (``--forwarded-allow-ips``), so reading the scope inherits
    that decision instead of letting a client forge its identity.
    """
    return request.client.host if request.client is not None else UNKNOWN_CLIENT


async def _rate_limit(request: Request) -> None:
    """Reject a request when its client has spent its token bucket."""
    limiter: TokenBucketLimiter = request.app.state.rate_limiter
    verdict = limiter.check(_client_key(request))
    if not verdict.allowed:
        raise HTTPException(
            status_code=429,
            detail=RATE_LIMITED_MESSAGE,
            headers={"Retry-After": str(verdict.retry_after)},
        )


async def _inspection_slot(request: Request) -> AsyncIterator[None]:
    """Hold one inspection slot for the duration of the request, or refuse it.

    The refusal is raised *before* the ``try`` so a rejected request can never reach
    ``release()``; the ``finally`` covers a handler that raises as well as one that
    returns.
    """
    guard: ConcurrencyGuard = request.app.state.concurrency
    if not guard.try_acquire():
        raise HTTPException(
            status_code=503,
            detail=CAPACITY_EXCEEDED_MESSAGE,
            headers={"Retry-After": str(CONCURRENCY_RETRY_AFTER_SECONDS)},
        )
    try:
        yield
    finally:
        guard.release()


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
        # Between startup and shutdown the process can serve inspections. Readiness
        # reflects only that lifecycle, not DNS or TLS reachability.
        application.state.ready = True
        try:
            yield
        finally:
            application.state.ready = False

    # Middleware, documentation routes and abuse-control instances are fixed at
    # construction time. The supported environment-backed factory
    # ``create_app_from_env()`` resolves the cached ``get_settings()`` object and
    # passes it here, so construction and lifespan share the same validated
    # settings. Explicit ``create_app(settings)`` injection is also supported.
    # Bare ``create_app()`` keeps its legacy lazy lifecycle: it does not read the
    # environment until startup (see
    # tests/test_api.py::test_create_app_does_not_read_environment_until_startup),
    # so it uses Settings() defaults for construction-sensitive settings and is
    # unsuitable for environment-backed deployment.
    effective = settings if settings is not None else Settings()
    api = FastAPI(
        title=APP_TITLE,
        version=APP_VERSION,
        lifespan=lifespan,
        # Interactive docs are off unless explicitly enabled; the OpenAPI schema
        # stays available because clients and contract tests read it.
        docs_url="/docs" if effective.enable_docs else None,
        redoc_url="/redoc" if effective.enable_docs else None,
    )
    register_exception_handlers(api)

    # Abuse controls live on the instance, not in module state, so separate app
    # instances (tests, restarts) start from zero and cannot share counters.
    api.state.rate_limiter = TokenBucketLimiter(
        per_minute=effective.rate_limit_per_minute,
        burst=effective.rate_limit_burst,
    )
    api.state.concurrency = ConcurrencyGuard(effective.max_concurrent_inspections)

    # Order matters: add_middleware inserts at the front, so the last one added is
    # outermost. CORS wraps everything (its headers must reach 413s too), then
    # request correlation (which also adds the CORS exposure header for allowed
    # origins), then the body limit.
    api.add_middleware(BodyLimitMiddleware, max_body_size=MAX_BODY_SIZE_BYTES)
    api.add_middleware(RequestContextMiddleware, cors_origins=effective.cors_origins)
    if effective.cors_origins:
        api.add_middleware(
            CORSMiddleware,
            allow_origins=list(effective.cors_origins),
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type", "X-Request-ID"],
            # No cookies or credentials are used by this API.
            allow_credentials=False,
            max_age=600,
        )

    @api.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @api.get(
        "/ready",
        responses={
            503: {
                "description": "Application is draining and is not ready to serve requests.",
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {"status": {"type": "string", "enum": ["draining"]}},
                            "required": ["status"],
                            "additionalProperties": False,
                        }
                    }
                },
            }
        },
    )
    def ready(request: Request, response: Response) -> dict[str, str]:
        """Readiness probe: started and not draining.

        Deliberately not the error envelope: probes are judged on their status code,
        as documented in docs/api-v1.md section 3.
        """
        if getattr(request.app.state, "ready", False):
            return {"status": "ready"}
        response.status_code = 503
        return {"status": "draining"}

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
        _rate_limited: Annotated[None, Depends(_rate_limit)],
        _slot: Annotated[None, Depends(_inspection_slot)],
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
            "check request_id=%s hostname=%s outcome=%s verified=%s status=%s "
            "duration_ms=%s address_count=%s dns_duration_ms=%s method=%s path=%s",
            getattr(request.state, "request_id", "-"),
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
        if status_code != 200 and result.error is not None:
            headers = (
                {"Retry-After": str(CONCURRENCY_RETRY_AFTER_SECONDS)}
                if result.error.kind == "dns_capacity_exceeded"
                else None
            )
            return envelope_response(
                status_code,
                _api_error_kind(result.error.kind),
                public_engine_message(result.error.kind),
                headers=headers,
            )
        # Findings and verified answers both land here: the body is CheckResponse.
        # Findings use fixed API wording without mutating the original engine result.
        public_result = result
        if result.error is not None:
            public_result = replace(
                result,
                error=replace(
                    result.error,
                    message=public_engine_message(result.error.kind),
                ),
            )
        response.headers["Cache-Control"] = "no-store"
        return to_response(public_result)

    return api


def create_app_from_env() -> FastAPI:
    """Construct a fresh application from the cached process environment settings.

    This is the supported callable for environment-backed deployment. It resolves
    ``get_settings()`` once through the existing process-wide cache and delegates
    to ``create_app(settings)`` so construction-sensitive settings and lifespan
    startup use the same validated object.
    """
    return create_app(get_settings())


app = create_app_from_env()
