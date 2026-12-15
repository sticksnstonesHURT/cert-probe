"""Structured error envelope and global exception handlers.

Two shapes exist, and the split is by status code:

* ``2xx`` - :class:`app.schemas.CheckResponse`. A certificate finding is a
  successful answer that *reports* a result, never an error.
* every non-``2xx`` - :class:`ErrorEnvelope` from this module.

The envelope therefore carries two families of ``kind``: the API-layer kinds
produced here, and the engine-failure kinds produced by ``app.checker``. It
deliberately never carries a certificate-finding kind, because those are 200s.

API-layer kinds:

    request validation (422)      -> kind="validation_error"
    routing             (404)     -> kind="not_found"
    routing             (405)     -> kind="method_not_allowed"
    rate limited        (429)     -> kind="rate_limited"
    capacity exhausted  (503)     -> kind="capacity_exceeded"
    other HTTPException           -> kind="http_error"
    unhandled exception (500)     -> kind="internal_error"

``payload_too_large`` (413) is produced by the body-limit middleware, which answers
before routing; every other kind passes through here.

Validation failures carry per-field detail; every other kind has
``details = null``. The unhandled-exception message is generic in the response
and full-fidelity (with traceback) in the server log.
"""

from __future__ import annotations

import logging
from typing import Literal, cast

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ExceptionHandler

from app.checker import ErrorKind

logger = logging.getLogger("app.errors")

# Kinds produced by the API layer itself, where the request never reached an
# inspection. The last three are reserved for later phases and are not emitted
# yet (docs/api-v1.md).
ErrorEnvelopeKind = Literal[
    "validation_error",
    "not_found",
    "method_not_allowed",
    "http_error",
    "internal_error",
    "payload_too_large",
    "rate_limited",
    "capacity_exceeded",
]

# Engine failure kinds that can appear in an envelope. Certificate findings
# (expired, hostname_mismatch, certificate_invalid) are excluded on purpose:
# they are 200 responses carrying a CheckResponse. Together with
# CERTIFICATE_ERROR_KINDS this partitions ErrorKind, and a test pins that.
InspectionErrorKind = Literal[
    "blocked_destination",
    "dns_failure",
    "dns_timeout",
    "dns_capacity_exceeded",
    "connection_failure",
    "connection_timeout",
    "tls_timeout",
    "unknown_error",
]

# What ``ErrorEnvelope.error.kind`` may be.
ApiErrorKind = ErrorEnvelopeKind | InspectionErrorKind

INTERNAL_ERROR_MESSAGE = "internal server error; see server logs"
VALIDATION_ERROR_MESSAGE = "request body is invalid"
NOT_FOUND_MESSAGE = "resource not found"
METHOD_NOT_ALLOWED_MESSAGE = "method not allowed"
GENERIC_HTTP_ERROR_MESSAGE = "request failed"
RATE_LIMITED_MESSAGE = "too many requests"
CAPACITY_EXCEEDED_MESSAGE = "inspection capacity exhausted; retry shortly"

# Every HTTP-visible engine message is API-controlled. Raw engine diagnostics
# (hostnames, addresses, resolver/socket/OpenSSL text, paths) never leave the
# inspection engine through the API.
PUBLIC_ENGINE_MESSAGES: dict[ErrorKind, str] = {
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


def public_engine_message(kind: ErrorKind) -> str:
    """Return the exact API-controlled public message for an engine kind."""
    return PUBLIC_ENGINE_MESSAGES[kind]


# Pydantic prefixes custom validator messages with "Value error, ".
_PYDANTIC_VALUE_PREFIX = "Value error, "


class ValidationDetail(BaseModel):
    """One field-level validation failure."""

    model_config = ConfigDict(frozen=True)

    loc: list[str | int]
    type: str
    msg: str


class ErrorBody(BaseModel):
    """Body of the error envelope."""

    model_config = ConfigDict(frozen=True)

    kind: ApiErrorKind
    message: str
    details: list[ValidationDetail] | None = None


class ErrorEnvelope(BaseModel):
    """Top-level error response for API failures, including non-2xx inspection responses."""

    model_config = ConfigDict(frozen=True)

    error: ErrorBody


def _strip_pydantic_value_prefix(message: str) -> str:
    if message.startswith(_PYDANTIC_VALUE_PREFIX):
        return message[len(_PYDANTIC_VALUE_PREFIX) :]
    return message


# Certificate state is time-sensitive, so nothing served by the inspection
# routes may be cached by a proxy or a browser. This is merged last so a caller
# cannot accidentally override it.
_NO_STORE = {"Cache-Control": "no-store"}


def envelope_response(
    status_code: int,
    kind: ApiErrorKind,
    message: str,
    details: list[ValidationDetail] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Build the single error shape used by every non-2xx response."""
    payload = ErrorEnvelope(
        error=ErrorBody(kind=kind, message=message, details=details)
    ).model_dump(mode="json")
    return JSONResponse(
        status_code=status_code,
        content=payload,
        headers={**(headers or {}), **_NO_STORE},
    )


def internal_error_response() -> JSONResponse:
    """Build the generic 500 envelope shared by the exception handler and middleware."""
    return envelope_response(
        status_code=500,
        kind="internal_error",
        message=INTERNAL_ERROR_MESSAGE,
    )


async def _handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    details = [
        ValidationDetail(
            loc=list(error.get("loc", ())),
            type=str(error.get("type", "unknown")),
            msg=_strip_pydantic_value_prefix(str(error.get("msg", ""))),
        )
        for error in exc.errors()
    ]
    return envelope_response(
        status_code=422,
        kind="validation_error",
        message=VALIDATION_ERROR_MESSAGE,
        details=details,
    )


async def _handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    headers = getattr(exc, "headers", None)
    if exc.status_code == 404:
        return envelope_response(
            status_code=404, kind="not_found", message=NOT_FOUND_MESSAGE, headers=headers
        )
    if exc.status_code == 405:
        return envelope_response(
            status_code=405,
            kind="method_not_allowed",
            message=METHOD_NOT_ALLOWED_MESSAGE,
            headers=headers,
        )
    if exc.status_code == 429:
        # Raised by the rate-limit dependency; Retry-After rides along in headers.
        return envelope_response(
            status_code=429,
            kind="rate_limited",
            message=RATE_LIMITED_MESSAGE,
            headers=headers,
        )
    if exc.status_code == 503:
        # Raised by the concurrency guard. The engine's own 503
        # (dns_capacity_exceeded) is built in app.main, not here.
        return envelope_response(
            status_code=503,
            kind="capacity_exceeded",
            message=CAPACITY_EXCEEDED_MESSAGE,
            headers=headers,
        )
    return envelope_response(
        status_code=exc.status_code,
        kind="http_error",
        message=GENERIC_HTTP_ERROR_MESSAGE,
        headers=headers,
    )


async def _handle_unexpected_exception(request: Request, exc: Exception) -> JSONResponse:
    # Starlette invokes this handler from inside its except block. Passing the
    # original exception explicitly keeps exc_info intact even when middleware
    # has already transmitted the generic response before re-raising.
    logger.exception(
        "unhandled exception on %s %s request_id=%s",
        request.method,
        request.url.path,
        getattr(request.state, "request_id", "-"),
        exc_info=exc,
    )
    return internal_error_response()


def register_exception_handlers(app: FastAPI) -> None:
    """Install the structured error handlers on ``app``."""
    # Starlette's dispatcher calls each handler only with the registered
    # exception type (or a subclass), so the narrowed parameter types are
    # safe at runtime; the casts satisfy mypy's callable-contravariance
    # check without widening parameters to bare ``Exception``.
    app.add_exception_handler(
        RequestValidationError,
        cast(ExceptionHandler, _handle_validation_error),
    )
    app.add_exception_handler(
        StarletteHTTPException,
        cast(ExceptionHandler, _handle_http_exception),
    )
    app.add_exception_handler(Exception, _handle_unexpected_exception)
