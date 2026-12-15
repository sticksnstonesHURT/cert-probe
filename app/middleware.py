"""HTTP middleware: request body limit, request correlation, security headers.

All three are plain ASGI middleware rather than ``BaseHTTPMiddleware``: the body
limit has to wrap ``receive`` to count bytes as they stream, and the other two
have to inject headers into ``http.response.start``. Plain ASGI keeps the cost
proportionate and avoids ``BaseHTTPMiddleware``'s request-body quirks.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from uuid import uuid4

from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import ClientDisconnect
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.errors import envelope_response, internal_error_response

REQUEST_ID_HEADER = "X-Request-ID"
EXPOSED_HEADERS = "Retry-After, X-Request-ID"

# Sent on every API response. HSTS and any CSP belong at the reverse proxy, which
# is where TLS terminates.
SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}

# A client-supplied request ID is only echoed if it is safe in a log line and a
# response header. Anything else (control characters, spaces, unbounded length)
# is replaced, so a client cannot forge or poison the correlation field.
#
# Deliberately not anchored with ^...$: `$` also matches before a trailing
# newline, so "abc\n" would be accepted and echoed into the log line. fullmatch()
# requires the whole value to match.
_REQUEST_ID_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,128}")


def normalise_request_id(supplied: str | None) -> str:
    """Return the client's ID when it is safe to echo, otherwise a fresh one."""
    if supplied is not None and _REQUEST_ID_PATTERN.fullmatch(supplied):
        return supplied
    return uuid4().hex


class RequestContextMiddleware:
    """Attach request correlation, security headers and CORS exposure metadata."""

    def __init__(self, app: ASGIApp, cors_origins: Collection[str] = ()) -> None:
        self.app = app
        self.cors_origins = tuple(cors_origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_headers = Headers(scope=scope)
        request_id = normalise_request_id(request_headers.get(REQUEST_ID_HEADER))
        origin = request_headers.get("origin")
        origin_allowed = origin is not None and origin in self.cors_origins
        scope.setdefault("state", {})["request_id"] = request_id

        response_started = False

        async def send_with_headers(message: Message) -> None:
            nonlocal response_started

            if message["type"] == "http.response.start":
                response_started = True
                headers = MutableHeaders(scope=message)
                headers[REQUEST_ID_HEADER] = request_id
                for name, value in SECURITY_HEADERS.items():
                    headers.setdefault(name, value)
                if origin_allowed:
                    headers["Access-Control-Expose-Headers"] = EXPOSED_HEADERS
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        except ClientDisconnect:
            # The peer is gone; preserve the existing disconnect signal.
            raise
        except Exception:
            if response_started:
                raise

            # Send the generic 500 through this middleware's header wrapper, then
            # re-raise so Starlette's outer ServerErrorMiddleware owns traceback
            # logging and suppresses a duplicate response for the started one.
            response = internal_error_response()
            await response(scope, receive, send_with_headers)
            raise


class BodyLimitMiddleware:
    """Reject oversized request bodies with the documented 413 error envelope.

    Deliberately not ``FastAPI(max_body_size=...)``: that middleware runs outside the
    application's own middleware and answers with plain text, so the 413 would break the
    API contract and carry neither the request ID nor the security headers.

    The body is buffered up to the limit and then replayed to the application, rather
    than raising from inside ``receive``: FastAPI converts exceptions raised while it is
    parsing a request body into a ``400``, which would report the wrong status and hide
    the size violation.
    """

    def __init__(self, app: ASGIApp, max_body_size: int) -> None:
        self.app = app
        self.max_body_size = max_body_size

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = _declared_content_length(scope)
        if declared is not None and declared > self.max_body_size:
            await self._reject(scope, receive, send)
            return

        # A chunked upload declares no length, so the limit has to be enforced while
        # reading. Reading stops at the first byte over the limit.
        pending: list[Message] = []
        received = 0
        while True:
            message = await receive()
            pending.append(message)
            if message["type"] != "http.request":
                break
            received += len(message.get("body", b""))
            if received > self.max_body_size:
                await self._reject(scope, receive, send)
                return
            if not message.get("more_body", False):
                break

        async def replay() -> Message:
            if pending:
                return pending.pop(0)
            return await receive()

        await self.app(scope, replay, send)

    async def _reject(self, scope: Scope, receive: Receive, send: Send) -> None:
        response = envelope_response(
            413,
            "payload_too_large",
            f"request body must not exceed {self.max_body_size} bytes",
        )
        await response(scope, receive, send)


def _declared_content_length(scope: Scope) -> int | None:
    raw = Headers(scope=scope).get("content-length")
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        return None
