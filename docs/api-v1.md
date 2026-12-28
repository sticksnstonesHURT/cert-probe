# API v1 contract

**Status: implemented.** Phases 1–3 and 5 are in place; Phase 4 (authentication) is out of
scope by decision. This document describes the running service, not intentions.

**Contract v1 applies to the latest published [v0.5.2](https://github.com/sticksnstonesHURT/cert-probe/releases/tag/v0.5.2) release.**
The `0.5.1` patch changes [DNS resolution](#dns-resolution) without changing response schemas.
Inspect the deployed `/openapi.json` for `/v1/check`.
See [Migrating from v0.3.1](#migrating-from-v031).

Related: `docs/cli.md` (CLI contract), `docs/ci-cd.md` (pipelines), README (operations).

---

## 1. Scope and product context

The API exists to serve the Cert Probe web frontend. It is **not** a public developer
platform, and nothing here is designed for third-party API consumers.

Two supported usage paths:

| Path | Consumer | Transport |
|---|---|---|
| CLI (`probe`) | Users inspecting certificates locally | Direct call to the shared engine, no HTTP |
| Web application | The Cert Probe frontend | HTTPS to this API through a reverse proxy |

Both call the same inspection engine (`app/checker.py`) and shared `CheckResponse` mapping,
but they run in different environments: system trust stores, DNS resolvers, timing, CLI
options such as `--port` and `--allow-private`, and the API's fixed destination policy and
port can lead to different results.

### Deployment assumptions

These assumptions justify the deliberately simple choices in §10 and §11. They are
requirements of the current design, not temporary simplifications:

- One VPS, **one** FastAPI process, **one** frontend.
- A reverse proxy terminates TLS and forwards to the application.
- No load balancer, no multi-instance deployment, no database, no Redis, no distributed
  state of any kind.
- Rate-limit counters and concurrency limits live in process memory.

Consequences, stated plainly: counters reset on restart, limits are per-process rather than
cluster-wide, and horizontal scaling would require revisiting §10 and §11.

### Explicitly out of scope

Authentication, API keys, developer accounts, OAuth, usage dashboards, subscription
management, request queuing infrastructure, and any distributed component. These are
deliberate product decisions, not deferred work.

---

## 2. Decisions

| # | Decision | Value |
|---|---|---|
| D1 | Canonical inspection endpoint | `POST /v1/check` |
| D2 | Legacy endpoint | `POST /check`, deprecated alias, same behaviour |
| D3 | Success shape | `CheckResponse` for all `2xx` |
| D4 | Error shape | `ErrorEnvelope` for **all** non-`2xx` responses |
| D5 | Certificate findings | **HTTP 200** with `verified: false` — never an error status |
| D6 | CORS | Explicit configuration-driven origin allowlist, never `*` |
| D7 | Authentication | Out of scope; no hooks, keys or OAuth introduced |
| D8 | Rate-limit identity | Client IP |
| D9 | Interactive docs | Disabled by default in production; OpenAPI schema always available |
| D10 | API version expression | Path prefix (`/v1`), not a header or query parameter |

D5 is the most important rule on this page: an expired certificate is a **successful
answer**, not a failure of the request.

---

## 3. Endpoints

| Method | Path | Purpose | Versioned |
|---|---|---|---|
| `POST` | `/v1/check` | Inspect a hostname's certificate (**canonical**) | yes |
| `POST` | `/check` | Deprecated alias for `/v1/check` | no — see §8 |
| `GET` | `/health` | Liveness: process is up. No DNS, no TLS | no |
| `GET` | `/ready` | Application readiness flag. No DNS, no TLS | no |
| `GET` | `/openapi.json` | Machine-readable contract | no |

`/health` and `/ready` are deliberately unversioned: they are infrastructure probes, and
their contract is a status code plus a one-field body (`{"status": ...}`). They are the one
place that does **not** use the error envelope, because a probe answer must stay trivial to
parse. If the handler runs with `ready = False`, it returns HTTP 503 with
`{"status": "draining"}`. OpenAPI declares this inline schema separately from
`ErrorEnvelope`. The response carries no `Retry-After`.

Uvicorn closes listening sockets before lifespan shutdown sets `ready = False`.
New proxy connections can therefore be refused without an observable 503 window.
Phase 6 will define explicit traffic draining at the reverse proxy and deployment layer.

Only `POST` is accepted on the inspection endpoints; other methods return `405` in the
standard error envelope.

---

## 4. Request contract

```http
POST /v1/check
Content-Type: application/json

{"hostname": "example.com"}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `hostname` | string | yes | DNS name. See rules below. |

`extra="forbid"`: any additional field is a `422`. The model is frozen
(`app/schemas.py`).

### Hostname rules

Validation is `validate_hostname` (`app/schemas.py`), shared with the CLI:

- Lowercased before use; exactly one trailing dot is stripped. `Example.COM.` is
  inspected as `example.com`, and the **normalised** value appears in `hostname` in the
  response.
- Maximum 253 characters after normalisation; maximum 63 characters per label.
- Labels are `[a-z0-9-]`, must not begin or end with a hyphen, and must not be empty.
- ASCII only; internationalised names must be supplied in punycode (`xn--`) form.
- Rejected: URL schemes, `/`, `@`, whitespace, brackets, `:`, and IP literals.

IP literals are rejected because they have no SNI and would need a certificate-matching
path the engine does not implement. `host:port` is rejected because the inspection port is
fixed at **443** for the API (§13).

---

## 5. Success responses (`2xx`)

Every `2xx` body is a `CheckResponse`. There are exactly three kinds of successful answer.

### 5.1 Verified

```json
{
  "hostname": "example.com",
  "verified": true,
  "hostname_verified": true,
  "subject": "CN=example.com",
  "issuer": "C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1",
  "not_before": "2025-11-01T00:00:00Z",
  "not_after": "2026-11-01T23:59:59Z",
  "days_remaining": 358,
  "error": null
}
```

### 5.2 Certificate finding — still `200`

The chain or hostname failed verification. This is the answer to the question that was
asked, so the status is `200` and `verified` is `false`:

```json
{
  "hostname": "expired.example.com",
  "verified": false,
  "hostname_verified": null,
  "subject": "CN=expired.example.com",
  "issuer": "CN=Test CA",
  "not_before": "2020-01-01T00:00:00Z",
  "not_after": "2021-01-01T00:00:00Z",
  "days_remaining": -1800,
  "error": {"kind": "expired", "message": "certificate has expired"}
}
```

`error.kind` is one of `expired`, `hostname_mismatch`, `certificate_invalid`. The frontend
must treat these as results to display, not as failures to retry.

Certificate-finding messages use fixed API-controlled wording:

| Kind | HTTP | Public message |
|---|---|---|
| `expired` | 200 | `certificate has expired` |
| `hostname_mismatch` | 200 | `certificate does not match the requested hostname` |
| `certificate_invalid` | 200 | `certificate verification failed` |

Structured fields (`hostname`, `verified`, `hostname_verified`, `subject`, `issuer`, validity
window and `days_remaining`) retain their engine-provided semantics. Raw inspection-engine
diagnostics are excluded from HTTP finding messages, and a finding's `error` object contains
only `kind` and `message` — never `details`. The CLI may provide more detailed engine
diagnostics; clients should use the HTTP status and `error.kind` for machine decisions.

### 5.3 Field reference

| Field | Type | Meaning |
|---|---|---|
| `hostname` | string | The normalised hostname that was inspected |
| `verified` | boolean \| **null** | Chain + hostname verified. `null` = not determined |
| `hostname_verified` | boolean \| **null** | `false` only for `hostname_mismatch`; `null` otherwise when undetermined |
| `subject` | string \| null | RFC 4514 subject |
| `issuer` | string \| null | RFC 4514 issuer |
| `not_before` | string \| null | ISO 8601, UTC, `Z`-suffixed |
| `not_after` | string \| null | ISO 8601, UTC, `Z`-suffixed |
| `days_remaining` | integer \| null | **Whole days**, floored; negative once expired |
| `error` | object \| null | `{kind, message}` when a finding was classified |

### 5.4 Tri-state rules

`verified` and `hostname_verified` are **tri-state** and the distinction is load-bearing:

- `true` — determined and passed.
- `false` — determined and failed.
- `null` — **never determined**. No certificate was seen, or the connection failed before
  verification.

`null` is not `false`. A frontend that renders `null` as "invalid certificate" is wrong:
a DNS failure means *we do not know*, not *the certificate is bad*.

`days_remaining` counts whole days, floored. A certificate that expired twelve hours ago
reports `-1`. `0` means fewer than 24 hours remain and the certificate is still valid.

Metadata on a failed verification (`subject`, `issuer`, validity window) comes from a
second, deliberately **unverified** connection and is informational only — it can be
influenced by a man-in-the-middle and never affects `verified`.

---

## 6. Error contract — `ErrorEnvelope` (all non-`2xx`)

**Implemented in Phase 1.** Before it, the service returned two different shapes on the same
endpoint (§6.4). Every failure now uses one shape.

### 6.1 Shape

```json
{
  "error": {
    "kind": "blocked_destination",
    "message": "destination is not permitted",
    "details": null
  }
}
```

| Field | Type | Notes |
|---|---|---|
| `error.kind` | string enum | Machine-readable classification (§6.2) |
| `error.message` | string | Fixed API-controlled public wording; not for parsing |
| `error.details` | array \| null | Per-field validation detail; `null` for every non-validation kind |

`details` entries: `{loc: [str|int], type: str, msg: str}`. Validation details preserve the
existing Pydantic locations, types and messages, including caller-supplied field names or
invalid labels; raw Pydantic `input` and `ctx` fields are excluded, and the top-level
validation message remains `request body is invalid`.

Public engine and finding messages use fixed API-controlled wording. Inspection-engine
diagnostics are excluded from HTTP `error.message`, including requested hostnames, resolved
IP addresses, network classifications, internal infrastructure names, DNS resolver
diagnostics, OS/socket exception text, OpenSSL/parser diagnostics, internal timeout
durations, worker or connection capacity values, file paths, module names and raw exception
strings. Responses may still legitimately contain caller-derived content elsewhere: the
structured `hostname` field on `CheckResponse` and caller-supplied labels or field names in
validation details. Clients should use HTTP status and `error.kind` for machine decisions;
`error.message` is display text and is not a stable parsing input.

### 6.2 `error.kind` taxonomy

One enum covering both families, so the frontend branches in exactly one place:

**Inspection failures** — the engine could not produce an answer:

| Kind | Status | Public message | Meaning |
|---|---|---|---|
| `blocked_destination` | 403 | `destination is not permitted` | Destination fails the SSRF policy |
| `dns_failure` | 502 | `DNS resolution failed` | Resolution failed |
| `dns_timeout` | 504 | `DNS resolution timed out` | Resolution exceeded its budget |
| `dns_capacity_exceeded` | 503 | `DNS resolution capacity exhausted; retry shortly` | DNS subsystem saturated |
| `connection_failure` | 502 | `connection to the destination failed` | TCP connection or TLS handshake failed |
| `connection_timeout` | 504 | `connection to the destination timed out` | TCP connect budget exhausted |
| `tls_timeout` | 504 | `TLS handshake timed out` | TLS handshake budget exhausted |
| `unknown_error` | 500 | `certificate inspection could not be completed` | Inspection could not complete (e.g. unparseable DER) |

**Protocol and platform failures** — the request never reached an inspection:

| Kind | Status | Public message | Meaning |
|---|---|---|---|
| `validation_error` | 422 | `request body is invalid` | Request body or hostname invalid |
| `not_found` | 404 | `resource not found` | No such route |
| `method_not_allowed` | 405 | `method not allowed` | Wrong HTTP method |
| `http_error` | 4xx | `request failed` | Any other HTTP-level error |
| `internal_error` | 500 | `internal server error; see server logs` | Unhandled exception; message is always generic |
| `payload_too_large` | 413 | `request body must not exceed 8192 bytes` | Body exceeded the limit |
| `rate_limited` | 429 | `too many requests` | Per-IP rate limit exceeded |
| `capacity_exceeded` | 503 | `inspection capacity exhausted; retry shortly` | Inspection concurrency limit reached |

`unknown_error` is an inspection-engine result kind (for example an unparseable DER
certificate) and uses the fixed inspection message `certificate inspection could not be
completed`. `internal_error` is the application/HTTP boundary for an unhandled exception
and always returns the generic `internal server error; see server logs`. Neither exposes
raw exception or engine diagnostics. Generic `http_error` responses always use
`request failed`, regardless of the underlying exception detail.

`expired`, `hostname_mismatch` and `certificate_invalid` **never** appear in an envelope:
they are findings and always arrive as `200`. This keeps the existing
`ErrorKind` taxonomy (`app/checker.py`) intact and keeps engine and API-layer kinds
distinct — the three new API-layer kinds are added in `app/errors.py`, not in the engine,
so `app/checker.py` is not touched.

### 6.3 Examples

```json
// 403
{"error": {"kind": "blocked_destination", "message": "destination is not permitted", "details": null}}

// 422
{"error": {"kind": "validation_error", "message": "request body is invalid",
           "details": [{"loc": ["body", "hostname"], "type": "value_error",
                        "msg": "hostname must be a DNS name, not an IP literal; IP addresses have no SNI and require a separate certificate-matching path"}]}}

// 429
{"error": {"kind": "rate_limited", "message": "too many requests", "details": null}}

// 503
{"error": {"kind": "dns_capacity_exceeded", "message": "DNS resolution capacity exhausted; retry shortly", "details": null}}
```

### 6.4 Failure body compatibility

#### Migrating from v0.3.1

The deprecated alias preserves the path. **Its failure body changes on upgrade.**
On `main`, both inspection routes use the same contract.

| Case | Status | v0.3.1 `/check` | `main` (both paths) |
|---|---|---|---|
| Certificate finding | 200 | `CheckResponse` | unchanged |
| `blocked_destination` | 403 | `CheckResponse` | `ErrorEnvelope` |
| DNS / connect / TLS failure | 502 / 503 / 504 | `CheckResponse` | `ErrorEnvelope` |
| `unknown_error` | 500 | `CheckResponse` | `ErrorEnvelope` |
| Validation, 404, 405, unhandled | 422 / 404 / 405 / 500 | `ErrorEnvelope` | unchanged |

For example, a blocked destination still returns HTTP 403. A v0.3.1 client that reads
`hostname` or `verified` from that response must stop requiring those fields. On `main`
the only top-level field is `error`, containing `kind`, `message` and `details`. Public
engine and finding messages use the fixed API wording in §5.2 and §6.2; v0.3.1 `/check`
returned raw engine messages. Clients must not parse or rely on message text — use the HTTP
status and `error.kind` for machine decisions.

1. Before upgrading the server, let the client accept both failure shapes on `/check`.
   Use HTTP status to distinguish failures from answers. For failures read `error.kind`
   and tolerate missing `details` on older builds.
2. Keep parsing HTTP 200 as `CheckResponse`. A certificate finding such as `expired`
   has `verified: false` and a populated `error` even though the inspection succeeded.
3. Once all target servers support v1, switch to `/v1/check` and parse non-2xx
   inspection responses as `ErrorEnvelope`. Retain legacy handling while rollback
   to v0.3.1 remains possible. Account for 400 body-parse, 413, 429 and capacity responses (§7).


---

## 7. Status codes

| Status | Kind | Body | Retryable | Notes |
|---|---|---|---|---|
| `200` | — | `CheckResponse` | — | Verified, or a certificate finding |
| `400` | `http_error` | envelope | no | Request body could not be parsed; distinct from `422` validation |
| `403` | `blocked_destination` | envelope | no | SSRF policy; permanent for this hostname |
| `404` | `not_found` | envelope | no | |
| `405` | `method_not_allowed` | envelope | no | |
| `413` | `payload_too_large` | envelope | no | Phase 2 |
| `422` | `validation_error` | envelope | no | `details` populated |
| `429` | `rate_limited` | envelope | yes | `Retry-After` present (calculated whole-second delay) |
| `500` | `unknown_error` / `internal_error` | envelope | maybe | Message never leaks internals |
| `502` | `dns_failure` / `connection_failure` | envelope | yes | Upstream problem |
| `503` | `dns_capacity_exceeded` / `capacity_exceeded` | envelope | yes | `Retry-After` present (current 1-second capacity hint) |
| `504` | `dns_timeout` / `connection_timeout` / `tls_timeout` | envelope | yes | |

`400` (`http_error`) is the request-body parsing failure path and is distinct from `422`
(`validation_error`) for JSON syntax and request-validation failures. Both use
`ErrorEnvelope`; `400` has `details: null`, while `422` carries validation details.

A finding is never retried; a `502`/`503`/`504` may be.

Engine-failure and certificate-finding messages use the fixed public wording in §5.2 and
§6.2; status codes, kinds and retry semantics are unchanged.

`Retry-After` is a suggested retry delay, not a guarantee that capacity or rate-limit
allowance will be available when it elapses. `429` carries the calculated whole-second
delay; both `503` capacity kinds carry the current one-second capacity hint (§9). `413` is
declared for both inspection routes in the OpenAPI response contract.

---

## 8. The deprecated `/check` alias

`POST /check` remains available and behaves **identically** to `POST /v1/check` — same
request model, same response bodies, same status codes. It exists so nothing breaks while
the frontend is written against `/v1/check`.

Implemented in Phase 1:

- Deprecation is expressed in the OpenAPI document only: the operation is marked
  `deprecated: true` with a description pointing at `/v1/check`. No `Deprecation`
  response header is sent. No `Sunset` header is sent because the removal date is
  undecided (item O1).

- Both paths share one implementation; the alias is a route registration, not a second
  handler, so they cannot drift.

Removal: not before the frontend has migrated. Removing the alias is a breaking change and
requires its own decision.

---

## 9. Concurrency, timeouts and capacity semantics

Each inspection runs under a monotonic overall deadline (default 10 s, hard maximum 30 s)
with per-phase budgets for DNS, TCP connect and TLS handshake. No phase can overrun the
total.

Two independent capacity limits exist, both implemented:

| Limit | Kind | Status | Behaviour |
|---|---|---|---|
| DNS subsystem saturation (per process) | `dns_capacity_exceeded` | 503 | Fails fast |
| Concurrent inspections | `capacity_exceeded` | 503 | Fails fast, never queues |

Both capacity responses carry `Retry-After`. The current capacity hint is one second
(`CONCURRENCY_RETRY_AFTER_SECONDS`), used by both `dns_capacity_exceeded` and
`capacity_exceeded`. It is a suggested retry delay, not a guarantee that capacity will be
available when it elapses. **No request is queued** in either case: the service refuses work
rather than accumulating latency, so a frontend always gets an answer it can act on.

The concurrency limit (default 8) is enforced by `ConcurrencyGuard` in `app/abuse.py`, held
for the whole request through a FastAPI dependency and released in a `finally` — including
when the inspection raises. Consequences worth knowing:

- A slot is held until the response has been sent, not just until the handshake finishes.
  That is deliberate: what is being limited is in-flight requests.
- The guard is a plain counter with no lock. It coordinates **only within one event loop in
  one process** and is not a cross-process guarantee; see §10.

### DNS resolution

The API and CLI share `app/netguard.py`. Each synchronous
inspection creates a short-lived `asyncio.Runner()` for resolution. A process admits
32 concurrent lookups and immediately rejects excess work. There is no DNS waiting
queue, background resolver pool or blocking system lookup fallback.

1. Each lookup reads `/etc/hosts` first. Exact names and aliases match regardless of
   case or a trailing dot. All matching lines contribute addresses. An invalid IP or
   scoped IPv6 address such as `fe80::1%eth0` on a matching line fails the lookup.
   Unrelated malformed entries are ignored. A match takes precedence over DNS.
2. On a miss, a fresh dnspython resolver reads `/etc/resolv.conf`. Nameservers must
   be numeric IP addresses. Missing or unreadable configuration, no nameservers,
   invalid server addresses and DNS-over-HTTPS URLs cause `dns_failure`. Changes
   visible inside the process's filesystem take effect on the next relevant lookup
   without restarting the service.
3. A and AAAA run concurrently with `search=False`. Truncated UDP replies trigger
   TCP fallback. Allow both transports to the configured resolvers. Unlike glibc/NSS,
   this path skips `/etc/nsswitch.conf` plugins, mDNS and search suffix expansion.
   DNS results are deduplicated in IPv4-first order.
4. A valid empty answer for one family is acceptable if the other supplies usable
   addresses. A terminal failure in either family (including `SERVFAIL`, `REFUSED`,
   `NXDOMAIN` or `FormError`) discards partial results. A broken AAAA service can
   therefore prevent an IPv4 inspection. Every address must pass destination policy
   before TLS connects to a validated numeric `sockaddr` with the original hostname
   as SNI. The TLS connection never resolves the hostname again.

The earlier of the DNS and overall deadlines bounds the lookup. The remaining
budget sets `resolver.lifetime`. On timeout, failure or cancellation, the resolver
cancels and awaits outstanding queries before releasing the slot. A DNS timeout
returns HTTP 504 and leaves no resolver thread for interpreter shutdown to join.
FastAPI inspections still run synchronously. A client disconnect does not
automatically cancel an in-flight inspection.

---

## 10. Rate limiting (Phase 3 — implemented)

- **Identity:** client IP (D8). Every request from one IP draws on one token bucket.
  The address is `request.client.host` as reported by the ASGI server. The application
  **never parses `X-Forwarded-For` itself**: uvicorn's proxy-header middleware rewrites the
  peer address from that header only when the immediate peer is a trusted proxy, so reading
  the scope inherits that decision instead of letting a client forge its identity.
- **Mechanism:** in-process token bucket per client, refilling at
  `TLS_CHECKER_RATE_LIMIT_PER_MINUTE / 60` tokens per second up to
  `TLS_CHECKER_RATE_LIMIT_BURST`. Defaults: 60/minute sustained, burst 10.
- **Bounded memory:** at most `MAX_TRACKED_CLIENTS` (10,000) buckets, evicted
  least-recently-used first. This is a fixed constant, not a setting, so no configuration
  can defeat the bound.
- **Response:** `429` with `error.kind = "rate_limited"` and `Retry-After: <seconds>`
  (whole seconds, rounded up, minimum 1).
- **Applies to:** `/v1/check` and the deprecated `/check` alias — they are the same handler
  and the same work. **Exempt:** `/health`, `/ready`, `/openapi.json`, `/docs` and CORS
  preflight, which never reach the dependency.
- **Order:** CORS → body limit → rate limit → concurrency → inspection. A `413` therefore
  costs no token, while a `422` does, because dependencies are solved before the body is
  validated.

### Assumptions this implementation relies on

`ConcurrencyGuard` and `TokenBucketLimiter` coordinate **only within one event loop in one
process**:

- The guard's `try_acquire()` and `release()` must stay synchronous, with **no `await`
  between checking and incrementing** the counter. That absence of suspension points is what
  makes each call atomic; there is no lock.
- Multiple worker processes would each hold independent counters, so the effective limits
  would multiply by the worker count. This deployment runs one Uvicorn worker.
- If multiple workers are introduced, or anything asynchronous is added inside the critical
  section, both classes must be revisited.

### Documented limitations

1. **Per-process.** Counters reset on restart and are not shared between processes.
2. **Proxy misconfiguration.** If the reverse proxy is not listed in
   `--forwarded-allow-ips`, every request appears to come from the proxy, so per-IP limiting
   degrades to a single global bucket. That over-limits rather than under-limits — it fails
   safe — but it is wrong, and the `--proxy-headers --forwarded-allow-ips=<proxy address>`
   requirement (a specific address, **never** `*`) becomes load-bearing.
3. **Shared addresses.** Users behind one NAT/CGNAT address share one bucket.
4. **Eviction.** A client cycling more than 10,000 distinct addresses can reset its own
   bucket, though addresses are not forgeable without bypassing the trusted-proxy check.
5. `Retry-After` is whole seconds; there is no jitter or per-endpoint differentiation.

---

## 11. CORS (Phase 2 — implemented)

- Explicit origin allowlist from configuration. **Never** `*` (D6).
- Variable: `TLS_CHECKER_CORS_ORIGINS`, comma-separated absolute origins. Unset or empty
  disables CORS entirely, and the middleware is then not installed at all.
- Entries are validated at startup: a wildcard, a path, a query, credentials or a
  non-http(s) scheme is a `ConfigError` that aborts the process. A trailing slash is
  normalised away.
- Methods: `GET`, `POST`, `OPTIONS`. Headers: `Content-Type`, `X-Request-ID`.
  Exposed for allowed origins: `Retry-After, X-Request-ID`.
- `allow_credentials` is **false**: there are no cookies or credentials (D7).
- Preflight responses cached with `Access-Control-Max-Age: 600`.

Actual requests from an exact allowed origin (using Starlette's first-value lookup when
`Origin` is repeated) receive `Access-Control-Allow-Origin: <origin>` from Starlette and a
single `Access-Control-Expose-Headers: Retry-After, X-Request-ID` from
`RequestContextMiddleware`. Denied origins, absent `Origin` headers and disabled CORS receive
neither `Access-Control-Allow-Origin` nor `Access-Control-Expose-Headers`. Browser exposure
metadata never manufactures an actual `Retry-After` response header; it only makes the real
header readable when present.

CORS is the outermost layer, so its headers also reach `413` and application-handled error
responses, including unexpected application `500` envelopes generated before response
transmission starts. If response transmission has already started, no replacement response is
generated.

Preflight requests are short-circuited by Starlette's `CORSMiddleware` before the application
request-context wrapper. They never invoke inspection and do not carry the application
`X-Request-ID`, security headers or `Access-Control-Expose-Headers`. An allowed preflight
returns plain-text `200` with the matching `Access-Control-Allow-Origin`. A preflight from a
disallowed origin returns plain-text `400` without `Access-Control-Allow-Origin`. A preflight
from an allowed origin rejected for other reasons, such as a disallowed method or header, may
retain `Access-Control-Allow-Origin`. Informational preflight headers may remain present on
rejected requests. Ordinary `OPTIONS` requests without complete preflight headers follow
normal application routing.

Note: if the frontend is served from the same origin as the API through one reverse proxy,
CORS is not exercised in production at all. It exists for local development and any
split-origin staging deployment.

---

## 12. Request size, correlation and headers (Phase 2 — implemented)

- **Body limit:** 8 KiB (`MAX_BODY_SIZE_BYTES`), enforced by `app/middleware.py`
  `BodyLimitMiddleware`. Exceeding it returns `413` with
  `error.kind = "payload_too_large"` — the same envelope as every other failure, and with the
  request ID and security headers intact.

  This is deliberately **not** FastAPI's `max_body_size`: that middleware runs outside the
  application's own middleware and answers with plain text, so the body would not match the
  contract and would carry no headers. The limit also counts bytes as they arrive, so a
  chunked upload without `Content-Length` cannot bypass it.
- **`X-Request-ID`:** assigned by `RequestContextMiddleware` and present on application
  responses including probes, `413`, application-handled errors and unexpected application
  `500` responses generated before response transmission starts. A client-supplied value is
  echoed only when the whole value matches `[A-Za-z0-9._-]{1,128}`; anything else is replaced
  by a generated UUID4. The normalized value is written to the application inspection summary
  line and to the `app.errors` unexpected-exception log record. Preflight responses
  short-circuited by CORS before this middleware do not receive an application request ID.
  Bounding and restricting the value prevents log injection; the accepted character set still
  lets a client choose the correlation ID.
- **Security headers:** `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `X-Frame-Options: DENY`, applied by `RequestContextMiddleware` to application responses
  passing through it, including probes, `413`, application-handled errors and unexpected
  application `500` responses generated before transmission starts. CORS preflight responses
  are short-circuited before this middleware and do not carry these headers. HSTS and any CSP
  belong at the reverse proxy.
- **`Cache-Control: no-store`** on inspection responses (Phase 1) and error envelopes.
  Certificate state is time-sensitive; a cached `200` would be actively misleading.
- **Unexpected application failures:** when an unexpected application exception occurs before
  response transmission starts, `RequestContextMiddleware` sends the generic `500` envelope
  through the same request-context and CORS header wrappers, then re-raises the original
  exception. The registered `app.errors` handler logs one traceback record containing the HTTP
  method, path, normalized request ID and original exception `exc_info`; Starlette suppresses
  a duplicate response. The public body is always:

  ```json
  {"error": {"kind": "internal_error", "message": "internal server error; see server logs", "details": null}}
  ```

  If response transmission has already started or the underlying send fails, no replacement
  response or error body is generated. Cancellation, client disconnects and transport
  failures retain their original propagation.

---

## 13. Preserved invariants

These must not change in the v1 contract:

1. Certificate findings are `200` with `verified: false` (D5).
2. Tri-state semantics: `null` is never collapsed to `false`.
3. SSRF protection: one resolution, every address classified, connection targets the
   validated socket address, `DestinationPolicy.PUBLIC_ONLY` passed **explicitly** on the
   API path.
4. The inspection port is fixed at **443**; no port parameter is exposed over HTTP.
5. `to_response()` remains the single `CheckResult → CheckResponse` mapping, shared with
   the CLI.
6. `app/checker.py` and `app/netguard.py` are not modified.
7. The CLI and its exit-code contract are unaffected.
8. Container hardening and the release pipeline are unaffected.

---

## 14. Documentation exposure (D9 — implemented)

| Endpoint | Production | Development |
|---|---|---|
| `/openapi.json` | enabled | enabled |
| `/docs`, `/redoc` | disabled by default | enabled by configuration |

`TLS_CHECKER_ENABLE_DOCS=1` opts in; any other non-empty value is a `ConfigError`. The
OpenAPI schema stays available in production so tooling and contract tests can consume it,
while the interactive pages are not exposed by default.

### Canonical OpenAPI snapshot

The running service generates `/openapi.json` dynamically from FastAPI. A separate
version-controlled canonical snapshot is committed at [docs/openapi.json](openapi.json) for
review and regression tests.

Regenerate it from the repository root with:

```bash
make openapi
```

`make openapi` constructs a fresh application with explicit default `Settings`, scrubs
inherited `TLS_CHECKER_*` variables in that dedicated generator process, serializes the
schema deterministically and replaces the snapshot atomically. The test suite compares the
generated schema byte-for-byte against the committed snapshot under a strict comparison
policy and never regenerates the artifact during verification.

For an intentional contract change:

1. Make the intended contract change in application declarations or approved metadata.
2. Regenerate the snapshot with `make openapi`.
3. Review the generated diff.
4. Run the regression tests.
5. Include the reviewed generated artifact in the same change.

Do not edit `docs/openapi.json` manually. Regenerate after dependency upgrades and after any
version-only bump; a pure version bump with unchanged dependencies should change only
`info.version`, and unexpected schema changes require review before release. A regenerated
snapshot that passes its tests does not by itself establish backwards compatibility.

---

## 15. Testing strategy (Phase 5 — implemented)

The existing mocked API tests stay: they test API behaviour independently of DNS, networks
and TLS, and run on every commit.

Integration tests exercise the real path — HTTP through the FastAPI application, the engine,
DNS and TLS — against the existing fixture containers, using the test-only SSRF fixture
exception (`TLS_CHECKER_TEST_MODE=1` plus the fixture hostname/IP). The production
`PUBLIC_ONLY` policy is never weakened to make a test pass; one test asserts that it still
blocks `localhost` while the exemption is active.

Certificate scenarios: valid, expired, wrong SAN, self-signed. Each asserts the **HTTP
status and the JSON contract**, not just that something came back.

Reverse-proxy validation runs the same stack through Caddy and covers the contract through a
proxy, `413`/`429` end to end, and client identity: with an explicitly trusted proxy two
distinct peers are rate-limited independently and a spoofed `X-Forwarded-For` earns nothing,
while on the default configuration forwarded headers are ignored and both peers collapse
onto the proxy. That pair is what makes the trusted-proxy claim evidence rather than
assertion.

Integration tests are marked `-m integration`, excluded from the default suite
(`addopts = "-m 'not live and not integration'"`), and run in the `integration` job on every
PR and publishing run. `make integration` owns the stack lifecycle. Full detail:
`docs/integration-testing.md`.

---

## 16. Phased implementation

| Phase | Scope | Touches |
|---|---|---|
| 0 | This document | `docs/` only |
| 1 | **Implemented.** `/v1/check`, deprecated alias, unified envelopes, OpenAPI response declarations, `Cache-Control`, contract tests | `app/main.py`, `app/errors.py`, tests |
| 2 | **Implemented.** CORS, body limit, `X-Request-ID`, security headers, `/ready` | `app/main.py`, `app/config.py`, `app/middleware.py`, tests |
| 3 | **Implemented.** Per-IP rate limit, concurrency guard, `Retry-After` | `app/abuse.py`, `app/config.py`, `app/main.py`, `app/errors.py`, tests |
| 4 | **Not implemented** — authentication is out of scope (D7) | — |
| 5 | **Implemented.** Integration tests, proxy/Uvicorn validation | `tests/integration/`, `compose.proxy-test.yaml`, `compose.trusted-proxy.yaml`, `Makefile`, `docs/integration-testing.md` |

One phase at a time, `make check` green, evidence recorded, no phase started before the
previous is reviewed.

---

## 17. Open items, completed decisions and deployment requirements

### Open product decision

| # | Question | Status |
|---|---|---|
| O1 | Removal date for `/check` | **Open.** Not set; removal requires a separate decision. No `Sunset` header is sent (§8). |

### Completed decisions

| # | Decision | Outcome |
|---|---|---|
| O2 | Phase 3 default limits | **Completed in Phase 3:** 60/min, burst 10, concurrency 8 (§10). |
| O3 | Body-size limit | **Completed in Phase 2:** 8 KiB (§12). |
| O4 | Should `/v1/check` document `403`/`502`/`503`/`504`/`500` in OpenAPI explicitly | **Completed in Phase 1:** declared for both paths, `413` was added in Task 2A. |
| O5 | CORS origin configuration format | **Completed in Phase 2:** `TLS_CHECKER_CORS_ORIGINS`, comma-separated (§11). |

### Mandatory deployment requirement

**O6 — deployment requirement, not optional:** `--proxy-headers` with a specific
`--forwarded-allow-ips` value (§10). Without it, per-IP rate limiting behind the reverse
proxy would bucket every request under the proxy's address, and a wildcard would let clients
forge their IP.

---

## 18. Configuration reference

All configuration is environment-only: there is **no configuration file** for the service,
and the CLI has none either (`docs/cli.md` §5.2). Invalid configuration values fail closed
rather than falling back to a default: settings validation raises `ConfigError` (and the CLI
exits `2` for the same `Settings` validation), while an invalid `TLS_CHECKER_LOG_LEVEL`
fails during lifespan startup (`app/logging.py`).

| Variable | Default | Range / notes |
|---|---|---|
| `TLS_CHECKER_DNS_TIMEOUT` | `3.0` | seconds, finite and `> 0` |
| `TLS_CHECKER_CONNECT_TIMEOUT` | `5.0` | seconds, per address attempt |
| `TLS_CHECKER_TLS_HANDSHAKE_TIMEOUT` | `5.0` | seconds |
| `TLS_CHECKER_OVERALL_DEADLINE` | `10.0` | seconds; `>=` the largest phase, `<= 30` |
| `TLS_CHECKER_RATE_LIMIT_PER_MINUTE` | `60` | integer `1`–`100000` |
| `TLS_CHECKER_RATE_LIMIT_BURST` | `10` | integer `1`–`10000` |
| `TLS_CHECKER_MAX_CONCURRENT_INSPECTIONS` | `8` | integer `1`–`1000` |
| `TLS_CHECKER_CORS_ORIGINS` | unset | comma-separated absolute origins; unset disables CORS |
| `TLS_CHECKER_ENABLE_DOCS` | unset | `"1"` enables `/docs` and `/redoc`; `/openapi.json` is always on |
| `TLS_CHECKER_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` |

The environment-backed factory reads the process environment when it resolves
settings. A nonempty value overrides the default. Unset or blank values use the
defaults above. The CLI also reads the four timeouts from its own environment unless
overridden by flags.

Treat the per-IP refill rate, burst allowance and concurrent inspection limit as
abuse controls. Raising them permits more work. Allow only trusted browser origins
for CORS. Leave interactive docs unset unless you intend to expose them.
`TLS_CHECKER_ENABLE_DOCS=0` is invalid.

### Application construction

`app.main:app` is the supported production entry point and is constructed with the
environment-backed factory:

```bash
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000
```

`create_app_from_env()` resolves the validated settings through the existing process-wide
`get_settings()` cache and passes that `Settings` object to `create_app(settings)`. Every
call returns a fresh `FastAPI` application with its own rate-limiter and concurrency
instances while sharing the immutable cached settings. Construction-sensitive settings —
CORS origins, interactive documentation routes, rate-limit refill/burst and inspection
concurrency — therefore match the same validated object used during lifespan startup.

This equivalent explicit factory form is supported:

```bash
uv run uvicorn --factory app.main:create_app_from_env \
  --host 127.0.0.1 \
  --port 8000
```

`create_app(settings)` remains supported for explicit validated settings injection (for
example tests or embedded use). Injection controls construction-sensitive settings and the
`Settings` object passed to inspections, while `TLS_CHECKER_LOG_LEVEL` is still read from the
environment by `configure_logging()` during lifespan startup.

Bare `create_app()` is retained for compatibility with its lazy lifecycle: it deliberately
does not read the environment during construction and uses `Settings()` defaults for
construction-sensitive settings, resolving environmental settings later at lifespan startup.
For that reason `uv run uvicorn --factory app.main:create_app` is unsuitable for
environment-backed deployment — middleware, docs routes and abuse-control instances would be
built from defaults rather than the configured environment. Use `app.main:app` or
`--factory app.main:create_app_from_env`.

### Local execution

The [example environment](../.env.example) lists the defaults as comments.
Cert Probe does not load it or `.env` automatically. To change the DNS timeout
for a local server, export it in the shell that starts the process.

```bash
export TLS_CHECKER_DNS_TIMEOUT=4.0
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Docker Compose

**Simply copying `.env.example` to `.env` does not configure the running container
under the base [compose.yaml](../compose.yaml).** Compose can use `.env` for
interpolation, but the base service does not forward these settings.

To pass the same value into the container, create a local `compose.override.yaml`
beside `compose.yaml` with this service override.

```yaml
services:
  cert-probe:
    environment:
      TLS_CHECKER_DNS_TIMEOUT: "4.0"
```

Alternatively, replace the `environment` block with `env_file: [./.env]` under
`cert-probe`. Use a dedicated `.env` containing only intended API settings and
uncomment the desired assignments. Run `docker compose up -d` from the project
root to apply the override and recreate the container when settings change.

### Test-only settings and validation

Test-only variables — `TLS_CHECKER_TEST_MODE`, `TLS_CHECKER_FIXTURE_HOSTNAME`,
`TLS_CHECKER_FIXTURE_IP`, `TLS_CHECKER_ADDITIONAL_CA_FILE` — fail closed: setting any of them
without `TEST_MODE=1` is a `ConfigError`, and `TEST_MODE=1` requires both the fixture
hostname and an RFC1918 fixture IP. They exist for the fixture overlay and the integration
suite only.

The upper bounds on the three abuse controls are defensive: out-of-range values such as
`100001` for `TLS_CHECKER_RATE_LIMIT_PER_MINUTE`, `10001` for `TLS_CHECKER_RATE_LIMIT_BURST`
or `1001` for `TLS_CHECKER_MAX_CONCURRENT_INSPECTIONS` fail at startup rather than silently
configuring an effectively unlimited control. A per-minute value of `600` is within the
documented range and is accepted.
