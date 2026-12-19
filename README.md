# Cert Probe

A small, security-conscious tool that inspects the TLS certificate of a hostname and reports whether it would verify.

It is available two ways: an HTTP API (Docker) and a standalone Linux binary called `probe`. Both call the same inspection engine, so certificate inspection logic is shared, but they run in different environments: system trust stores, DNS resolvers, timing, CLI options such as `--port` and `--allow-private`, and API destination policy can lead to different outcomes.

Python 3.12 · Latest published release [v0.5.0](https://github.com/sticksnstonesHURT/cert-probe/releases/tag/v0.5.0)

**The API examples apply to the signed v0.5.0 release.** The `0.5.1` patch is in preparation.
It changes DNS resolution for both interfaces while preserving the API v1 response contract.

| Build | Inspection routes | Availability |
|---|---|---|
| Published v0.5.0 and current source | `POST /v1/check` and deprecated `POST /check` | `/health`, `/ready`, request size, rate and concurrency limits |

Upgrading from v0.3.1 changes some failure bodies even for callers that keep using `/check`.
See the [client migration guide](docs/api-v1.md#migrating-from-v031) and
[release history](docs/ci-cd.md#release-history).

> Formerly named TLS Checker. Records in `docs/` retain the original image tags, container names and CA common name because they are transcripts of runs performed under that name.

--------

## What it does

`POST /v1/check` takes one DNS hostname and answers a single question: if a client connected to this hostname over TLS right now, would the certificate verify?

The service resolves the hostname once, refuses to connect to anything that is not globally routable, connects to the address it already validated, performs a TLS handshake with full chain and hostname verification, and returns the certificate details. 

No HTTP request is ever sent to the target — the handshake is the entire interaction.
<br>

```mermaid
flowchart TD
    C["Client"] --> V["Validate hostname shape"]
    V --> D["Resolve once: hosts or DNS"]
    D --> P{"All addresses<br/>globally routable?"}
    P -- "no" --> B["403 blocked_destination"]
    P -- "yes" --> T["Connect to the validated socket address"]
    T --> H{"TLS handshake:<br/>chain and hostname verified?"}
    H -- "yes" --> OK["200: certificate report<br/>verified = true"]
    H -- "no" --> U["Second connection, unverified<br/>metadata only"]
    U --> F["200 finding: expired,<br/>hostname_mismatch or certificate_invalid"]
```

```bash
curl -s -X POST http://127.0.0.1:8000/v1/check \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"example.com"}'
```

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

Values above are illustrative. 

`days_remaining` is derived from the certificate's expiry and can be negative for an expired certificate.

--------

## Getting oriented

Returning to this project after a while? Start here.

| Question | Answer |
|---|---|
| What is Cert Probe? | A TLS certificate inspector: it opens a TLS connection to a hostname, verifies the chain and hostname, and reports the result. |
| What are its parts? | A shared inspection engine, an HTTP API for the web frontend, and a standalone Linux CLI. See [What it does](#what-it-does) and [Repository layout](#repository-layout). |
| Where is the shared engine? | `app/checker.py` (TLS) and `app/netguard.py` (DNS and destination policy). Neither imports FastAPI, so both the API and the CLI use them. |
| Where is the CLI? Where is the API? | CLI: `cli/`. API: `app/main.py` plus `app/schemas.py`, `app/errors.py`. |
| How do I run it locally? | [Quick start](#quick-start); container and dev commands in [docs/commands.md](docs/commands.md). |
| How do I use and configure the CLI? | [Command-line interface](#command-line-interface) and [docs/cli.md](docs/cli.md) — there is **no configuration file**; flags plus `TLS_CHECKER_*` variables only. |
| How does the API work? | [HTTP API](#http-api) and the full contract in [docs/api-v1.md](docs/api-v1.md). |
| How do I run the tests? | [Testing](#testing); the integration suite is `make integration`, see [docs/integration-testing.md](docs/integration-testing.md). |
| How does CI/CD work? | [docs/ci-cd.md](docs/ci-cd.md). |
| Something is broken — where now? | [docs/commands.md](docs/commands.md#8-when-something-is-wrong) for symptoms, [docs/ci-cd.md](docs/ci-cd.md) §12 for CI failures. |

--------

## Quick start

#### Requirements: 
Docker Engine with the Compose plugin. 
`uv` is only needed for local Python work and for generating test certificates.

To inspect a hostname without Docker or Python, install the standalone [`probe` binary](docs/cli.md#installation) instead.
<br>

From the project directory:

```bash
docker compose up -d --build
curl -s http://127.0.0.1:8000/health
curl -s -X POST http://127.0.0.1:8000/v1/check \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"example.com"}'
docker compose down
```
<br>

`/health` returns `{"status":"ok"}`. 

*Note: The container is published on host loopback only, at `127.0.0.1:8000`.*

The Makefile wraps the same operations: `make build` then `make up` (which waits for the healthcheck), and `make verify` to run lint, types, tests, build, start, smoke checks and teardown in one gate.
`make up` uses `--no-build`, so build first.

-----

## HTTP API

### `GET /health`

Returns `{"status":"ok"}`. 
This is a liveness answer only: it does not resolve DNS, open a connection or touch TLS.
<br>

### `GET /ready`

Readiness state: `{"status":"ready"}` with HTTP `200` once startup has finished, and
`{"status":"draining"}` with HTTP `503` once shutdown has begun.
Like `/health` it performs no DNS or TLS work: it reports the process lifecycle, not whether
an arbitrary destination is reachable.
Use `/health` for liveness restarts and `/ready` to drain a proxy before stopping the container.
<br>

### `POST /v1/check`

Canonical inspection endpoint on `main`. `POST /check` remains as a deprecated alias with identical
behaviour, marked deprecated in the OpenAPI document.

Request body:

| Field | Type | Notes |
|---|---|---|
| `hostname` | string | Required, single field, unknown fields rejected |

The hostname is normalised (lower-cased, one trailing dot removed) before the 253-character limit is applied. 

URLs, ports, userinfo, brackets, whitespace, non-ASCII and IP literals are rejected, as are labels longer than 63 characters and misplaced hyphens. 

Validation failures return `422` with the error envelope described below.
<br>

### Response semantics

A certificate finding is a successful answer, so it returns `200` with a `CheckResponse` body. 
On `main`, inspection failures use the error envelope described below, so a client can choose what
to parse from `response.ok` alone.

Certificate answers:
<br>

| Condition | HTTP | `verified` | `hostname_verified` | `error.kind` |
|---|---|---|---|---|
| Chain and hostname both verified | 200 | `true` | `true` | `null` |
| Expired certificate | 200 | `false` | `null` | `expired` |
| SAN does not match hostname | 200 | `false` | `false` | `hostname_mismatch` |
| Untrusted chain, e.g. self-signed | 200 | `false` | `null` | `certificate_invalid` |

Certificate-finding `error.message` values use fixed API wording (`certificate has expired`, `certificate does not match the requested hostname`, `certificate verification failed`); raw engine diagnostics are not returned over HTTP. Structured certificate fields and tri-state values keep their existing semantics.

Failures — `CheckResponse` fields are absent, the body is the envelope:
<br>

| Condition | HTTP | `error.kind` |
|---|---|---|
| Destination blocked by policy | 403 | `blocked_destination` |
| Request body exceeds 8 KiB | 413 | `payload_too_large` |
| Rate limit exceeded | 429 | `rate_limited` |
| DNS failure | 502 | `dns_failure` |
| DNS timeout | 504 | `dns_timeout` |
| DNS capacity exhausted | 503 | `dns_capacity_exceeded` |
| Inspection concurrency limit reached | 503 | `capacity_exceeded` |
| Connection failure | 502 | `connection_failure` |
| Connection timeout | 504 | `connection_timeout` |
| TLS handshake timeout | 504 | `tls_timeout` |
| Unexpected failure | 500 | `unknown_error` |
<br>

`hostname_verified` is `false` only for `hostname_mismatch`. 
The other certificate failures stop at chain verification, before a hostname check runs, so they report `null` rather than `false`. 

In the rare case where a handshake succeeds but the certificate cannot be parsed, verification
did succeed but no report can be produced. That is a `500 unknown_error` in the envelope; the
partial success is recorded in the server log, not in the response.
<br>

### Protocol errors

Validation, routing and unhandled errors use the same envelope, because none of them is a
certificate finding:

```json
{
  "error": {
    "kind": "validation_error",
    "message": "request body is invalid",
    "details": [
      {
        "loc": ["body", "hostname"],
        "type": "value_error",
        "msg": "hostname must not contain a URL scheme"
      }
    ]
  }
}
```

`kind` is one of `validation_error` (422), `not_found` (404), `method_not_allowed` (405), `payload_too_large` (413), `rate_limited` (429), `capacity_exceeded` (503), `http_error` (other HTTP errors) or `internal_error` (500) for request-level problems, and one of the inspection kinds listed above for failures that prevented an answer.
Only validation errors carry `details`. Public engine and finding messages use fixed API-controlled wording; raw engine diagnostics — requested hostnames, resolved addresses, resolver/socket/OS/OpenSSL/parser details, timeout durations, capacity values, paths and raw exception text — are excluded from HTTP `error.message`. Responses can still contain caller-derived content in structured fields: `200` findings include the normalized `hostname`, and validation details may contain caller-supplied field names or invalid labels. Use HTTP status and `error.kind` for machine decisions; detailed wording is in [`docs/api-v1.md` §§5–6](docs/api-v1.md#5-success-responses-2xx). The CLI may preserve more detailed engine diagnostics.

Inspection responses carry `Cache-Control: no-store`, because certificate state is
time-sensitive.

FastAPI's OpenAPI schema is always served at `/openapi.json`.
The interactive pages at `/docs` and `/redoc` are **disabled by default** and enabled with
`TLS_CHECKER_ENABLE_DOCS=1`, so a production deployment does not publish them.
Like the API itself, anything exposed here is unauthenticated.

---

## Command-line interface

The `probe` binary inspects one hostname locally. It calls the same engine as the API — there is no second TLS implementation and no HTTP request to the service — and it is a standalone Linux directory bundle, so **Python is not required** on the machine that runs it.

### Install

`probe` ships as a PyInstaller directory bundle: each release archive contains a `probe/`
directory with the executable and its `_internal/` libraries, which must stay together.
Install the whole directory under a versioned path and symlink its launcher onto `PATH`; no
root access or system-wide installation is needed.

[Verify the signed provenance and SBOM attestations](docs/devsecops.md#consumer-verification)
before extracting the archive. For installation, upgrade, rollback and removal, see
[docs/cli.md § Installation](docs/cli.md#installation). The example installs
`~/.local/opt/cert-probe/0.5.0/probe/` and links `~/.local/bin/probe` to its launcher;
`~/.local/bin` must be on `PATH`. The installation snippets require `bash`, `awk`, `curl`,
`tar`, `gh`, `jq` and GNU coreutils; details are in the guide.

After installation:

```bash
probe --version
probe example.com
```

CLI release assets are published starting with version `0.3.1` (tag `v0.3.1`); earlier
release pages have no CLI archives. To rebuild the binary yourself, run
`packaging/build-cli.sh` inside a `manylinux_2_28` container; the script header records the
exact commands, and the image digests are pinned in the `cli-binaries` job in
`.github/workflows/release.yml`.

### Requirements

- Linux on AMD64 or ARM64, with **glibc 2.28 or newer**. The binaries are built inside
  `manylinux_2_28` so the requirement stays at 2.28 rather than the build host's 2.39.
- **No Python** installation; the interpreter and libraries are bundled.
- A CA certificate bundle. The binary uses the system trust store, so a minimal container
  image without `ca-certificates` reports every certificate as `certificate_invalid` even
  though it was fetched and parsed correctly.

The per-distribution glibc table is in
[docs/cli.md § Linux compatibility and release assets](docs/cli.md#10-linux-compatibility-and-release-assets).

### Usage

```bash
probe example.com
```

```
example.com
  verified:        yes
  hostname:        yes
  subject:         CN=example.com
  issuer:          CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US
  valid:           2026-11-24T23:48:34Z .. 2027-02-22T23:53:08Z
  expires in:      86 days
```

`--json` prints a single-line `CheckResponse` document for every inspection result,
including certificate findings and engine failures; the CLI exit code distinguishes findings
(`1`), network/destination failures (`3`) and internal errors (`4`). HTTP responses use the
same `CheckResponse` for `200` answers, but non-`2xx` inspection failures use
`ErrorEnvelope` on `main`. See [docs/cli.md §8](docs/cli.md#8-output-contract).

```bash
probe example.com --json | jq .error.kind
```

`verified` and `hostname_verified` are tri-state: `true`, `false`, or `unknown`, where `unknown` means the value was never determined (for example a DNS or connection failure). Text output prints `unknown` and JSON emits `null`. `unknown` is **not** `false`.

`days_remaining` counts whole days and is negative once the certificate has expired.

### Options

| Option | Meaning |
|---|---|
| `HOSTNAME` | Required. The DNS name to inspect. |
| `--port N` | TCP port to connect to. Default `443`. |
| `--allow-private` | Permit loopback, private, link-local and other non-globally-routable destinations. |
| `--json` | Emit the inspection result as a `CheckResponse` JSON document instead of human-readable text. |
| `--dns-timeout SECONDS` | DNS budget. Default `$TLS_CHECKER_DNS_TIMEOUT` or 3.0. |
| `--connect-timeout SECONDS` | Per-address connect budget. Default `$TLS_CHECKER_CONNECT_TIMEOUT` or 5.0. |
| `--handshake-timeout SECONDS` | TLS handshake budget. Default `$TLS_CHECKER_TLS_HANDSHAKE_TIMEOUT` or 5.0. |
| `--overall-deadline SECONDS` | Total budget. Default `$TLS_CHECKER_OVERALL_DEADLINE` or 10.0. Must be at least the largest phase timeout and at most 30. |
| `--version`, `--help` | Print the version, or the usage text. |

The four timeout variables are the ones the API reads, and combinations are validated the same way, so `--overall-deadline 1 --connect-timeout 5` is rejected with the server's own message. IP literals and `host:port` are rejected: the port is a separate flag, because an IP address has no SNI and would need a certificate-matching path the engine does not implement.

### CLI configuration

There is **no configuration file** for `probe` — no `--config` flag, no `probe.toml`. Only the
four timeouts have environment variables, and an explicit flag always wins over the
environment. Precedence, the full table and configuration troubleshooting are in
[docs/cli.md](docs/cli.md) §5.2.

### Destination policy

The API only ever allows globally-routable destinations. The CLI defaults to the same policy, so `probe localhost` is rejected with `blocked_destination`. `--allow-private` opts in to local targets for inspecting your own network. That override is a command-line flag and deliberately **not** an environment variable, so it cannot be switched on for the service.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Verified. |
| `1` | Certificate finding: `expired`, `hostname_mismatch` or `certificate_invalid`. |
| `2` | Usage or configuration error. |
| `3` | Network or destination error: blocked destination, DNS failure, DNS timeout, DNS capacity exhaustion, connect failure or timeout, handshake timeout. |
| `4` | Unexpected internal error. |
| `130` | Interrupted during inspection (0.5.1 source). |

A certificate finding is a successful answer, reported as HTTP 200 with a `CheckResponse` on the API, so `1` does not mean the tool failed. Engine failures print a `CheckResponse` with `error.kind` on the CLI and exit `3` or `4`; HTTP non-`2xx` inspection failures use `ErrorEnvelope` on `main`. For scripts that need the detail rather than the category, read `error.kind` from `--json`.

Results go to stdout and diagnostics to stderr. An interrupted inspection in `0.5.1` leaves stdout empty, even with `--json`.

---

## Configuration

All values come from environment variables and are validated once at startup. 

Invalid configuration aborts the process rather than falling back to a default.

| Variable | Default | Meaning |
|---|---|---|
| `TLS_CHECKER_DNS_TIMEOUT` | `3.0` | DNS resolution budget, seconds |
| `TLS_CHECKER_CONNECT_TIMEOUT` | `5.0` | TCP connect budget per address attempt, seconds |
| `TLS_CHECKER_TLS_HANDSHAKE_TIMEOUT` | `5.0` | TLS handshake budget, seconds |
| `TLS_CHECKER_OVERALL_DEADLINE` | `10.0` | Whole-request budget, seconds; must be at least the largest phase timeout and at most `30.0` |
| `TLS_CHECKER_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL` |
| `TLS_CHECKER_RATE_LIMIT_PER_MINUTE` | `60` | Sustained inspection requests per client IP per minute; integer `1`–`100000` |
| `TLS_CHECKER_RATE_LIMIT_BURST` | `10` | Short-term burst allowance per client IP; integer `1`–`10000` |
| `TLS_CHECKER_MAX_CONCURRENT_INSPECTIONS` | `8` | Inspections allowed in flight at once; integer `1`–`1000`. Excess requests are refused with `503`, not queued |
| `TLS_CHECKER_CORS_ORIGINS` | unset | Comma-separated origin allowlist for the browser frontend, for example `https://app.example.com`. Unset disables CORS. Wildcards and non-origin values are rejected at startup |
| `TLS_CHECKER_ENABLE_DOCS` | unset | `1` enables `/docs` and `/redoc`. `/openapi.json` is always available |

Each phase timeout is applied as `min(phase_timeout, time remaining)`, so the overall deadline always wins. An empty variable is treated as unset.

The three abuse-control values are positive integers with upper bounds: out-of-range values such as `100001` for `TLS_CHECKER_RATE_LIMIT_PER_MINUTE`, `10001` for `TLS_CHECKER_RATE_LIMIT_BURST` or `1001` for `TLS_CHECKER_MAX_CONCURRENT_INSPECTIONS` are rejected at startup rather than silently configuring the service differently from what was intended.

Test-only variables are documented in [Local TLS fixture](#local-tls-fixture). They are rejected unless test mode is explicitly enabled.

------

## Security design

### Destination policy

The service is a deliberate SSRF boundary. Before any byte is sent:

1. The hostname is resolved exactly once.

2. Every returned address is classified: loopback, link-local, multicast, unspecified, CGNAT (`100.64.0.0/10`), private, reserved, and finally anything that `ipaddress.is_global` rejects. IPv4-mapped IPv6 addresses are unwrapped first, so `::ffff:127.0.0.1` cannot slip through.

3. If any address fails, the whole request is rejected with `403 blocked_destination`.

4. The connection targets the validated socket address, not the hostname, and TLS SNI still uses the original hostname.

5. No second DNS lookup happens, so a hostname that changes answer between validation and connection cannot redirect the request.

The **CLI** defaults to this same policy, so `probe localhost` is rejected identically. It offers `--allow-private` for inspecting hosts on your own network; that override is a command-line flag and deliberately not an environment variable, so it cannot be enabled for the service. See [Command-line interface](#command-line-interface).

In the `0.5.1` source, the API and CLI check exact hosts aliases first, then query
A and AAAA concurrently. Use fully qualified names because search suffixes are disabled.
Each process admits up to 32 DNS lookups without queuing. Excess API lookups return
`503 dns_capacity_exceeded`. The separate inspection limit defaults to eight.
See [resolver behaviour and compatibility](docs/api-v1.md#dns-resolution).
<br>

### TLS policy

The primary connection uses `ssl.create_default_context()`, so the system trust store, chain validation and hostname verification all apply, with TLS 1.2 as the minimum version. 

When verification fails, a second, explicitly unverified connection retrieves the certificate so that subject, issuer and validity can still be reported. 

That second connection proves nothing about the server's identity and could be steered by a man-in-the-middle; its output never influences `verified` or `hostname_verified`.
<br>

### Container hardening

| Control | Configuration | Observed at runtime |
|---|---|---|
| Runtime user | UID/GID 10001, `nologin` shell | `User = app` |
| Root filesystem | `read_only: true` | `ReadonlyRootfs = true` |
| Writable temporary space | tmpfs `/tmp`, 64 MB | `Tmpfs = /tmp:size=64m` |
| Linux capabilities | `cap_drop: [ALL]` | `CapDrop = [ALL]` |
| Privilege escalation | `no-new-privileges:true` | `SecurityOpt = [no-new-privileges:true]` |
| Memory limit | `mem_limit: 256m` | `268,435,456` bytes |
| CPU limit | `cpus: 1.0` | `NanoCpus = 1,000,000,000` |
| Process limit | `pids_limit: 128` | `128` |
| Init process | `init: true` | `Init = true` |
| Host port binding | `127.0.0.1:8000:8000` | loopback only |
| Restart policy | `unless-stopped` | inherited |
| Healthcheck | Compose-level, Python stdlib | 10 s interval, 3 s timeout |

The application code and virtual environment are root-owned inside the image and remain readable but not writable by the runtime user. 

Uvicorn binds `0.0.0.0` inside the container because the Docker port-publish path requires it; exposure is constrained by the Compose binding, not by the process.
<br>

### Current security boundary

The Compose deployment binds the service to host loopback (`127.0.0.1:8000`) only.
Authentication and authorisation are **out of scope by product decision** (no accounts, API
keys or tokens); this is not deferred implementation work. The intended hosted deployment
places the API behind a reverse proxy terminating TLS, with the per-IP rate limit,
inspection concurrency limit and trusted-proxy configuration as the abuse controls. Because
there is no application-layer authentication, direct exposure to untrusted networks depends
on operator controls at the proxy and host firewall; the shipped Compose file remains
loopback-only.

-----

## Local TLS fixture

The destination policy blocks every private and loopback address, which is exactly what it should do. 

That makes a local TLS fixture unreachable by design, and public test services cannot be relied on: their certificate states are fixed, their availability is intermittent, and handshake-delay scenarios cannot be constructed at all.
<br>

The test environment solves this with an overlay, not a fork. 

It uses the same application source, the same Dockerfile and the same `cert-probe:dev` image; 

`compose.yaml` is untouched and `compose.test.yaml` adds the fixture and the test-only settings.

```mermaid
flowchart LR
    Host["Host loopback 127.0.0.1:8000"] --> App["cert-probe<br/>cert-probe:dev<br/>UID 10001"]
    App -- "default bridge" --> Ext["Public DNS and TLS"]
    subgraph Net["tls-fixture-net 172.30.0.0/24"]
        Fix["tls-fixture<br/>172.30.0.10:443<br/>root, no published port"]
    end
    App -- "test mode only" --> Fix
```
<br>

Generate certificates first: this is required on a fresh clone, because the certificate directory is git-ignored. 

Without it the app aborts at startup when it cannot load the configured CA file.

```bash
./tests/fixture/generate.sh

docker compose -f compose.yaml -f compose.test.yaml up -d --build
```
<br>

**The generator creates a test CA and four leaf certificates, and asserts its own invariants before writing anything:**

| Certificate | Expected result |
|---|---|
| `valid.pem` | `200`, `verified: true`, `hostname_verified: true` |
| `expired.pem` | `200`, `verified: false`, `hostname_verified: null`, `error.kind: expired` |
| `wrong-cn.pem` | `200`, `verified: false`, `hostname_verified: false`, `error.kind: hostname_mismatch` |
| `self-signed.pem` | `200`, `verified: false`, `hostname_verified: null`, `error.kind: certificate_invalid` |

`wrong-cn.pem` carries `CN=tls-fixture` with `SAN=wrong-name`, so it fails at the SAN check rather than relying on legacy common-name behaviour.
<br>

Swapping the certificate requires container recreation, not a restart:

```bash
FIXTURE_CERT_FILE=/certs/expired.pem \
  docker compose -f compose.yaml -f compose.test.yaml \
  up -d --force-recreate --no-deps tls-fixture
```
<br>

A pre-handshake delay simulates a slow peer, and exercises the handshake timeout rather than the overall deadline:

```bash
FIXTURE_HANDSHAKE_DELAY_MS=8000 \
  docker compose -f compose.yaml -f compose.test.yaml \
  up -d --force-recreate --no-deps tls-fixture
```
<br>

### How the exception works

Four test-only variables enable the scenario: `TLS_CHECKER_TEST_MODE=1`, `TLS_CHECKER_FIXTURE_HOSTNAME=tls-fixture`, `TLS_CHECKER_FIXTURE_IP=172.30.0.10` and `TLS_CHECKER_ADDITIONAL_CA_FILE`.

The exemption lives in `resolve_and_validate()`, not in the classifier. `classify_ip()` is unchanged. 

When test mode is on, the hostname matches exactly, and the configured IP parses as RFC 1918 IPv4, the resolved addresses must **all** equal that IP; any other address, including a public one, raises `blocked_destination`. The exception is therefore all-or-nothing for a single configured name, not a relaxation of policy. 

`localhost` still returns `403`, and public destinations still work normally.

The additional CA is loaded on top of the system trust store, so normal verification stays enabled; it does not replace it. Configuration is fail-closed: any test variable without test mode, test mode without both hostname and IP, an IP outside RFC 1918, or an unloadable CA file aborts startup.
<br>

### Fixture limitations

The fixture container is deliberately minimal and is **not** hardened like the application. 

It runs as root so it can bind port 443, has no CPU, memory or PID limits, and no capability drop. Its isolation comes from elsewhere: it publishes no host port, it joins only `tls-fixture-net`, and only the application container is attached to that network. 

The network is not marked `internal`, so outbound traffic from the fixture itself is not blocked. 

None of this affects the application image.

**The two deployment modes are mutually exclusive, because both bind `127.0.0.1:8000`. 
Stop one before starting the other:**

```bash
docker compose -f compose.yaml -f compose.test.yaml down
docker compose up -d --build
```

In independent testing the fixture sustained roughly 1,650–2,150 handshakes per second with zero failures, so it was not the bottleneck in the historical capacity tests in [docs/load-testing.md](docs/load-testing.md).

-----

## Testing

```bash
make check
```

This runs `ruff format --check`, `ruff check`, `mypy` and `pytest`. 

The default suite runs offline. Use `uv run pytest --collect-only -q` to see the current
case count. Integration and live tests run separately.

| Area | Covered |
|---|---|
| Hostname validation and normalisation | Length and label limits, URLs, ports, userinfo, brackets, IP literals |
| Destination policy | Every blocked category, IPv4-mapped unwrapping, mixed-address rejection |
| DNS capacity | Fail-fast admission, concurrent queries, cancellation, timeout cleanup and recovery |
| Deadline arithmetic | Phase timeouts shrinking to the remaining budget |
| Certificate handling | DER parsing, error classification, unverified fallback isolation |
| API contract | Status mapping, response shape, error envelope, tri-state invariants |
| Configuration | Fail-closed fixture validation, CA probing, immutability, caching |
| Logging | Field order, levels, no private data, handler idempotency |
| CLI contract | Argument parsing, exit code for every error kind, `--json` shape via the shared `to_response()` mapping, stdout/stderr separation, import boundary |
| Abuse controls | Token-bucket refill and burst, `Retry-After`, key isolation, LRU bound, concurrency guard accounting, 429/503 envelopes through the app |
<br>

### Integration tests

The four certificate scenarios and the reverse-proxy behaviour are covered by a separate
suite of 13 cases across two modules that runs against a real Docker stack:

```bash
make integration
```

It starts the API in test mode, the TLS fixture and a Caddy reverse proxy, runs
`pytest -m integration`, then tears everything down. Those tests are excluded from
`make check` by the `integration` marker. CI runs the same target in a dedicated
`integration` job on every PR and publishing run.

See [docs/integration-testing.md](docs/integration-testing.md) for the stack layout, the
two-client identity test, the trusted-proxy requirement and the test-only image pins.

### What is not covered

- **The integration suite is AMD64-only in CI** and always runs against the local fixture; it never asserts against real external hosts. `pytest -m live` covers that, and is opt-in because those hosts are intermittent.

- No coverage threshold is configured, and no coverage is reported.

- No load or soak testing is part of the automated suite; the capacity work was a separate, manual evaluation.

- The released CLI binaries are not exercised by the test suite. They are built, smoke-tested and glibc-checked in the release workflow, which is evidence but not a substitute for a test.

------

## Operations and development

A task-oriented version of this list — first run after a clone, running the CLI, the
integration suite, git history — is in [docs/commands.md](docs/commands.md).

| Command | Purpose |
|---|---|
| `make check` | Lint, type-check, run the offline test suite |
| `make format` | Apply `ruff format` and `ruff check --fix` |
| `make build` / `make rebuild` | Build the image, cached or with `--no-cache` |
| `make up` / `make down` | Start (waiting for healthy) or stop the deployment |
| `make verify` | Full gate: check, build, up, smoke, down (`KEEP=1` leaves it running) |
| `make smoke` | Deterministic checks for health, SSRF blocking and validation |
| `make logs` / `make inspect` | Follow logs, or print the active hardening settings |
| `make nuke` | Destructive cleanup of containers and all `cert-probe:*` images |
<br>

### Build and architectures

- The Dockerfile is a three-stage build: a pinned uv image supplies the binaries, a builder resolves `uv.lock` with `--locked --no-dev`, and the runtime stage copies only the virtual environment and `app/`. 

- Build tools and uv are not present in the final image, and neither are tests, docs or the Makefile.

- Base images are pinned by manifest-list digest. 
The same file builds natively for `linux/arm64` on the development host and `linux/amd64` on an Intel host, with no `--platform` override. 
Image builds have been verified on both architectures; see `docs/arm64-verification.md` and `docs/amd64-verification.md` for the detailed records.

- To refresh a base image, inspect the new manifest list, update both `ARG` digests, rebuild on each architecture and re-run verification:

	```bash
	docker buildx imagetools inspect python:3.12-slim
	docker buildx imagetools inspect ghcr.io/astral-sh/uv:0.13.6
	```
<br>

### Tested versions

Recorded on the development and verification hosts. 

These are the versions the project was tested with, not minimum requirements.

| Component | Version |
|---|---|
| OS | Ubuntu 24.04 LTS on WSL2, `linux/arm64` |
| Python | 3.12 |
| Docker Engine | 29.6.1 |
| Docker Compose | v5.3.1 |
| Package management | `uv`, with `uv.lock` committed |
| AMD64 verification host | Docker Engine 29.9.2 |
<br>

### Health, shutdown and logs

- The healthcheck uses Python's standard library, because the image intentionally contains no `curl` or `wget`. 

- It polls `/health` every 10 seconds with a 3-second timeout and a 5-second start period; the service is normally healthy within about six seconds.

- Docker's default stop grace period is 10 seconds, and the application's per-request deadline is also 10 seconds. 

- In the worst case, a request that entered just before `SIGTERM` could need slightly longer than the grace period, although observed drains completed in 1–1.5 seconds. 

- If you change these, never set `stop_grace_period` below `overall_deadline`; `15s` gives useful headroom. See `docs/graceful-shutdown.md`.

- At lifespan startup the application logs one `configuration loaded` line at `INFO` through the `app.main` logger.

- Each inspection that reaches the check handler produces one structured application summary line at `INFO` (`logger=app.main msg=check`). This covers verified answers, certificate findings and engine failures returned as results. Requests rejected before the handler (validation `422`, body limit `413`, rate limit `429`, concurrency `503`) and `/health`/`/ready` do not produce this summary line.

	```
	ts=2026-11-02T11:24:13.064Z level=INFO logger=app.main msg=check
	request_id=9eeac089261b4097a2fba115fbe48916 hostname=example.com
	outcome=ok verified=True status=200 duration_ms=279 address_count=4
	dns_duration_ms=105 method=POST path=/v1/check
	```

- `request_id` in the summary line is the value echoed in `X-Request-ID`. A client-supplied ID is accepted and logged when the whole value matches `[A-Za-z0-9._-]{1,128}`; otherwise a fresh UUID4 is generated. Clients can therefore choose a correlation ID within that restricted character set, but cannot inject whitespace, control characters or unbounded text.

- The summary line logs the normalised hostname and outcome fields but omits `error.message`, resolved IP addresses, certificate subject/issuer, request bodies and client addresses. Set `TLS_CHECKER_LOG_LEVEL` to control the `app` logger level.

- Uvicorn access and error logs are separate from the `app` logger and are not configured or redacted by `TLS_CHECKER_LOG_LEVEL`; access logs can include client addresses, methods, paths and status codes. An unhandled exception is logged by `app.errors` at `ERROR` with a traceback instead of producing a `msg=check` summary line.

----

## Capacity and performance

*Historical evidence from commit `99bebf8` (2026-11-04), predating the current per-IP rate limiting, request body limit and inspection concurrency controls.* These measurements describe that earlier build, not current `main` capacity or throughput. Full methodology and evidence are in [docs/load-testing.md](docs/load-testing.md).

*Note: Measurements were taken on the ARM64 WSL2 development host, with the application container limited to one CPU and 256 MiB.*

- **Throughput plateaus at roughly 118–125 requests per second** between concurrency 5 and 100 against the local fixture. More concurrency adds latency, not throughput: p50 rose from 21 ms at c=5 to 818 ms at c=100.

- **The plateau is CPU saturation at the one-CPU limit.** Two workloads with different per-request costs produced two plateaus; 117 RPS for the TLS path and 750 RPS for the localhost fast-rejection path;  which is the shape a CPU-bound system produces. The handler runs on AnyIO's worker pool (40 tokens by default), so requests beyond that queue before reaching application code.

- **A 300-second run at c=5 completed with zero errors:** 31,575 requests at 105 RPS. The probe ran inside the application container, competing for the same CPU budget, which likely explains the shortfall against the sweep. Only two of thirty resource samples overlapped the load.

- **Recovery after overload was immediate in the observed requests.** A 2,500-request burst was followed by ten serial requests; the first returned in 10.4 ms against an 8.6 ms baseline. The burst discarded response bodies and status codes, so it does not establish that every attempted request succeeded.

- **Historical DNS results (before the 0.5.1 resolver change).** Under a sustained NXDOMAIN load, 78.6% of 15,053 requests returned `503 dns_capacity_exceeded` and 21.4% returned `502 dns_failure`. Both are designed responses, not crashes.

- **External targets hit a different constraint.** Against `example.com` at c=20 the service reached 85 RPS at 78–91% CPU, consistent with network round-trip time contributing, though the network was not isolated as the cause.

- **Memory peaked at about 97 MiB of the 256 MiB limit.** Idle usage drifted upward across the session from 46 to 56 to 63 MiB and did not return fully to its previous level. The cause is unresolved and this is not a demonstrated leak.

- **`create_default_context()` costs about 3.75 ms p50**, because a fresh SSL context parses the system CA bundle on every request. That is roughly 52% of a derived 7.2 ms TLS-path delta; the percentage combines one measured figure with one derived figure.

These are single-host, single-client measurements of one workload family from commit `99bebf8`.

They describe where that earlier build saturated and how it failed; they are not current capacity or scalability claims.

---

## Known limitations

**Measurement limits**

- Single Uvicorn worker, single client, one source address; multi-client fairness was never exercised.
- GIL contention was not independently measured, and the location of queuing was not isolated.
- About 1.65 ms of the TLS-path delta is unaccounted for; decomposing it would need profiling.
- The 300-second run had partial resource sampling, and no multi-hour soak was performed.
- External test hosts are intermittent; the local fixture exists partly to avoid depending on them.
<br>

**Functional limits**

- Authentication and authorisation are out of scope by product decision: there are no accounts, API keys or tokens. The intended deployment is one VPS with a reverse proxy terminating TLS, so the API is publicly reachable; what stands in front of it is that proxy plus the rate limiting and concurrency limits described here, not authentication.
- Rate limiting and the inspection concurrency limit are held in process memory: counters reset on restart and are not shared between processes, so a second Uvicorn worker would multiply the effective limits. Clients behind one NAT address share a bucket, and if the reverse proxy is not listed in `--forwarded-allow-ips` every request appears to come from the proxy, which degrades per-IP limiting to a single global bucket.
- No metrics endpoint or tracing. A request identifier is assigned to each HTTP request and included in the inspection summary log line when one is written; nothing aggregates it.
- The SSL context is rebuilt per request; safe caching would need a key that still allows fixture certificate swaps to take effect.
- Certificate metadata from the unverified fallback is informational only and can be influenced by a man-in-the-middle.
- Request bodies are capped at 8 KiB and a larger body is rejected with `413` rather than streamed or truncated; there is no other application-level payload control.
- The fixture container runs as root without resource limits, as described above.
- The CLI relies on the host's system trust store and offers no flag for a custom CA bundle, so private CAs are not supported by the binary.

-----

## Repository layout

| Path | Contents |
|---|---|
| `app/main.py` | FastAPI factory, lifespan, endpoints, status mapping, request logging |
| `app/schemas.py` | Request validation and response models |
| `app/checker.py` | Deadline handling, verified handshake, metadata fallback, DER parsing |
| `app/netguard.py` | Address classification, bounded DNS resolution |
| `app/config.py` | Environment parsing and fail-closed validation |
| `app/render.py`, `app/version.py` | Shared result mapping, single version literal |
| `app/errors.py`, `app/logging.py` | Error envelope, structured logging |
| `cli/` | `probe` command-line interface |
| `packaging/` | PyInstaller spec and the standalone binary build script |
| `tests/` | Offline unit, API and CLI tests |
| `tests/fixture/` | Fixture server, certificate generator, fixture image |
| `compose.yaml`, `compose.test.yaml` | Normal deployment, test overlay |
| `Dockerfile`, `Makefile`, `pyproject.toml`, `uv.lock` | Build, workflow, dependencies |
| `.github/workflows/` | PR validation, publishing and release pipelines |
| `docs/` | Design, verification and measurement records |

----

## Documentation

| Document | Contents |
|---|---|
| [docs/load-testing.md](docs/load-testing.md) | Full capacity methodology, measurements, findings and evidence index |
| [docs/arm64-verification.md](docs/arm64-verification.md) | Native ARM64 build, runtime identity, security settings, validation |
| [docs/amd64-verification.md](docs/amd64-verification.md) | Native AMD64 build and validation, including a DNS incident log |
| [docs/graceful-shutdown.md](docs/graceful-shutdown.md) | Signal path, drain behaviour and stop grace-period guidance |
| [docs/cli.md](docs/cli.md) | CLI installation, design, output and exit-code contracts, release conventions |
| [docs/commands.md](docs/commands.md) | Practical command reference: setup, run, test, git |
| [docs/api-v1.md](docs/api-v1.md) | API v1 contract: endpoints, response shapes, status codes, error taxonomy |
| [docs/integration-testing.md](docs/integration-testing.md) | Integration suite: stack layout, certificate switching, proxy validation, image pins |
| [docs/ci-cd.md](docs/ci-cd.md) | CI/CD pipeline end to end: PR validation, publishing and releases |
