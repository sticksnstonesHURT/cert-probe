# Integration tests and reverse-proxy validation

**Status: implemented.** This document describes the `integration` suite added in
Phase 5 of the API v1 roadmap: real HTTP-to-TLS tests and reverse-proxy validation
against a running Docker stack.

Related: `docs/api-v1.md` (the contract these tests assert), `docs/cli.md` (CLI),
`docs/ci-cd.md` (pipelines).

---

## 1. What the suite tests

Two modules, both marked `integration`:

| Module | Covers |
|---|---|
| `tests/integration/test_tls_scenarios.py` | The four fixture certificates through the real engine: valid, expired, wrong hostname, self-signed. Plus a negative days-remaining check, and `PUBLIC_ONLY` still blocking `localhost` while the fixture exemption is active. |
| `tests/integration/test_proxy.py` | The contract through Caddy: verified result, deprecated alias, `403` for a private destination, `413` for an oversized body, and the client-identity behaviour described in §6. |

They exist because the mocked suite cannot see any of this. The unit tests patch
`check_certificate`, so they prove the API's mapping but never that the engine, the
ASGI stack and the HTTP contract agree — and nothing in the mocked suite exercises
uvicorn's proxy-header handling at all.

In the `0.5.1` source, the API resolves the single-label name `tls-fixture`
through the [shared resolver](api-v1.md#dns-resolution) on the Compose network.
The test exemption requires the exact fixture name and address `172.30.0.10`.
If resolution fails, check the API container's hosts aliases and numeric DNS
servers. Host search suffixes do not apply. The separate `tests/test_netguard.py`
suite exercises UDP truncation, TCP fallback, CNAME chains and cancellation.

The existing mocked tests are unchanged and remain the default suite.

## 2. How to run it

```bash
make integration        # start the stack, run the suite, tear it down
make integration-down   # tear down manually if a run is interrupted
```

The Makefile owns the lifecycle; pytest does not. Requirements:

- Docker with Compose v2 (`up --wait` is used, so v2.17+).
- `uv` and the project's dev dependencies (the target runs `uv run pytest`).
- No container named `cert-probe` running — see §10.
- Fixture certificates present, or they are generated for you (§3).

The target refuses to start if a container named `cert-probe` already exists, and it
always tears down via an `EXIT` trap, including on failure, dumping Compose logs
first.

To point the tests at a stack you started yourself, set `CERT_PROBE_API_URL` and
`CERT_PROBE_PROXY_URL`:

```bash
CERT_PROBE_API_URL=http://127.0.0.1:8000 \
CERT_PROBE_PROXY_URL=http://127.0.0.1:8080 \
  uv run pytest -m integration -q
```

## 3. Fixture certificates

`tests/fixture/certs/` is **gitignored** — only its `.gitignore` is tracked — so a
fresh clone has no certificates and Compose would fail confusingly (Docker creates a
*directory* at the missing `ca.crt` bind-mount path, and the app then rejects it as
"not a regular file").

Generate them once per checkout:

```bash
bash tests/fixture/generate.sh
```

`make integration` runs it automatically when `tests/fixture/certs/ca.crt` is absent,
and the CI job runs it as an explicit step. Validity windows are computed from the
current time by `tests/fixture/generate.py`, so `expired.pem` is always genuinely
expired and the generator asserts that before writing.

## 4. Compose files and their responsibilities

The integration stack is four files, layered:

| File | Responsibility |
|---|---|
| `compose.yaml` | The deployment service: image, port, hardening, healthcheck |
| `compose.test.yaml` | **Existing** test overlay: test-mode environment, fixture CA mount, private network, the `tls-fixture` container at `172.30.0.10`, certificate selection via `FIXTURE_CERT_FILE` |
| `compose.proxy-test.yaml` | **New** in Phase 5: Caddy at `172.30.0.11`, a second client peer at `172.30.0.12`, and generous rate limits for the functional tests |
| `compose.trusted-proxy.yaml` | **New** in Phase 5: overrides the API `command:` to add the trusted-proxy flags |

`compose.test.yaml` was deliberately **not** modified: it is also the manual fixture
workflow described in the README, and adding a proxy to it would drag a proxy image
into that workflow for no reason.

Project name: `cert-probe-it`. Note that this does **not** isolate container names —
see §10.

## 5. Certificate switching requires container recreation

`tests/fixture/server.py` calls `ctx.load_cert_chain()` once, before its accept loop.
A new certificate therefore needs a new process:

```bash
FIXTURE_CERT_FILE=/certs/expired.pem \
  docker compose -p cert-probe-it -f compose.yaml -f compose.test.yaml \
    -f compose.proxy-test.yaml -f compose.trusted-proxy.yaml \
    up -d --force-recreate --no-deps tls-fixture
```

The `set_fixture_cert` fixture in `tests/integration/conftest.py` wraps exactly that
and waits for the container's healthcheck before returning. All four scenarios use the
same hostname (`tls-fixture`) and address (`172.30.0.10`), because the test-mode SSRF
exemption accepts a single hostname/IP pair per process — four identities at once is
not possible without weakening that.

Each scenario therefore costs one recreation (~5–10 s). That is the dominant cost of
the suite: a full run takes roughly 2–3 minutes.

## 6. The two-client identity test

Proving that per-IP rate limiting works *through a proxy* needs two distinct client
peers, because a single source cannot distinguish "identity derived correctly" from
"everything collapsed into one bucket". The stack therefore has two peers as Caddy
sees them:

- traffic from the host through the published port (`127.0.0.1:8080`);
- traffic from the `client` container at `172.30.0.12` on the test network.

The same experiment then runs under both trust configurations:

| Configuration | Expected |
|---|---|
| **Default** (no trusted-proxy flags) | The proxy's `X-Forwarded-For` is ignored, both peers look like `172.30.0.11`, so the second request is `429`. |
| **Trusted** (`--proxy-headers --forwarded-allow-ips=172.30.0.11`) | Identities are derived from the forwarded header, so both peers are served and a third request from the first peer is `429`. |

A third test sends `X-Forwarded-For: 203.0.113.9` from an already-exhausted client and
asserts it still gets `429`.

**Why it passes — verified, not assumed.** With no `trusted_proxies` configured, Caddy does
not forward client-supplied forwarding headers: it replaces `X-Forwarded-For` with the
immediate peer address. Measured against the pinned image using an echo upstream behind the
same `caddy reverse-proxy --from :8080 --to …` invocation:

| Request sent | `X-Forwarded-For` received by the upstream |
|---|---|
| no header | `172.23.0.1` (Caddy's peer, the Docker gateway) |
| `X-Forwarded-For: 203.0.113.9` | `172.23.0.1` |
| `X-Forwarded-For: 203.0.113.9, 198.51.100.7` | `172.23.0.1` |

So the spoofed value never reaches the application. The assertion is still meaningful — it
proves the deployed path does not honour client-supplied forwarding headers — but the
mechanism is Caddy discarding them, **not** uvicorn choosing among several entries.

That distinction matters if the proxy ever changes. uvicorn's selection rule (it walks the
header from the right and skips addresses listed in `--forwarded-allow-ips`) only comes into
play with a proxy that *appends* to an existing value, such as nginx's
`$proxy_add_x_forwarded_for`. A proxy that appends keeps this test passing for a different
reason, so this section must be re-verified if the proxy configuration changes.

These three tests recreate the API container with a one-token bucket
(`IT_RATE_LIMIT_BURST=1`, `IT_RATE_LIMIT_PER_MINUTE=1`). Every reconfiguration is
restored afterwards, so the suite does not depend on test order.

## 7. Why the Uvicorn command override exists

The production `CMD` in the Dockerfile carries **no** `--proxy-headers` or
`--forwarded-allow-ips`. uvicorn's defaults are `proxy_headers=True` with
`forwarded_allow_ips='127.0.0.1,::1'`, which means forwarded headers are only honoured
from a loopback peer — not from a proxy on a Docker network.

`compose.trusted-proxy.yaml` therefore repeats the production command and adds the two
flags, trusting only `172.30.0.11`. The command is otherwise identical, so the trusted
tests exercise the real image with only the trusted-proxy configuration changed.

Consequence worth stating plainly: **the trusted tests validate the documented
requirement, not the shipped default.** A deployment that forgets the flags would still
pass them. That is why the default configuration has its own test (§6) — it pins the
failure mode instead of leaving it undocumented.

## 8. Production requirement

Behind a reverse proxy the TCP peer *is* the proxy, so the real client address only
exists in `X-Forwarded-For`. To make per-IP rate limiting meaningful in production the
service must run with:

```
--proxy-headers --forwarded-allow-ips=<proxy address>
```

A specific address, **never** `*`: a wildcard lets any client forge its identity and
defeats the limiter entirely. This is a security-relevant deployment requirement, also
recorded in `docs/api-v1.md` §10.

If the flag is missing, every request appears to come from the proxy and per-IP
limiting degrades to a single global bucket — over-limiting rather than under-limiting,
so it fails safe, but it is wrong.

Production proxy selection is still undecided. Caddy is used here as a *testing*
choice: it needs no configuration file (`caddy reverse-proxy --from :8080 --to
cert-probe:8000`, which keeps automatic HTTPS off), and it sets the forwarded headers
by default.

## 9. Test-only image pins and their maintenance

Two images are added by `compose.proxy-test.yaml`. Both are pinned by **tag and
digest**, because the tag documents intent and the digest guarantees content:

| Purpose | Reference |
|---|---|
| Reverse proxy (Caddy 2.11.9) | `caddy:2.11-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0` |
| Second client (curl 8.23.0) | `curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93` |

Both digests are of the multi-architecture index, so the suite also works on ARM64
development hosts.

**These two images are maintained manually.** Dependabot is configured for
`github-actions` and `uv` only; there is no `docker` ecosystem entry, by decision. The
same is true of the base images in the Dockerfile, which carry a manual refresh
procedure.

Refreshing them:

1. Choose a new tag and read its index digest:
   `docker buildx imagetools inspect <tag> --format '{{json .Manifest.Digest}}'`.
2. Update **both** the tag and the digest in `compose.proxy-test.yaml` in one change.
   A tag with a stale digest, or a digest under the old tag, is a review defect.
3. Run `make integration` and confirm all tests pass.
4. Record the change in the commit message, as with the Dockerfile base images.

Review these periodically — for example alongside a Dependabot batch — and treat a
stale pin as ordinary maintenance debt rather than an emergency.

## 10. Known limitations

- **Fixed container name.** `compose.yaml` pins `container_name: cert-probe`, so a
  Compose project name cannot isolate the integration stack from a development stack.
  `make integration` detects that container and aborts with a clear message rather than
  adopting or replacing it. Stop the development stack (`make down`) first.
- **Fixed network and addresses.** `compose.test.yaml` uses `172.30.0.0/24`, with the
  fixture at `.10`, the proxy at `.11` and the client at `.12`. This is safe on
  ephemeral CI runners; it would need changing on a host where that subnet is in use,
  and the proxy address is duplicated in `compose.trusted-proxy.yaml` (they must be
  changed together).
- **Published ports are shared.** The stack uses `127.0.0.1:8000` and `127.0.0.1:8080`,
  the same port the development stack uses for the API.
- **Fixture certificate switching is serial.** One fixture identity exists at a time,
  so the four scenarios cannot run in parallel, and each costs a container recreation.
- **Rate limits are raised** for the functional tests (`IT_RATE_LIMIT_*` in
  `compose.proxy-test.yaml`); the identity tests override them back down. A test that
  needs both a generous limit and a tight one must reconfigure the container.
- **One architecture.** CI runs the suite on AMD64 only. The behaviour under test is
  architecture-independent, and the `build` job already starts and smoke-tests both
  architectures.
- **No CI cache write.** The integration job only reads the `amd64` GHA cache scope;
  the `build` job owns writing it, because two concurrent writers to one scope can
  evict each other.
- **Not yet a required check.** The job exists in `_pipeline.yml` and runs on every PR
  and publishing run, but making it block merges means adding it to branch protection,
  which is a repository setting outside this repository's files.
