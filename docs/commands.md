# Command reference

The commands that get you back into this project quickly. Everything here is verified
against the `Makefile`, `pyproject.toml` and the project layout; `make` with no argument
prints the full target list.

Related: `../README.md` (product, API and operations), `cli.md` (CLI),
`api-v1.md` (API contract), `ci-cd.md` (pipelines),
`integration-testing.md` (integration stack).

---

## 1. First run after a fresh clone

```bash
uv sync --locked          # create .venv and install exactly what uv.lock pins
make check                # lint, format check, types and the offline test suite
```

`uv` is the only prerequisite for development; Docker is needed for the container and
integration work. `.python-version` pins Python 3.12 and `uv` honours it.

## 2. Everyday quality checks

```bash
make check                # ruff format --check, ruff check, mypy, pytest
uv run pytest -q          # tests only
make format               # ruff format, then ruff check --fix (rewrites files)
```

Individual tools, when you want to see the detail:

```bash
uv run ruff check .            # lint
uv run ruff format --check .   # formatting, no writes
uv run mypy .                  # type check (app, cli, tests)
```

The default `pytest` run is offline and deterministic: `addopts` excludes both `live` and
`integration` markers, so `make check` never needs Docker or the network.

## 3. Running the application

```bash
make build                # build the image (cached)
make up                   # start it and wait for the healthcheck
curl -s http://127.0.0.1:8000/health
make logs                 # follow container logs
make down                 # stop and remove the container and network
```

`make up` uses `--no-build`, so run `make build` first. The service is published on
`127.0.0.1:8000` only. `make smoke` runs deterministic endpoint checks against a running
container, and `make verify` chains check → build → up → smoke → down in one gate.

## 4. Running the CLI

```bash
uv run probe example.com                  # human-readable result
uv run probe example.com --json           # CheckResponse JSON document
uv run probe --help                       # authoritative option list
uv run probe --version
uv run probe localhost --allow-private    # loopback / private destinations
```

`uv run probe` uses the console script installed by `uv sync`, so it always runs the
working tree. `--json` emits a `CheckResponse` for every inspection result, including
engine failures (with exit code `3` or `4`); HTTP non-`2xx` inspection failures use
`ErrorEnvelope` on `main`. See [`cli.md`](cli.md) §8 and [`api-v1.md`](api-v1.md) §6.
Installed binaries, asset names and checksum verification are in
[`cli.md` § Installation](cli.md#installation) and the README's
[Command-line interface](../README.md#command-line-interface) section.

## 5. Docker and the local TLS fixture

```bash
bash tests/fixture/generate.sh            # generate the test certificates (gitignored)
docker compose -f compose.yaml -f compose.test.yaml up -d
docker compose -f compose.yaml -f compose.test.yaml down
```

The overlay adds the `tls-fixture` container on a private network with the four
certificates. Swapping the presented certificate needs a container recreation, not a
restart — the exact command is in the header of `compose.test.yaml`. `make integration`
automates all of this.

## 6. Tests, including integration

```bash
make check                # the offline suite; what CI runs first
uv run pytest -m live     # opt-in: real hosts on the internet, intermittent
make integration          # Docker stack + TLS, contract and reverse-proxy tests
make integration-down     # tear the stack down if a run was interrupted
```

`make integration` owns the stack lifecycle: it refuses to start if a container named
`cert-probe` exists, generates certificates if missing, brings up the stack, runs
`uv run pytest -m integration -q`, dumps logs on failure and tears down via an `EXIT` trap.
Do not start it while a development stack is running — `compose.yaml` pins
`container_name: cert-probe`, so a Compose project name cannot separate them.

See [`integration-testing.md`](integration-testing.md) for what the suite asserts.

## 7. Git: state and history

```bash
git status --short            # what is modified or untracked
git log --oneline -10         # recent commits
git tag -l                    # released versions
git diff --check              # whitespace errors in the working tree
```

Version numbers live in two places that must agree: `pyproject.toml` and
`app/version.py`. A test enforces that, so `make check` catches a half-finished bump.
Releasing is documented in [`ci-cd.md`](ci-cd.md) §11.

## 8. When something is wrong

| Symptom | Start here |
|---|---|
| Container will not start or is unhealthy | `make logs`, then `make inspect` for the active hardening settings |
| `make up` says not healthy | the healthcheck needs `/health` to answer within 3 s; check `TLS_CHECKER_*` values are valid |
| `probe` exits `2` | invalid hostname or configuration — [`cli.md`](cli.md) §5.2 |
| `probe` exits `130` (0.5.1 source) | Inspection interrupted. Expect empty stdout and `probe: interrupted` on stderr. |
| API returns `429` (`rate_limited`) | per-IP rate limit exhausted; check `Retry-After` — [`api-v1.md`](api-v1.md) §10 |
| API returns `503` (`capacity_exceeded`) | inspection concurrency limit exhausted; `Retry-After` is present — [`api-v1.md`](api-v1.md) §9 |
| API returns `503` (`dns_capacity_exceeded`) | DNS subsystem saturated. Respect the `Retry-After` hint — [`api-v1.md`](api-v1.md) §7, §9 |
| `make integration` refuses to run | a container named `cert-probe` exists; `make down` first |
| CI-only failure | [`ci-cd.md`](ci-cd.md) §12 |
