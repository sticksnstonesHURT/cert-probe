# syntax=docker/dockerfile:1.7

# Multi-stage build:
#   uv_source -> safe source of /uv and /uvx binaries (no curl, no installer)
#   builder   -> resolve uv.lock into /app/.venv
#   runtime   -> copy only the venv and app/, no build tools, no uv
#
# Base image pinned by manifest-list digest. On WSL ARM64 the index resolves
# to the linux/arm64/v8 child; on the Debian VM it resolves to linux/amd64.
# Same Dockerfile, native build on each host, no --platform.
#
# Literal references let Dependabot refresh the multi-arch digests.
# Reuse the same Python base without inheriting the builder's tools.
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS python_base
# The pinned slim image predates these Debian security fixes. Remove this
# targeted upgrade when a refreshed Python base passes the image gate alone.
RUN sed -i 's|^URIs: http://|URIs: https://|' /etc/apt/sources.list.d/debian.sources \
 && apt-get update --error-on=any \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --only-upgrade \
      libc6 libc-bin libssl3t64 openssl openssl-provider-legacy libzstd1 login.defs passwd \
 && rm -rf /var/lib/apt/lists/*

FROM ghcr.io/astral-sh/uv:0.13.17@sha256:8378047194bd6f361220fb1a9af9cebb3f348ae967f2c7d5997d47fc3dd64fe9 AS uv_source

# ---------- Stage 1: builder ----------
FROM python_base AS builder

COPY --from=uv_source /uv /uvx /usr/local/bin/

WORKDIR /app

# Dependencies first so the layer is cached until a dependency file changes.
COPY pyproject.toml uv.lock .python-version ./

# --locked             : fail the build if uv.lock disagrees with pyproject.toml
# --no-dev             : runtime deps only (no pytest, mypy, ruff, httpx)
# --no-install-project : the image runs the API only, so the cert-probe
#                        distribution (the `app` and `cli` packages and the
#                        `probe` console script) is deliberately not installed.
#                        In-container imports of app.* work via cwd=/app, and no
#                        `probe` binary exists in the image.
RUN uv sync --locked --no-dev --no-install-project

COPY app ./app

# ---------- Stage 2: runtime ----------
FROM python_base AS runtime

LABEL org.opencontainers.image.licenses="Apache-2.0"

# Non-root runtime user (UID/GID 10001).
#   --create-home   : /home/app becomes HOME, owned 10001:10001, writable
#   --shell <nologin> : no interactive login; verified in pre-check
#   --no-user-group : (implicit) we use groupadd --gid 10001 separately so
#                     UID and GID are both fixed
RUN install -d -m 0755 /licenses && groupadd --gid 10001 app \
 && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/app \
            --shell /usr/sbin/nologin app

WORKDIR /app

# These copies land as root:root, mode 755/644 by default (verified in
# pre-check 2). The app user reads them — that is intentional. App code
# and venv remain root-owned so a compromised process cannot modify them.
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/app /app/app
COPY --chmod=0444 LICENSE /licenses/LICENSE

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/app

EXPOSE 8000

# Runtime process runs unprivileged. Files above remain root-owned.
USER app

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

# No HEALTHCHECK here; compose-level health check is Phase 8.3.
