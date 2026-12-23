# Build context: repository root (see docker-compose.yml)
#
# Targets:
#   runtime (default, last stage)  what runs in production: no test tools, no tests
#   test                           runtime + pytest and the tests (`docker compose run cli`)
#
# Every Python package comes from backend/uv.lock (versions and hashes): uv exports it to a
# requirements file and pip installs that with --require-hashes. uv itself is only used in the
# export stage; the application runs from /app (PYTHONPATH), so nothing unpinned is installed.

# --- 1. Frontend -------------------------------------------------------------------------
FROM node:22-alpine AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build   # writes to /src/backend/dmarc/static

# --- 2. Locked requirements from uv.lock --------------------------------------------------
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv
FROM python:3.12-slim AS requirements
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /src
COPY backend/pyproject.toml backend/uv.lock ./
RUN uv export --frozen --no-dev --no-emit-project --format requirements-txt -o requirements.lock \
    && uv export --frozen --extra dev --no-emit-project --format requirements-txt -o requirements-dev.lock

# --- 3. Common base: Python, locked dependencies and the application ----------------------
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app

RUN useradd --create-home --uid 10001 app
WORKDIR /app

COPY --from=requirements /src/requirements.lock ./
RUN pip install --require-hashes --no-deps -r requirements.lock && rm requirements.lock

COPY backend/dmarc ./dmarc
COPY --from=frontend /src/backend/dmarc/static ./dmarc/static
COPY backend/alembic.ini ./
RUN printf '#!/bin/sh\nexec python -m dmarc.cli "$@"\n' > /usr/local/bin/dmarc && chmod 0755 /usr/local/bin/dmarc \
    && mkdir -p /data/geoip && chown app /data/geoip

# --- 4. Test image -----------------------------------------------------------------------
FROM base AS test
COPY --from=requirements /src/requirements-dev.lock ./
RUN pip install --require-hashes --no-deps -r requirements-dev.lock && rm requirements-dev.lock
COPY backend/pyproject.toml ./
COPY backend/tests ./tests
USER app
ENTRYPOINT ["dmarc"]
CMD ["--help"]

# --- 5. Runtime image (default) ----------------------------------------------------------
FROM base AS runtime

# Read by `signet` on the host (docker inspect) to see which version a container runs.
ARG SIGNET_VERSION=dev
LABEL org.opencontainers.image.title="Signet" \
      org.opencontainers.image.description="DMARC monitoring & enforcement" \
      org.opencontainers.image.version="${SIGNET_VERSION}"

USER app
ENTRYPOINT ["dmarc"]
CMD ["--help"]
