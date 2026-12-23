# Build context: repository root (see docker-compose.yml)
#
# Targets:
#   runtime (default, last stage)  what runs in production: no test tools, no tests
#   test                           runtime + pytest and the tests (`docker compose run cli`)
#
# Every Python package comes from a lockfile with hashes (backend/requirements*.lock); the
# application itself runs from /app (PYTHONPATH), so nothing unpinned is installed.

# --- 1. Frontend -------------------------------------------------------------------------
FROM node:26-alpine AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build   # writes to /src/backend/dmarc/static

# --- 2. Common base: Python, locked dependencies and the application ----------------------
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app

RUN useradd --create-home --uid 10001 app
WORKDIR /app

COPY backend/requirements.lock ./
RUN pip install --require-hashes --no-deps -r requirements.lock

COPY backend/dmarc ./dmarc
COPY --from=frontend /src/backend/dmarc/static ./dmarc/static
COPY backend/alembic.ini ./
RUN printf '#!/bin/sh\nexec python -m dmarc.cli "$@"\n' > /usr/local/bin/dmarc && chmod 0755 /usr/local/bin/dmarc \
    && mkdir -p /data/geoip && chown app /data/geoip

# --- 3. Test image -----------------------------------------------------------------------
FROM base AS test
COPY backend/requirements-dev.lock ./
RUN pip install --require-hashes --no-deps -r requirements-dev.lock
COPY backend/pyproject.toml ./
COPY backend/tests ./tests
USER app
ENTRYPOINT ["dmarc"]
CMD ["--help"]

# --- 4. Runtime image (default) ----------------------------------------------------------
FROM base AS runtime

# Read by `signet` on the host (docker inspect) to see which version a container runs.
ARG SIGNET_VERSION=dev
LABEL org.opencontainers.image.title="Signet" \
      org.opencontainers.image.description="DMARC monitoring & enforcement" \
      org.opencontainers.image.version="${SIGNET_VERSION}"

USER app
ENTRYPOINT ["dmarc"]
CMD ["--help"]
