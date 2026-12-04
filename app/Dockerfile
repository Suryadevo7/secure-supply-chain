# syntax=docker/dockerfile:1.7
# ---------------------------------------------------------------------------
# payments-ledger — multi-stage build onto distroless, non-root.
# Base images are pinned by digest (Dependabot bumps them); the tag is kept
# for readability only.
# ---------------------------------------------------------------------------

# ---- build stage: resolve hash-pinned wheels into an isolated prefix ------
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build
COPY requirements.txt .
# --require-hashes: any tampered or unexpected artifact fails the build.
# --only-binary: no sdists, so no arbitrary setup.py executes at build time.
# Optional `extra_ca` secret: CA bundle for TLS-intercepting corporate proxies.
# It is mounted only for this RUN and never stored in a layer.
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then export PIP_CERT=/run/secrets/extra_ca; fi \
    && pip install --require-hashes --only-binary=:all: --no-deps \
        --target /build/site-packages -r requirements.txt \
    && find /build/site-packages -name '__pycache__' -prune -exec rm -rf {} +

COPY payments_ledger/ /build/app/payments_ledger/
RUN python -m compileall -q /build/app /build/site-packages

# ---- runtime stage: no shell, no package manager, uid 65532 ----------------
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:72de1dda9d4c52c370e2ef2d93c28e3e1a8193c92058b7dfa42bace38a83d114

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="payments-ledger" \
      org.opencontainers.image.description="Double-entry payments ledger API" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

ENV PYTHONPATH=/app:/app/site-packages \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY --from=build --chown=0:0 /build/site-packages /app/site-packages
COPY --from=build --chown=0:0 /build/app /app

# Numeric UID so Kubernetes `runAsNonRoot` can verify it without /etc/passwd.
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["python3", "-m", "payments_ledger"]
