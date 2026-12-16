# =============================================================================
# STAGE 1: CHAINGUARD BUILDER
# =============================================================================

FROM cgr.dev/chainguard/python@sha256:8aa291043c782ef184f3a7a1a68ce5c61f39d9e5b6d260d5dcb811a67c45e4b4 AS builder

USER 0:0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/opt/venv

WORKDIR /app

COPY requirements.txt .

# Install dependencies into a pip-free virtual environment.
RUN python -m venv --without-pip "${VIRTUAL_ENV}" \
    && python -m pip --python "${VIRTUAL_ENV}" install \
       --no-cache-dir -r requirements.txt \
    && python -m pip --python "${VIRTUAL_ENV}" check

# =============================================================================
# STAGE 2: CHAINGUARD DISTROLESS RUNTIME
# =============================================================================

FROM cgr.dev/chainguard/python@sha256:b91f343e7b7d70766c787f70eec6c569cbe41113381e04fe40477ed2afd86632 AS runtime

LABEL project="PayFlow Merchant API" \
      service="FastAPI" \
      security.hardened="chainguard-distroless-nonroot"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:/usr/bin:/bin" \
    PAYFLOW_DB_PATH=/tmp/payflow.db

WORKDIR /app

# Copy only required dependencies and application code.
# Root-owned files prevent modification by the runtime user.
COPY --from=builder --chown=0:0 /opt/venv /opt/venv
COPY --chown=0:0 app ./app

USER 65532:65532

EXPOSE 8000

# =============================================================================
# HEALTHCHECK - CKV_DOCKER_2
# =============================================================================

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/opt/venv/bin/python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).close()"]

ENTRYPOINT ["/opt/venv/bin/python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]