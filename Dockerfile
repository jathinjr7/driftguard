# syntax=docker/dockerfile:1.7
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# urllib3/requests-free runtime: the API only needs FastAPI + Uvicorn.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY driftguard ./driftguard
COPY fixtures ./fixtures

# Non-root user; the service never writes to disk.
RUN useradd --create-home --uid 10001 driftguard \
 && chown -R driftguard:driftguard /app
USER driftguard

EXPOSE 8080
ENV DRIFTGUARD_PORT=8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import os,urllib.request;urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"DRIFTGUARD_PORT\")}/health', timeout=2)"

CMD ["sh", "-c", "uvicorn driftguard.app:app --host 0.0.0.0 --port ${DRIFTGUARD_PORT}"]
