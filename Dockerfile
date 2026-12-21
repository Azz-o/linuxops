FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LINUXOPS_COLLECTOR_MODE=simulated \
    LINUXOPS_DB_PATH=/app/data/linuxops.db \
    LINUXOPS_HOST=0.0.0.0 \
    LINUXOPS_PORT=8080

RUN groupadd --system --gid 10001 linuxops \
    && useradd --system --uid 10001 --gid linuxops --no-create-home --shell /usr/sbin/nologin linuxops

WORKDIR /app

COPY pyproject.toml ./
COPY app ./app

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir . \
    && mkdir -p /app/data \
    && chown -R linuxops:linuxops /app

USER linuxops

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; p = os.environ.get('LINUXOPS_PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{p}/api/v1/health', timeout=3).read()"

CMD ["sh", "-c", "exec uvicorn app.main:create_app --factory --host \"${LINUXOPS_HOST}\" --port \"${LINUXOPS_PORT}\""]

