FROM python:3.11-slim AS backend-base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd --gid 10001 sentinel && \
    useradd --uid 10001 --gid sentinel --create-home sentinel

COPY pyproject.toml README.md ./
COPY src ./src
COPY rules ./rules

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir . && \
    mkdir -p /app/data && \
    chown -R sentinel:sentinel /app

USER sentinel

EXPOSE 8080

CMD ["uvicorn", "mcp_sentinel.api.app:app", "--host", "0.0.0.0", "--port", "8080"]
