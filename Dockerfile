# 重保蓝队安全助手
FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app ./app
COPY run.py .
COPY guardrails ./guardrails
COPY config.example.json ./config.example.json

# 运行时配置与审计库目录（由 compose 挂载覆盖）
RUN mkdir -p /app/data \
    && if [ ! -f /app/config.json ]; then cp /app/config.example.json /app/config.json; fi

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/api/health || exit 1

CMD ["python", "run.py"]
