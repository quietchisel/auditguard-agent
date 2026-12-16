# syntax=docker/dockerfile:1

# ──────────────────────────────────────────────
# Stage 1: 前端生产静态资源构建（node:24-alpine + pnpm）
# ──────────────────────────────────────────────
FROM node:24-alpine AS frontend-builder

WORKDIR /app/frontend

RUN corepack enable && corepack prepare pnpm@12 --activate

COPY frontend/package.json frontend/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

COPY frontend/ ./
RUN pnpm run build

# ──────────────────────────────────────────────
# Stage 2: 最小非 root Python 3.12 运行时镜像
# ──────────────────────────────────────────────
FROM python:3.12-slim AS runtime

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    AUDITGUARD_ALLOW_CONTAINER_BIND=true \
    AUDITGUARD_POLICY_PATH=/app/data/policy_v1.md \
    AUDITGUARD_DATASET_PATH=/app/evals/dataset_v1.jsonl \
    AUDITGUARD_REPORTS_DIR=/var/lib/auditguard/reports \
    AUDITGUARD_AUDIT_LOG_PATH=/var/lib/auditguard/audit.jsonl \
    AUDITGUARD_FRONTEND_DIST_DIR=/app/frontend/dist

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir .

COPY data ./data
COPY evals/__init__.py evals/run_eval.py evals/dataset_v1.jsonl ./evals/
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

RUN groupadd --gid 10001 auditguard \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home auditguard \
    && mkdir -p /var/lib/auditguard \
    && chown -R auditguard:auditguard /var/lib/auditguard /app

USER auditguard

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --start-period=15s --retries=5 \
    CMD python -c "import sys, urllib.request; resp = urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3); sys.exit(0 if resp.status == 200 else 1)"

CMD ["python", "-m", "auditguard.web", "--host", "0.0.0.0", "--port", "8000"]
