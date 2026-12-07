# Multi-stage Dockerfile for single-origin Zero Trust Platform deployment (Frontend + FastAPI)
FROM node:20-alpine AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SERVE_FRONTEND_DIST=true \
    FRONTEND_DIST_DIR=/app/frontend_dist \
    PRIVATE_STORAGE_DIR=/app/backend/.private_storage

WORKDIR /app/backend

RUN apt-get update && apt-get install -y --no-install-recommends libpq5 && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ ./
COPY --from=frontend-builder /build/frontend/dist /app/frontend_dist

RUN mkdir -p /app/backend/.private_storage

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && python -m app.cli_bootstrap && uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
