FROM node:24-alpine AS dashboard
WORKDIR /web
COPY web/package*.json ./
RUN --mount=type=secret,id=ca \
    if [ -f /run/secrets/ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/ca; fi && \
    npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM python:3.12-slim AS backend
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN --mount=type=secret,id=ca \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi && \
    python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt
COPY --chown=10001:10001 ml/ ml/
RUN mkdir artifacts && chown 10001:10001 artifacts
USER 10001:10001
RUN python -m ml
COPY --chown=10001:10001 api/ api/
COPY --chown=10001:10001 stream.py .
COPY --from=dashboard /web/dist/ web/dist/
CMD ["python", "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", "8000", "--no-access-log"]
