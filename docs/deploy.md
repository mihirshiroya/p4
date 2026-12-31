# Container deployment for a local lab

Use a trusted x86-64 Linux host with Docker Engine, Compose v2, BuildKit,
OpenSSL, curl and a POSIX shell. Run commands from the checkout root. The
API and worker use host networking to reach the loopback-only ports of
PostgreSQL (5432), Kafka (9092) and Redis (6379). Keep ports 8000 and 9101
free. Stop any earlier foreground API and consumer for this lab before using
the container versions.

## Build and start

```sh
scripts/init-env
docker compose -f compose.yaml -f deploy.yaml build api
docker compose -f compose.yaml -f deploy.yaml up -d --wait
curl --fail http://127.0.0.1:8000/health
docker compose -f compose.yaml -f deploy.yaml exec -T worker python stream.py replay
```

Visit loopback port 8000. Sign in as `analyst` with `ANALYST_PASSWORD`
from the private local `.env`. On a clean database the replay should yield
eight events grouped into five alerts and three incidents. Repeat to verify
deduplication. Use `docker compose -f compose.yaml -f deploy.yaml ps` to
inspect health. The worker health probe checks its metrics server. Verify
the pipeline with the replay as well.

The multi-stage build compiles the dashboard and trains synthetic models.
Both services reuse the same local image with an unprivileged numeric user,
read-only filesystem and temporary scratch space. The build context permits
only application sources and dependency manifests. It excludes local model
artifacts, uploaded data and credentials. The optional public benchmark,
IPsum cache and local language model weights stay outside the image.

Rebuild after source or dependency changes, then repeat the start command.
To change the API port, export `GUARD_API_PORT` before starting. The worker
metrics port uses `WORKER_METRICS_PORT`. Adjust the Prometheus scrape
target when changing that port. See [operations](operations.md).

## Optional local language model

Start the loopback model server using the host Python environment
(`.venv/bin/python scripts/local-model`). Wait for its health endpoint on
port 8080, then run the following in another terminal.

```sh
COPILOT_PROVIDER=local docker compose -f compose.yaml -f deploy.yaml up -d --wait api
```

Set the same `COPILOT_PORT` in both terminals for a different port. The
default provider is off and leaves the deterministic report available.
No provider credentials are needed for this deployment.

## Shut down

```sh
docker compose -f compose.yaml -f deploy.yaml down
```

Keep the generated credentials with the PostgreSQL volume. Kafka and Redis
in this lab are disposable. Anyone with Docker administrative access can
inspect container environments. Avoid sharing resolved Compose configurations.
This deployment assumes trusted local users. Before remote access, configure
TLS, service isolation, least-privilege secrets, backups and retention.
