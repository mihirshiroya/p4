# CyberGuard AI

A defensive network-flow investigation lab. Replay synthetic flows, review model and reputation evidence, ask for a cited investigation draft, and record a human decision.

![Synthetic alert queue](docs/dashboard.png)

## Run locally

Use Python 3.12, uv, Node 24, npm, OpenSSL, Docker Compose v2 and a POSIX shell. Start in the repository root. Reserve loopback ports 5432, 6379, 9092, 8000 and 9101. For a containerized alternative see [deployment](docs/deploy.md).

```sh
scripts/setup
docker compose up -d --wait
scripts/run -m uvicorn api.main:app --no-access-log
```

Setup trains the demo models and builds the UI. Skip setup on subsequent starts with unchanged dependencies and artifacts. Keep the generated private .env with its database volume. To upgrade an earlier lab run scripts/init-env to add missing role credentials. For UI development use npm run dev in web with the API running.

Open the dashboard on loopback port 8000. Sign in as analyst with ANALYST_PASSWORD from .env. Start each additional process in a separate terminal.

1. Run `scripts/run stream.py consume`, then `scripts/run stream.py replay`. The dashboard receives server-sent updates with a polling fallback. Replay again to verify deduplication.
2. Search the alert queue for a source. Select an alert, inspect the risk breakdown, tag the case, assign it and record notes. A disposition is required to close. New evidence can reopen a case.
3. Request an investigation draft and verify its sources. To enable **local Qwen generation** on Linux x86-64, run `.venv/bin/python scripts/local-model` with unzip installed. Wait for port 8080 health and start the API with `COPILOT_PROVIDER=local scripts/run -m uvicorn api.main:app --no-access-log`. Check the mode. Disabled or failed generation uses a labeled deterministic fallback. The [copilot](docs/copilot.md) composes approved clauses under a JSON grammar.
4. Sign in as lead to record a response decision, admin to manage accounts and review audit history, or ml to inspect deployed versions, evaluation and drift. Passwords use the corresponding uppercase role plus _PASSWORD. No response action executes automatically.

```mermaid
flowchart LR
  Zeek --> Kafka --> Worker --> Detection
  React --> FastAPI --> Detection
  IPsum --> Detection --> PostgreSQL
  PostgreSQL --> FastAPI --> React
  FastAPI --> LangGraph --> Qwen
  FastAPI --> Redis
  Worker -->|invalid offsets| Quarantine[flows.invalid]
  Prometheus --> Grafana
```

## Data and verification

- Import [normalized CSV](ml/README.md), matching Parquet or Zeek conn.log JSON lines through the dashboard. Keep uploads within 1 MiB and 1,000 rows. Pipe authorized Zeek JSON to `scripts/run -m scripts.zeek` for Kafka ingestion. Only connection metadata enters the detector. Use stable unique IDs across all sources.
- See /docs for versioned API contracts. The alert queue shows 500 recent alerts. Use the event search for older evidence. Alert severity filters use numerical risk. Incident severity is an analyst override.
- Refresh [IPsum](docs/intel.md) daily with `.venv/bin/python -m api.intel refresh`. Missing or expired data contributes zero reputation points. Explicit VirusTotal requests require a key and disclose the selected public indicator.
- Run `.venv/bin/python -m ml.benchmark --download` for [UNSW-NB15 and CIC evaluation instructions](docs/benchmark.md). Set CYBERGUARD_MODEL=unsw on both API and worker to experiment with the public benchmark model. Restart processes after retraining. See [MLflow and drift](docs/registry.md) and [Prometheus, Grafana and load testing](docs/operations.md).

```sh
.venv/bin/python -m pytest -q
(cd web && npm test && npm run build)
python web/tests/console.py
scripts/run scripts/smoke.py
```

The browser check requires Playwright and Chromium. The smoke script adds synthetic records to a running demo instance.

## Findings and limits

Two Kafka replays preserved eight events, five alerts and three incidents. Risk at least 60 triggers review. Source, predicted class and UTC hour group alerts. On 82,332 held-out UNSW lab rows, random forest macro F1 was 0.8565 versus 0.8315 for calibrated XGBoost. The latter flagged 19.74% of benign records. Repeated feature vectors limit generalization. The synthetic model remains the default for the walkthrough. Neither evaluation establishes production performance.

## Trust and retention

Use only authorized, minimized telemetry. This single-host lab assumes trusted local clients. Kafka and Redis expose local unauthenticated interfaces. Protect .env, model files, database volumes, logs and exported drafts. Load only locally generated joblib bundles. Before any remote deployment provide TLS, encrypted storage, separate service credentials, backups and appropriate identity controls.

Preview expiration with `scripts/run -m scripts.retention --days 90`. During offline maintenance only, append --apply to delete eligible unlinked flows and closed cases with no recent evidence or audit activity, including associated history. This is irreversible. Apply separate retention to Kafka, metrics, exports and backups. Stop foreground services and use docker compose stop when finished.

Dependencies and external data retain their respective terms. Raw datasets and model weights are excluded from Git. No project redistribution license has been selected.
