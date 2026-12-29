# CyberGuard AI

A local defensive monitoring lab for authorized flow records. Replay a synthetic capture, inspect a detection, and record an analyst decision.

![CyberGuard dashboard with synthetic events](docs/dashboard.png)

## Start the lab

Use Python 3.12, uv, Node 24 with npm, Docker Compose v2, OpenSSL and a POSIX shell. Run from the checkout root with ports 5432, 9092 and 8000 free.

```sh
scripts/setup
docker compose up -d --wait
scripts/run -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

Setup installs pinned dependencies, trains the models, builds the UI, generates local passwords once and pulls the database and broker images. On subsequent starts skip setup unless dependencies or the build changed. Keep the ignored .env private and paired with the PostgreSQL volume.

Open the service on loopback port 8000 and sign in as analyst using ANALYST_PASSWORD from your local .env. The admin account uses ADMIN_PASSWORD and can also read /api/audit. See /docs for API contracts. For hot reload run `cd web && npm run dev` alongside the API.

## Demonstrate the streaming path

In a second terminal run `scripts/run stream.py consume`. In a third run `scripts/run stream.py replay`. The dashboard polls every four seconds. Replay again to verify deduplication. The browser's Replay demo button and CSV import use synchronous ingestion and work without the consumer.

```mermaid
flowchart LR
  Replay --> Kafka --> Consumer --> Detection
  React --> FastAPI --> Detection
  Detection --> PostgreSQL
  PostgreSQL --> FastAPI --> React
  Consumer -->|invalid offsets| Quarantine[flows.invalid]
```

The consumer commits after storage or invalid-record acknowledgement. Restart it after a sustained database outage. The demo broker is single-node and disposable. PostgreSQL retains data across docker compose down. Stop foreground processes with Ctrl+C before stopping Compose.

The demo produced **8 unique flows, 5 alerts and 3 incidents** after two Kafka replays. Event IDs prevent duplicate observations. Risk scores of 60 or higher create alerts grouped by source, predicted label and UTC hour. Search for a source, select an alert, summarize evidence, assign the incident and save a disposition when closing. New evidence can reopen a group. Reports cite recent event IDs and the [triage guide](api/TRIAGE.md). The queue shows the latest 500 alerts.

## Verify

```sh
.venv/bin/python -m pytest -q
(cd web && npm test && npm run build)
scripts/run scripts/smoke.py
```

The smoke check needs a running isolated demo and inserts sample records. To retrain run `.venv/bin/python -m ml` and restart both Python processes. Import artifacts/demo.csv or follow the [CSV specification](ml/README.md). Limit uploads to 1 MiB and 1,000 events.

[Saved evaluation](docs/synthetic-metrics.json) covers a held-out synthetic day. The forest classified 389 of 400 records correctly before confidence-based abstention. All captures use the same generator. This checks reproducibility only. Scores are uncalibrated and require independent validation before operational use.

## Trust boundaries and scope

Keep this lab on a trusted local machine. Local clients can publish arbitrary Kafka messages and Basic authentication requires TLS beyond loopback. The database retains telemetry until explicitly removed. Use synthetic or minimized authorized data, protect the volume and load only locally generated model files. No automatic containment is performed.

This release uses deterministic evidence summaries, tree-path explanations and polling. Public dataset evaluation, external intelligence, generative investigation, production identity controls, managed retention, drift monitoring and load testing remain future work. No third-party datasets are bundled. Dependencies retain their respective licenses. No project redistribution license has been selected.
