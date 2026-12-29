# Operating the local lab

## Scrape metrics and open the dashboard

Use a trusted Linux workstation with Docker host networking. Start the API
and the long-running Kafka consumer per the README. Keep one process per
target. The API exposes authenticated Prometheus text at `/api/metrics`
for the dedicated `metrics` account. The consumer listens on loopback
port 9101. Prometheus and the consumer have no additional authentication.
Keep these interfaces local. Run the following from the repository root.

```sh
scripts/init-env
chmod -R a+rX monitoring
docker compose -f compose.yaml -f monitoring/compose.yaml up -d prometheus grafana
```

The permission step lets unprivileged containers read the configuration on
checkouts using a restrictive umask. Keep secrets in the ignored `.env`
outside the monitoring directory. Set `GUARD_API_PORT` in the shell before
starting Compose if the API uses a port other than 8000. Restart the API
with `scripts/run` after adding new credentials.

* After two scrape intervals (10 seconds), query `up` in Prometheus on
  loopback port 9090. Both guard-api and guard-consumer should equal 1.
* Sign in to Grafana on loopback port 3000 with user `admin` and the
  generated `GRAFANA_PASSWORD`. Open **CyberGuard operations**.
* Replay data and record an analyst disposition. New counter series need
  at least two samples for rates. Missing series can indicate no observations.
  Compare the scrape health panel before interpreting an empty panel.
* To stop just monitoring, run
  `docker compose -f compose.yaml -f monitoring/compose.yaml stop prometheus grafana`.
  Local monitoring data is disposable. Dashboard definitions are provisioned
  from the repository.

Counters reset on restart. SQL latency measures successful cursor execution.
Alert latency covers the start of processing to successful database commit.
Kafka delivery duration uses the producer timestamp through offset commit
and depends on clock synchronization. Lag is the difference between the last
observed high-water mark and the next committed offset per partition.
A stalled consumer can report stale lag. Inspect broker group offsets if
delivery stops. Invalid deliveries count acknowledged quarantine writes.
The false-positive series counts analyst entries explicitly marked
`false_positive`, `false-positive` or `false positive`. It does not estimate
a model error rate. Raw IPs, user text and event identifiers are excluded
from metric labels.

## Reproduce a local load test

```sh
.venv/bin/python -m scripts.load --events 160 --workers 2
```

The command starts a fresh loopback Uvicorn server with a temporary SQLite
database and per-run credentials. It warms the demo model with eight
predictions, sends the eight synthetic profiles repeatedly with unique IDs
and verifies the stored event count and alert creation. Each worker sends
the next request immediately after its previous response. Throughput is
measured over the full submission interval. Response times use nearest-rank
percentiles from authenticated POST requests to `/api/events`.

One run on a shared Intel Xeon Platinum 8573C cloud host, four CPU quota,
32 GiB memory limit and Python 3.12.14 produced these results with the
demo random forest and Isolation Forest. Other services shared the machine.

| Events | Alerts | Elapsed | Events/s | p50 | p95 | p99 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 160 | 100 | 13.146 s | 12.17 | 125.74 ms | 361.63 ms | 620.10 ms |

This is a small closed-loop HTTP measurement. It excludes Kafka, PostgreSQL,
network distance, cold startup and copilot execution. Repeat on the target
hardware before making capacity decisions.
