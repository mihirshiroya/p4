# Detection baseline

From the project root with the virtual environment active, run `python -m ml`.
This regenerates the local model bundle, `artifacts/metrics.json` and
`artifacts/demo.csv`. Restart inference processes after retraining because
they cache the model. Without a bundle they train on first use. Only load
locally generated joblib artifacts because deserialization can execute code.

## Import schema

Use UTF-8 CSV with these columns in any order.

```csv
id,timestamp,src_ip,dst_ip,dst_port,protocol,duration,packets,bytes
demo-001,2026-01-05T00:00:10Z,192.0.2.10,198.51.100.20,443,TCP,2,40,24000
```

Use stable event IDs, timestamps with UTC offset, IPv4 or IPv6 addresses,
ports 0–65535, TCP/UDP/ICMP, nonnegative duration in seconds, positive
packet count and nonnegative bytes. Within each file the first valid row
per ID wins. Identical repeats count as duplicates and conflicting repeats
as invalid. The report lists the first 25 errors. Imported events are for
inference only.

## Reproducible experiment

`data.py` generates three separate synthetic days with disjoint source
hosts, seeded at 42 plus the day index. The first 1,000 records train a
class-balanced random forest and its benign subset trains an Isolation
Forest. The second 400 set the anomaly threshold at the benign 95th
percentile. The last 400 are held out. All three days share a generator,
so these metrics only test the synthetic workflow. No production detection
claims follow from them. Labels describe ordinary traffic (benign), heavy
transfers (bulk) and short packet spikes (burst).

Both models use duration, packets, bytes, packets per second (1 ms floor)
and bytes per packet. Identifiers and timestamps do not enter training.
The explanation compares the feature with the largest average increase in
the winning class fraction along the forest paths to its benign median.
This measures model support and does not establish cause.

Classifier scores are uncalibrated. The API returns unknown below 0.60
winning confidence. Raw classifier metrics use the highest-scoring class
before abstention. Confusion matrix rows are actual and columns predicted
in the recorded class order. Average precision summarizes each one-vs-rest
precision–recall curve. Anomaly is the negated Isolation Forest score.
Risk rounds 75 × (1 − benign score) + 25 × anomaly to the nearest integer.
The demo alerts at 60 even for unknown labels if risk qualifies. This fixed
heuristic uses no reputation feed. Review validation and test alert counts
and benign false-positive rates before adapting it to authorized data.
