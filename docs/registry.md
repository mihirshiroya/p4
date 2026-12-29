# Model tracking and monitoring

The HTTP service reads the local model reports. The optional MLflow tool
records a snapshot for experiment comparison. Neither the API nor the
Kafka worker needs a tracking server.

## Capture an experiment

From the repository root, train the demo and optionally the
[public benchmark](benchmark.md) using the project environment. Use a
separate environment for the tracking client. Keep all files under
`artifacts/` private because model bundles and evaluation outputs may
reflect sensitive training data.

```sh
.venv/bin/python -m ml
uv venv --python .venv/bin/python /tmp/mlflow
uv pip install --python /tmp/mlflow/bin/python -r requirements-mlflow.txt
/tmp/mlflow/bin/python ml/registry.py
```

Set `CYBERGUARD_MODEL=unsw` in the tracking process when recording an
UNSW deployment. Its model and metrics must already exist. The default
selection is `demo`. Run the logger after training or changing the selected
model. Keep the model selection identical in the API, worker and logger.
A snapshot records the selection at that moment. It does not change any
running processes or verify which model a remote worker loaded.

Every invocation creates one run per available report in the
**CyberGuard detection** experiment. Tracking data lives in
`artifacts/tracking/runs.db`. Artifacts reside in `artifacts/tracking/runs/`.
The logger saves both the joblib bundle and metrics report, records the
bundle digest, seed, dataset, versions, deployment selection, test accuracy,
macro F1, alert count and benign alert rate. It reads back the metrics and
checks for two artifacts before declaring success. To compare runs from
the same working directory, use the lightweight client.

```sh
/tmp/mlflow/bin/python - <<'PY'
from pathlib import Path
from mlflow import MlflowClient
db = Path("artifacts/tracking/runs.db").resolve()
client = MlflowClient(tracking_uri=f"sqlite:///{db}")
experiment = client.get_experiment_by_name("CyberGuard detection")
for run in client.search_runs([experiment.experiment_id]):
    print(run.info.run_id, run.data.params["version"],
          run.data.tags["deployment_at_log_time"], run.data.metrics)
PY
```

## Interpret live monitoring

The model status reports the configured active version and compatible
local evaluation reports. The deployed flag refers to the application
selection. It is independent of historical MLflow tags.

Each trainer saves decile boundaries and bin counts for all five features
on its training split. The service compares up to 500 recently ingested
events with the same model and feature version against that reference.
The population stability index for each feature sums
`(current - reference) × ln(current / reference)` over bins. Zero or
very small frequencies are clipped to 0.0001 before renormalization.
Lower values indicate closer agreement. Missing profiles or no matching
events yield an empty feature map. Retrain to populate older reports.
Small samples, replay traffic and repeated flow patterns can produce
large fluctuations. Investigate these before interpreting a shift.

Feedback counts closed incidents once per window and only recognizes
exact dispositions `true positive`, `false positive` and `benign`.
Other text and open investigations are excluded. These are current
analyst judgments on linked alerts. Unreviewed traffic, missed threats,
mixed-model incidents and review selection bias limit their use. These
counts cannot establish live recall or false-positive rates.
