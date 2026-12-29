"""Read deployment health in the API or log an offline snapshot to local MLflow."""

import hashlib
import json
import os
from pathlib import Path

ROOT = Path("artifacts")
REPORTS = {"demo": ROOT / "metrics.json", "unsw": ROOT / "benchmark/metrics.json"}


def summarize(report):
    test = report.get("captures", report)["test"]
    return {
        "macro_f1": test["classification"]["macro avg"]["f1-score"],
        "accuracy": test["classification"]["accuracy"],
        "alert_fpr": test["alert_fpr"],
        "alerts": test["alerts"],
    }


def profile(x):
    """Store training deciles and actual bin frequencies, including repeated values."""
    import numpy as np
    from . import NAMES

    result = {}
    for name, values in zip(NAMES, np.asarray(x).T):
        splits = np.unique(np.quantile(values, np.arange(1, 10) / 10))
        counts = np.histogram(values, np.r_[-np.inf, splits, np.inf])[0]
        result[name] = {"splits": splits.tolist(), "counts": counts.tolist()}
    return result


def stability(reference, sample):
    import numpy as np
    from . import NAMES

    def frequency(counts):
        # Clip zero proportions so that absent bins have finite log ratios.
        fractions = np.maximum(counts / counts.sum(), 1e-4)
        return fractions / fractions.sum()

    result = {}
    if not sample or not reference:
        return result
    for name, values in zip(NAMES, np.asarray(sample).T):
        column = reference[name]
        expected = frequency(np.asarray(column["counts"]))
        actual = frequency(np.histogram(values, np.r_[-np.inf, column["splits"], np.inf])[0])
        result[name] = float(np.sum((actual - expected) * np.log(actual / expected)))
    return result


def monitoring(version, reference):
    from sqlalchemy import select
    from sqlalchemy.orm import Session
    from api.store import Event, Incident, database
    from . import FEATURE_VERSION, Flow, features

    stmt = (
        select(Event.flow, Incident.id, Incident.status, Incident.disposition)
        .outerjoin(Incident, Event.incident_id == Incident.id)
        .where(Event.result["model_version"].as_string() == version,
               Event.result["feature_version"].as_string() == FEATURE_VERSION)
        .order_by(Event.id.desc()).limit(500)
    )
    sample = []
    decisions = {}
    with Session(database()) as session:
        for flow, incident, state, disposition in session.execute(stmt):
            sample.append(features(Flow.model_validate(flow)))
            if state == "closed" and disposition in ("true positive", "false positive", "benign"):
                decisions[incident] = disposition
    feedback = {"reviewed": len(decisions)}
    for label in ("true positive", "false positive", "benign"):
        feedback[label.replace(" ", "_")] = sum(name == label for name in decisions.values())
    return {
        "sample_size": len(sample), "metric": "population stability index",
        "features": stability(reference, sample), "feedback": feedback,
    }


def status():
    from . import FEATURE_VERSION, MODEL_VERSION, UNSW_VERSION

    active = os.getenv("CYBERGUARD_MODEL", "demo")
    versions = {"demo": MODEL_VERSION, "unsw": UNSW_VERSION}
    models = []
    reference = {}
    for key, path in REPORTS.items():
        if not path.is_file():
            continue
        report = json.loads(path.read_text())
        if report["model_version"] != versions[key] or report["feature_version"] != FEATURE_VERSION:
            continue
        models.append({
            "version": versions[key], "features": FEATURE_VERSION, "deployed": key == active,
            "dataset": report.get("source", "UNSW-NB15"), "metrics": summarize(report),
        })
        if key == active:
            reference = report.get("training_profile", {})
    return {
        "active": versions[active], "models": models,
        "drift": monitoring(versions[active], reference),
    }


def log_snapshot():
    """Use MLflow's local tracking client without initializing any remote tracker."""
    from mlflow import MlflowClient

    base = ROOT.resolve() / "tracking"
    base.mkdir(parents=True, exist_ok=True)
    client = MlflowClient(tracking_uri=f"sqlite:///{base / 'runs.db'}")
    name = "CyberGuard detection"
    exp = client.get_experiment_by_name(name)
    experiment_id = exp.experiment_id if exp else client.create_experiment(
        name, artifact_location=(base / "runs").as_uri()
    )
    active = os.getenv("CYBERGUARD_MODEL", "demo")
    if active not in REPORTS or not REPORTS[active].exists():
        raise ValueError("Train the selected model before logging its deployment")
    for key, path in REPORTS.items():
        if not path.exists():
            continue
        report = json.loads(path.read_text())
        version, features = report["model_version"], report["feature_version"]
        bundle = path.with_name(f"{version}-{features}.joblib" if key == "demo" else "model.joblib")
        with bundle.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        run_id = client.create_run(
            experiment_id, run_name=version,
            tags={"deployment_at_log_time": "selected" if key == active else "candidate"},
        ).info.run_id
        try:
            params = {
                "version": version, "features": features, "seed": report["seed"],
                "sklearn": report["sklearn"], "dataset": report.get("source", "UNSW-NB15"),
                "bundle_sha256": digest,
            }
            for param, value in params.items():
                client.log_param(run_id, param, value)
            for metric, value in summarize(report).items():
                client.log_metric(run_id, metric, value)
            client.log_artifact(run_id, str(bundle))
            client.log_artifact(run_id, str(path))
            saved = client.get_run(run_id)
            if saved.data.metrics != summarize(report) or len(client.list_artifacts(run_id)) != 2:
                raise RuntimeError("MLflow verification failed")
        except Exception:
            client.set_terminated(run_id, status="FAILED")
            raise
        client.set_terminated(run_id)
        print(version, run_id, "verified")


if __name__ == "__main__":
    log_snapshot()
