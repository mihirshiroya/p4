import json
from pathlib import Path

import numpy as np
import pytest
from sqlalchemy.orm import Session

from api.store import Event, Incident, database
from ml import FEATURE_VERSION, MODEL_VERSION, NAMES, UNSW_VERSION, demo
from ml.registry import profile, stability, status


@pytest.fixture
def reports(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DATABASE_URL", "sqlite:///registry.db")
    monkeypatch.setenv("CYBERGUARD_MODEL", "demo")
    database.cache_clear()
    Path("artifacts").mkdir()
    Path("artifacts/metrics.json").write_bytes((root / "docs/synthetic-metrics.json").read_bytes())
    yield root
    database().dispose()
    database.cache_clear()


def test_profile():
    data = np.arange(100).reshape(20, 5)
    training = profile(data)
    assert stability(training, data.tolist()) == dict.fromkeys(NAMES, 0.0)
    assert min(stability(training, (data + 100).tolist()).values()) > 1
    assert stability(training, []) == {}


def test_active_model_profiles(reports, monkeypatch):
    result = status()
    assert result["active"] == MODEL_VERSION
    assert result["drift"]["sample_size"] == 0
    assert [m["version"] for m in result["models"]] == [MODEL_VERSION]
    Path("artifacts/benchmark").mkdir()
    Path("artifacts/benchmark/metrics.json").write_bytes(
        (reports / "docs/benchmark-metrics.json").read_bytes()
    )
    monkeypatch.setenv("CYBERGUARD_MODEL", "unsw")
    result = status()
    assert result["active"] == UNSW_VERSION
    assert [m["deployed"] for m in result["models"]] == [False, True]
    assert result["models"][1]["metrics"]["macro_f1"] > 0
    json.dumps(result, allow_nan=False)


def test_monitoring_limits_and_matching_feedback(reports):
    payload = demo()[0].model_dump(mode="json")
    labels = ["true positive", "false positive", "benign", "benign notes", "false positive"]
    with Session(database()) as session, session.begin():
        incidents = [
            Incident(source="192.0.2.10", hour=i, category="burst",
                     status="closed" if i < 4 else "open", disposition=label)
            for i, label in enumerate(labels)
        ]
        session.add_all(incidents)
        session.flush()
        for i in range(510):
            session.add(Event(
                event_id=str(i), flow={**payload, "id": str(i)},
                incident_id=incidents[i % 5].id,
                result={
                    "model_version": MODEL_VERSION if i < 509 else UNSW_VERSION,
                    "feature_version": FEATURE_VERSION,
                },
            ))
    result = status()["drift"]
    assert result["sample_size"] == 500
    assert set(result["features"]) == set(NAMES)
    assert result["feedback"] == {
        "reviewed": 3, "true_positive": 1, "false_positive": 1, "benign": 1,
    }
