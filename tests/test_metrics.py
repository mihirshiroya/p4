from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from api import metrics
from api.main import app
from api.store import database
from ml.benchmark import VERSION


def sample(name, **labels):
    return metrics.registry.get_sample_value(f"guard_{name}", labels) or 0


def test_scrape_permissions_and_commit(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/metrics.db")
    monkeypatch.setenv("ANALYST_PASSWORD", "analyst-fixture")
    monkeypatch.setenv("METRICS_PASSWORD", "metrics-fixture")
    monkeypatch.setenv("CYBERGUARD_MODEL", "demo")
    database.cache_clear()
    try:
        with TestClient(app) as client:
            scrape = ("metrics", "metrics-fixture")
            analyst = ("analyst", "analyst-fixture")
            assert client.get("/api/metrics").status_code == 401
            assert client.get("/api/dashboard", auth=scrape).status_code == 403
            initial = sample("alerts_total")
            duplicates = sample("events_total", result="duplicate")
            for accepted in (8, 0):
                assert client.post("/api/demo", auth=analyst).json()["accepted"] == accepted
            assert sample("alerts_total") == initial + 5
            assert sample("events_total", result="duplicate") == duplicates + 8
            data = client.get("/api/dashboard", auth=analyst).json()
            incident = data["incidents"][0]["id"]
            before = sample("dispositions_total", decision="false_positive")
            response = client.patch(f"/api/incidents/{incident}", auth=analyst,
                                    json={"status": "closed", "disposition": "false_positive"})
            assert response.is_success
            assert sample("dispositions_total", decision="false_positive") == before + 1
            response = client.get("/api/metrics", auth=scrape)
            assert response.status_code == 200
            assert "guard_alert_seconds_count" in response.text
            assert "guard_query_seconds_count" in response.text
            assert "demo-002" not in response.text and "192.0.2." not in response.text
    finally:
        database().dispose()
        database.cache_clear()


def test_kafka_metrics():
    server, thread = metrics.start_worker(0)
    try:
        metrics.record_delivery(SimpleNamespace(partition=0, offset=1, timestamp=1000), "created", 5)
        assert sample("lag", partition="0") == 3
        response = httpx.get(f"http://127.0.0.1:{server.server_port}/metrics", trust_env=False)
        assert "guard_deliveries_total" in response.raise_for_status().text
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_inference_failure_preserves_exception(monkeypatch):
    monkeypatch.setenv("CYBERGUARD_MODEL", "unsw")
    before = sample("inference_seconds_count", model=VERSION, outcome="error")

    def fail(flow):
        raise ValueError("bad model")

    with pytest.raises(ValueError, match="bad model"):
        metrics.infer(fail, None)
    assert sample("inference_seconds_count", model=VERSION, outcome="error") == before + 1
