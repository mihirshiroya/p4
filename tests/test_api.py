import csv
import io
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from api.main import app, process
from api.store import database
from ml import demo, predict


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/test.db")
    monkeypatch.setenv("ANALYST_PASSWORD", "test-analyst")
    monkeypatch.setenv("ADMIN_PASSWORD", "test-admin")
    database.cache_clear()
    with TestClient(app) as c:
        c.auth = ("analyst", "test-analyst")
        yield c
    database().dispose()
    database.cache_clear()


def suspicious():
    return next(flow for flow in demo() if predict(flow)["risk"] >= 60)


def test_permissions_and_contract(client):
    assert client.get("/health", auth=None).json()["status"] == "ok"
    assert client.get("/api/dashboard", auth=None).status_code == 401
    assert client.get("/api/audit").status_code == 403
    assert client.get("/api/audit", auth=("admin", "test-admin")).status_code == 200
    assert client.post("/api/demo", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.post("/api/predict", json={}).status_code == 422
    payload = suspicious().model_dump(mode="json")
    result = client.post("/api/v1/predict", json=payload).json()
    assert result["risk"] >= 60
    assert {"label", "anomaly", "model_version", "feature_version", "confidence"} <= result.keys()
    assert client.get("/api/dashboard").json()["events"] == 0


def test_replay_and_csv(client):
    assert client.post("/api/demo").json()["accepted"] == len(demo())
    dashboard = client.get("/api/dashboard").json()
    assert dashboard["alerts"] and dashboard["incidents"]
    assert client.post("/api/demo").json()["accepted"] == 0
    assert client.get("/api/dashboard").json() == dashboard
    assert client.post("/api/import", content="bad").status_code == 422
    assert client.post("/api/import", content="x" * 1048577).status_code == 413
    buf = io.StringIO()
    row = suspicious().model_dump(mode="json") | {"id": "csv"}
    writer = csv.DictWriter(buf, fieldnames=row.keys())
    writer.writeheader()
    writer.writerows([row, row, row | {"dst_port": -1}])
    report = client.post("/api/import", content=buf.getvalue()).json()
    assert report["accepted"] == report["duplicates"] == report["invalid"] == 1
    assert "dst_port" in report["errors"][0]


def test_lifecycle(client):
    flow = suspicious()
    with ThreadPoolExecutor(max_workers=3) as pool:
        assert sum(pool.map(process, [flow] * 3)) == 1
    row = flow.model_dump(mode="json")
    assert client.post("/api/events", json=row | {"bytes": flow.bytes + 1}).status_code == 409
    assert client.post("/api/events", json=row | {"id": "second"}).json()["accepted"] == 1
    data = client.get("/api/dashboard").json()
    assert len(data["alerts"]) == 2
    incident, = data["incidents"]
    path = f"/api/incidents/{incident['id']}"
    assert client.patch(path, json={"status": "closed"}).status_code == 422
    patch = {"status": "investigating", "assignee": "Ada"}
    updated = client.patch(path, json=patch).json()
    assert updated["assignee"] == "Ada" and updated["status"] == "investigating"
    report = client.get(path + "/report").json()
    assert {flow.id, "second", "Triage §1 · api/TRIAGE.md"} == set(report["references"])
    assert "unknown" in report["summary"]
    assert client.get("/api/incidents/999/report").status_code == 404
    closed = client.patch(path, json={"status": "closed", "disposition": "benign"}).json()
    assert closed["status"] == "closed"
    assert any("analyst" in entry and "benign" in entry for entry in closed["history"])
    assert process(flow.model_copy(update={"id": "third"}))
    reopened, = client.get("/api/dashboard").json()["incidents"]
    assert reopened["status"] == "open" and not reopened["disposition"]


def test_intel_ingestion(client):
    assert client.post("/api/intelligence", json={"indicator": "10.0.0.1"}).json()["status"] == "skipped"
    payload = suspicious().model_dump(mode="json") | {"protocol": "TCP", "dst_port": 23}
    result = client.post("/api/v1/detections/predict", json=payload).json()
    assert result["risk_breakdown"]["rules"] >= 5
    assert result["inferred_at"] and result["event_id"] == payload["id"]
    assert client.post("/api/events", json=payload).json()["accepted"] == 1
    alert = client.get("/api/dashboard").json()["alerts"][0]
    assert alert["risk_breakdown"] == result["risk_breakdown"]
    assert alert["intelligence"]["dst_ip"]["status"] == "skipped"


def test_investigation_endpoint(client, monkeypatch):
    monkeypatch.setenv("COPILOT_PROVIDER", "off")
    client.post("/api/demo")
    alert = client.get("/api/dashboard").json()["alerts"][0]
    path = f"/api/v1/incidents/{alert['incident_id']}/copilot"
    assert client.post(path, json={}, auth=None).status_code == 401
    assert client.post(path, json={"question": "?" * 501}).status_code == 422
    report = client.post(path, json={}).json()
    assert report["mode"] == "fallback"
    assert alert["event_id"] in report["draft"]


def test_metrics_account(client, monkeypatch):
    monkeypatch.setenv("METRICS_PASSWORD", "scrape")
    auth = ("metrics", "scrape")
    assert client.get("/api/dashboard", auth=auth).status_code == 403
    client.post("/api/demo")
    response = client.get("/api/metrics", auth=auth)
    assert response.status_code == 200
    assert "guard_alerts_total" in response.text
    assert "demo-001" not in response.text


def test_search_and_updates(client):
    import asyncio
    from api.search import revision, updates
    start = revision()
    event = suspicious().model_dump(mode="json")
    assert client.post("/api/events/ingest", json={"events": [event, event]}).json()["accepted"] == 1
    assert revision() != start
    result = client.get("/api/v1/alerts?severity=high&status=open&q=" + event["src_ip"]).json()
    assert result["total"] == 1 and result["items"][0]["source"] == "batch"
    assert client.get("/api/events?q=%25").json()["total"] == 0
    assert client.get("/api/events?offset=1").json()["items"] == []
    assert client.get("/api/events?end=2020-01-01T00:00:00Z").json()["total"] == 0
    assert client.get("/api/events?limit=999999").status_code == 422
    assert asyncio.run(anext(updates())) == f"data: {revision()}\n\n"
    bad = client.post("/api/import", content=b"bad\n", headers={"content-type": "application/x-ndjson"})
    assert bad.json()["invalid"] == 1


def test_lead_and_accounts(client, monkeypatch):
    client.post("/api/demo")
    i = client.get("/api/dashboard").json()["incidents"][0]["id"]
    path = f"/api/incidents/{i}"
    assert client.get("/api/me").json()["role"] == "analyst"
    patch = {"tags": ["Review"], "note": "Check with IT", "severity": "critical"}
    case = client.patch(path, json=patch).json()
    assert case["tags"] == ["Review"] and case["severity"] == "critical"
    assert case["notes"][0]["author"] == "analyst"
    decision = {"text": "Escalate for review"}
    assert client.post(path + "/decisions", json=decision).status_code == 403
    account = {"name": "ada", "role": "lead", "password": "password-for-test-only"}
    admin = ("admin", "test-admin")
    assert client.post("/api/users", json=account).status_code == 403
    assert client.post("/api/users", json=account, auth=admin).status_code == 200
    assert account["password"] not in client.get("/api/users", auth=admin).text
    denied = client.post("/api/users", json=account | {"password": "redacted12"}, auth=admin)
    assert denied.status_code == 422 and "redacted12" not in denied.text
    lead = ("ada", account.pop("password"))
    assert client.post(path + "/decisions", json=decision, auth=lead).is_success
    details = client.get(path).json()
    assert details["decisions"][0]["author"] == "ada" and details["evidence"]
    assert client.post("/api/users", json=account | {"enabled": False}, auth=admin).is_success
    assert client.get(path, auth=lead).status_code == 401
    monkeypatch.setenv("ML_PASSWORD", "engineer")
    assert client.get(path, auth=("ml", "engineer")).status_code == 403
    data = client.get("/api/models", auth=("ml", "engineer")).json()
    assert data["active"] and data["drift"]["sample_size"] == 8
    assert len(client.get("/api/system-log", auth=admin).json()) == 2


def test_rate_limit(client, monkeypatch):
    from api import access
    monkeypatch.setattr(access, "_windows", {})
    for _ in range(12):
        assert client.post("/api/intelligence", json={"indicator": "example.test"}).is_success
    assert client.post("/api/intelligence", json={"indicator": "example.test"}).status_code == 429
