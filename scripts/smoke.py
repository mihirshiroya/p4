"""Run with scripts/run scripts/smoke.py against an isolated demo instance."""
import os

import httpx

with httpx.Client(base_url="http://127.0.0.1:8000", timeout=30) as client:
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/api/dashboard").status_code == 401
    client.auth = ("analyst", os.environ["ANALYST_PASSWORD"])
    assert client.get("/").is_success
    for _ in range(2):
        batch = client.post("/api/demo").raise_for_status().json()
        assert not batch["errors"]
    assert batch["accepted"] == 0
    data = client.get("/api/dashboard").raise_for_status().json()
    alerts = [a for a in data["alerts"] if a["event_id"].startswith("demo-")]
    assert len(alerts) == 5
    assert len({a["incident_id"] for a in alerts}) == 3
    incident = alerts[0]["incident_id"]
    report = client.get(f"/api/incidents/{incident}/report").raise_for_status().json()
    assert alerts[0]["event_id"] in report["references"]
    print("Verified authentication, replay, grouping and investigation references")
