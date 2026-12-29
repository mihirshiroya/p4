import json
import os
from urllib.error import HTTPError

import pytest

from api import intel
from ml import demo


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(intel, "CACHE", tmp_path / "feed.txt")
    monkeypatch.setattr(intel, "_reports", {})
    monkeypatch.setattr(intel, "_next_request", 0)
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.setattr(intel, "_read", lambda *_: pytest.fail("Unexpected network request"))


def test_feed_refresh_and_expiry(monkeypatch):
    # Synthetic fixture only. No assertion about the real address's reputation.
    assert intel.lookup("1.1.1.1")["status"] == "unavailable"
    monkeypatch.setattr(intel, "_read", lambda *_: b"1.1.1.1\n")
    assert intel.refresh() == 1
    assert intel.lookup("1.1.1.1")["status"] == "listed"
    assert intel.lookup("1.0.0.1")["status"] == "no_match"
    monkeypatch.setattr(intel, "_read", lambda *_: b"invalid\n")
    assert intel.refresh() == 1
    os.utime(intel.CACHE, (1, 1))
    assert intel.lookup("1.1.1.1")["status"] == "expired"
    with pytest.raises(ValueError):
        intel.refresh()
    assert intel.CACHE.read_bytes() == b"1.1.1.1\n"


def test_risk(monkeypatch):
    base = {"risk": 85}
    for flow in demo():
        assert intel.enrich(flow, base)["risk"] == 85
    monkeypatch.setattr(intel, "_read", lambda *_: b"1.1.1.1\n")
    intel.refresh()
    flow = demo()[0].model_copy(update={"dst_port": 23, "bytes": 100_000_000,
                                        "src_ip": "1.1.1.1", "dst_ip": "1.1.1.1"})
    result = intel.enrich(flow, base)
    assert result["risk"] == 100 and base == {"risk": 85}
    assert result["risk_breakdown"]["reputation"] == result["risk_breakdown"]["rules"] == 10


def test_external_guardrails(monkeypatch):
    assert intel.lookup("example.org", external=True)["status"] == "disabled"
    monkeypatch.setenv("VT_API_KEY", "fixture")
    for indicator in ("10.0.0.1", "::1", "test.internal", "x.local", "example.org/a", "224.0.0.1"):
        assert intel.lookup(indicator, external=True)["status"] in ("skipped", "invalid")
    assert intel.lookup("example.org")["status"] == "skipped"


def test_external_cache_and_throttle(monkeypatch):
    def provider(url, headers, limit):
        assert url == "https://www.virustotal.com/api/v3/domains/example.org"
        assert headers == {"x-apikey": "fixture"}
        return json.dumps({"data": {"id": "example.org",
                           "attributes": {"last_analysis_stats": {"malicious": 0}}}}).encode()

    monkeypatch.setenv("VT_API_KEY", "fixture")
    monkeypatch.setattr(intel, "_read", provider)
    assert intel.lookup("EXAMPLE.org", external=True)["status"] == "no_match"
    assert intel.lookup("example.org", external=True)["cached"]
    assert intel.lookup("1.1.1.1", external=True)["status"] == "rate_limited"


@pytest.mark.parametrize("code,status", [(404, "unknown"), (429, "rate_limited"), (503, "unavailable")])
def test_outage(monkeypatch, code, status):
    def failure(*args):
        raise HTTPError("url", code, "error", {}, None)

    monkeypatch.setenv("VT_API_KEY", "fixture")
    monkeypatch.setattr(intel, "_read", failure)
    assert intel.lookup("example.org", external=True)["status"] == status
