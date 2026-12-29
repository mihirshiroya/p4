"""Offline-first IP reputation and opt-in analyst lookups."""
import argparse
import json
import os
import re
import tempfile
import time
from datetime import datetime, timezone
from functools import lru_cache
from http.client import HTTPException
from ipaddress import IPv4Address, ip_address
from pathlib import Path
from threading import Lock
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

FEED = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"
CACHE = Path("artifacts/ipsum-3.txt")
PROVIDER = "IPsum level 3"
DAY = 86400
_lock = Lock()
_next_request = 0
_reports = {}


def _iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")


def _record(provider, status, expires=None, **extra):
    return dict(provider=provider, status=status, checked_at=_iso(time.time()),
                expires_at=_iso(expires) if expires else None, **extra)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def _read(url, headers, limit):
    # Fixed HTTPS hosts only. Never forward an API key through redirects.
    with build_opener(_NoRedirect).open(Request(url, headers=headers), timeout=8) as response:
        data = response.read(limit + 1)
        if response.status != 200 or not data or len(data) > limit:
            raise ValueError("Invalid response size or status")
        return data


def _parse(data):
    items = frozenset(str(IPv4Address(line)) for line in data.decode("ascii").splitlines())
    if not items:
        raise ValueError("Empty IPsum feed")
    return items


@lru_cache(maxsize=1)
def _load(path, modified_ns):
    return _parse(path.read_bytes())


def refresh():
    """Install only a fully parsed snapshot; retain prior data on any failure."""
    if CACHE.exists() and 0 <= time.time() - CACHE.stat().st_mtime < DAY:
        return len(_load(CACHE, CACHE.stat().st_mtime_ns))
    data = _read(FEED, {}, 8 * 1024 * 1024)
    entries = _parse(data)
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=CACHE.parent, delete=False) as tmp:
        path = Path(tmp.name)
        try:
            tmp.write(data)
            tmp.close()
            path.replace(CACHE)
        finally:
            path.unlink(missing_ok=True)
    return len(entries)


def _offline(address):
    try:
        stat = CACHE.stat()
        expiry = stat.st_mtime + DAY
        if not stat.st_mtime <= time.time() < expiry:
            return _record(PROVIDER, "expired", expiry)
        listed = address in _load(CACHE, stat.st_mtime_ns)
        return _record(PROVIDER, "listed" if listed else "no_match", expiry,
                       fetched_at=_iso(stat.st_mtime))
    except (OSError, ValueError):
        return _record(PROVIDER, "unavailable")


def _external(kind, value):
    global _next_request
    key = os.getenv("VT_API_KEY")
    if not key:
        return _record("VirusTotal", "disabled")
    with _lock:
        now = time.time()
        if value in _reports and _reports[value][0] > now:
            return {**_reports[value][1], "cached": True}
        if now < _next_request:
            return _record("VirusTotal", "rate_limited", _next_request)
        _next_request = now + 180
    try:
        raw = _read(f"https://www.virustotal.com/api/v3/{kind}/{value}",
                    {"x-apikey": key}, 2 * 1024 * 1024)
        data = json.loads(raw)["data"]
        if data["id"] != value:
            raise ValueError("Response mismatch")
        hits = data["attributes"]["last_analysis_stats"]["malicious"]
        if type(hits) is not int or hits < 0:
            raise ValueError("Invalid provider count")
        status = "listed" if hits else "no_match"
        result = _record("VirusTotal", status, now + 3600, malicious_votes=hits)
    except HTTPError as exc:
        if exc.code == 429:
            with _lock:
                _next_request = now + DAY
            return _record("VirusTotal", "rate_limited", _next_request)
        if exc.code != 404:
            return _record("VirusTotal", "unavailable")
        result = _record("VirusTotal", "unknown", now + 3600)
    except (OSError, HTTPException, ValueError, KeyError, TypeError, RecursionError):
        return _record("VirusTotal", "unavailable")
    with _lock:
        for item in list(_reports):
            if _reports[item][0] <= now:
                del _reports[item]
        _reports[value] = (now + 3600, result)
    return dict(result)


def lookup(indicator: str, *, external: bool = False) -> dict:
    provider = "VirusTotal" if external else PROVIDER
    value = indicator.strip().lower()
    if "%" in value or len(value) > 253:
        return _record(provider, "invalid")
    try:
        address = ip_address(value)
    except ValueError:
        if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
            return _record(provider, "invalid")
        if not external or value.endswith((".local", ".internal", ".localhost", ".test",
                                           ".example", ".invalid", ".arpa", ".lan", ".home")):
            return _record(provider, "skipped")
        return _external("domains", value)
    if not address.is_global or address.is_multicast or address.is_reserved:
        return _record(provider, "skipped")
    if external:
        return _external("ip_addresses", str(address))
    return _offline(str(address)) if address.version == 4 else _record(provider, "skipped")


def enrich(flow, result):
    intel = {field: lookup(getattr(flow, field)) for field in ("src_ip", "dst_ip")}
    reasons = []
    if flow.protocol == "TCP" and flow.dst_port == 23:
        reasons.append("TCP port 23 may indicate cleartext Telnet")
    if flow.bytes >= 100_000_000:
        reasons.append("Transfer of at least 100 MB")
    rules = 5 * len(reasons)
    reputation = 10 if any(item["status"] == "listed" for item in intel.values()) else 0
    if reputation:
        reasons.append("IPsum level 3 match on at least one endpoint")
    base = result["risk"]
    return {
        **result, "risk": min(100, base + rules + reputation), "intelligence": intel,
        "risk_breakdown": dict(base=base, rules=rules, reputation=reputation, reasons=reasons),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Refresh daily offline IPsum cache")
    parser.add_argument("action", choices=["refresh"])
    parser.parse_args()
    try:
        print(f"{refresh()} IPsum level 3 entries in {CACHE}")
    except (OSError, HTTPException, ValueError) as exc:
        raise SystemExit(f"Feed refresh failed ({type(exc).__name__})") from None
