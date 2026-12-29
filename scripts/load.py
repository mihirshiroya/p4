"""Local-only closed-loop HTTP benchmark. Run with python -m scripts.load."""
import argparse
import json
import math
import os
import secrets
import socket
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import httpx
import uvicorn


@contextmanager
def isolated_server():
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as sock:
        os.environ.update(
            CYBERGUARD_MODEL="demo",
            DATABASE_URL=f"sqlite:///{Path(tmp) / 'load.db'}",
            ANALYST_PASSWORD=secrets.token_hex(24),
            ADMIN_PASSWORD=secrets.token_hex(24),
            METRICS_PASSWORD=secrets.token_hex(24),
        )
        from api.main import app
        from api.store import database

        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 15
            while not server.started:
                if not thread.is_alive() or time.monotonic() > deadline:
                    raise RuntimeError("Isolated server failed to start")
                time.sleep(0.05)
            yield f"http://127.0.0.1:{sock.getsockname()[1]}"
        finally:
            server.should_exit = True
            thread.join(timeout=15)
            database().dispose()
            database.cache_clear()


def benchmark(events, workers):
    from ml import demo

    rows = [flow.model_dump(mode="json") for flow in demo()]
    with isolated_server() as url, httpx.Client(
        base_url=url, auth=("analyst", os.environ["ANALYST_PASSWORD"]),
        timeout=30, trust_env=False,
    ) as client:
        # Warm inference and connection pooling without mutating the event store.
        for row in rows:
            client.post("/api/predict", json=row).raise_for_status()

        def send(index):
            row = rows[index % len(rows)] | {"id": f"load-{index}"}
            start = time.perf_counter()
            response = client.post("/api/events", json=row).raise_for_status()
            elapsed = time.perf_counter() - start
            if response.json().get("accepted") != 1:
                raise RuntimeError("Event was not accepted")
            return elapsed * 1000

        with ThreadPoolExecutor(max_workers=workers) as pool:
            start = time.perf_counter()
            samples = sorted(pool.map(send, range(events)))
            seconds = time.perf_counter() - start
        dashboard = client.get("/api/dashboard?limit=1000").raise_for_status().json()
        if dashboard["events"] != events or not dashboard["alerts"]:
            raise RuntimeError("Stored event or alert check failed")
        return {
            "events": events, "workers": workers, "alerts": len(dashboard["alerts"]),
            "elapsed_seconds": round(seconds, 3), "events_per_second": round(events / seconds, 2),
            "response_ms": {
                f"p{q}": round(samples[math.ceil(events * q / 100) - 1], 2) for q in (50, 95, 99)
            },
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=160)
    parser.add_argument("--workers", type=int, default=2)
    args = parser.parse_args()
    if not 8 <= args.events <= 1000 or not 1 <= args.workers <= 8:
        parser.error("Choose 8–1000 events and 1–8 workers")
    print(json.dumps(benchmark(args.events, args.workers), indent=2))
