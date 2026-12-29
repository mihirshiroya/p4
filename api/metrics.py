"""Bounded-label, process-local Prometheus collectors for HTTP and Kafka."""
import os
import time
from contextvars import ContextVar
from functools import wraps

from fastapi import Response
from prometheus_client import (
    CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram,
    generate_latest, start_http_server,
)
from sqlalchemy import event, inspect
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

registry = CollectorRegistry()
requests = Counter("guard_requests", "HTTP responses", ["status"], registry=registry)
events = Counter("guard_events", "Ingestion attempts", ["result"], registry=registry)
inference = Histogram("guard_inference_seconds", "Model execution by outcome",
                      ["model", "outcome"], registry=registry)
queries = Histogram("guard_query_seconds", "Successful SQL executions",
                    buckets=(.0001, .0005, .001, .005, .01, .05, .1, .5, 1), registry=registry)
alerts = Counter("guard_alerts", "Newly committed alerts", registry=registry)
latency = Histogram("guard_alert_seconds", "Ingestion start through alert commit", registry=registry)
dispositions = Counter("guard_dispositions", "Analyst dispositions", ["decision"], registry=registry)
retries = Counter("guard_retries", "Kafka storage retries", registry=registry)
deliveries = Counter("guard_deliveries", "Committed Kafka offsets", ["result"], registry=registry)
lag = Gauge("guard_lag", "Last sampled offset lag per partition", ["partition"], registry=registry)
delivery_time = Histogram("guard_delivery_seconds", "Kafka timestamp through offset commit",
                          registry=registry)
_started = ContextVar("ingest_start", default=None)


def expose():
    return Response(generate_latest(registry), headers={"Content-Type": CONTENT_TYPE_LATEST})


def start_worker(port=9101):
    return start_http_server(port, addr="127.0.0.1", registry=registry)


def record_delivery(record, result, highwater):
    deliveries.labels(result).inc()
    if highwater is not None:
        lag.labels(str(record.partition)).set(max(0, highwater - record.offset - 1))
    timestamp = getattr(record, "timestamp", None)
    if timestamp and timestamp > 0:
        delivery_time.observe(max(0.0, time.time() - timestamp / 1000))


async def http_metrics(request, call_next):
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    finally:
        requests.labels(f"{status // 100}xx").inc()


def infer(predict, flow):
    started = time.perf_counter()
    try:
        result = predict(flow)
    except Exception:
        from ml import MODEL_VERSION
        from ml.benchmark import VERSION
        model = {"demo": MODEL_VERSION, "unsw": VERSION}.get(os.getenv("CYBERGUARD_MODEL", "demo"), "unknown")
        inference.labels(model, "error").observe(time.perf_counter() - started)
        raise
    inference.labels(result["model_version"], "ok").observe(time.perf_counter() - started)
    return result


def track_process(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        token = _started.set(time.perf_counter())
        outcome = "error"
        try:
            created = fn(*args, **kwargs)
            outcome = "created" if created else "duplicate"
            return created
        finally:
            events.labels(outcome).inc()
            _started.reset(token)
    return wrapped


@event.listens_for(Engine, "before_cursor_execute")
def _before(conn, cursor, statement, parameters, context, executemany):
    context.guard_start = time.perf_counter()


@event.listens_for(Engine, "after_cursor_execute")
def _after(conn, cursor, statement, parameters, context, executemany):
    queries.observe(time.perf_counter() - context.guard_start)


@event.listens_for(Session, "after_flush")
def _capture(session, context):
    from .store import Event, Incident

    for item in session.dirty:
        # The initial flush allocates the event ID. Linking happens afterward.
        if isinstance(item, Event) and item.incident_id and inspect(item).attrs.incident_id.history.added:
            session.info["guard_alert"] = _started.get()
        if isinstance(item, Incident) and item.disposition and inspect(item).attrs.disposition.history.added:
            tag = item.disposition.lower().replace("_", " ").replace("-", " ")
            session.info["guard_disposition"] = "false_positive" if tag == "false positive" else "other"


@event.listens_for(Session, "after_commit")
def _committed(session):
    if "guard_alert" in session.info:
        alerts.inc()
        started = session.info.pop("guard_alert")
        if started is not None:
            latency.observe(time.perf_counter() - started)
    decision = session.info.pop("guard_disposition", None)
    if decision:
        dispositions.labels(decision).inc()


@event.listens_for(Session, "after_rollback")
def _discard(session):
    session.info.pop("guard_alert", None)
    session.info.pop("guard_disposition", None)
