"""CyberGuard demo HTTP service. Run behind TLS outside a local lab."""
import os
from collections import defaultdict
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ml import Flow, demo, validate_csv
from .access import admin, authenticate, cache
from . import access, imports, metrics, search
from .intel import lookup
from .copilot import investigate
from .store import Audit, CaseFile, Entry, ConflictingEvent, Event, Incident, database, detect, log, process


@asynccontextmanager
async def lifespan(app):
    database()
    yield


app = FastAPI(title="CyberGuard", version="1.0", lifespan=lifespan)
app.middleware("http")(metrics.http_metrics)
router = APIRouter(dependencies=[Depends(authenticate)])


@app.exception_handler(RequestValidationError)
async def invalid_request(request, error):
    return JSONResponse({"detail": [{"loc": item["loc"], "type": item["type"]}
                                     for item in error.errors()[:25]]}, status_code=422)


@app.middleware("http")
async def secure(request: Request, call_next):
    if request.method in ("POST", "PATCH") and request.headers.get("sec-fetch-site") in (
        "same-site", "cross-site"
    ):
        return JSONResponse({"detail": "Cross-origin write denied"}, status_code=403)
    if request.method in {"POST", "PATCH", "PUT"}:
        if request.headers.get("origin") and request.headers["origin"] != str(request.base_url).rstrip("/"):
            if request.headers.get("sec-fetch-site") != "same-origin":
                return JSONResponse({"detail": "Cross-origin write denied"}, status_code=403)
        if request.headers.get("content-length") is None:
            return JSONResponse({"detail": "Content length required"}, status_code=411)
        if int(request.headers["content-length"]) > 1048576:
            return JSONResponse({"detail": "Request exceeds 1 MiB"}, status_code=413)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path == "/":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'"
        )
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/health")
def health():
    with database().connect() as conn:
        conn.execute(text("SELECT 1"))
    return {"status": "ok"}


class Indicator(BaseModel):
    indicator: str = Field(min_length=1, max_length=253)
    external: bool = False


@router.post("/intelligence")
def reputation(body: Indicator):
    return lookup(body.indicator, external=body.external)


@router.post("/detections/predict")
@router.post("/predict")
def prediction(flow: Flow):
    return detect(flow)


@router.post("/events")
def ingest(flow: Flow):
    try:
        return {"accepted": int(process(flow))}
    except ConflictingEvent as exc:
        raise HTTPException(409, str(exc)) from exc


def batch(flows, errors, source="batch"):
    accepted = 0
    for flow in flows:
        try:
            accepted += process(flow, source=source)
        except ConflictingEvent as exc:
            errors.append(f"{flow.id}: {exc}")
    return {"accepted": accepted, "errors": errors}


@router.post("/demo")
def replay():
    return batch(demo(), [], "demo")


class Batch(BaseModel):
    events: list[Flow] = Field(min_length=1, max_length=1000)


@router.post("/events/ingest")
def ingest_batch(body: Batch):
    return batch(body.events, [])


@router.post("/import")
async def import_csv(request: Request):
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 1024 * 1024:
            raise HTTPException(413, "CSV exceeds 1 MiB")
        body.extend(chunk)
    try:
        mime = request.headers.get("content-type", "").split(";")[0].lower()
        source = {"application/vnd.apache.parquet": "parquet", "application/x-ndjson": "zeek"}.get(mime, "csv")
        if source == "csv":
            flows, report = await run_in_threadpool(validate_csv, body.decode("utf-8-sig"))
        else:
            flows, report = await run_in_threadpool(imports.parse, bytes(body), source)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    errors = [f"Row {item['row']}: {item['error']}" for item in report["errors"]]
    if len(flows) > 1000:
        raise HTTPException(413, "Split into batches of at most 1000 events")
    return {**report, **await run_in_threadpool(batch, flows, errors, source)}


@router.get("/models")
def models():
    from ml.registry import status
    return status()


@router.get("/health")
def ready():
    health()
    url = os.getenv("REDIS_URL")
    if url and not cache(url).ping():
        raise HTTPException(503, "Quota store unavailable")
    return {"status": "ok", "database": "ok", "quota": "redis" if url else "memory"}


def extras(db, ids):
    values = {i: dict(tags=[], severity="auto", notes=[], decisions=[]) for i in ids}
    for case in db.scalars(select(CaseFile).where(CaseFile.incident_id.in_(ids))):
        values[case.incident_id].update(tags=case.tags, severity=case.severity)
    for row in db.scalars(select(Entry).where(Entry.incident_id.in_(ids)).order_by(Entry.id)):
        values[row.incident_id][row.kind].append(
            dict(text=row.text, author=row.author, created=row.created))
    return values


def details(incident, history, fields):
    return dict(
        id=incident.id, title=f"{incident.category} · {incident.source}",
        status=incident.status, assignee=incident.assignee,
        disposition=incident.disposition, history=history, **fields,
    )


def history_for(db, ids):
    history = defaultdict(list)
    for row in db.scalars(select(Audit).where(Audit.incident_id.in_(ids)).order_by(Audit.id)):
        history[row.incident_id].append(row.entry)
    return history


@router.get("/dashboard")
def dashboard(limit: int = Query(500, ge=1, le=1000), offset: int = Query(0, ge=0)):
    with Session(database()) as db:
        count = db.scalar(select(func.count()).select_from(Event))
        rows = db.scalars(
            select(Event).where(Event.incident_id.is_not(None))
            .order_by(Event.id.desc()).offset(offset).limit(limit)
        )
        alerts = [
            search.project(row) for row in rows
        ]
        ids = {alert["incident_id"] for alert in alerts}
        history = history_for(db, ids)
        incidents = db.scalars(select(Incident).where(Incident.id.in_(ids)).order_by(Incident.id.desc()))
        fields = extras(db, ids)
        return {"events": count, "alerts": alerts,
                "incidents": [details(row, history[row.id], fields[row.id]) for row in incidents]}


def one(db, incident_id, lock=False):
    incident = db.get(Incident, incident_id, with_for_update=lock)
    if incident is None:
        raise HTTPException(404, "Unknown incident")
    return incident


def current(db, incident):
    key = incident.id
    return details(incident, history_for(db, [key])[key], extras(db, [key])[key])


@router.get("/incidents/{incident_id}")
def detail(incident_id: int):
    with Session(database()) as db:
        info = current(db, one(db, incident_id))
        events = db.scalars(select(Event).filter_by(incident_id=incident_id).order_by(Event.id.desc()).limit(100))
        return {**info, "evidence": [search.project(row) for row in events]}


class Decision(BaseModel):
    text: str = Field(pattern=r"^[^\r\n]*\S[^\r\n]*$", max_length=500)


@router.post("/incidents/{incident_id}/decisions")
def decision(incident_id: int, change: Decision, request: Request, actor: str = Depends(authenticate)):
    if request.state.role not in {"lead", "admin"}:
        raise HTTPException(403, "Lead review required")
    with Session(database()) as db, db.begin():
        incident = one(db, incident_id, True)
        db.add(Entry(incident_id=incident_id, author=actor, text=change.text, kind="decisions"))
        log(db, incident, actor, "Recorded response decision")
        return current(db, incident)


class Update(BaseModel):
    severity: Literal["auto", "low", "medium", "high", "critical"] = "auto"
    note: str = Field(default="", max_length=500, pattern=r"^[^\r\n]*$")
    tags: list[Annotated[str, Field(pattern=r"^[a-zA-Z0-9_ .-]{1,40}$")]] = Field(default_factory=list, max_length=12)
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: Literal["open", "investigating", "closed"] = "open"
    assignee: str = Field(default="", max_length=80, pattern=r"^[^\r\n]*$")
    disposition: str = Field(default="", max_length=500, pattern=r"^[^\r\n]*$")


@router.patch("/incidents/{incident_id}")
def update(incident_id: int, change: Update, actor: str = Depends(authenticate)):
    with Session(database()) as db, db.begin():
        incident = one(db, incident_id, True)
        if change.note:
            db.add(Entry(incident_id=incident_id, author=actor, text=change.note, kind="notes"))
            log(db, incident, actor, "Added note")
        metadata = change.model_fields_set & {"severity", "tags"}
        if metadata:
            case = db.get(CaseFile, incident_id) or CaseFile(incident_id=incident_id)
            db.add(case)
            for field in sorted(metadata):
                setattr(case, field, getattr(change, field))
                log(db, incident, actor, f"{field} → {getattr(change, field)}")
        for key, value in change.model_dump(exclude_unset=True, exclude={"tags", "severity", "note"}).items():
            if getattr(incident, key) != value:
                setattr(incident, key, value)
                log(db, incident, actor, f"{key} → {value or 'cleared'}")
        if incident.status == "closed" and not incident.disposition:
            raise HTTPException(422, "A disposition is required to close an incident")
        return current(db, incident)


@router.get("/audit")
def audit(actor: str = Depends(admin), offset: int = Query(0, ge=0)):
    with Session(database()) as db:
        return list(db.scalars(select(Audit).order_by(Audit.id.desc()).offset(offset).limit(100)))


class Question(BaseModel):
    question: str = Field(default="Why was this flagged?", max_length=500)


@router.post("/incidents/{incident_id}/copilot")
def copilot(incident_id: int, body: Question):
    try:
        return investigate(incident_id, body.question)
    except LookupError as exc:
        raise HTTPException(404, "No incident evidence") from exc


@router.get("/incidents/{incident_id}/report")
def report(incident_id: int):
    """Read-only, deterministic summary of the newest five related alerts."""
    with Session(database()) as db:
        evidence = list(db.scalars(
            select(Event).filter_by(incident_id=incident_id).order_by(Event.id.desc()).limit(5)
        ))
        if not evidence:
            raise HTTPException(404, "Unknown incident")
        event = max(evidence, key=lambda item: item.result["risk"])
        flow, result = event.flow, event.result
        return {
            "summary": (
                f"Among {len(evidence)} recent alerts, [{event.event_id}] shows "
                f"{flow['src_ip']} → {flow['dst_ip']}:{flow['dst_port']} at {flow['timestamp']}. "
                f"Model {result['model_version']} suggests {result['label']} "
                f"(risk {result['risk']}/100). {result['explanation']} "
                "Intent remains unknown. Compare with expected activity and verify "
                "against independent host logs before escalation [Triage §1]."
            ),
            "references": [item.event_id for item in evidence] + ["Triage §1 · api/TRIAGE.md"],
        }


router.include_router(access.routes)
router.include_router(search.routes)
router.add_api_route("/metrics", metrics.expose, methods=["GET"])
app.include_router(router, prefix="/api/v1")
app.include_router(router, prefix="/api", include_in_schema=False)
dist = Path(__file__).resolve().parents[1] / "web" / "dist"
if (dist / "index.html").is_file():
    app.mount("/", StaticFiles(directory=dist, html=True), name="dashboard")
