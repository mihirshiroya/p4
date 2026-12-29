"""CyberGuard demo HTTP service. Run behind TLS outside a local lab."""
import os
import secrets
from collections import defaultdict
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ml import Flow, demo, validate_csv
from . import imports, metrics, search
from .intel import lookup
from .copilot import investigate
from .store import Audit, ConflictingEvent, Event, Incident, database, detect, log, process


@asynccontextmanager
async def lifespan(app):
    database()
    yield


app = FastAPI(title="CyberGuard", version="1.0", lifespan=lifespan)
app.middleware("http")(metrics.http_metrics)
security = HTTPBasic()


def authenticate(request: Request, credentials: HTTPBasicCredentials = Depends(security)):
    role = credentials.username
    password = os.getenv(f"{role.upper()}_PASSWORD") if role in ("admin", "analyst", "metrics") else None
    if not password or not secrets.compare_digest(credentials.password.encode(), password.encode()):
        raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Basic"})
    if role == "metrics" and request.scope["endpoint"] != metrics.expose:
        raise HTTPException(403, "Metrics only")
    return role


router = APIRouter(dependencies=[Depends(authenticate)])


@app.middleware("http")
async def secure(request: Request, call_next):
    if request.method in ("POST", "PATCH") and request.headers.get("sec-fetch-site") in (
        "same-site", "cross-site"
    ):
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "Cross-origin write denied"}, status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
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


def details(incident, history):
    return dict(
        id=incident.id, title=f"{incident.category} · {incident.source}",
        status=incident.status, assignee=incident.assignee,
        disposition=incident.disposition, history=history,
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
        return {"events": count, "alerts": alerts,
                "incidents": [details(row, history[row.id]) for row in incidents]}


class Update(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: Literal["open", "investigating", "closed"] = "open"
    assignee: str = Field(default="", max_length=80, pattern=r"^[^\r\n]*$")
    disposition: str = Field(default="", max_length=500, pattern=r"^[^\r\n]*$")


@router.patch("/incidents/{incident_id}")
def update(incident_id: int, change: Update, actor: str = Depends(authenticate)):
    with Session(database()) as db, db.begin():
        incident = db.get(Incident, incident_id, with_for_update=True)
        if incident is None:
            raise HTTPException(404, "Unknown incident")
        for key, value in change.model_dump(exclude_unset=True).items():
            if getattr(incident, key) != value:
                setattr(incident, key, value)
                log(db, incident, actor, f"{key} → {value or 'cleared'}")
        if incident.status == "closed" and not incident.disposition:
            raise HTTPException(422, "A disposition is required to close an incident")
        return details(incident, history_for(db, [incident_id])[incident_id])


@router.get("/audit")
def audit(actor: str = Depends(authenticate), offset: int = Query(0, ge=0)):
    if actor != "admin":
        raise HTTPException(403, "Administrator required")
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


router.include_router(search.routes)
router.add_api_route("/metrics", metrics.expose, methods=["GET"])
app.include_router(router, prefix="/api/v1")
app.include_router(router, prefix="/api", include_in_schema=False)
dist = Path(__file__).resolve().parents[1] / "web" / "dist"
if (dist / "index.html").is_file():
    app.mount("/", StaticFiles(directory=dist, html=True), name="dashboard")
