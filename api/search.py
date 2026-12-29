"""Paginated event and alert projections plus cross-process dashboard invalidation."""
import asyncio
from datetime import timezone
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import AwareDatetime
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from .store import Audit, Event, Incident, database

routes = APIRouter()


def project(row):
    return {"source": "legacy", **row.flow, **row.result, "id": row.id,
            "event_id": row.event_id, "incident_id": row.incident_id, "received": row.received}


@routes.get("/events")
@routes.get("/alerts")
def search(request: Request, q: str = Query("", max_length=100),
           status: Literal["open", "investigating", "closed"] | None = None,
           severity: Literal["high", "medium", "low"] | None = None,
           start: AwareDatetime | None = None, end: AwareDatetime | None = None,
           incident_id: int | None = None,
           limit: int = Query(50, ge=1, le=250), offset: int = Query(0, ge=0)):
    query = select(Event)
    if request.url.path.endswith("/alerts"):
        query = query.where(Event.incident_id.is_not(None))
    if incident_id is not None:
        query = query.where(Event.incident_id == incident_id)
    if status:
        query = query.join(Incident).where(Incident.status == status)
    if severity:
        lo, hi = {"high": (80, 100), "medium": (60, 79), "low": (0, 59)}[severity]
        query = query.where(Event.result["risk"].as_integer().between(lo, hi))
    if q.strip():
        columns = (Event.event_id, Event.result["label"].as_string(),
                   *(Event.flow[k].as_string() for k in ("src_ip", "dst_ip", "protocol")))
        query = query.where(or_(*(c.icontains(q.strip(), autoescape=True) for c in columns)))
    if start and end and end <= start:
        raise HTTPException(422, "end must be after start")
    # UTC receive time in seconds. Input flow time can be out of order.
    for value, operator in ((start, Event.received.__ge__), (end, Event.received.__lt__)):
        if value:
            query = query.where(operator(value.astimezone(timezone.utc).isoformat(timespec="seconds")))
    with Session(database()) as db:
        total = db.scalar(select(func.count()).select_from(query.subquery()))
        items = db.scalars(query.order_by(Event.id.desc()).limit(limit).offset(offset))
        return {"total": total, "items": [project(row) for row in items]}


def revision():
    with Session(database()) as db:
        latest = db.scalar(select(func.max(Event.id)))
        audit = db.scalar(select(func.max(Audit.id)))
        return f"{latest or 0}-{audit or 0}"


async def updates():
    last = None
    for second in range(300):
        current = await run_in_threadpool(revision)
        if current != last:
            last = current
            yield f"data: {current}\n\n"
        elif second % 15 == 0:
            yield ": heartbeat\n\n"
        await asyncio.sleep(1)


@routes.get("/updates")
async def subscribe():
    return StreamingResponse(updates(), media_type="text/event-stream",
                             headers={"X-Accel-Buffering": "no"})
