"""Transactional ingestion shared by the HTTP service and Kafka consumer."""
import os
from datetime import datetime, timezone
from functools import lru_cache

from sqlalchemy import JSON, ForeignKey, UniqueConstraint, create_engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from ml import Flow, predict
from .intel import enrich
from . import metrics


class Base(DeclarativeBase):
    pass


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (UniqueConstraint("source", "hour", "category"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str]
    hour: Mapped[int]
    category: Mapped[str]
    status: Mapped[str] = mapped_column(default="open")
    assignee: Mapped[str] = mapped_column(default="")
    disposition: Mapped[str] = mapped_column(default="")


class Event(Base):
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[str] = mapped_column(unique=True)
    flow: Mapped[dict] = mapped_column(JSON)
    result: Mapped[dict] = mapped_column(JSON)
    received: Mapped[str] = mapped_column(default=lambda: now())
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), index=True)


class Audit(Base):
    __tablename__ = "audit"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    entry: Mapped[str]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log(db, incident, actor, message):
    entry = f"{now()} · {actor} · {message}"
    db.add(Audit(incident_id=incident.id, entry=entry))


@lru_cache(maxsize=1)
def database():
    engine = create_engine(
        os.getenv("DATABASE_URL", "sqlite:///cyberguard.db"),
        pool_pre_ping=True, hide_parameters=True,
    )
    with engine.begin() as conn:
        if engine.dialect.name == "postgresql":
            # Allow a consumer and API to start against the same empty database.
            conn.execute(text("SELECT pg_advisory_xact_lock(7610565)"))
        Base.metadata.create_all(conn)
    return engine


class ConflictingEvent(ValueError):
    """An existing event ID cannot be assigned to a different observation."""


def detect(flow: Flow):
    return {**enrich(flow, metrics.infer(predict, flow)), "inferred_at": now(), "event_id": flow.id}


@metrics.track_process
def process(flow: Flow, source: str = "api") -> bool:
    payload = flow.model_dump(mode="json")
    result = None
    for attempt in range(3):
        try:
            with Session(database()) as db, db.begin():
                prior = db.scalar(select(Event).filter_by(event_id=flow.id))
                if prior:
                    if prior.flow != payload:
                        raise ConflictingEvent("Event ID already has different data")
                    return False
                if result is None:
                    result = {**detect(flow), "source": source}
                event = Event(event_id=flow.id, flow=payload, result=result)
                db.add(event)
                db.flush()
                if result["risk"] >= 60:
                    group = dict(
                        source=str(flow.src_ip),
                        hour=int(flow.timestamp.timestamp() // 3600),
                        category=result["label"],
                    )
                    incident = db.scalar(select(Incident).filter_by(**group).with_for_update())
                    if not incident:
                        incident = Incident(**group)
                        db.add(incident)
                        db.flush()
                        log(db, incident, "detector", "Opened incident")
                    elif incident.status == "closed":
                        incident.status = "open"
                        incident.disposition = ""
                        log(db, incident, "detector", "Reopened for new evidence")
                    event.incident_id = incident.id
                    log(db, incident, "detector", f"Linked alert #{event.id}")
                return True
        except IntegrityError:
            # A competing writer may have won the event or group unique key.
            # Restart the whole transaction to see that writer's committed row.
            if attempt == 2:
                raise


class CaseFile(Base):
    """Separate table so existing incidents keep their original schema."""
    __tablename__ = "case_files"
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), primary_key=True)
    severity: Mapped[str] = mapped_column(default="auto")
    tags: Mapped[list] = mapped_column(JSON, default=list)


class Entry(Base):
    __tablename__ = "case_entries"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    kind: Mapped[str]
    author: Mapped[str]
    created: Mapped[str] = mapped_column(default=now)
    text: Mapped[str]
