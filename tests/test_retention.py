from sqlalchemy import select
from sqlalchemy.orm import Session

from api.store import Audit, Event, Incident, database, now
from scripts.retention import expire


def test_preview_and_expiry(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/retention.db")
    database.cache_clear()
    old = "2020-01-01T00:00:00+00:00"
    try:
        with Session(database()) as db, db.begin():
            for n in range(3):
                case = Incident(source="device", category="test", hour=n,
                                status="open" if n == 0 else "closed")
                db.add(case)
                db.flush()
                db.add(Audit(incident_id=case.id, entry=now() if n == 1 else old))
                db.add(Event(event_id=str(n), flow={}, result={}, received=old, incident_id=case.id))
            db.add(Event(event_id="unlinked", flow={}, result={}, received=old))
        assert expire(90) == {"events": 2, "incidents": 1}
        assert expire(90, True) == {"events": 2, "incidents": 1}
        assert expire(90) == {"events": 0, "incidents": 0}
        with Session(database()) as db:
            assert set(db.scalars(select(Event.event_id))) == {"0", "1"}
    finally:
        database().dispose()
        database.cache_clear()
