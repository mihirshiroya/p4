"""Preview or apply a retention window during an offline maintenance period."""
import argparse
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from api.access import SystemLog
from api.store import Audit, CaseFile, Entry, Event, Incident, database


def expire(days: int, apply=False):
    if not 1 <= days <= 36500:
        raise ValueError("Choose 1 to 36500 days")
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    with Session(database()) as db, db.begin():
        # Preserve a whole case if it has recent evidence or analyst activity.
        cases = select(Incident.id).where(
            Incident.status == "closed",
            ~select(Event.id).where(Event.incident_id == Incident.id, Event.received >= cutoff).exists(),
            ~select(Audit.id).where(Audit.incident_id == Incident.id, Audit.entry >= cutoff).exists(),
        )
        old = (Event.received < cutoff) & (Event.incident_id.is_(None) | Event.incident_id.in_(cases))
        counts = dict(events=db.scalar(select(func.count(Event.id)).where(old)),
                      incidents=db.scalar(select(func.count()).select_from(cases.subquery())))
        if apply:
            for table in (Entry, CaseFile, Audit):
                db.execute(delete(table).where(table.incident_id.in_(cases)),
                           execution_options={"synchronize_session": False})
            db.execute(delete(Event).where(old), execution_options={"synchronize_session": False})
            db.execute(delete(Incident).where(Incident.id.in_(cases)),
                       execution_options={"synchronize_session": False})
            db.add(SystemLog(actor="maintenance", action=f"Retention before {cutoff} {counts}"))
        return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", type=int, required=True)
    parser.add_argument("--apply", action="store_true")
    options = parser.parse_args()
    print("Expired" if options.apply else "Eligible", expire(options.days, options.apply))
