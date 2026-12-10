from datetime import datetime, timezone

from sqlalchemy.orm import Session

from .contracts import EventDetail, EventKind, ExecutionEvent, Stage
from .models import EventRecord
from .state import AuditState


def record(session: Session, state: AuditState, kind: EventKind, detail: EventDetail | None = None):
    simulation = state.identity.simulation if state.stage in {Stage.baseline, Stage.project_audit} else state.stage == Stage.r0
    event = ExecutionEvent(run_id=state.run_id, trace_id=state.trace_id, stage=state.stage, simulation=simulation, kind=kind,
        detail=detail or EventDetail(), occurred_at=datetime.now(timezone.utc))
    session.add(EventRecord(run_id=str(state.run_id), payload=event.model_dump(mode="json")))
    session.flush()
    return event
