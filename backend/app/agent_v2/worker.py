"""Opt-in Celery project-audit execution and lost-message recovery sweep."""
from uuid import UUID

from sqlalchemy import select

from app.db import SessionLocal
from app.storage import get_storage
from app.worker import celery

from .config import require_enabled
from .gateways.audit_model import audit_model
from .models import AuditRun
from .service import read_state
from .audit.contracts import ProjectAuditState
from .audit.service import TaskProcessor, run_one


def enqueue_project_audit(run_id, concurrency=1):
    require_enabled()
    for _ in range(min(8, max(1, concurrency))):
        project_step.apply_async(args=(str(run_id),), queue="agent")


@celery.task(name="audit.v2.step", bind=True, soft_time_limit=180, time_limit=210, max_retries=3,
             acks_late=True, reject_on_worker_lost=True)
def project_step(self, run_id):
    require_enabled()
    UUID(run_id)
    with SessionLocal() as session:
        row = session.get(AuditRun, run_id)
        if row is None:
            return
        state = read_state(row)
        if not isinstance(state, ProjectAuditState) or state.status not in {"queued", "running"}:
            return
    try:
        model = audit_model(state.request.execution_mode)
        if model.identity != state.identity and state.phase != "report":
            from .errors import V2Error
            raise V2Error("audit_model_configuration_changed")
        # Investigation retains its frozen identity. Report-only translation may
        # use the current transport without rerunning or rewriting that audit.
        state = run_one(SessionLocal, run_id, TaskProcessor(get_storage(), model))
    except Exception as exc:
        # Celery exception arguments must not serialize credentials/provider data.
        from .errors import V2Error
        safe = exc.code if isinstance(exc, V2Error) else "audit_worker_unavailable"
        if safe in {"audit_model_unconfigured", "audit_model_configuration_changed"}:
            from .audit.tasks import evolve
            from .contracts import EventKind, EventDetail
            from .events import record
            from .service import save_state
            with SessionLocal.begin() as session:
                row = session.scalar(select(AuditRun).where(AuditRun.id == run_id).with_for_update(key_share=True))
                if row and row.status in {"queued", "running"}:
                    paused = evolve(read_state(row), status="paused", error_code=safe)
                    save_state(row, paused)
                    record(session, paused, EventKind.gateway_failed, EventDetail(operation="model", error_code=safe))
            return
        raise self.retry(exc=RuntimeError(safe), countdown=10) from None
    if state.status in {"queued", "running"}:
        project_step.apply_async(args=(run_id,), queue="agent", countdown=1)


@celery.task(name="audit.v2.sweep", soft_time_limit=30, time_limit=40)
def project_sweep():
    try:
        require_enabled()
    except Exception:
        return
    # Stable cursor batches cover every active run, rather than starving runs
    # behind a fixed first-page limit. Duplicate delivery is lease-protected.
    cursor = ""
    while True:
        with SessionLocal() as session:
            rows = session.scalars(select(AuditRun).where(AuditRun.status.in_(["queued", "running"]), AuditRun.id > cursor)
                .order_by(AuditRun.id).limit(100)).all()
            eligible = [(row.id, read_state(row)) for row in rows if row.state.get("stage") == "project_audit"]
        for run_id, state in eligible:
            enqueue_project_audit(run_id, state.request.concurrency)
        if len(rows) < 100:
            break
        cursor = rows[-1].id
