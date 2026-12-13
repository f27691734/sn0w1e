"""Own Celery entry. Never routes work through a legacy Agent worker."""
import logging

from sqlalchemy import select, or_, and_, exists, update

from app.db import SessionLocal
from app.storage import get_storage
from .task_app import celery

from .core.operation import claim, fence, read, save
from .core.orchestrator import execute
from .core.errors import AgentError
from .core.state import OperationStatus, evolve
from .observability.events import event
from .gateways.model_gateway import configured_model
from .gateways.transport_limits import turn_time_limits
from .models import Operation, WorkItem
from .core.operation import utcnow

logger = logging.getLogger(__name__)


def enqueue(identifier):
    soft, hard = turn_time_limits()
    core_step.apply_async(args=[str(identifier)], queue="security-agent",
        soft_time_limit=soft, time_limit=hard)


_soft_limit, _hard_limit = turn_time_limits()


@celery.task(name="audit.security_agent.step", soft_time_limit=_soft_limit, time_limit=_hard_limit, shared=False)
def core_step(identifier):
    import os
    if os.getenv("AUDIT_SECURITY_AGENT_ENABLED", "true").lower() != "true":
        return
    from .phase2.transition import advance_pipeline
    from .artifacts.store import ArtifactStore
    advance_pipeline(SessionLocal, identifier, ArtifactStore())
    with SessionLocal() as session:
        row = session.get(Operation, str(identifier))
        if row is None or row.status not in {"queued", "running"}:
            return
        state = read(row)
    received = core_step.request.timelimit
    soft, hard = turn_time_limits()
    if received and ((received[0] or core_step.time_limit) < hard
            or (received[1] or core_step.soft_time_limit) < soft):
        # Old queued messages can carry the pre-upgrade 210/225s limits.
        # Requeue under current bounds before claiming or spending any budget.
        enqueue(identifier)
        return
    with SessionLocal.begin() as session:
        lease = claim(session, identifier)
    if lease is None:
        return  # An in-flight turn already owns this session; do not spin/requeue.
    try:
        model = configured_model(state.request.execution_mode, state.request.policy)
    except AgentError as exc:
        with SessionLocal.begin() as session:
            row, work = fence(session, lease)
            current = read(row)
            if current.status in {OperationStatus.queued, OperationStatus.running}:
                failed = evolve(current, status=OperationStatus.failed, error_code=exc.code)
                save(row, failed)
                work.status, work.owner, work.lease_until = "failed", None, None
                event(session, failed, "execution_failed", {"error_code": exc.code})
        return
    execute(SessionLocal, lease, get_storage(), model)
    advance_pipeline(SessionLocal, identifier, ArtifactStore())
    with SessionLocal() as session:
        result = read(session.get(Operation, str(identifier)))
    if result.status in {"failed", "paused"}:
        logger.warning("Operation %s phase=%s status=%s error=%s",
                       identifier, int(result.phase), result.status, result.error_code)
    if result.status == "running":
        enqueue(identifier)


@celery.task(name="audit.security_agent.recover", shared=False)
def sweep():
    import os
    if os.getenv("AUDIT_SECURITY_AGENT_ENABLED", "true").lower() != "true":
        return
    kind = Operation.state["request"]["execution_kind"].as_string()
    ready = exists().where(
        WorkItem.operation_id == Operation.id,
        or_(WorkItem.status == "pending", and_(
            WorkItem.status == "running", WorkItem.lease_until <= utcnow())),
    )
    eligible = or_(
        and_(Operation.status.in_(["queued", "running"]), ready),
        and_(Operation.status == "phase_1_completed", kind.in_(["threat_surface", "full_audit"])),
        and_(Operation.status == "phase_2_completed", kind == "full_audit"),
    )
    # Never let active leases or the same first 100 rows starve later work.
    with SessionLocal.begin() as session:
        identifiers = session.scalars(select(Operation.id).where(eligible)
            .order_by(Operation.updated_at, Operation.id).limit(100)
            .with_for_update(skip_locked=True)).all()
        if identifiers:
            # Rotate this batch behind other pending work, even after a dispatch
            # failure. No lease or attempt is spent until an actual claim.
            session.execute(update(Operation).where(Operation.id.in_(identifiers))
                            .values(updated_at=utcnow()))
    for identifier in identifiers:
        try:
            enqueue(identifier)
        except Exception:
            logger.warning("Dispatch unavailable for operation %s", identifier)
            break  # broker down, beat retries in 30 seconds
