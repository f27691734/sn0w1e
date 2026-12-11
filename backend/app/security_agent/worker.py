"""Own Celery entry. Never routes work through a legacy Agent worker."""
from sqlalchemy import select, or_, and_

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
from .models import Operation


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
    if result.status == "running":
        enqueue(identifier)


@celery.task(name="audit.security_agent.recover", shared=False)
def sweep():
    import os
    if os.getenv("AUDIT_SECURITY_AGENT_ENABLED", "true").lower() != "true":
        return
    with SessionLocal() as session:
        rows = session.scalars(select(Operation).where(or_(Operation.status.in_(["queued", "running"]),and_(Operation.status=="phase_1_completed",Operation.state["request"]["execution_kind"].as_string().in_(["threat_surface","full_audit"])),and_(Operation.status=="phase_2_completed",Operation.state["request"]["execution_kind"].as_string()=="full_audit"))).limit(100)).all()
    for row in rows:
        if row.status != "phase_1_completed" or read(row).request.execution_kind in {"threat_surface","full_audit"}:
            enqueue(row.id)
