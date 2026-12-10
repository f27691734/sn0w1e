"""Own Celery entry. Never routes work through a legacy Agent worker."""
from sqlalchemy import select

from app.db import SessionLocal
from app.storage import get_storage
from .task_app import celery

from .core.operation import claim, fence, read, save
from .core.orchestrator import execute
from .core.errors import AgentError
from .core.state import OperationStatus, evolve
from .observability.events import event
from .gateways.model_gateway import configured_model
from .models import Operation


def enqueue(identifier):
    core_step.apply_async(args=[str(identifier)], queue="security-agent")


@celery.task(name="audit.security_agent.step", soft_time_limit=210, time_limit=225, shared=False)
def core_step(identifier):
    import os
    if os.getenv("AUDIT_SECURITY_AGENT_ENABLED", "false").lower() != "true":
        return
    with SessionLocal() as session:
        row = session.get(Operation, str(identifier))
        if row is None or row.status not in {"queued", "running"}:
            return
        state = read(row)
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
    with SessionLocal() as session:
        result = read(session.get(Operation, str(identifier)))
    if result.status == "running":
        enqueue(identifier)


@celery.task(name="audit.security_agent.recover", shared=False)
def sweep():
    import os
    if os.getenv("AUDIT_SECURITY_AGENT_ENABLED", "false").lower() != "true":
        return
    with SessionLocal() as session:
        identifiers = session.scalars(select(Operation.id).where(Operation.status.in_(["queued", "running"])).limit(100)).all()
    for identifier in identifiers:
        enqueue(identifier)
