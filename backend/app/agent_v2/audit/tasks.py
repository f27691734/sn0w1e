"""Database-backed bounded tasks, leases, fencing and atomic checkpoints."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4, uuid5

from sqlalchemy import func, or_, select, update

from ..contracts import EventDetail, EventKind, RunStatus
from ..errors import V2Error
from ..events import record
from ..models import AuditRun, AuditTask
from ..service import read_state, save_state
from .contracts import ProjectAuditState, TaskCheckpoint


LEASE_SECONDS = 240
MAX_FAILURES = 3
MODEL_KINDS = {"investigate", "challenge", "reflection"}


def utcnow():
    return datetime.now(timezone.utc)


def evolve(state, **changes):
    return ProjectAuditState.model_validate({**state.model_dump(), **changes, "revision": state.revision + 1})


def add_task(session, run_id, key, kind, payload=None, priority=0):
    identifier = str(uuid5(UUID(str(run_id)), key))
    existing = session.get(AuditTask, identifier)
    if existing:
        return existing
    row = AuditTask(id=identifier, run_id=str(run_id), key=key, kind=kind, status="pending", priority=priority,
        payload=payload or {}, checkpoint=TaskCheckpoint().model_dump(mode="json"))
    session.add(row); session.flush()
    return row


@dataclass(frozen=True)
class Lease:
    task_id: str
    run_id: str
    owner: str
    generation: int


def claim(session, run_id, clock=utcnow):
    run = session.scalar(select(AuditRun).where(AuditRun.id == str(run_id)).with_for_update(key_share=True))
    if run is None:
        raise V2Error("run_not_found")
    state = read_state(run)
    if not isinstance(state, ProjectAuditState) or state.status not in {RunStatus.queued, RunStatus.running}:
        return None
    current = clock()
    # Serialize admission per run. Different runs remain independently claimable.
    active = session.scalar(select(func.count()).select_from(AuditTask).where(AuditTask.run_id == run.id,
        AuditTask.status == "running", AuditTask.lease_until > current))
    if active >= state.request.concurrency:
        return None
    query = select(AuditTask).where(AuditTask.run_id == run.id, or_(AuditTask.status == "pending",
        (AuditTask.status == "running") & (AuditTask.lease_until <= current))).order_by(AuditTask.priority.desc(), AuditTask.key).limit(1)
    task = session.scalar(query.with_for_update(skip_locked=True))
    if task is None:
        return None
    expired = task.status == "running"
    failures = task.attempts + int(expired)
    if failures >= MAX_FAILURES:
        task.status, task.error_code, task.owner, task.lease_until = "failed", "task_recovery_exhausted", None, None
        task.generation += 1
        return None
    if task.kind in MODEL_KINDS:
        if state.model_calls >= state.request.investigation_max_calls:
            task.status, task.error_code = "failed", "audit_model_budget_exhausted"
            return None
        state = evolve(state, model_calls=state.model_calls + 1)
    if task.kind == "baseline":
        if state.baseline_calls_reserved >= state.request.baseline_max_calls:
            task.status, task.error_code = "failed", "audit_baseline_budget_exhausted"
            return None
        state = evolve(state, baseline_calls_reserved=state.baseline_calls_reserved + 1)
    owner, generation = str(uuid4()), task.generation + 1
    # CAS also protects admission on SQLite, where SELECT FOR UPDATE is a no-op.
    admitted = session.execute(update(AuditRun).where(AuditRun.id == run.id, AuditRun.updated_at == run.updated_at)
        .values(updated_at=current).execution_options(synchronize_session=False)).rowcount
    if admitted != 1:
        raise V2Error("task_admission_conflict")
    task.status, task.owner, task.generation = "running", owner, generation
    task.lease_until, task.attempts = current + timedelta(seconds=LEASE_SECONDS), failures
    if state.status == RunStatus.queued:
        state = evolve(state, status=RunStatus.running)
    save_state(run, state)
    session.flush()
    return Lease(task.id, run.id, owner, generation)


def fence(session, lease, clock=utcnow):
    # Lock before flushing outputs, and re-check the run's cancellation state.
    with session.no_autoflush:
        run_status = session.scalar(select(AuditRun.status).where(AuditRun.id == lease.run_id).with_for_update(key_share=True))
        if run_status not in {"running", "paused"}:
            raise V2Error("task_run_stopped")
        valid = session.execute(update(AuditTask).where(AuditTask.id == lease.task_id, AuditTask.status == "running",
            AuditTask.owner == lease.owner, AuditTask.generation == lease.generation, AuditTask.lease_until > clock())
            .values(lease_until=clock() + timedelta(seconds=LEASE_SECONDS)).execution_options(synchronize_session=False)).rowcount
        if valid != 1:
            raise V2Error("task_lease_lost")


def finish(session, lease, complete, checkpoint, clock=utcnow):
    checkpoint = TaskCheckpoint.model_validate(checkpoint)
    fence(session, lease, clock)
    task = session.get(AuditTask, lease.task_id)
    task.checkpoint = checkpoint.model_dump(mode="json")
    task.checkpoint_revision += 1
    task.status = "completed" if complete else "pending"
    task.owner, task.lease_until, task.error_code, task.attempts = None, None, None, 0
    state = read_state(session.get(AuditRun, lease.run_id))
    record(session, state, EventKind.validated, EventDetail(operation="checkpoint", target_id=task.id))
    session.flush()


def fail(session, lease, code, retryable=False, clock=utcnow):
    fence(session, lease, clock)
    task = session.get(AuditTask, lease.task_id)
    task.attempts += 1
    task.status = "pending" if retryable and task.attempts < MAX_FAILURES else "failed"
    task.error_code, task.owner, task.lease_until = code, None, None
    state = read_state(session.get(AuditRun, lease.run_id))
    record(session, state, EventKind.gateway_failed, EventDetail(operation="orchestrator", target_id=task.id, error_code=code))


def control(session, run_id, action):
    row = session.scalar(select(AuditRun).where(AuditRun.id == str(run_id)).with_for_update(key_share=True))
    if row is None:
        raise V2Error("run_not_found")
    state = read_state(row)
    if not isinstance(state, ProjectAuditState):
        raise V2Error("wrong_execution_stage")
    target = {"pause": RunStatus.paused, "resume": RunStatus.running, "cancel": RunStatus.cancelled}[action]
    if state.status in {RunStatus.completed, RunStatus.incomplete, RunStatus.failed, RunStatus.cancelled}:
        raise V2Error("run_not_runnable")
    if action == "resume" and state.status != RunStatus.paused:
        raise V2Error("run_not_paused")
    save_state(row, evolve(state, status=target, error_code=None if action == "resume" else state.error_code))
    if action == "cancel":
        session.execute(update(AuditTask).where(AuditTask.run_id == row.id, AuditTask.status.in_(["pending", "running"]))
            .values(status="cancelled", generation=AuditTask.generation + 1, owner=None, lease_until=None))
    record(session, read_state(row), EventKind.transition, EventDetail(previous=state.status, current=target))
    return row
