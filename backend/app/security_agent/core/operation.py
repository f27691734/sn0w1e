"""Durable operation admission, control, leases and bounded call reservations."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, update

from ..models import Operation, WorkItem
from ..gateways.transport_limits import lease_seconds
from ..observability.events import event
from .errors import AgentError, ExecutionStopped, LeaseLost
from .skill_loader import SkillLoader
from .state import OperationRequest, OperationState, OperationStatus, evolve


def utcnow():
    return datetime.now(timezone.utc)


def utc(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def read(row):
    return OperationState.model_validate(row.state)


def save(row, state):
    row.state, row.status, row.updated_at = state.model_dump(mode="json"), state.status.value, utcnow()


def create(session, repository, model, request, loader=None):
    request = OperationRequest.model_validate(request)
    loader = loader or SkillLoader()
    snapshot = repository.verify(request.snapshot_id)
    identifier, session_id = uuid4(), uuid4()
    state = OperationState(operation_id=identifier, session_id=session_id, project_id=snapshot.project_id,
        snapshot_id=snapshot.snapshot_id, snapshot_sha256=snapshot.sha256, request=request,
        identity=model.identity, skill_hash=loader.fingerprint(1))
    if request.execution_kind in {"artifact_contract", "information_collection", "threat_surface", "full_audit"}:
        from ..artifacts.contract_loader import contract
        _, digest = contract(loader, state.phase)
        state = evolve(state, artifact_contract_hash=digest)
    row = Operation(id=str(identifier), snapshot_id=str(snapshot.snapshot_id), status=state.status.value, state=state.model_dump(mode="json"))
    session.add(row); session.flush()
    session.add(WorkItem(id=str(uuid4()), operation_id=row.id, session_id=str(session_id), phase=1, status="pending", checkpoint={}))
    event(session, state, "operation_created", {"batch": request.execution_kind, "requires_static_scan": False,
        "artifact_gate_available": state.artifact_contract_hash is not None, "stage_completed": False})
    session.flush()
    return row


@dataclass(frozen=True)
class Lease:
    operation_id: str
    work_id: str
    owner: str
    generation: int


def claim(session, identifier, clock=utcnow):
    row = session.scalar(select(Operation).where(Operation.id == str(identifier)).with_for_update())
    if row is None:
        raise AgentError("operation_not_found")
    state = read(row)
    if state.status not in {OperationStatus.queued, OperationStatus.running}:
        return None
    work = session.scalar(select(WorkItem).where(WorkItem.operation_id == row.id, WorkItem.phase == int(state.phase)).with_for_update())
    current = clock()
    expired = work.status == "running" and work.lease_until and utc(work.lease_until) <= utc(current)
    if work.status != "pending" and not expired:
        return None
    if expired:
        work.recoveries += 1
        event(session, state, "lease_expired", {
            "recovery": work.recoveries, "limit": state.request.policy.max_recoveries,
            "checkpoint_preserved": bool(work.checkpoint), "budgets_reset": False,
        })
        if work.recoveries > state.request.policy.max_recoveries:
            work.status, work.owner, work.lease_until = "failed", None, None
            save(row, evolve(state, status=OperationStatus.failed, error_code="work_recovery_exhausted"))
            event(session, read(row), "execution_failed", {"error_code": "work_recovery_exhausted"})
            return None
    changed = session.execute(update(Operation).where(Operation.id == row.id, Operation.updated_at == row.updated_at)
        .values(updated_at=current).execution_options(synchronize_session=False)).rowcount
    if changed != 1:
        raise AgentError("operation_admission_conflict", retryable=True)
    work.status, work.owner, work.generation = "running", str(uuid4()), work.generation + 1
    work.lease_until = current + timedelta(seconds=lease_seconds(state.request.policy))
    work.started_at = work.started_at or current
    save(row, evolve(state, status=OperationStatus.running))
    session.flush()
    return Lease(row.id, work.id, work.owner, work.generation)


def fence(session, lease, clock=utcnow):
    # The artifact transaction may already contain a WorkItem identity loaded
    # before a model request. FOR UPDATE alone does not refresh ORM attributes.
    row = session.scalar(select(Operation).where(Operation.id == lease.operation_id)
        .with_for_update().execution_options(populate_existing=True))
    work = session.scalar(select(WorkItem).where(WorkItem.id == lease.work_id)
        .with_for_update().execution_options(populate_existing=True))
    if (row is None or work is None or work.operation_id != lease.operation_id or work.owner != lease.owner
            or work.generation != lease.generation or work.status != "running" or not work.lease_until
            or utc(work.lease_until) <= utc(clock()) or row.status not in {"running", "paused"}):
        raise LeaseLost()
    return row, work


def reserve_model_attempt(factory, lease):
    with factory.begin() as session:
        row, _ = fence(session, lease)
        state = read(row)
        if state.status != OperationStatus.running:
            raise ExecutionStopped()
        if state.model_attempts >= state.request.policy.max_model_attempts:
            raise AgentError("model_attempt_budget_exhausted")
        save(row, evolve(state, model_attempts=state.model_attempts + 1))
        event(session, state, "model_attempt_reserved", {"attempt": state.model_attempts + 1})


def control(session, identifier, action):
    row = session.scalar(select(Operation).where(Operation.id == str(identifier)).with_for_update())
    if row is None:
        raise AgentError("operation_not_found")
    state = read(row)
    if action == "pause" and state.status in {OperationStatus.queued, OperationStatus.running}:
        target = OperationStatus.paused
    elif action == "resume" and state.status == OperationStatus.paused:
        if state.error_code == "artifact_contract_failed":
            raise AgentError("artifact_manual_intervention_required")
        work = session.scalar(select(WorkItem).where(WorkItem.operation_id == row.id, WorkItem.phase == int(state.phase)))
        if work.status == "paused":
            raise AgentError("recon_manual_intervention_required")
        target = OperationStatus(work.status) if work.status in {"awaiting_artifact_validation", "artifacts_validated", "phase_1_completed", "phase_2_completed", "phase_3_completed", "phase_3_completed_with_gaps"} else OperationStatus.running
    elif action == "cancel" and state.status in {OperationStatus.queued, OperationStatus.running, OperationStatus.paused,
            OperationStatus.awaiting_artifact_validation, OperationStatus.artifacts_validated, OperationStatus.phase_1_completed, OperationStatus.phase_2_completed, OperationStatus.phase_3_completed, OperationStatus.phase_3_completed_with_gaps}:
        target = OperationStatus.cancelled
        for work in session.scalars(select(WorkItem).where(WorkItem.operation_id == row.id)):
            work.status, work.owner, work.lease_until = "cancelled", None, None
            work.generation += 1
    else:
        raise AgentError("operation_control_invalid")
    save(row, evolve(state, status=target))
    event(session, read(row), "operation_" + action)
    return row
