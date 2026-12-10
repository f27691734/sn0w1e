from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from .contracts import EventDetail, EventKind, R0Input, RunStatus
from .errors import V2Error
from .events import record
from .evidence import EvidenceStore
from .gateways.ports import ModelPort, RepositoryPort
from .models import AuditRun, now
from .orchestrator import R0Orchestrator
from .state import AuditState, transition
from .recon.contracts import ReconState
from .threat_model.contracts import ThreatModelState
from .baseline.contracts import BaselineState
from .audit.contracts import ProjectAuditState


def read_state(row: AuditRun) -> AuditState | ReconState | ThreatModelState | BaselineState:
    schema = {"recon": ReconState, "threat_model": ThreatModelState, "baseline": BaselineState,
              "project_audit": ProjectAuditState}.get(row.state.get("stage"), AuditState)
    state = schema.model_validate(row.state)
    snapshot_id = state.snapshot_id if isinstance(state, (ThreatModelState, BaselineState, ProjectAuditState)) else state.request.snapshot_id
    if (str(state.run_id) != row.id or str(snapshot_id) != row.snapshot_id
            or state.status != row.status):
        raise V2Error("stored_state_invalid")
    return state


def save_state(row: AuditRun, state: AuditState):
    row.state = state.model_dump(mode="json")
    row.status = state.status.value
    row.updated_at = now()


def create_run(session: Session, repository: RepositoryPort, request: R0Input) -> AuditRun:
    request = R0Input.model_validate(request)
    snapshot = repository.snapshot(request.snapshot_id)
    if snapshot.snapshot_id != request.snapshot_id:
        raise V2Error("snapshot_scope_invalid")
    state = AuditState(run_id=uuid4(), trace_id=uuid4(), request=request, snapshot_sha256=snapshot.sha256)
    row = AuditRun(id=str(state.run_id), snapshot_id=str(request.snapshot_id),
                   status=state.status.value, state=state.model_dump(mode="json"))
    session.add(row)
    session.flush()
    record(session, state, EventKind.created)
    return row


def simulate_run(session: Session, run_id: UUID, repository: RepositoryPort, model: ModelPort) -> AuditRun:
    """Caller owns the transaction. Local simulation only, not a durable worker."""
    row = session.scalar(select(AuditRun).where(AuditRun.id == str(run_id)).with_for_update())
    if row is None:
        raise V2Error("run_not_found")
    state = read_state(row)
    if not isinstance(state, AuditState):
        raise V2Error("wrong_execution_stage")
    if state.status != RunStatus.queued:
        raise V2Error("run_not_queued")
    state = transition(state, RunStatus.running)
    save_state(row, state)
    record(session, state, EventKind.transition, EventDetail(previous=RunStatus.queued, current=state.status))
    evidence = EvidenceStore(session, repository)
    runner = R0Orchestrator(model, evidence, lambda s, kind, detail: record(session, s, kind, detail))
    try:
        snapshot = repository.snapshot(state.request.snapshot_id)
        if snapshot.sha256 != state.snapshot_sha256:
            raise V2Error("snapshot_changed")
        finished = runner.run(state)
        state = transition(finished, RunStatus.completed)
        record(session, state, EventKind.transition, EventDetail(previous=RunStatus.running, current=state.status))
    except Exception as exc:
        code = exc.code if isinstance(exc, V2Error) else "contract_execution_failed"
        state = transition(runner.current or state, RunStatus.failed, result=None, error_code=code)
        record(session, state, EventKind.failed, EventDetail(current=state.status, error_code=code))
    save_state(row, state)
    session.flush()
    return row
