from uuid import UUID, uuid4

from sqlalchemy import select

from ..contracts import EventDetail, EventKind, RunStatus, Stage, StageOutput
from ..errors import V2Error
from ..events import record
from ..evidence import EvidenceStore
from ..models import AuditRun, ThreatModelVersion, CoverageFile
from ..service import read_state, save_state
from ..state import TRANSITIONS
from ..threat_model.context import SharedThreatContext
from ..threat_model.contracts import ThreatContextRequest
from .contracts import BaselineInput, BaselineResult, BaselineState
from .coverage import metrics, refresh_file
from .orchestrator import BaselineOrchestrator
from .planning import plan
from .scheduler import next_unit


def pinned_model(session, repository, identifier):
    row = session.get(ThreatModelVersion, str(identifier))
    if row is None:
        raise V2Error("threat_model_not_found")
    return SharedThreatContext(session, repository).get(ThreatContextRequest(
        version_id=identifier, snapshot_id=UUID(row.snapshot_id), profile_version_id=UUID(row.profile_id)))


def change(state, **changes):
    status = changes.get("status", state.status)
    if status != state.status and status not in TRANSITIONS[state.status]:
        raise V2Error("invalid_state_transition")
    return BaselineState.model_validate({**state.model_dump(), **changes, "revision": state.revision + 1})


def create_baseline_run(session, repository, model_gateway, request: BaselineInput):
    request = BaselineInput.model_validate(request)
    threat = pinned_model(session, repository, request.threat_model_version_id)
    state = BaselineState(run_id=uuid4(), trace_id=uuid4(), request=request, identity=model_gateway.identity,
        snapshot_id=threat.snapshot_id, snapshot_sha256=threat.snapshot_sha256, profile_version_id=threat.profile_version_id)
    row = AuditRun(id=str(state.run_id), snapshot_id=str(state.snapshot_id), status=state.status.value, state=state.model_dump(mode="json"))
    session.add(row); session.flush()
    record(session, state, EventKind.created)
    return row


def run_baseline_batch(session, run_id: UUID, repository, model_gateway, batch_units=20, trace=None):
    if not 1 <= batch_units <= 100:
        raise V2Error("baseline_batch_size_invalid")
    row = session.scalar(select(AuditRun).where(AuditRun.id == str(run_id)).with_for_update())
    if row is None:
        raise V2Error("run_not_found")
    state = read_state(row)
    if not isinstance(state, BaselineState):
        raise V2Error("wrong_execution_stage")
    if state.status not in {RunStatus.queued, RunStatus.paused}:
        raise V2Error("run_not_runnable")
    if state.identity != model_gateway.identity:
        raise V2Error("baseline_model_configuration_changed")
    previous = state.status
    state = change(state, status=RunStatus.running)
    save_state(row, state)
    record(session, state, EventKind.transition, EventDetail(previous=previous, current=state.status))
    try:
        threat = pinned_model(session, repository, state.request.threat_model_version_id)
        if threat.snapshot_id != state.snapshot_id or threat.profile_version_id != state.profile_version_id or threat.snapshot_sha256 != state.snapshot_sha256:
            raise V2Error("baseline_context_scope_invalid")
        with repository.verified_scope(state.snapshot_id):
            if not state.initialized:
                operation = uuid4()
                record(session, state, EventKind.requested, EventDetail(operation="coverage_plan", operation_id=operation))
                plan(session, state, threat, repository)
                state = change(state, initialized=True)
                record(session, state, EventKind.returned, EventDetail(operation="coverage_plan", operation_id=operation))
            evidence = EvidenceStore(session, repository)
            for _ in range(batch_units):
                if state.model_calls >= state.request.max_model_calls:
                    break
                task = next_unit(session, state)
                if task is None:
                    break
                unit, file = task
                # Reserve one bounded attempt, including failed/rejected requests.
                state = change(state, model_calls=state.model_calls + 1, dispatch_count=state.dispatch_count + 1)
                try:
                    identifier, result = BaselineOrchestrator(session, evidence, model_gateway, state,
                        lambda kind, detail: record(session, state, kind, detail), trace=trace).run(unit, file, threat)
                    unit.evidence_id, unit.result = str(identifier), result.model_dump(mode="json")
                    unit.status = "simulated" if state.identity.simulation else "reviewed"
                    if not result.simulation and any(check.assessment in {"concern", "needs_context"} for check in result.checks):
                        file.deep_required = True
                except V2Error as exc:
                    unit.status, unit.reason = "failed", exc.code
                session.flush()
                refresh_file(session, file, state.identity.simulation)
            progress = metrics(session, state)
            exhausted = progress.pending_units > 0 and state.model_calls >= state.request.max_model_calls
            if exhausted:
                for file in session.scalars(select(CoverageFile).where(CoverageFile.run_id == row.id, CoverageFile.status.in_(["pending", "partial"]))):
                    file.reason = "model_call_budget_exhausted"
            result = BaselineResult(simulation=state.identity.simulation,
                analysis_performed=not state.identity.simulation and bool(progress.reviewed_units or progress.empty_files), metrics=progress)
            output = StageOutput[BaselineResult](run_id=state.run_id, snapshot_id=state.snapshot_id,
                stage=Stage.baseline, simulation=state.identity.simulation, payload=result)
            if progress.pending_units and not exhausted:
                status = RunStatus.paused
            elif progress.blocked_files or progress.failed_files or progress.pending_units:
                status = RunStatus.incomplete
            else:
                status = RunStatus.completed
            state = change(state, status=status, result=output)
            record(session, state, EventKind.validated, EventDetail(operation="baseline_review"))
        record(session, state, EventKind.transition, EventDetail(previous=RunStatus.running, current=state.status))
    except Exception as exc:
        code = exc.code if isinstance(exc, V2Error) else "baseline_execution_failed"
        state = change(state, status=RunStatus.failed, result=None, error_code=code)
        record(session, state, EventKind.failed, EventDetail(error_code=code))
    save_state(row, state)
    session.flush()
    return row
