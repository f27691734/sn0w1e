from uuid import UUID, uuid4

from sqlalchemy import select

from ..contracts import EventDetail, EventKind, RunStatus, Stage, StageOutput
from ..errors import V2Error
from ..events import record
from ..evidence import EvidenceStore
from ..models import AuditRun, ThreatModelVersion
from ..service import read_state, save_state
from ..state import TRANSITIONS
from .context import load_profile
from .contracts import ThreatModel, ThreatModelInput, ThreatModelResult, ThreatModelState
from .orchestrator import ThreatModelOrchestrator


def change(state, status, **changes):
    if status not in TRANSITIONS[state.status]:
        raise V2Error("invalid_state_transition")
    return ThreatModelState.model_validate({**state.model_dump(), **changes, "status": status, "revision": state.revision + 1})


def validate_parent(session, request, profile):
    if request.parent_version_id:
        parent = session.get(ThreatModelVersion, str(request.parent_version_id))
        if parent is None or parent.project_id != str(profile.project_id):
            raise V2Error("threat_parent_scope_invalid")
        model = ThreatModel.model_validate(parent.model)
        if model.version_id != request.parent_version_id or model.project_id != profile.project_id:
            raise V2Error("threat_parent_scope_invalid")


def create_threat_run(session, repository, request: ThreatModelInput):
    request = ThreatModelInput.model_validate(request)
    profile = load_profile(session, request.profile_version_id)
    if repository.snapshot(profile.snapshot_id).sha256 != profile.snapshot_sha256:
        raise V2Error("snapshot_changed")
    validate_parent(session, request, profile)
    state = ThreatModelState(run_id=uuid4(), trace_id=uuid4(), request=request,
        snapshot_id=profile.snapshot_id, snapshot_sha256=profile.snapshot_sha256)
    row = AuditRun(id=str(state.run_id), snapshot_id=str(state.snapshot_id), status=state.status.value, state=state.model_dump(mode="json"))
    session.add(row); session.flush()
    record(session, state, EventKind.created)
    return row


def run_threat_model(session, run_id: UUID, repository, index):
    row = session.scalar(select(AuditRun).where(AuditRun.id == str(run_id)).with_for_update())
    if row is None:
        raise V2Error("run_not_found")
    state = read_state(row)
    if not isinstance(state, ThreatModelState):
        raise V2Error("wrong_execution_stage")
    if state.status != RunStatus.queued:
        raise V2Error("run_not_queued")
    state = change(state, RunStatus.running)
    save_state(row, state)
    record(session, state, EventKind.transition, EventDetail(previous=RunStatus.queued, current=state.status))
    try:
        profile = load_profile(session, state.request.profile_version_id)
        if profile.snapshot_id != state.snapshot_id or profile.snapshot_sha256 != state.snapshot_sha256:
            raise V2Error("threat_profile_scope_invalid")
        validate_parent(session, state.request, profile)
        with repository.verified_scope(state.snapshot_id):
            model = ThreatModelOrchestrator(session, index, EvidenceStore(session, repository), repository,
                lambda s, kind, detail: record(session, s, kind, detail)).run(state, profile)
        session.add(ThreatModelVersion(id=str(model.version_id), parent_id=str(model.parent_version_id) if model.parent_version_id else None,
            run_id=row.id, profile_id=str(profile.version_id), project_id=str(profile.project_id),
            snapshot_id=str(profile.snapshot_id), model=model.model_dump(mode="json")))
        session.flush()
        output = StageOutput[ThreatModelResult](run_id=state.run_id, snapshot_id=state.snapshot_id,
            stage=Stage.threat_model, simulation=False, payload=ThreatModelResult(version_id=model.version_id))
        state = change(state, RunStatus.incomplete if model.limitations else RunStatus.completed, result=output)
        record(session, state, EventKind.transition, EventDetail(previous=RunStatus.running, current=state.status))
    except Exception as exc:
        code = exc.code if isinstance(exc, V2Error) else "threat_model_execution_failed"
        state = change(state, RunStatus.failed, result=None, error_code=code)
        record(session, state, EventKind.failed, EventDetail(error_code=code))
    save_state(row, state)
    session.flush()
    return row
