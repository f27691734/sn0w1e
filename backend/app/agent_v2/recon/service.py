from uuid import UUID, uuid4

from sqlalchemy import func, select

from ..contracts import EventDetail, EventKind, RunStatus, Stage, StageOutput
from ..errors import V2Error
from ..events import record
from ..models import AuditRun, GitCommitRecord, GitHistory
from ..service import read_state, save_state
from ..state import TRANSITIONS
from .contracts import GitSummary, ReconInput, ReconResult, ReconState
from .orchestrator import ReconOrchestrator
from .profile import publish_profile
from .tools import ReconTools


def change(state, status, **changes):
    if status not in TRANSITIONS[state.status]:
        raise V2Error("invalid_state_transition")
    return ReconState.model_validate({**state.model_dump(), **changes, "status": status, "revision": state.revision + 1})


def create_recon_run(session, metadata, request: ReconInput):
    request = ReconInput.model_validate(request)
    snapshot = metadata.snapshot(request.snapshot_id)
    if snapshot.snapshot_id != request.snapshot_id:
        raise V2Error("snapshot_scope_invalid")
    state = ReconState(run_id=uuid4(), trace_id=uuid4(), request=request, snapshot_sha256=snapshot.sha256)
    row = AuditRun(id=str(state.run_id), snapshot_id=str(request.snapshot_id), status=state.status.value,
                   state=state.model_dump(mode="json"))
    session.add(row); session.flush()
    record(session, state, EventKind.created)
    return row


def summary(session, history):
    counts = dict(session.execute(select(GitCommitRecord.status, func.count()).where(
        GitCommitRecord.history_id == history.id).group_by(GitCommitRecord.status)).all())
    return GitSummary(history_id=history.id, source_id=history.source_id, status=history.status,
        planned=history.planned, processed=counts.get("completed", 0) + counts.get("failed", 0),
        failed=counts.get("failed", 0), inventory_complete=bool(history.inventory),
        shallow=history.inventory.get("shallow", False), limitations=tuple(history.limitations))


def run_recon_batch(session, run_id: UUID, metadata, git_factory, batch_size=100):
    """Local R1 batch ledger. Not a LangGraph checkpoint/production worker."""
    if not 1 <= batch_size <= 100:
        raise V2Error("git_batch_size_invalid")
    row = session.scalar(select(AuditRun).where(AuditRun.id == str(run_id)).with_for_update())
    if row is None:
        raise V2Error("run_not_found")
    state = read_state(row)
    if not isinstance(state, ReconState):
        raise V2Error("wrong_execution_stage")
    if state.status not in {RunStatus.queued, RunStatus.paused}:
        raise V2Error("run_not_runnable")
    previous = state.status
    state = change(state, RunStatus.running)
    save_state(row, state)
    record(session, state, EventKind.transition, EventDetail(previous=previous, current=state.status))
    emit = lambda kind, detail: record(session, state, kind, detail)
    tools = ReconTools(metadata, None, emit)
    try:
        if metadata.snapshot(state.request.snapshot_id).sha256 != state.snapshot_sha256:
            raise V2Error("snapshot_changed")
        history = session.scalar(select(GitHistory).where(GitHistory.run_id == row.id))
        if history is None:
            ReconOrchestrator(session, tools, git_factory).initialize(state)
            history = session.scalar(select(GitHistory).where(GitHistory.run_id == row.id))
        pending = session.scalars(select(GitCommitRecord).where(GitCommitRecord.history_id == history.id,
            GitCommitRecord.status == "pending").order_by(GitCommitRecord.id).limit(batch_size)).all()
        if pending:
            tools.git_factory = lambda: git_factory(history.source_id, state.snapshot_sha256)
        for commit in pending:
            try:
                result = tools.call("git_commit", commit.oid)
                if result.oid != commit.oid:
                    raise V2Error("git_commit_scope_invalid")
                commit.data, commit.status = result.model_dump(mode="json"), "completed"
            except V2Error as exc:
                commit.status, commit.error_code = "failed", exc.code
        session.flush()
        remaining = session.scalar(select(func.count()).select_from(GitCommitRecord).where(
            GitCommitRecord.history_id == history.id, GitCommitRecord.status == "pending"))
        if remaining:
            state = change(state, RunStatus.paused)
        else:
            if history.status == "running":
                snapshot = summary(session, history)
                if snapshot.failed or snapshot.shallow:
                    history.status = "incomplete"
                    history.limitations = [*history.limitations, *( ["shallow_history"] if snapshot.shallow else []),
                                           *( ["commit_metadata_failed"] if snapshot.failed else [])]
                else:
                    history.status = "completed"
            profile = publish_profile(session, state, summary(session, history))
            result = StageOutput[ReconResult](run_id=state.run_id, snapshot_id=state.request.snapshot_id,
                stage=Stage.recon, simulation=False, payload=ReconResult(profile_version_id=profile.version_id))
            target = RunStatus.incomplete if history.status == "incomplete" else RunStatus.completed
            state = change(state, target, result=result)
            record(session, state, EventKind.validated, EventDetail(operation="profile"))
        record(session, state, EventKind.transition, EventDetail(previous=RunStatus.running, current=state.status))
    except Exception as exc:
        code = exc.code if isinstance(exc, V2Error) else "recon_execution_failed"
        state = change(state, RunStatus.failed, error_code=code, result=None)
        record(session, state, EventKind.failed, EventDetail(error_code=code))
    save_state(row, state)
    session.flush()
    return row
