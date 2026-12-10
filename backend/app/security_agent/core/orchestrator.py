"""Fenced graph turns and artifact gates; no automatic product-phase execution."""
import time

from ..artifacts.contracts import ArtifactContractError
from ..artifacts.store import ArtifactStore
from ..artifacts.workspace import ArtifactWorkspace
from ..gateways.repository_gateway import RepositoryGateway
from ..models import Operation, WorkItem
from ..observability.events import EventBuffer
from ..tools.artifact_tools import attach_artifact_tools
from ..tools.repository_tools import core_tools
from .errors import AgentError, ExecutionStopped, LeaseLost
from .operation import claim, fence, read, reserve_model_attempt, save
from .skill_loader import SkillLoader
from .stage_executor import StageExecutor
from .state import OperationStatus, evolve


def execute(factory, lease, storage, model, loader=None, registry_factory=core_tools, artifact_store=None):
    started = time.monotonic()
    loader = loader or SkillLoader()
    store = artifact_store or ArtifactStore()
    with factory() as reading:
        op, previous_work = reading.get(Operation, lease.operation_id), reading.get(WorkItem, lease.work_id)
        state, checkpoint, active_seconds = read(op), previous_work.checkpoint, previous_work.active_seconds
        previous_artifacts = previous_work.artifact_state
    buffer = EventBuffer(state, model)

    def active():
        if active_seconds + time.monotonic() - started > state.request.policy.max_session_seconds:
            raise AgentError("session_time_budget_exhausted")
        with factory() as checking:
            row = checking.get(Operation, lease.operation_id)
            if row.status == "cancelled":
                raise LeaseLost()

    session = factory()
    try:
        repository = RepositoryGateway(session, storage)
        repository.verify(state.snapshot_id, state.snapshot_sha256, check=active)
        tools = registry_factory(repository, state, loader)
        current_work = session.get(WorkItem, lease.work_id)
        workspace = None
        if state.artifact_contract_hash:
            workspace = ArtifactWorkspace(session, store, state, current_work, loader)
            tools = attach_artifact_tools(tools, workspace)
        executor = StageExecutor(state, model, tools, loader,
            lambda: (active(), reserve_model_attempt(factory, lease)), buffer.observe, active, workspace)
        result, checkpoint = executor.step(checkpoint)
        outcome, error, manifest_id = "pending", None, None
        if result.submission and workspace:
            try:
                manifest = workspace.validate_submission(result.submission)
                outcome, manifest_id = "artifacts_validated", manifest.id
                buffer.observe("artifact_manifest_validated", {"manifest_id": str(manifest.id),
                    "validation_scope": manifest.validation_scope, "stage_completed": False})
            except ArtifactContractError as exc:
                prompt = workspace.repair(exc)
                buffer.observe("artifact_contract_rejected", {"errors": exc.errors,
                    "repair_count": workspace.execution.repair_count, "blocked": workspace.execution.blocked})
                if workspace.execution.blocked:
                    outcome, error = "paused", "artifact_contract_failed"
                else:
                    checkpoint = executor.repair_checkpoint(checkpoint, prompt)
        elif result.submission:
            outcome = "awaiting_artifact_validation"
        if workspace:
            repository.verify(state.snapshot_id, state.snapshot_sha256, check=active)
        # Files are immutable, unique revisions. Row writes, graph checkpoint,
        # artifact state and events commit together only under the current fence.
        row, work = fence(session, lease)
        current = read(row)
        work.checkpoint = checkpoint
        work.active_seconds += time.monotonic() - started
        work.owner, work.lease_until, work.status = None, None, outcome
        if workspace:
            workspace.save()
        status = current.status
        if outcome == "paused":
            status = OperationStatus.paused
        elif current.status != OperationStatus.paused and outcome != "pending":
            status = OperationStatus(outcome)
        updates = {"status": status, "trace_bytes": buffer.size, "trace_truncated": buffer.truncated}
        if manifest_id:
            updates["artifact_manifest_id"] = manifest_id
        if error:
            updates["error_code"] = error
        save(row, evolve(current, **updates))
        buffer.observe("checkpoint_saved", {"iteration": result.iterations, "tools_used": result.tools_used,
            "stage_completed": False, "artifact_state": outcome})
        buffer.flush(session)
        session.commit()
        store.staged.clear()
    except (LeaseLost, ExecutionStopped) as exc:
        session.rollback(); store.rollback()
        if isinstance(exc, ExecutionStopped):
            with factory.begin() as updating:
                _, work = fence(updating, lease)
                work.status, work.owner, work.lease_until = "pending", None, None
    except Exception as exc:
        session.rollback(); store.rollback()
        code = exc.code if isinstance(exc, AgentError) else "core_execution_failed"
        try:
            with factory.begin() as updating:
                row, work = fence(updating, lease)
                repairing = bool(state.artifact_contract_hash and previous_artifacts.get("repair_count"))
                work.status, work.owner, work.lease_until = "paused" if repairing else "failed", None, None
                work.active_seconds += time.monotonic() - started
                if repairing:
                    data = dict(work.artifact_state)
                    data["blocked"] = True
                    data["issues"] = [*data.get("issues", []), {"path": "stages/phase-"+str(int(state.phase)), "code": code}]
                    work.artifact_state = data
                save(row, evolve(read(row), status=OperationStatus.paused if repairing else OperationStatus.failed,
                    error_code="artifact_contract_failed" if repairing else code,
                    trace_bytes=buffer.size, trace_truncated=buffer.truncated))
                buffer.observe("execution_failed", {"error_code": code, "artifacts_preserved": True})
                buffer.flush(updating)
        except LeaseLost:
            pass
    finally:
        session.close()


def step(factory, identifier, storage, model, **options):
    with factory.begin() as session:
        lease = claim(session, identifier)
    if lease:
        execute(factory, lease, storage, model, **options)
    with factory() as session:
        return read(session.get(Operation, str(identifier)))
