"""Fenced graph turns and artifact gates; no automatic product-phase execution."""
import time
from billiard.exceptions import SoftTimeLimitExceeded
from sqlalchemy.exc import SQLAlchemyError

from ..artifacts.contracts import ArtifactContractError
from ..artifacts.store import ArtifactStore
from ..artifacts.workspace import ArtifactWorkspace
from ..gateways.repository_gateway import RepositoryGateway
from ..models import Operation, WorkItem
from ..observability.events import EventBuffer, event
from ..tools.artifact_tools import attach_artifact_tools
from ..tools.repository_tools import core_tools
from .errors import AgentError, ExecutionStopped, LeaseLost, storage_error_code
from .operation import claim, fence, read, reserve_model_attempt, save
from .skill_loader import SkillLoader
from .stage_executor import StageExecutor
from .state import OperationStatus, evolve
from ..phase1.contracts import ReconObservations
from ..phase1.workspace import ReconWorkspace
from ..phase1.tools import attach_recon_tools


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

    def live_progress(payload):
        # Separate, fenced transaction so another API process can see progress
        # before a slow model finishes. Never expose text or tool arguments.
        active()
        with factory.begin() as updating:
            row, _ = fence(updating, lease)
            if row.status != "running":
                raise ExecutionStopped()
            event(updating, buffer.state, "model_stream_progress", {
                key: payload[key] for key in (
                    "chunks", "content_chars", "tool_calls", "elapsed_ms", "first_chunk_ms"
                ) if type(payload.get(key)) is int
            })

    buffer.live = live_progress
    session = factory()
    try:
        repository = RepositoryGateway(session, storage)
        repository.verify(state.snapshot_id, state.snapshot_sha256, check=active)
        tools = registry_factory(repository, state, loader)
        current_work = session.get(WorkItem, lease.work_id)
        workspace = None
        recon = None
        task = None
        preparing = False
        threat = None
        audit = None
        if state.artifact_contract_hash:
            workspace = ArtifactWorkspace(session, store, state, current_work, loader)
        if int(state.phase) == 1 and state.request.execution_kind in {"information_collection", "threat_surface", "full_audit"}:
            preparing = not current_work.recon_state
            recon = ReconWorkspace(workspace, repository, active)
            recon.prepare()
            task = recon.active_task()
        outcome, error, manifest_id = "pending", None, None
        if int(state.phase) == 3:
            from ..phase3.execution import turn
            checkpoint,outcome,error,manifest_id,audit=turn(state,current_work,workspace,repository,model,loader,
                lambda:(active(),reserve_model_attempt(factory,lease)),active,buffer)
        elif int(state.phase) == 2:
            from ..phase2.execution import turn
            checkpoint, outcome, error, manifest_id, threat = turn(state, current_work, workspace, tools, model, loader,
                lambda: (active(), reserve_model_attempt(factory, lease)), active, buffer)
        elif preparing:
            checkpoint = {}
            buffer.observe("recon_catalogue_prepared", {"assets": len(recon.cache()["files"]),
                "tasks": len(recon.state.tasks), "model_call_deferred": True})
        elif task:
            scoped = state.model_copy(update={"session_id": task.session_id})
            buffer.state = scoped
            task = recon.task_update(task, status="running")
            tools = attach_recon_tools(tools, recon, task)
            def reserve_task():
                active()
                reserve_model_attempt(factory, lease)
                current = next(row for row in recon.state.tasks if row.task_id == task.task_id)
                recon.task_update(current, model_attempts=current.model_attempts + 1)
            executor = StageExecutor(scoped, model, tools, loader,
                reserve_task, buffer.observe, active,
                output_schema=ReconObservations, task_context={"task_id": str(task.task_id), "category": task.category,
                    "metadata_records": task.end-task.first})
            try:
                result, checkpoint = executor.step(checkpoint)
                if result.structured_output:
                    try:
                        recon.accept_task(task, result.structured_output)
                    except AgentError as rejected:
                        from ..phase1.repair import repair_submission
                        repaired=repair_submission(recon,task,executor,checkpoint,rejected,buffer.observe)
                        if repaired is None:raise
                        checkpoint=repaired
                    else:
                        checkpoint = {}
                        buffer.observe("recon_task_completed", {"task_id": str(task.task_id),
                            "completed": len(recon.state.completed_task_ids), "total": len(recon.state.tasks)})
            except (LeaseLost, ExecutionStopped):
                raise
            except AgentError as exc:
                if "budget_exhausted" in exc.code:
                    outcome, error = "paused", exc.code
                else:
                    validation_errors=getattr(exc,'validation_errors',()) or (({'path':'source_reference_ids','type':exc.code},) if exc.code in {'recon_source_not_disclosed','recon_source_not_authorized','recon_task_source_scope_invalid'} else ())
                    recon.task_update(task, status="failed", error_code=exc.code, validation_errors=validation_errors)
                    checkpoint = {}
                    buffer.observe("recon_task_failed", {"task_id": str(task.task_id), "error_code": exc.code,
                        "other_tasks_continue": True, "validation_errors":validation_errors})
        elif recon and any(t.status != "complete" for t in recon.state.tasks):
            outcome, error = "paused", "recon_tasks_incomplete"
            buffer.observe("recon_collection_blocked", {"error_code": error})
        else:
            if workspace:
                tools = attach_artifact_tools(tools, workspace)
            if recon:
                tools = attach_recon_tools(tools, recon)
            executor = StageExecutor(state, model, tools, loader,
                lambda: (active(), reserve_model_attempt(factory, lease)), buffer.observe, active, workspace)
            result, checkpoint = executor.step(checkpoint)
            if result.submission and workspace:
                try:
                    if recon:
                        manifest = recon.validate_documents(result.submission, buffer.observe)
                    else:
                        manifest = workspace.validate_submission(result.submission)
                    outcome, manifest_id = "phase_1_completed" if recon else "artifacts_validated", manifest.id
                    if recon:
                        recon.update(phase_completed=True)
                    buffer.observe("artifact_manifest_validated", {"manifest_id": str(manifest.id),
                        "validation_scope": "information_collection" if recon else manifest.validation_scope,
                        "stage_completed": recon is not None, "vulnerability_audit_performed": False})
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
        if recon:
            recon.save()
        if threat:
            threat.save()
        if audit:
            audit.save()
        status = current.status
        if outcome == "paused":
            status = OperationStatus.paused
        elif current.status != OperationStatus.paused and outcome != "pending":
            status = OperationStatus(outcome)
        buffer.rotate(session)
        updates = {"status": status, "trace_bytes": buffer.size, "trace_truncated": buffer.truncated}
        if manifest_id:
            updates["artifact_manifest_id"] = manifest_id
        if error:
            updates["error_code"] = error
        save(row, evolve(current, **updates))
        buffer.observe("checkpoint_saved", {**buffer.turn,
            "has_model_turn": bool(buffer.turn),
            "stage_completed": outcome in {"phase_1_completed", "phase_2_completed", "phase_3_completed", "phase_3_completed_with_gaps"}, "artifact_state": outcome})
        buffer.flush(session)
        session.commit()
        store.staged.clear()
    except (LeaseLost, ExecutionStopped) as exc:
        session.rollback(); store.rollback()
        if isinstance(exc, ExecutionStopped):
            try:
                with factory.begin() as updating:
                    _, work = fence(updating, lease)
                    work.status, work.owner, work.lease_until = "pending", None, None
            except LeaseLost:
                pass  # Cancellation or a new owner superseded the pause.
    except Exception as exc:
        session.rollback(); store.rollback()
        code = exc.code if isinstance(exc, AgentError) else "core_execution_failed"
        if isinstance(exc, OSError):
            code = storage_error_code(exc)
        elif isinstance(exc, SQLAlchemyError):
            code = "database_operation_failed"
        elif isinstance(exc, SoftTimeLimitExceeded):
            code = "worker_soft_timeout"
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
                buffer.rotate(updating)
                save(row, evolve(read(row), status=OperationStatus.paused if repairing else OperationStatus.failed,
                    error_code="artifact_contract_failed" if repairing else code,
                    trace_bytes=buffer.size, trace_truncated=buffer.truncated))
                buffer.observe("execution_failed", {
                    "error_code": code, "artifacts_preserved": True,
                    "cleanup_pending": bool(store.staged), "checkpoint_preserved": bool(work.checkpoint),
                })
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
    from ..phase2.transition import advance_pipeline
    advance_pipeline(factory, identifier, options.get("artifact_store") or ArtifactStore(), options.get("loader"))
    with factory() as session:
        return read(session.get(Operation, str(identifier)))
