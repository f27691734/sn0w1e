"""One leased graph turn; no static scanner and no automatic later stages."""
import time

from ..gateways.repository_gateway import RepositoryGateway
from ..models import Operation, WorkItem
from ..observability.events import EventBuffer
from ..tools.repository_tools import core_tools
from .errors import AgentError, ExecutionStopped, LeaseLost
from .operation import claim, fence, read, reserve_model_attempt, save
from .skill_loader import SkillLoader
from .stage_executor import StageExecutor
from .state import OperationStatus, evolve


def execute(factory, lease, storage, model, loader=None, registry_factory=core_tools):
    started = time.monotonic()
    loader = loader or SkillLoader()
    with factory() as session:
        op, work = session.get(Operation, lease.operation_id), session.get(WorkItem, lease.work_id)
        state, checkpoint, active_seconds = read(op), work.checkpoint, work.active_seconds
    buffer = EventBuffer(state, model)
    def active():
        if active_seconds + time.monotonic() - started > state.request.policy.max_session_seconds:
            raise AgentError("session_time_budget_exhausted")
        with factory() as checking:
            row = checking.get(Operation, lease.operation_id)
            if row.status == "cancelled":
                raise LeaseLost()
    try:
        with factory() as session:
            repository = RepositoryGateway(session, storage)
            repository.verify(state.snapshot_id, state.snapshot_sha256, check=active)
            tools = registry_factory(repository, state, loader)
            executor = StageExecutor(state, model, tools, loader,
                lambda: (active(), reserve_model_attempt(factory, lease)), buffer.observe, active)
            result, checkpoint = executor.step(checkpoint)
        with factory.begin() as session:
            row, work = fence(session, lease)
            current = read(row)
            work.checkpoint = checkpoint
            work.active_seconds += time.monotonic() - started
            work.owner, work.lease_until = None, None
            if result.submission:
                work.status = "awaiting_artifact_validation"
                status = current.status if current.status == OperationStatus.paused else OperationStatus.awaiting_artifact_validation
            else:
                work.status, status = "pending", current.status
            save(row, evolve(current, status=status, trace_bytes=buffer.size, trace_truncated=buffer.truncated))
            buffer.observe("checkpoint_saved", {"iteration": result.iterations, "tools_used": result.tools_used,
                "stage_completed": False, "submission_requested": result.submission is not None})
            buffer.flush(session)
    except LeaseLost:
        return  # Cancellation or a newer lease owns the result; publish nothing.
    except ExecutionStopped:
        with factory.begin() as session:
            _, work = fence(session, lease)
            work.status, work.owner, work.lease_until = "pending", None, None
        return
    except Exception as exc:
        code = exc.code if isinstance(exc, AgentError) else "core_execution_failed"
        try:
            with factory.begin() as session:
                row, work = fence(session, lease)
                work.status, work.owner, work.lease_until = "failed", None, None
                work.active_seconds += time.monotonic() - started
                save(row, evolve(read(row), status=OperationStatus.failed, error_code=code,
                    trace_bytes=buffer.size, trace_truncated=buffer.truncated))
                buffer.observe("execution_failed", {"error_code": code})
                buffer.flush(session)
        except LeaseLost:
            return


def step(factory, identifier, storage, model, **options):
    with factory.begin() as session:
        lease = claim(session, identifier)
    if lease:
        execute(factory, lease, storage, model, **options)
    with factory() as session:
        return read(session.get(Operation, str(identifier)))
