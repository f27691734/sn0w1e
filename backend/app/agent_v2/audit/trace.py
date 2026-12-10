import json

from sqlalchemy import select

from ..models import AuditRun, AuditTrace
from ..service import read_state, save_state
from .tasks import evolve

MAX_TRACE_BYTES = 2 * 1024 * 1024


def recorder(session, task, model):
    def write(kind, payload):
        # No trace exists unless the run's explicit switch was enabled. Headers
        # are never captured. Persist only the cleaned request/response content.
        run = session.get(AuditRun, task.run_id)
        state = read_state(run)
        if not state.request.trace_enabled:
            return
        clean = model.clean(payload)
        size = len(json.dumps(clean, ensure_ascii=False).encode())
        # Admission/final fencing serializes final run state updates. The worker
        # refreshes trace totals under the run lock before committing (runtime).
        session.info.setdefault("v2_trace_pending", []).append((task.id, kind, clean, size))
    return write


def flush_traces(session, run):
    state = read_state(run)
    for task_id, kind, clean, size in session.info.pop("v2_trace_pending", []):
        if size + state.trace_bytes > MAX_TRACE_BYTES:
            state = evolve(state, trace_truncated=True)
            continue
        session.add(AuditTrace(run_id=run.id, task_id=task_id, kind=kind, payload=clean, size_bytes=size))
        state = evolve(state, trace_bytes=state.trace_bytes + size)
    save_state(run, state)
