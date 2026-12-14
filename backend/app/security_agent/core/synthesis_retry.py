"""Retry the main session only, never a failed child or a rejected artifact."""
from .context_manager import encoded_size, reduce_history


def _can_reduce(work):
    """Avoid offering an identical retry for an irreducible prompt."""
    try:
        record = work.checkpoint["records"][-1]["checkpoint"]
        messages = list(record["channel_values"]["session"]["messages"])
        before = encoded_size(messages)
        return reduce_history(messages, before, before - 1, None) < before
    except (KeyError, IndexError, TypeError, ValueError):
        return False


MODEL_FAILURES = frozenset({
    "model_request_failed", "model_context_budget_exhausted",
    "model_action_invalid", "model_response_invalid",
})


def available(state, work, failure=None):
    submission_retry = (
        state.error_code == "stage_submission_invalid"
        and work and work.checkpoint
        and (int(state.phase) != 1 or work.recon_state.get("profile"))
        and not work.artifact_state.get("repair_count")
    )
    if not (
        work and work.status == "failed" and state.status == "failed"
        and (submission_retry or state.error_code in MODEL_FAILURES)
        and not work.artifact_state.get("blocked")
        and state.model_attempts < state.request.policy.max_model_attempts
        and work.active_seconds < state.request.policy.max_session_seconds
    ):
        return False
    if state.error_code == "model_context_budget_exhausted":
        # New preflight failures already exhausted the safe reductions. The
        # persisted checkpoint predates that attempt, so inspecting it alone
        # would offer a retry loop without consuming a model attempt.
        if (failure or {}).get("cause") == "context_limit" or not _can_reduce(work):
            return False
    phase = int(state.phase)
    if phase == 1:
        tasks = work.recon_state.get("tasks", [])
        return bool(tasks and all(
            task["status"] == "complete" and task.get("observations") for task in tasks
        ))
    data = work.threat_state if phase == 2 else work.audit_state
    if not data or data.get("task_checkpoint") or data.get("phase_completed"):
        return False
    ready = data.get("context") if phase == 2 else data.get("plan_frozen")
    return bool(ready and all(
        task["status"] == "complete" for task in data.get("tasks", [])
    ))
