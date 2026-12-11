"""Resume only failed Phase 1 model I/O after every child task has succeeded."""


def available(state, work):
    tasks = work.recon_state.get("tasks", []) if work else []
    return bool(
        state.status == "failed"
        and state.error_code == "model_request_failed"
        and int(state.phase) == 1
        and work
        and work.status == "failed"
        and tasks
        and all(t["status"] == "complete" and t.get("observations") for t in tasks)
        and not work.artifact_state.get("blocked")
        and state.model_attempts < state.request.policy.max_model_attempts
        and work.active_seconds < state.request.policy.max_session_seconds
    )
