from uuid import UUID

from pydantic import Field, model_validator

from .contracts import Contract, R0Input, R0Result, RunStatus, Stage, StageOutput
from .errors import V2Error


TRANSITIONS = {
    RunStatus.queued: {RunStatus.running, RunStatus.cancelled, RunStatus.failed},
    RunStatus.running: {RunStatus.completed, RunStatus.paused, RunStatus.incomplete,
                        RunStatus.failed, RunStatus.cancelled},
    RunStatus.paused: {RunStatus.running, RunStatus.cancelled, RunStatus.failed},
    RunStatus.incomplete: set(), RunStatus.completed: set(),
    RunStatus.failed: set(), RunStatus.cancelled: set(),
}


class AuditState(Contract):
    schema_version: str = Field(default="1.0", pattern=r"^1\.0$")
    run_id: UUID
    trace_id: UUID
    engine_version: str = Field(default="v2", pattern=r"^v2$")
    model_id: str = Field(default="v2-r0-contract-mock", pattern=r"^v2-r0-contract-mock$")
    request: R0Input
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    status: RunStatus = RunStatus.queued
    stage: Stage = Stage.r0
    revision: int = Field(default=0, ge=0)
    model_calls: int = Field(default=0, ge=0)
    evidence_ids: tuple[UUID, ...] = Field(default=(), max_length=8)
    result: StageOutput[R0Result] | None = None
    error_code: str | None = Field(default=None, pattern=r"^[a-z_]{1,64}$")

    @model_validator(mode="after")
    def consistent(self):
        if self.stage != Stage.r0:
            raise ValueError("Only the R0 contract stage is executable.")
        if self.model_calls > self.request.policy.max_model_calls:
            raise ValueError("Model budget exceeded.")
        if self.status == RunStatus.completed and self.result is None:
            raise ValueError("Completion requires a validated result.")
        if self.result is not None:
            result = self.result
            if (result.run_id != self.run_id or result.snapshot_id != self.request.snapshot_id
                    or result.stage != self.stage or not result.simulation
                    or set(result.payload.evidence_ids) - set(self.evidence_ids)):
                raise ValueError("Result does not belong to this state.")
        if self.status == RunStatus.failed and self.error_code is None:
            raise ValueError("Failure requires a safe error code.")
        return self


def evolve(state: AuditState, **changes) -> AuditState:
    """Unlike model_copy(update=...), all updates are fully revalidated."""
    return AuditState.model_validate({**state.model_dump(), **changes})


def transition(state: AuditState, target: RunStatus, **changes) -> AuditState:
    if target not in TRANSITIONS[state.status]:
        raise V2Error("invalid_state_transition")
    return evolve(state, status=target, revision=state.revision + 1, **changes)
