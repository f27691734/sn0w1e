from enum import StrEnum
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, model_validator

from ..schemas.common import Contract, ModelIdentity, Phase, StageSubmission
from .config import ExecutionPolicy


class OperationStatus(StrEnum):
    queued = "queued"
    running = "running"
    paused = "paused"
    awaiting_artifact_validation = "awaiting_artifact_validation"
    artifacts_validated = "artifacts_validated"
    phase_1_completed = "phase_1_completed"
    phase_2_completed = "phase_2_completed"
    phase_3_completed = "phase_3_completed"
    phase_3_completed_with_gaps = "phase_3_completed_with_gaps"
    failed = "failed"
    cancelled = "cancelled"


class OperationRequest(Contract):
    snapshot_id: UUID
    task_description: str = Field(default="收集当前仓库的文件元数据，准备信息收集阶段产物。", min_length=1, max_length=4000)
    execution_mode: str = Field(default="simulation", pattern=r"^(simulation|model)$")
    execution_kind: str = Field(default="information_collection", pattern=r"^(core_probe|artifact_contract|information_collection|threat_surface|full_audit)$")
    policy: ExecutionPolicy = Field(default_factory=lambda: ExecutionPolicy(max_model_attempts=192,max_iterations=48,max_tool_calls=256,context_bytes=96000,max_session_seconds=7200))


class OperationState(Contract):
    schema_version: str = Field(default="1.0", pattern=r"^1\.0$")
    engine: str = Field(default="security_agent", pattern=r"^security_agent$")
    operation_id: UUID
    project_id: UUID
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    session_id: UUID
    phase: Phase = Phase.information_collection
    request: OperationRequest
    identity: ModelIdentity
    status: OperationStatus = OperationStatus.queued
    revision: int = Field(default=0, ge=0)
    model_attempts: int = Field(default=0, ge=0)
    trace_bytes: int = Field(default=0, ge=0)
    trace_truncated: bool = False
    skill_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    artifact_contract_hash: str | None = None
    artifact_manifest_id: UUID | None = None
    error_code: str | None = None

    @model_validator(mode="after")
    def consistency(self):
        if self.snapshot_id != self.request.snapshot_id:
            raise ValueError("Request snapshot mismatch.")
        if self.identity.simulation != (self.request.execution_mode == "simulation"):
            raise ValueError("Simulation identity mismatch.")
        if self.model_attempts > self.request.policy.max_model_attempts:
            raise ValueError("Model attempt budget exceeded.")
        if self.trace_bytes > self.request.policy.trace_byte_limit:
            raise ValueError("Trace budget exceeded.")
        if self.status == OperationStatus.failed and not self.error_code:
            raise ValueError("Failed operations require a reason.")
        if self.status in {OperationStatus.artifacts_validated, OperationStatus.phase_1_completed, OperationStatus.phase_2_completed, OperationStatus.phase_3_completed, OperationStatus.phase_3_completed_with_gaps} and self.artifact_manifest_id is None:
            raise ValueError("Validated artifact status requires a committed manifest.")
        return self


def evolve(state, **updates):
    return OperationState.model_validate({**state.model_dump(), **updates, "revision": state.revision + 1})


class SessionState(Contract):
    operation_id: UUID
    session_id: UUID
    phase: Phase
    identity_hash: str
    skill_hash: str
    messages: tuple[dict[str, Any], ...]
    iterations: int = Field(default=0, ge=0)
    tools_used: int = Field(default=0, ge=0)
    format_correction_used: bool = False
    schema_correction_used: bool = False
    pending_correction: Literal["json_invalid", "tool_batch_limit", "schema_format"] | None = None
    correction_fields: tuple[str, ...] = ()
    repeated_calls: dict[str, int] = Field(default_factory=dict)
    delivered_evidence_ids: tuple[UUID, ...] = ()
    submission: StageSubmission | None = None
    structured_output: dict[str, Any] | None = None
