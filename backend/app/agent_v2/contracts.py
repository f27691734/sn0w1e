"""Versioned boundary objects. No ORM, provider, or V1 types cross these contracts."""
from datetime import datetime
import hashlib
from enum import StrEnum
from typing import Generic, Literal, TypeVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True,
                              revalidate_instances="always")


class Stage(StrEnum):
    project_audit = "project_audit"
    r0 = "r0_contract"
    recon = "recon"
    threat_model = "threat_model"
    baseline = "baseline"
    investigate = "investigate"
    challenge = "challenge"
    reflection = "reflection"
    report = "report"


class RunStatus(StrEnum):
    queued = "queued"
    running = "running"
    paused = "paused"
    incomplete = "incomplete"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


class RunPolicy(Contract):
    schema_version: Literal["1.0"] = "1.0"
    # Bytes are explicit. No claim about an unknown internal model's tokenizer.
    context_byte_budget: int = Field(default=24000, ge=4096, le=64000)
    max_model_calls: int = Field(default=1, ge=1, le=6)


class SourceRange(Contract):
    file_id: UUID
    line: int = Field(ge=1, le=2_097_153)
    end_line: int = Field(ge=1, le=2_097_153)

    @model_validator(mode="after")
    def bounded(self):
        if self.end_line < self.line or self.end_line - self.line >= 32:
            raise ValueError("Select between 1 and 32 source lines.")
        return self


class SnapshotRef(Contract):
    snapshot_id: UUID
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class SourceEvidence(Contract):
    """Produced by a repository gateway, never accepted as model-supplied anchors."""

    schema_version: Literal["1.0"] = "1.0"
    snapshot_id: UUID
    file_id: UUID
    file_path: str = Field(min_length=1, max_length=512)
    file_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    start_byte: int = Field(ge=0)
    end_byte: int = Field(ge=1)
    excerpt_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    excerpt: str = Field(min_length=1, max_length=16000)
    provenance: Literal["program_verified_source_v1"] = "program_verified_source_v1"

    @model_validator(mode="after")
    def valid_range(self):
        if self.end_line < self.line or self.end_byte <= self.start_byte:
            raise ValueError("Invalid evidence range.")
        raw = self.excerpt.encode("utf-8")
        if (len(raw) > 16000 or self.end_byte - self.start_byte != len(raw)
                or hashlib.sha256(raw).hexdigest() != self.excerpt_sha256):
            raise ValueError("Evidence bytes or digest do not match.")
        return self


class R0Input(Contract):
    schema_version: Literal["1.0"] = "1.0"
    snapshot_id: UUID
    execution_mode: Literal["simulation"] = "simulation"
    policy: RunPolicy = Field(default_factory=RunPolicy)
    evidence_requests: tuple[SourceRange, ...] = Field(default=(), max_length=8)


class ModelStageInput(Contract):
    schema_version: Literal["1.0"] = "1.0"
    run_id: UUID
    snapshot_id: UUID
    stage: Literal[Stage.r0] = Stage.r0
    simulation: Literal[True] = True
    evidence_ids: tuple[UUID, ...] = Field(default=(), max_length=8)


class R0Result(Contract):
    simulation: Literal[True] = True
    analysis_performed: Literal[False] = False
    summary: str = Field(min_length=1, max_length=2000)
    evidence_ids: tuple[UUID, ...] = Field(default=(), max_length=8)

    @field_validator("summary")
    @classmethod
    def nonempty_summary(cls, value):
        if not value.strip() or "\x00" in value:
            raise ValueError("Invalid summary.")
        return value


Payload = TypeVar("Payload", bound=Contract)


class StageOutput(Contract, Generic[Payload]):
    schema_version: Literal["1.0"] = "1.0"
    run_id: UUID
    snapshot_id: UUID
    stage: Stage
    simulation: bool
    payload: Payload


class EventKind(StrEnum):
    created = "run_created"
    transition = "state_transition"
    requested = "gateway_requested"
    returned = "gateway_returned"
    gateway_failed = "gateway_failed"
    validated = "output_validated"
    failed = "run_failed"


class EventDetail(Contract):
    operation: Literal["source_evidence", "model", "orchestrator", "repository_metadata", "git_inventory", "git_commit", "profile", "security_index", "threat_model", "coverage_plan", "baseline_review", "context", "investigation", "challenge_review", "reflection_review", "publication", "report", "checkpoint"] = "orchestrator"
    operation_id: UUID | None = None
    target_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,64}$")
    previous: RunStatus | None = None
    current: RunStatus | None = None
    evidence_ids: tuple[UUID, ...] = Field(default=(), max_length=8)
    error_code: str | None = Field(default=None, pattern=r"^[a-z_]{1,64}$")


class ExecutionEvent(Contract):
    schema_version: Literal["1.0"] = "1.0"
    run_id: UUID
    trace_id: UUID
    stage: Stage = Stage.r0
    simulation: bool = True
    kind: EventKind
    detail: EventDetail = Field(default_factory=EventDetail)
    occurred_at: datetime


class ContextQuery(Contract):
    snapshot_id: UUID
    symbol_id: UUID
    direction: Literal["callers", "callees"]
    byte_budget: int = Field(ge=256, le=32000)
    cursor: str | None = None


class ContextPage(Contract):
    evidence_ids: tuple[UUID, ...]
    unresolved: tuple[str, ...] = ()
    next_cursor: str | None = None


class PublicationRequest(Contract):
    run_id: UUID
    claim_id: UUID
    evidence_ids: tuple[UUID, ...] = Field(min_length=1)
    # Deliberately no finding status, reviewer identity, or close action.


class ReportRequest(Contract):
    run_id: UUID
    kind: Literal["vulnerability", "compliance"]
    result_version: str = Field(min_length=1, max_length=64)
