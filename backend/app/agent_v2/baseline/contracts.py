from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import Field, model_validator

from ..contracts import Contract, RunStatus, SourceEvidence, Stage, StageOutput


class CheckId(StrEnum):
    dangerous_api = "dangerous_api"
    cryptography = "cryptography"
    secrets = "secrets"
    logging = "logging"
    authorization = "authorization"
    input_validation = "input_validation"
    error_handling = "error_handling"
    configuration = "configuration"


class ScopeExclusion(Contract):
    path: str = Field(min_length=1, max_length=512)
    reason: str = Field(min_length=1, max_length=240)


class BaselineInput(Contract):
    schema_version: Literal["1.0"] = "1.0"
    threat_model_version_id: UUID
    execution_mode: Literal["simulation", "model"] = "simulation"
    max_model_calls: int = Field(default=100, ge=1, le=10000)
    context_byte_budget: int = Field(default=24000, ge=4096, le=64000)
    chunk_bytes: int = Field(default=4000, ge=128, le=12000)
    chunk_lines: int = Field(default=32, ge=1, le=32)
    exclusions: tuple[ScopeExclusion, ...] = Field(default=(), max_length=5000)

    @model_validator(mode="after")
    def unique_scope(self):
        if len({item.path for item in self.exclusions}) != len(self.exclusions):
            raise ValueError("Duplicate scope exclusions.")
        if any(not item.reason.strip() for item in self.exclusions):
            raise ValueError("An exclusion requires a reason.")
        return self


class ModelIdentity(Contract):
    provider: Literal["mock", "openai"]
    model: str = Field(min_length=1, max_length=200)
    config_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    simulation: bool


class CheckResult(Contract):
    check_id: CheckId
    assessment: Literal["concern", "no_issue_observed", "needs_context", "not_applicable"]
    rationale: str = Field(min_length=1, max_length=1200)
    evidence_id: UUID


class UnitOutput(Contract):
    schema_version: Literal["1.0"] = "1.0"
    checklist_version: Literal["r3-baseline-v1"] = "r3-baseline-v1"
    run_id: UUID
    unit_id: UUID
    simulation: bool
    checks: tuple[CheckResult, ...] = Field(min_length=8, max_length=8)

    @model_validator(mode="after")
    def all_checks(self):
        if {item.check_id for item in self.checks} != set(CheckId):
            raise ValueError("Every required check must occur exactly once.")
        if any(not item.rationale.strip() or "\x00" in item.rationale for item in self.checks):
            raise ValueError("Invalid review rationale.")
        return self


class BaselineModelInput(Contract):
    run_id: UUID
    unit_id: UUID
    threat_model_version_id: UUID
    profile_version_id: UUID
    simulation: bool
    evidence_id: UUID
    language: Literal["Python", "Java", "C", "C++", "Go"]
    source: SourceEvidence
    local_patterns: tuple[str, ...] = Field(default=(), max_length=8)
    unknowns: tuple[str, ...] = Field(default=(), max_length=8)


class CoverageMetrics(Contract):
    assets: int = Field(ge=0)
    supported_in_scope: int = Field(ge=0)
    reviewed_files: int = Field(ge=0)
    empty_files: int = Field(ge=0)
    simulated_files: int = Field(ge=0)
    blocked_files: int = Field(ge=0)
    failed_files: int = Field(ge=0)
    excluded_files: int = Field(ge=0)
    unsupported_files: int = Field(ge=0)
    pending_files: int = Field(ge=0)
    units: int = Field(ge=0)
    reviewed_units: int = Field(ge=0)
    simulated_units: int = Field(ge=0)
    failed_units: int = Field(ge=0)
    pending_units: int = Field(ge=0)
    supported_bytes: int = Field(ge=0)
    reviewed_bytes: int = Field(ge=0)
    deep_required_files: int = Field(ge=0)
    baseline_complete: bool
    file_coverage: float | None = Field(ge=0, le=1)
    byte_coverage: float | None = Field(ge=0, le=1)


class BaselineResult(Contract):
    simulation: bool
    analysis_performed: bool
    metrics: CoverageMetrics


class BaselineState(Contract):
    schema_version: Literal["1.0"] = "1.0"
    engine_version: Literal["v2"] = "v2"
    run_id: UUID
    trace_id: UUID
    request: BaselineInput
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    profile_version_id: UUID
    identity: ModelIdentity
    stage: Literal[Stage.baseline] = Stage.baseline
    status: RunStatus = RunStatus.queued
    revision: int = Field(default=0, ge=0)
    initialized: bool = False
    model_calls: int = Field(default=0, ge=0)
    dispatch_count: int = Field(default=0, ge=0)
    result: StageOutput[BaselineResult] | None = None
    error_code: str | None = Field(default=None, pattern=r"^[a-z_]{1,64}$")

    @model_validator(mode="after")
    def consistent(self):
        simulation = self.request.execution_mode == "simulation"
        if self.identity.simulation != simulation or (self.identity.provider == "mock") != simulation:
            raise ValueError("Model identity conflicts with execution mode.")
        if self.model_calls > self.request.max_model_calls:
            raise ValueError("Run exceeded its model-call budget.")
        if self.result and (self.result.run_id != self.run_id or self.result.snapshot_id != self.snapshot_id
                or self.result.stage != self.stage or self.result.simulation != simulation
                or self.result.payload.simulation != simulation):
            raise ValueError("Baseline result scope mismatch.")
        if simulation and self.result and (self.result.payload.analysis_performed or self.result.payload.metrics.baseline_complete):
            raise ValueError("Simulation cannot count as a real completed audit.")
        if self.status in {RunStatus.completed, RunStatus.incomplete} and self.result is None:
            raise ValueError("Finished baseline requires coverage metrics.")
        if self.status == RunStatus.failed and not self.error_code:
            raise ValueError("Failure requires a safe error code.")
        return self


class CoverageFileView(Contract):
    id: UUID
    run_id: UUID
    code_file_id: UUID | None
    ordinal: int = Field(ge=0)
    path: str = Field(min_length=1, max_length=512)
    language: str | None
    size_bytes: int = Field(ge=0)
    sha256: str | None
    status: Literal["pending", "partial", "reviewed", "empty", "simulated", "blocked", "failed", "excluded", "unsupported"]
    reason: str | None
    priority: int = Field(ge=0)
    risk_reasons: tuple[str, ...]
    deep_required: bool


class AuditUnitView(Contract):
    id: UUID
    ordinal: int = Field(ge=0)
    start_byte: int = Field(ge=0)
    end_byte: int = Field(gt=0)
    status: Literal["pending", "reviewed", "simulated", "failed"]
    reason: str | None
    evidence_id: UUID | None
    result: UnitOutput | None

    @model_validator(mode="after")
    def valid_result(self):
        if self.end_byte <= self.start_byte:
            raise ValueError("Invalid unit range.")
        if self.status in {"reviewed", "simulated"}:
            if (self.result is None or self.result.unit_id != self.id or not self.evidence_id
                    or self.result.simulation != (self.status == "simulated")
                    or any(item.evidence_id != self.evidence_id for item in self.result.checks)):
                raise ValueError("Invalid reviewed unit.")
        return self
