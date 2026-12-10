from typing import Literal
from uuid import UUID

from pydantic import Field, model_validator

from ..contracts import Contract, RunStatus, Stage, StageOutput


class ThreatModelInput(Contract):
    schema_version: Literal["1.0"] = "1.0"
    profile_version_id: UUID
    parent_version_id: UUID | None = None
    execution_mode: Literal["program_baseline"] = "program_baseline"
    observation_limit: int = Field(default=200, ge=1, le=1000)


class SecurityObservation(Contract):
    id: UUID
    anchor_kind: Literal["relation", "declaration"] = "relation"
    snapshot_id: UUID
    file_id: UUID
    symbol_id: UUID
    line: int = Field(ge=1)
    language: Literal["Python", "Java", "C", "C++", "Go"]
    role: Literal["source", "sink", "sanitizer"]
    category: str = Field(min_length=1, max_length=64)
    api_name: str = Field(min_length=1, max_length=512)
    input_kind: Literal["environment", "framework_parameter", "route_declaration", "request_api", "process_input", "unknown"] = "unknown"


class SecurityIndexPage(Contract):
    snapshot_id: UUID
    observations: tuple[SecurityObservation, ...] = Field(max_length=100)
    total: int = Field(ge=0)
    next_cursor: UUID | None = None
    limitations: tuple[str, ...] = ()


class EvidenceRef(Contract):
    kind: Literal["source", "profile_metadata"]
    evidence_id: UUID


class BoundObservation(Contract):
    observation: SecurityObservation
    evidence: EvidenceRef


class ThreatEntity(Contract):
    id: UUID
    kind: Literal["asset", "actor", "principal", "attack_surface", "sensitive_operation", "security_control", "trust_boundary"]
    assertion: Literal["repository_snapshot_present", "potential_runtime_resource", "potential_input_controller",
        "potential_application_identity", "indexed_input_api", "indexed_sensitive_api", "indexed_control_pattern",
        "hypothesized_input_boundary", "hypothesized_operation_boundary"]
    status: Literal["observed", "assumption"]
    label: str = Field(min_length=1, max_length=600)
    evidence: tuple[EvidenceRef, ...] = Field(min_length=1, max_length=1000)
    observation_id: UUID | None = None
    from_id: UUID | None = None
    to_id: UUID | None = None
    exposure: Literal["unknown"] | None = None
    effectiveness: Literal["unknown"] | None = None
    preconditions: tuple[str, ...] = ()

    @model_validator(mode="after")
    def honest_assertion(self):
        allowed = {
            "asset": {"repository_snapshot_present", "potential_runtime_resource"},
            "actor": {"potential_input_controller"}, "principal": {"potential_application_identity"},
            "attack_surface": {"indexed_input_api"}, "sensitive_operation": {"indexed_sensitive_api"},
            "security_control": {"indexed_control_pattern"},
            "trust_boundary": {"hypothesized_input_boundary", "hypothesized_operation_boundary"},
        }
        if self.assertion not in allowed[self.kind]:
            raise ValueError("Assertion does not match entity type.")
        observed = self.assertion in {"repository_snapshot_present", "indexed_input_api", "indexed_sensitive_api", "indexed_control_pattern"}
        if (self.status == "observed") != observed:
            raise ValueError("Assumptions cannot be promoted to observed facts.")
        if self.kind == "trust_boundary" and (not self.from_id or not self.to_id or not self.preconditions):
            raise ValueError("Boundary requires endpoints and explicit preconditions.")
        if self.kind != "trust_boundary" and (self.from_id or self.to_id):
            raise ValueError("Only boundaries have endpoints.")
        if self.kind in {"attack_surface", "sensitive_operation", "security_control"} and self.observation_id is None:
            raise ValueError("Indexed entities need an observation.")
        if self.kind == "attack_surface" and self.exposure != "unknown":
            raise ValueError("API presence does not prove exposure.")
        if self.kind == "security_control" and self.effectiveness != "unknown":
            raise ValueError("An API annotation does not prove effective protection.")
        return self


class ThreatModel(Contract):
    schema_version: Literal["1.0"] = "1.0"
    version_id: UUID
    parent_version_id: UUID | None
    run_id: UUID
    project_id: UUID
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    profile_version_id: UUID
    simulation: Literal[False] = False
    security_audit_performed: Literal[False] = False
    method: Literal["program_baseline_v1"] = "program_baseline_v1"
    entities: tuple[ThreatEntity, ...] = Field(max_length=6002)
    observations: tuple[BoundObservation, ...] = Field(max_length=1000)
    unknowns: tuple[str, ...]
    limitations: tuple[str, ...]
    indexed_observations: int = Field(ge=0)
    pending_cursor: UUID | None = None
    unverified_observation_ids: tuple[UUID, ...] = Field(default=(), max_length=1000)

    @model_validator(mode="after")
    def graph_integrity(self):
        ids = {entity.id for entity in self.entities}
        kinds = {entity.id: entity.kind for entity in self.entities}
        observations = {item.observation.id: item for item in self.observations}
        if len(ids) != len(self.entities) or len(observations) != len(self.observations):
            raise ValueError("Duplicate graph identifiers.")
        for item in self.observations:
            if item.observation.snapshot_id != self.snapshot_id or item.evidence.kind != "source":
                raise ValueError("Observation scope mismatch.")
        for entity in self.entities:
            if entity.from_id and (entity.from_id not in ids or entity.to_id not in ids or entity.from_id == entity.to_id):
                raise ValueError("Dangling or circular boundary endpoints.")
            if entity.observation_id and entity.observation_id not in observations:
                raise ValueError("Unknown observation.")
            if entity.observation_id and observations[entity.observation_id].evidence not in entity.evidence:
                raise ValueError("Entity omitted its program source evidence.")
            expected = {"attack_surface": "source", "sensitive_operation": "sink", "security_control": "sanitizer"}
            if entity.kind in expected and observations[entity.observation_id].observation.role != expected[entity.kind]:
                raise ValueError("Indexed role does not support the assertion.")
            if entity.kind in expected and entity.label != observations[entity.observation_id].observation.api_name:
                raise ValueError("Observed label must match the program index.")
            if entity.kind == "trust_boundary":
                endpoints = (kinds[entity.from_id], kinds[entity.to_id])
                required = ("actor", "principal") if entity.assertion == "hypothesized_input_boundary" else ("principal", "asset")
                if endpoints != required:
                    raise ValueError("Invalid trust-boundary endpoint types.")
        if self.indexed_observations < len(self.observations):
            raise ValueError("Invalid observation count.")
        return self


class ThreatModelResult(Contract):
    version_id: UUID
    simulation: Literal[False] = False
    security_audit_performed: Literal[False] = False


class ThreatModelState(Contract):
    schema_version: Literal["1.0"] = "1.0"
    engine_version: Literal["v2"] = "v2"
    run_id: UUID
    trace_id: UUID
    request: ThreatModelInput
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    stage: Literal[Stage.threat_model] = Stage.threat_model
    status: RunStatus = RunStatus.queued
    revision: int = Field(default=0, ge=0)
    model_calls: Literal[0] = 0
    result: StageOutput[ThreatModelResult] | None = None
    error_code: str | None = Field(default=None, pattern=r"^[a-z_]{1,64}$")

    @model_validator(mode="after")
    def consistent(self):
        if self.status in {RunStatus.completed, RunStatus.incomplete} and self.result is None:
            raise ValueError("Finished modeling requires a validated version.")
        if self.result and (self.result.run_id != self.run_id or self.result.snapshot_id != self.snapshot_id
                            or self.result.stage != self.stage or self.result.simulation):
            raise ValueError("Model result scope mismatch.")
        if self.status == RunStatus.failed and not self.error_code:
            raise ValueError("Failure requires an error code.")
        return self


class ThreatContextRequest(Contract):
    version_id: UUID
    snapshot_id: UUID
    profile_version_id: UUID
