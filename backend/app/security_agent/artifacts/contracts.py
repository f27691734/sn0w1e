from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, model_validator

from ..schemas.common import Contract, Phase


class ArtifactRequirement(Contract):
    path: str
    format: Literal["markdown"]
    required: Literal[True]
    required_sections: tuple[str, ...] = Field(min_length=1)


class CompletionPolicy(Contract):
    require_all_artifacts: Literal[True]
    allow_empty_placeholder: Literal[False]
    require_source_references: bool = False
    require_snapshot_id: bool = False
    require_evidence_references: bool = False
    require_upstream_artifacts: bool = False
    require_coverage_ledger: bool = False


class ArtifactContract(Contract):
    schema_version: Literal["1.0"]
    phase: Phase
    phase_name: str
    required_artifacts: tuple[ArtifactRequirement, ...] = Field(min_length=1, max_length=32)
    completion: CompletionPolicy

    @model_validator(mode="after")
    def paths(self):
        paths = [item.path for item in self.required_artifacts]
        if len(paths) != len(set(paths)):
            raise ValueError("Duplicate contract paths")
        for path in paths:
            if (not path.startswith(f"stages/phase-{int(self.phase)}/") or not path.endswith(".md")
                    or "\\" in path or any(part in {"", ".", ".."} for part in path.split("/"))):
                raise ValueError("Contract path outside phase")
        return self


class ArtifactMetadata(Contract):
    schema_version: Literal["1.0"] = "1.0"
    artifact_id: UUID
    operation_id: UUID
    session_id: UUID
    phase: Phase
    snapshot_id: UUID
    attempt_id: UUID
    simulation: bool
    model_version: str
    created_at: datetime


class ValidationIssue(Contract):
    path: str
    code: str
    section: str | None = None
    reference: str | None = None


class SourceReceipt(Contract):
    id: UUID
    operation_id: UUID
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    source_tool: str
    source_version: Literal["metadata/1.0"] = "metadata/1.0"
    content_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    data: dict[str, Any]
    collected_at: datetime
    verification_status: Literal["verified_snapshot_metadata"] = "verified_snapshot_metadata"


class ArtifactExecution(Contract):
    attempt_id: UUID
    repair_count: int = Field(default=0, ge=0, le=3)
    writable_paths: tuple[str, ...] | None = None
    receipts: dict[str, SourceReceipt] = Field(default_factory=dict)
    disclosed_sources: tuple[UUID, ...] = ()
    issues: tuple[ValidationIssue, ...] = ()
    upstream_manifest_ids: tuple[UUID, ...] = ()
    disclosed_upstream: tuple[UUID, ...] = ()
    upstream_windows: dict[str, tuple[tuple[int, int], ...]] = Field(default_factory=dict)
    manifest_id: UUID | None = None
    contract_hash: str
    blocked: bool = False


class ManifestEntry(Contract):
    artifact_id: UUID
    operation_id: UUID
    phase: Phase
    path: str
    schema_version: Literal["1.0"] = "1.0"
    snapshot_id: UUID
    content_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    validation_status: Literal["validated"] = "validated"
    created_at: datetime
    model_version: str
    attempt_id: UUID


class ArtifactManifest(Contract):
    id: UUID
    operation_id: UUID
    session_id: UUID
    snapshot_id: UUID
    phase: Phase
    simulation: bool
    contract_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    validation_scope: Literal["artifact_contract"] = "artifact_contract"
    entries: tuple[ManifestEntry, ...] = Field(min_length=1)
    upstream_manifest_ids: tuple[UUID, ...] = ()
    created_at: datetime

    @model_validator(mode="after")
    def complete_entries(self):
        if len({entry.path for entry in self.entries}) != len(self.entries) or len({entry.artifact_id for entry in self.entries}) != len(self.entries):
            raise ValueError("Duplicate manifest entry")
        for entry in self.entries:
            if (entry.operation_id, entry.snapshot_id, entry.phase) != (self.operation_id, self.snapshot_id, self.phase):
                raise ValueError("Manifest entry scope mismatch")
        return self


class ArtifactContractError(Exception):
    def __init__(self, operation_id: str, phase: int, errors: list[dict]):
        self.operation_id, self.phase, self.errors = operation_id, phase, errors
        super().__init__("artifact_contract_failed")
