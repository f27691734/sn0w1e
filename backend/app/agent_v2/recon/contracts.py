from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, model_validator

from ..contracts import Contract, RunStatus, SnapshotRef, Stage, StageOutput


class ReconOptions(Contract):
    git_source_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,64}$")


class ReconInput(ReconOptions):
    schema_version: Literal["1.0"] = "1.0"
    snapshot_id: UUID
    execution_mode: Literal["metadata_only"] = "metadata_only"


class FileAsset(Contract):
    path: str = Field(min_length=1, max_length=512)
    size_bytes: int = Field(ge=0)
    language: str | None = None


class ManifestMetadata(Contract):
    path: str
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    fields: dict[Literal["project_name", "dependencies"], tuple[Annotated[str, Field(min_length=1, max_length=240)], ...]]


class RepositoryMetadata(Contract):
    snapshot: SnapshotRef
    project_id: UUID
    files: tuple[FileAsset, ...] = Field(max_length=5000)
    manifests: tuple[ManifestMetadata, ...] = Field(max_length=5000)
    limitations: tuple[str, ...] = ()


class MetadataEvidence(Contract):
    schema_version: Literal["1.0"] = "1.0"
    run_id: UUID
    snapshot_id: UUID
    kind: Literal["archive_inventory", "manifest_fields"]
    provenance: Literal["program_metadata_v1"] = "program_metadata_v1"
    inventory: RepositoryMetadata | None = None
    manifest: ManifestMetadata | None = None

    @model_validator(mode="after")
    def consistent(self):
        if self.kind == "archive_inventory":
            if self.inventory is None or self.manifest is not None or self.inventory.snapshot.snapshot_id != self.snapshot_id:
                raise ValueError("Invalid inventory evidence.")
        elif self.manifest is None or self.inventory is not None:
            raise ValueError("Invalid manifest evidence.")
        return self


class ProfileFact(Contract):
    key: str
    values: tuple[str, ...]
    evidence_id: UUID
    locator: str


class GitChange(Contract):
    status: Literal["A", "M", "D", "T", "U", "X"]
    path: str = Field(min_length=1, max_length=4096)


class GitCommitMetadata(Contract):
    oid: str = Field(pattern=r"^(?:[a-f0-9]{40}|[a-f0-9]{64})$")
    parents: tuple[str, ...]
    committed_at: int
    subject: str = Field(max_length=512)
    changes: tuple[GitChange, ...] = Field(max_length=50000)
    signals: tuple[str, ...] = ()


class GitInventory(Contract):
    source_id: str
    commit_ids: tuple[Annotated[str, Field(pattern=r"^(?:[a-f0-9]{40}|[a-f0-9]{64})$")], ...]
    refs_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    shallow: bool
    object_format: Literal["sha1", "sha256"]
    binding: Literal["administrator_registered_snapshot"] = "administrator_registered_snapshot"

    @model_validator(mode="after")
    def unique_commits(self):
        if len(set(self.commit_ids)) != len(self.commit_ids):
            raise ValueError("Duplicate frozen commits.")
        return self


class GitSummary(Contract):
    history_id: UUID
    source_id: str | None
    status: Literal["unavailable", "running", "completed", "incomplete"]
    planned: int = Field(ge=0)
    processed: int = Field(ge=0)
    failed: int = Field(ge=0)
    inventory_complete: bool
    shallow: bool
    limitations: tuple[str, ...] = ()


class ProjectProfile(Contract):
    schema_version: Literal["1.0"] = "1.0"
    version_id: UUID
    run_id: UUID
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    project_id: UUID
    simulation: Literal[False] = False
    security_audit_performed: Literal[False] = False
    facts: tuple[ProfileFact, ...]
    assumptions: tuple[str, ...] = ()
    unknowns: tuple[str, ...]
    git: GitSummary


class ReconResult(Contract):
    profile_version_id: UUID
    simulation: Literal[False] = False
    security_audit_performed: Literal[False] = False


class ReconState(Contract):
    schema_version: Literal["1.0"] = "1.0"
    engine_version: Literal["v2"] = "v2"
    run_id: UUID
    trace_id: UUID
    request: ReconInput
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    stage: Literal[Stage.recon] = Stage.recon
    status: RunStatus = RunStatus.queued
    revision: int = Field(default=0, ge=0)
    model_calls: Literal[0] = 0
    result: StageOutput[ReconResult] | None = None
    error_code: str | None = Field(default=None, pattern=r"^[a-z_]{1,64}$")

    @model_validator(mode="after")
    def consistent(self):
        if self.status in {RunStatus.completed, RunStatus.incomplete} and self.result is None:
            raise ValueError("Finished Recon requires a validated profile.")
        if self.result and (self.result.run_id != self.run_id or self.result.snapshot_id != self.request.snapshot_id
                            or self.result.stage != self.stage or self.result.simulation):
            raise ValueError("Invalid Recon result scope.")
        if self.status == RunStatus.failed and not self.error_code:
            raise ValueError("Failure requires an error code.")
        return self
