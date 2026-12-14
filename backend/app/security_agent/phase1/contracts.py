from typing import Any, Literal
from uuid import UUID

from pydantic import Field, model_validator

from ..schemas.common import Contract


class MetadataFact(Contract):
    kind: Literal['file', 'dependency', 'build', 'deployment', 'interface', 'import', 'git', 'limitation']
    path: str
    line: int | None = Field(default=None, ge=1)
    data: dict[str, Any]


class GroundedAssessment(Contract):
    value: str = Field(min_length=1, max_length=500)
    basis: Literal['observed', 'inferred', 'unknown']
    confidence: float | None = Field(default=None,ge=0,le=1)
    source_reference_ids: tuple[UUID, ...] = Field(
        default=(), description="basis 为 observed 或 inferred 时至少需要一条已交付的来源引用。")
    model_config = {"json_schema_extra": {
        "if": {"properties": {"basis": {"enum": ["observed", "inferred"]}}},
        "then": {"required": ["source_reference_ids"], "properties": {
            "source_reference_ids": {"minItems": 1}}}
    }}

    @model_validator(mode='after')
    def basis_required(self):
        if self.basis != 'unknown' and not self.source_reference_ids:
            raise ValueError('An observation/inference requires delivered metadata sources.')
        return self


class ReconObservations(Contract):
    operation_id: UUID
    session_id: UUID
    phase: Literal[1] = 1
    task_id: UUID
    simulation: bool
    project_types: tuple[GroundedAssessment, ...] = Field(default=(), max_length=30)
    frameworks: tuple[GroundedAssessment, ...] = Field(default=(), max_length=30)
    runtime_types: tuple[GroundedAssessment, ...] = Field(default=(), max_length=30)
    component_responsibilities: tuple[GroundedAssessment, ...] = Field(default=(), max_length=30)
    historical_signals: tuple[GroundedAssessment, ...] = Field(default=(), max_length=30)
    unknowns: tuple[str, ...] = Field(min_length=1, max_length=20)
    metadata_only: Literal[True] = True


class ComponentProfile(Contract):
    component_id: UUID
    responsibility: GroundedAssessment
    declared_dependencies: tuple[str, ...] = Field(default=(),max_length=100)


class ProjectProfile(Contract):
    operation_id: UUID
    session_id: UUID
    snapshot_id: UUID
    project_id: UUID
    simulation: bool
    languages: tuple[GroundedAssessment, ...] = Field(min_length=1,max_length=10)
    build_systems: tuple[GroundedAssessment, ...] = Field(max_length=30)
    project_types: tuple[GroundedAssessment, ...] = Field(min_length=1, max_length=30)
    frameworks: tuple[GroundedAssessment, ...] = Field(max_length=50)
    runtime_types: tuple[GroundedAssessment, ...] = Field(max_length=30)
    components: tuple[ComponentProfile, ...] = Field(max_length=500)
    historical_signals: tuple[GroundedAssessment, ...] = Field(max_length=100)
    facts: tuple[GroundedAssessment, ...] = Field(min_length=1, max_length=100)
    inferences: tuple[GroundedAssessment, ...] = Field(max_length=100)
    unknowns: tuple[str, ...] = Field(min_length=1, max_length=100)
    metadata_only: Literal[True] = True

    @model_validator(mode='after')
    def separate_knowledge(self):
        if any(item.basis != 'observed' for item in self.facts) or any(item.basis != 'inferred' for item in self.inferences):
            raise ValueError('Facts and inferences must remain separate.')
        return self


class ReconTask(Contract):
    task_id: UUID
    session_id: UUID
    category: Literal['metadata', 'git']
    first: int = Field(ge=0)
    end: int = Field(gt=0)
    status: Literal['pending', 'running', 'complete', 'failed'] = 'pending'
    observations: ReconObservations | None = None
    error_code: str | None = None
    validation_errors: tuple[dict[str, str], ...] = ()
    repair_attempts: int = Field(default=0, ge=0, le=2)
    model_attempts: int = Field(default=0, ge=0)


class CacheReference(Contract):
    id: UUID
    sha256: str = Field(pattern=r'^[a-f0-9]{64}$')
    size: int = Field(gt=0, le=33554432)


class ReconState(Contract):
    schema_version: Literal['1.0'] = '1.0'
    cache: CacheReference | None = None
    tasks: tuple[ReconTask, ...] = ()
    completed_task_ids: tuple[UUID, ...] = ()
    delivered_task_ids: tuple[UUID, ...] = ()
    delivered_fact_indexes: tuple[int, ...] = ()
    result_offsets: dict[str, int] = Field(default_factory=dict)
    component_drafts: dict[str, ComponentProfile] = Field(default_factory=dict)
    inventory_pages: tuple[int, ...] = ()
    inventory_artifact_id: UUID | None = None
    profile: ProjectProfile | None = None
    phase_completed: bool = False


class AssetFile(Contract):
    file_id: UUID
    path: str = Field(min_length=1,max_length=512)
    language: Literal['Python','Java','C','C++','Go','Other']
    size: int = Field(ge=0)
    supported: bool
    content_hash: str = Field(pattern=r'^[a-f0-9]{64}$')
    hash_status: Literal['verified_snapshot_bytes']
    code_file_id: UUID | None
    extension: str
    component_id: UUID
    file_type: Literal['git_internal','third_party','generated','dependency','build','deployment','configuration','protocol','documentation','test','source','other']
    inventory_status: Literal['enumerated']
    exclusion_reason: str | None
    language_basis: Literal['file_extension','unsupported_or_non_code']
    metadata_status: str | None = None


class ReconSummary(Contract):
    assets: int = Field(ge=0)
    supported_code: int = Field(ge=0)
    interfaces: int = Field(ge=0)
    languages: tuple[str,...]
    ordinary_bodies_disclosed: Literal[False]
    call_graph_built: Literal[False]
    metadata_limitations: int = Field(ge=0)


class ReconCatalogue(Contract):
    schema_version: Literal['1.0']
    operation_id: UUID
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r'^[a-f0-9]{64}$')
    files: tuple[AssetFile,...]
    facts: tuple[MetadataFact,...]
    components: tuple[dict,...]
    framework_hints: tuple[dict,...]
    history: dict
    summary: ReconSummary

    @model_validator(mode='after')
    def complete_inventory(self):
        if len({row.file_id for row in self.files})!=len(self.files) or len({row.path for row in self.files})!=len(self.files):
            raise ValueError('Duplicate inventory assets')
        if self.summary.assets!=len(self.files) or self.summary.supported_code!=sum(row.supported for row in self.files):
            raise ValueError('Inventory summary mismatch')
        return self
