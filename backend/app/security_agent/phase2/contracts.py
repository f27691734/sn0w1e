from typing import Literal
from uuid import UUID
from pydantic import Field, model_validator
from pydantic_core import PydanticCustomError
from ..schemas.common import Contract
from ..evidence.contracts import DocumentRef, MetadataEvidence


class Statement(Contract):
    text: str = Field(min_length=1, max_length=800)
    basis: Literal["declared", "inferred", "unknown"]
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=20)
    assumptions: tuple[str, ...] = Field(
        default=(), max_length=20,
        description="basis 为 inferred 或 unknown 时必填，至少一项非空说明。declared 可省略。",
    )

    model_config = {"json_schema_extra": {
        "if": {"properties": {"basis": {"enum": ["inferred", "unknown"]}}},
        "then": {"required": ["assumptions"], "properties": {
            "assumptions": {"minItems": 1, "contains": {"type": "string", "pattern": r"\S"}}
        }},
    }}

    @model_validator(mode="after")
    def explicit_inference(self):
        if self.basis != "declared" and not any(note.strip() for note in self.assumptions):
            raise PydanticCustomError("assumptions_required", "Inference/unknown must explain assumptions.")
        return self


class Entity(Contract):
    key: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,59}$")
    description: Statement


class Attacker(Entity):
    identity: str = Field(min_length=1, max_length=120)
    privilege_level: str = Field(min_length=1, max_length=120)
    accessible_interface_ids: tuple[UUID, ...] = ()
    accessible_resources: tuple[str, ...] = ()
    controllable_inputs: tuple[str, ...] = ()
    trust_level: Literal[
        "untrusted", "authenticated", "privileged", "internal", "unknown"
    ] = "unknown"


class Boundary(Entity):
    source: str = Field(min_length=1, max_length=160)
    target_component_id: UUID
    communication_type: str = Field(min_length=1, max_length=120)
    boundary_type: str = Field(min_length=1, max_length=120)
    control_keys: tuple[str, ...] = ()
    unknowns: tuple[str, ...] = Field(
        default=("尚未验证隔离与控制有效性。",), min_length=1, max_length=20
    )
    trust_level: Literal[
        "untrusted", "authenticated", "privileged", "internal", "unknown"
    ] = "unknown"


class SensitiveOperation(Entity):
    operation_type: str = Field(min_length=1, max_length=120)
    component_id: UUID
    affected_resource: str = Field(min_length=1, max_length=240)
    declared_entry_ids: tuple[UUID, ...] = ()
    required_privilege: str = Field(min_length=1, max_length=120)
    reachability: Literal["not_investigated"] = "not_investigated"
    unknowns: tuple[str, ...] = Field(
        default=("入口到敏感操作的实际可达性尚未调查。",), min_length=1, max_length=20
    )


class SecurityControl(Entity):
    control_type: str = Field(min_length=1, max_length=120)
    component_id: UUID
    declared_scope: str = Field(min_length=1, max_length=400)
    registration_metadata: tuple[UUID, ...] = ()
    effectiveness_status: Literal["declared", "registered", "unknown", "not_identified"]
    effectiveness_verified: Literal[False] = False


class ThreatContext(Contract):
    attackers: tuple[Attacker, ...] = Field(max_length=50)
    boundaries: tuple[Boundary, ...] = Field(max_length=100)
    sensitive_operations: tuple[SensitiveOperation, ...] = Field(max_length=100)
    controls: tuple[SecurityControl, ...] = Field(max_length=100)
    unknowns: tuple[str, ...] = Field(min_length=1, max_length=100)
    vulnerability_confirmed: Literal[False] = False


class InputSource(Contract):
    source_component_id: UUID | None = None
    key: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,59}$")
    input_type: Literal[
        "network",
        "user",
        "file",
        "ipc",
        "message",
        "cli",
        "environment",
        "database",
        "third_party",
        "plugin",
        "unknown",
    ]
    data_form: str = Field(min_length=1, max_length=240)
    attacker_control: Literal["controlled", "partial", "unknown"]
    trust_level: Literal[
        "untrusted", "authenticated", "privileged", "internal", "unknown"
    ]
    constraints_before_entry: tuple[Statement, ...] = ()
    assessment: Statement


class SurfaceAssessment(Contract):
    interface_id: UUID
    component_id: UUID
    disposition: Literal["in_scope", "uncertain", "out_of_scope"]
    assessment: Statement
    attacker_keys: tuple[str, ...] = ()
    boundary_keys: tuple[str, ...] = ()
    sensitive_operation_keys: tuple[str, ...] = ()
    control_keys: tuple[str, ...] = ()
    input_sources: tuple[InputSource, ...] = Field(min_length=1, max_length=20)
    risk_priority: Literal["high", "medium", "low", "unknown"]
    vulnerability_confirmed: Literal[False] = False


class ThreatScenario(Entity):
    attacker_key: str
    entry_interface_id: UUID
    controlled_input_key: str
    boundary_key: str
    target_component_id: UUID
    sensitive_operation_key: str
    required_privilege: str = Field(min_length=1, max_length=120)
    control_keys: tuple[str, ...] = ()
    potential_impact: Statement
    attack_preconditions: tuple[str, ...] = Field(min_length=1, max_length=20)
    assumptions: tuple[str, ...] = Field(min_length=1, max_length=20)
    unknowns: tuple[str, ...] = Field(min_length=1, max_length=20)
    status: Literal["hypothesis"] = "hypothesis"


class SurfaceBatchResult(Contract):
    operation_id: UUID
    session_id: UUID
    phase: Literal[2] = 2
    task_id: UUID
    context_version: UUID
    simulation: bool
    surfaces: tuple[SurfaceAssessment, ...] = Field(min_length=1, max_length=20)
    scenarios: tuple[ThreatScenario, ...] = Field(max_length=40)
    unknowns: tuple[str, ...] = Field(min_length=1, max_length=30)
    vulnerability_confirmed: Literal[False] = False


class ThreatTask(Contract):
    id: UUID
    session_id: UUID
    interface_ids: tuple[UUID, ...] = Field(min_length=1, max_length=20)
    status: Literal["pending", "running", "complete", "failed"] = "pending"
    result: SurfaceBatchResult | None = None
    validation_errors: tuple[dict[str, str], ...] = ()
    delivered_evidence_ids: tuple[UUID, ...] = ()
    delivered_interface_ids: tuple[UUID, ...] = ()
    context_read: bool = False
    delivered_context_indexes: tuple[int, ...] = ()
    model_attempts: int = Field(default=0, ge=0)
    error_code: str | None = None


class InterfaceMetadata(Contract):
    interface_id: UUID
    component_id: UUID
    evidence_id: UUID
    path: str
    line: int | None = Field(default=None, ge=1)
    declaration: dict


class ThreatInput(Contract):
    operation_id: UUID
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    upstream_manifest_id: UUID
    profile: dict
    components: tuple[dict, ...]
    files: tuple[dict, ...]
    interfaces: tuple[InterfaceMetadata, ...]
    evidence: tuple[MetadataEvidence, ...]
    limitations: tuple[str, ...]


class ThreatState(Contract):
    input_ref: DocumentRef | None = None
    upstream_manifest_id: UUID | None = None
    context_version: UUID | None = None
    context: ThreatContext | None = None
    context_sha256: str | None = None
    tasks: tuple[ThreatTask, ...] = ()
    task_checkpoint: dict = Field(default_factory=dict)
    main_evidence_ids: tuple[UUID, ...] = ()
    result_task_ids: tuple[UUID, ...] = ()
    result_indexes: tuple[int, ...] = ()
    resumed_main: bool = False
    context_archives: tuple[DocumentRef, ...] = ()
    model_ref: DocumentRef | None = None
    phase_completed: bool = False


class PublishedThreatModel(Contract):
    version_id: UUID
    operation_id: UUID
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    upstream_manifest_id: UUID
    input_sha256: str
    context_version: UUID
    context: ThreatContext
    surfaces: tuple[SurfaceAssessment, ...]
    scenarios: tuple[ThreatScenario, ...]
    unknowns: tuple[str, ...]
    evidence_ids: tuple[UUID, ...]
    interface_count: int = Field(ge=0)
    entity_ids: dict[str, UUID]
    simulation: bool
    validation_scope: Literal["metadata_threat_hypotheses"] = (
        "metadata_threat_hypotheses"
    )
    vulnerability_confirmed: Literal[False] = False
