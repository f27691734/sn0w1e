"""Typed Phase 3 inputs, evidence, durable tasks and candidate-only results."""

from datetime import datetime
from typing import Any, Literal
from uuid import UUID
from pydantic import Field, field_validator, model_validator
from ..schemas.common import Contract
from ..evidence.contracts import DocumentRef, MetadataEvidence
import re

CATEGORIES = (
    "identity",
    "injection",
    "file_parser",
    "integer_binary",
    "execution",
    "network",
    "framework",
    "browser",
    "state_async",
    "concurrency_lifetime",
    "cryptography",
    "memory",
    "resource_dos",
    "supply_chain",
    "information_leak",
)
ROLES = (
    "authorization-auditor",
    "injection-auditor",
    "memory-safety-auditor",
    "network-security-auditor",
    "parser-security-auditor",
    "business-logic-auditor",
    "concurrency-auditor",
)
STRATEGIES = ("attack_surface", "sink", "business_logic", "rule", "historical_risk")


def chinese(value):
    if not re.search(r"[\u3400-\u9fff]", value):
        raise ValueError("Human-readable analysis must be in Chinese.")
    return value


class Location(Contract):
    file_id: UUID
    path: str
    file_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    start_byte: int = Field(ge=0)
    end_byte: int = Field(ge=0)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)

    @model_validator(mode="after")
    def ordered(self):
        if self.start_byte > self.end_byte or self.start_line > self.end_line:
            raise ValueError("Invalid evidence range")
        return self


class CodeEvidence(Contract):
    id: UUID
    project_id: UUID
    operation_id: UUID
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    kind: Literal[
        "code",
        "call",
        "dataflow",
        "configuration",
        "interface",
        "security_control",
        "git",
    ]
    location: Location
    related_locations: tuple[Location, ...] = ()
    excerpt: str = Field(max_length=6000)
    payload: dict[str, Any]
    content_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    source_tool: str
    tool_version: Literal["snapshot-context/1.0"] = "snapshot-context/1.0"
    collected_at: datetime
    verification_status: Literal["verified_snapshot_content"] = (
        "verified_snapshot_content"
    )
    simulation: bool


class CodeAsset(Contract):
    file_id: UUID
    path: str
    language: str
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    size: int = Field(ge=0)
    supported: bool
    file_type: str = "source"
    in_scope: bool
    parse_status: str
    reason: str | None = None
    line_count: int = Field(ge=0)
    attempted_methods: tuple[str, ...] = ("frozen_inventory", "snapshot_verification")


class Seed(Contract):
    id: UUID
    strategy: Literal[
        "attack_surface", "sink", "business_logic", "rule", "historical_risk"
    ]
    file_id: UUID
    symbol_id: UUID | None = None
    anchor_id: str
    factors: tuple[str, ...]
    priority: int = Field(ge=0, le=100)
    role: str
    hypothesis: str


class PlanItem(Contract):
    seed_id: UUID
    depth: Literal["deep", "baseline_only"] = "deep"
    deferral_reason: str | None = Field(default=None, min_length=2, max_length=400)
    priority: int = Field(ge=0, le=100)
    role: str
    hypothesis: str = Field(min_length=2, max_length=500)
    _cn = field_validator("hypothesis")(chinese)

    @field_validator("role")
    @classmethod
    def known_role(cls, value):
        if value not in ROLES:
            raise ValueError("Unknown identification role")
        return value

    @model_validator(mode="after")
    def justify_deferral(self):
        if self.depth == "baseline_only":
            if not self.deferral_reason:
                raise ValueError("Baseline-only planning requires a reason")
            chinese(self.deferral_reason)
        return self


class PlanBatch(Contract):
    operation_id: UUID
    session_id: UUID
    simulation: bool
    items: tuple[PlanItem, ...] = Field(min_length=1, max_length=20)


class CategoryCheck(Contract):
    category: str
    status: Literal["checked", "not_applicable", "unknown"]
    reason: str = Field(min_length=2, max_length=400)
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=10)
    _cn = field_validator("reason")(chinese)

    @field_validator("category")
    @classmethod
    def known_category(cls, value):
        if value not in CATEGORIES:
            raise ValueError("Unknown security category")
        return value


class ControlAssessment(Contract):
    control_type: str = Field(min_length=2, max_length=120)
    variable_or_principal: str = Field(min_length=1, max_length=120)
    condition: str = Field(min_length=2, max_length=600)
    downstream_scope: str = Field(min_length=2, max_length=600)
    effectiveness: Literal["effective", "ineffective", "partial", "unknown"]
    explanation: str = Field(min_length=2, max_length=800)
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=20)
    unresolved: tuple[str, ...] = ()
    _cn = field_validator("condition", "downstream_scope", "explanation")(chinese)


class InvestigationStep(Contract):
    hypothesis: str = Field(min_length=2, max_length=600)
    needed_evidence: str = Field(min_length=2, max_length=600)
    interpretation: str = Field(min_length=2, max_length=800)
    next_question: str = Field(min_length=2, max_length=600)
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=20)
    _cn = field_validator(
        "hypothesis", "needed_evidence", "interpretation", "next_question"
    )(chinese)


class CvssMetrics(Contract):
    AV: Literal["N", "A", "L", "P"]
    AC: Literal["L", "H"]
    PR: Literal["N", "L", "H"]
    UI: Literal["N", "R"]
    S: Literal["U", "C"]
    C: Literal["N", "L", "H"]
    I: Literal["N", "L", "H"]
    A: Literal["N", "L", "H"]


class EvidenceClaim(Contract):
    claim: str = Field(min_length=2, max_length=800)
    evidence_id: UUID
    relation: Literal["supports", "refutes", "contextualizes"]
    _cn = field_validator("claim")(chinese)


class ImpactAssessment(Contract):
    confidentiality: str | None = None
    integrity: str | None = None
    availability: str | None = None
    privilege: str | None = None
    resource: str | None = None
    memory_safety: str | None = None


class CandidateDraft(Contract):
    title: str = Field(min_length=2, max_length=160)
    summary: str = Field(min_length=2, max_length=1500)
    vulnerability_type: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    cwe: str | None = Field(default=None, pattern=r"^CWE-[1-9][0-9]*$")
    classification: Literal[
        "confirmed_vulnerability",
        "high_confidence_vulnerability",
        "potential_vulnerability",
        "security_weakness",
        "unknown",
    ]
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0, le=1)
    primary_evidence_id: UUID
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=80)
    attacker_profile: str = Field(min_length=2, max_length=600)
    attack_surface: str = Field(min_length=2, max_length=600)
    entry_symbol_ids: tuple[UUID, ...] = ()
    source_evidence_ids: tuple[UUID, ...] = ()
    sink_evidence_ids: tuple[UUID, ...] = ()
    call_paths: tuple[tuple[UUID, ...], ...] = Field(default=(), max_length=20)
    parameter_propagation: str = Field(min_length=2, max_length=1200)
    parameter_validation: tuple[ControlAssessment, ...] = Field(
        min_length=1, max_length=20
    )
    security_controls: tuple[ControlAssessment, ...] = Field(
        min_length=1, max_length=20
    )
    trigger_conditions: tuple[str, ...] = Field(min_length=1, max_length=20)
    security_impact: str = Field(min_length=2, max_length=1000)
    remediation: str = Field(min_length=2, max_length=1200)
    root_cause: str | None = Field(default=None, max_length=1000)
    secure_alternative: str | None = Field(default=None, max_length=1000)
    impact_details: ImpactAssessment | None = None
    evidence_claims: tuple[EvidenceClaim, ...] = Field(min_length=1, max_length=40)
    unresolved_paths: tuple[str, ...] = Field(default=(), max_length=50)
    cvss_metric_rationale: dict[str, str] = Field(default_factory=dict)
    assumptions: tuple[str, ...] = Field(default=(), max_length=30)
    unknowns: tuple[str, ...] = Field(default=(), max_length=30)
    cvss_metrics: CvssMetrics | None = None

    @model_validator(mode="after")
    def metric_basis(self):
        if self.cvss_metrics and set(self.cvss_metric_rationale) != set(
            ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
        ):
            raise ValueError(
                "CVSS metrics require rationale for all eight base metrics"
            )
        for value in self.cvss_metric_rationale.values():
            chinese(value)
        for value in (self.root_cause, self.secure_alternative):
            if value is not None:
                chinese(value)
        return self

    _cn = field_validator(
        "title",
        "summary",
        "attacker_profile",
        "attack_surface",
        "parameter_propagation",
        "security_impact",
        "remediation",
    )(chinese)


class CandidateRecord(Contract):
    id: UUID
    operation_id: UUID
    task_id: UUID
    project_id: UUID
    snapshot_id: UUID
    model: str
    simulation: bool
    draft: CandidateDraft
    classification: str
    classification_notes: tuple[str, ...]
    location: Location
    code_excerpt: str
    cvss_vector: str | None = None
    cvss_score: float | None = None
    severity: str
    review_required: Literal[True] = True
    publication_status: Literal["candidate"] = "candidate"
    dynamic_validation_performed: Literal[False] = False


class AuditResult(Contract):
    operation_id: UUID
    session_id: UUID
    phase: Literal[3] = 3
    task_id: UUID
    simulation: bool
    summary: str = Field(min_length=2, max_length=1500)
    outcome: Literal[
        "no_issue_identified", "candidate", "security_weakness", "inconclusive"
    ]
    checks: tuple[CategoryCheck, ...] = Field(default=(), max_length=15)
    parameter_validation: tuple[ControlAssessment, ...] = Field(
        min_length=1, max_length=20
    )
    security_controls: tuple[ControlAssessment, ...] = Field(
        min_length=1, max_length=20
    )
    candidate_ids: tuple[UUID, ...] = Field(default=(), max_length=30)
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=80)
    needs_deep_investigation: bool = False
    deep_role: str | None = None
    deep_hypothesis: str | None = Field(default=None, max_length=600)
    deep_strategy: Literal[
        "attack_surface", "sink", "business_logic", "rule", "historical_risk"
    ] = "business_logic"
    unresolved_paths: tuple[str, ...] = Field(default=(), max_length=100)
    limitations: tuple[str, ...] = Field(min_length=1, max_length=100)
    _cn = field_validator("summary")(chinese)

    @field_validator("deep_role")
    @classmethod
    def known_deep_role(cls, value):
        if value is not None and value not in ROLES:
            raise ValueError("Unknown professional role")
        return value

    @field_validator("deep_hypothesis")
    @classmethod
    def cn_hypothesis(cls, value):
        return chinese(value) if value is not None else value


class ToolIssue(Contract):
    tool_id: str
    call_id: str
    status: Literal["truncated", "denied", "timeout", "failed"]
    error_code: str | None = None


class CoverageGap(Contract):
    gap_id: UUID
    target: str
    gap_type: Literal[
        "unsupported_file",
        "unparsed_file",
        "unprocessed_region",
        "failed_task",
        "tool_issue",
        "unresolved_call_path",
    ]
    reason: str = Field(min_length=1, max_length=1000)
    impact: str
    retryable: bool
    resolution_status: Literal["open", "blocked", "observed"]


class AuditTask(Contract):
    id: UUID
    session_id: UUID
    kind: Literal[
        "baseline",
        "attack_surface",
        "sink",
        "business_logic",
        "rule",
        "historical_risk",
    ]
    file_id: UUID
    symbol_id: UUID | None = None
    start_byte: int = Field(ge=0)
    end_byte: int = Field(ge=0)
    seed_id: UUID | None = None
    depends_on: tuple[UUID, ...] = ()
    role: str
    priority: int = Field(ge=0, le=100)
    hypothesis: str
    status: Literal["pending", "running", "complete", "failed"] = "pending"
    result: AuditResult | None = None
    error_code: str | None = None
    attempted_methods: tuple[str, ...] = ()
    unsupported_features: tuple[str, ...] = ()
    validation_errors: tuple[dict[str, str], ...] = ()
    retry_status: Literal["not_needed", "available", "retried", "blocked"] = (
        "not_needed"
    )
    model_attempts: int = Field(default=0, ge=0)
    delivered_evidence_ids: tuple[UUID, ...] = ()
    delivered_windows: dict[str, tuple[tuple[int, int], ...]] = Field(
        default_factory=dict
    )
    delivered_context_indexes: tuple[int, ...] = ()
    tool_ids: tuple[str, ...] = ()
    tool_issues: tuple[ToolIssue, ...] = Field(default=(), max_length=256)
    role_loaded: bool = False
    steps: tuple[InvestigationStep, ...] = ()
    step_read_counts: tuple[int, ...] = ()
    candidates: tuple[CandidateRecord, ...] = ()


class AuditInput(Contract):
    operation_id: UUID
    project_id: UUID
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    upstream_manifest_ids: tuple[UUID, ...]
    profile: dict
    threat_model: dict
    metadata_evidence: tuple[MetadataEvidence, ...]
    files: tuple[CodeAsset, ...]
    symbols: tuple[dict, ...]
    relations: tuple[dict, ...]
    flows: tuple[dict, ...]
    static_results: dict
    seeds: tuple[Seed, ...]
    limitations: tuple[str, ...]


class AuditState(Contract):
    input_ref: DocumentRef | None = None
    plans: dict[str, PlanItem] = Field(default_factory=dict)
    plan_frozen: bool = False
    tasks: tuple[AuditTask, ...] = ()
    task_checkpoint: dict = Field(default_factory=dict)
    evidence: dict[str, CodeEvidence] = Field(default_factory=dict)
    evidence_bytes: int = Field(default=0, ge=0, le=25165824)
    main_evidence_ids: tuple[UUID, ...] = ()
    planning_indexes: tuple[int, ...] = ()
    main_context_indexes: tuple[int, ...] = ()
    result_indexes: tuple[int, ...] = ()
    resumed_main: bool = False
    context_archives: tuple[DocumentRef, ...] = ()
    allow_failed_tasks: bool = False
    ledger_pages: tuple[int, ...] = ()
    ledger_artifact_id: UUID | None = None
    finding_pages: tuple[int, ...] = ()
    finding_artifact_id: UUID | None = None
    bundle_ref: DocumentRef | None = None
    phase_completed: bool = False
