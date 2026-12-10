from typing import Literal
from uuid import UUID

from pydantic import Field, model_validator

from ..baseline.contracts import ModelIdentity, ScopeExclusion
from ..contracts import Contract, RunStatus, Stage


Driver = Literal["attack_surface", "sink", "business_logic", "rule", "historical"]


class AuditInput(Contract):
    job_id: UUID
    execution_mode: Literal["simulation", "model"] = "simulation"
    context_byte_budget: int = Field(default=32000, ge=8000, le=64000)
    baseline_max_calls: int = Field(default=1000, ge=1, le=10000)
    investigation_max_calls: int = Field(default=2000, ge=1, le=20000)
    max_rounds: int = Field(default=12, ge=2, le=32)
    max_tools: int = Field(default=48, ge=1, le=128)
    concurrency: int = Field(default=2, ge=1, le=8)
    reflection_enabled: bool = True
    trace_enabled: bool = False
    exclusions: tuple[ScopeExclusion, ...] = Field(default=(), max_length=5000)
    git_source_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,64}$")

    @model_validator(mode="after")
    def scope(self):
        if len({item.path for item in self.exclusions}) != len(self.exclusions):
            raise ValueError("Duplicate exclusions.")
        if any(not item.reason.strip() for item in self.exclusions):
            raise ValueError("Scope exclusions require a reason.")
        return self


class AuditSummary(Contract):
    simulation: bool
    baseline_run_id: UUID | None
    tasks_completed: int = Field(ge=0)
    tasks_failed: int = Field(ge=0)
    claims: int = Field(ge=0)
    published: int = Field(ge=0)
    coverage_complete: bool
    limitations: tuple[str, ...]


class ProjectAuditState(Contract):
    schema_version: Literal["1.0"] = "1.0"
    engine_version: Literal["v2"] = "v2"
    run_id: UUID
    trace_id: UUID
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    request: AuditInput
    identity: ModelIdentity
    stage: Literal[Stage.project_audit] = Stage.project_audit
    status: RunStatus = RunStatus.queued
    revision: int = Field(default=0, ge=0)
    phase: Literal["recon", "threat_model", "baseline", "plan", "investigate", "challenge", "reflection", "publish", "report", "done"] = "recon"
    profile_version_id: UUID | None = None
    threat_model_version_id: UUID | None = None
    baseline_run_id: UUID | None = None
    model_calls: int = Field(default=0, ge=0)
    baseline_calls_reserved: int = Field(default=0, ge=0)
    trace_bytes: int = Field(default=0, ge=0)
    trace_truncated: bool = False
    result: AuditSummary | None = None
    error_code: str | None = Field(default=None, pattern=r"^[a-z_]{1,64}$")

    @model_validator(mode="after")
    def consistent(self):
        if self.identity.simulation != (self.request.execution_mode == "simulation"):
            raise ValueError("Simulation identity mismatch.")
        if self.model_calls > self.request.investigation_max_calls:
            raise ValueError("Investigation budget exceeded.")
        if self.baseline_calls_reserved > self.request.baseline_max_calls:
            raise ValueError("Baseline attempt budget exceeded.")
        if (self.identity.provider == "mock") != self.identity.simulation:
            raise ValueError("Provider identity conflicts with simulation mode.")
        if self.phase != "recon" and not self.profile_version_id:
            raise ValueError("This phase requires a pinned Project Profile.")
        if self.phase not in {"recon", "threat_model"} and not self.threat_model_version_id:
            raise ValueError("This phase requires a pinned Threat Model.")
        if self.phase not in {"recon", "threat_model", "baseline"} and not self.baseline_run_id:
            raise ValueError("This phase requires a coverage ledger.")
        if self.result and (self.result.simulation != self.identity.simulation
                or self.identity.simulation and (self.result.coverage_complete or self.result.published)):
            raise ValueError("Simulation cannot claim a real audit or publish findings.")
        if self.status in {RunStatus.completed, RunStatus.incomplete} and not self.result:
            raise ValueError("Finished audit requires a structured summary.")
        if self.status in {RunStatus.completed, RunStatus.incomplete} and self.phase != "done":
            raise ValueError("A finished project audit must reach the done phase.")
        if self.status == RunStatus.failed and not self.error_code:
            raise ValueError("Failure requires a safe error code.")
        return self


class InvestigationSpec(Contract):
    driver: Driver
    file_id: UUID
    symbol_id: UUID | None = None
    observation_id: UUID | None = None
    category: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=500)
    priority: int = Field(ge=0, le=100)


class ClaimOutput(Contract):
    run_id: UUID
    task_id: UUID
    simulation: bool
    verdict: Literal["vulnerable", "no_issue", "needs_context"]
    title: str = Field(min_length=1, max_length=160)
    summary: str | None = Field(default=None, min_length=1, max_length=320, description="简体中文漏洞或调查结论摘要，保留攻击前提与未知项")
    security_impact: str | None = Field(default=None, min_length=1, max_length=1500, description="具体安全影响；普通质量问题不得写成安全漏洞")
    security_relevance: Literal["security", "non_security", "unknown"] = Field(default="unknown", description="区分安全问题、普通质量问题与证据不足；历史记录默认unknown")
    category: str = Field(min_length=1, max_length=64)
    cwe: str | None = Field(default=None, pattern=r"^CWE-[0-9]{1,5}$")
    confidence: float = Field(ge=0, le=1)
    rationale: str = Field(min_length=1, max_length=6000)
    recommendation: str = Field(min_length=1, max_length=3000)
    component: str = Field(min_length=1, max_length=256)
    attack_surface: str = Field(min_length=1, max_length=256)
    root_cause: str = Field(min_length=1, max_length=256)
    preconditions: tuple[str, ...] = Field(min_length=1, max_length=16)
    security_controls: tuple[str, ...] = Field(default=(), max_length=16)
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=32)
    primary_evidence_id: UUID
    path_ids: tuple[UUID, ...] = Field(default=(), max_length=32)
    cvss_vector: str | None = Field(default=None, min_length=20, max_length=250)
    cvss_rationale: str | None = Field(default=None, min_length=1, max_length=1500)

    @model_validator(mode="after")
    def references(self):
        if self.security_relevance == "non_security" and self.verdict != "no_issue":
            raise ValueError("Non-security observations must not be risk conclusions.")
        if self.security_relevance == "security" and self.verdict == "vulnerable" and not self.security_impact:
            raise ValueError("Security risk claims need a concrete security impact.")
        if self.primary_evidence_id not in self.evidence_ids or len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("Invalid primary or duplicate evidence references.")
        if self.verdict == "vulnerable" and (not self.cvss_vector or not self.cvss_rationale):
            raise ValueError("Risk claims require a CVSS vector and metric rationale.")
        if self.simulation and self.verdict != "needs_context":
            raise ValueError("A mock cannot claim vulnerability or safety.")
        if any(len(value) > 500 or not value.strip() for value in (*self.preconditions, *self.security_controls)):
            raise ValueError("Invalid premise or control.")
        return self


class Counterexample(Contract):
    scenario: str = Field(min_length=1, max_length=1500)
    actor: str = Field(min_length=1, max_length=500)
    input_or_state: str = Field(min_length=1, max_length=1000)
    path_condition: str = Field(min_length=1, max_length=1000)
    result: Literal["supports", "refutes", "unresolved"]
    rationale: str = Field(min_length=1, max_length=2000)
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=16)


class ChallengeOutput(Contract):
    run_id: UUID
    task_id: UUID
    claim_id: UUID
    simulation: bool
    recommendation: Literal["supported", "contested", "inconclusive"]
    rationale: str = Field(min_length=1, max_length=4000)
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=32)
    counterexamples: tuple[Counterexample, ...] = Field(min_length=1, max_length=8)


class ReflectionOutput(Contract):
    run_id: UUID
    task_id: UUID
    cluster_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    simulation: bool
    suggestion: Literal["retain", "possible_false_positive", "needs_context"]
    rationale: str = Field(min_length=1, max_length=4000)
    shared_assumptions: tuple[str, ...] = Field(max_length=16)
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=32)


class LoopState(Contract):
    messages: tuple[dict, ...]
    rounds: int = Field(default=0, ge=0, le=32)
    tools_used: int = Field(default=0, ge=0, le=128)
    evidence_ids: tuple[UUID, ...] = Field(default=(), max_length=256)
    paths: dict[str, dict] = Field(default_factory=dict)
    final: dict | None = None


class TaskCheckpoint(Contract):
    version: Literal["1.0"] = "1.0"
    graph: dict = Field(default_factory=dict)
    child_run_id: UUID | None = None
    result: dict | None = None


class TaskView(Contract):
    id: UUID
    kind: str
    status: str
    priority: int
    attempts: int
    generation: int
    checkpoint_revision: int
    error_code: str | None
    payload: dict
