from datetime import datetime, timezone
from enum import StrEnum
from uuid import uuid4

from sqlalchemy import JSON, CheckConstraint, DateTime, Enum, ForeignKey, String, Text, UniqueConstraint, false
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def utcnow():
    return datetime.now(timezone.utc)


def new_id():
    return str(uuid4())


class ScannerKind(StrEnum):
    static = "static"
    mock = "mock"


class JobStatus(StrEnum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"


class Severity(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class ReviewStatus(StrEnum):
    pending = "pending"
    confirmed = "confirmed"
    false_positive = "false_positive"


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RepositorySnapshot(Base):
    __tablename__ = "repository_snapshots"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    storage_key: Mapped[str] = mapped_column(String(40), unique=True)
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    __table_args__ = (CheckConstraint("progress BETWEEN 0 AND 100", name="scan_progress_range"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("repository_snapshots.id"), index=True)
    status: Mapped[JobStatus] = mapped_column(
        Enum(JobStatus, native_enum=False, create_constraint=True), default=JobStatus.queued, index=True
    )
    progress: Mapped[int] = mapped_column(default=0)
    standards: Mapped[bool]
    discovery: Mapped[bool]
    scanner: Mapped[ScannerKind] = mapped_column(
        Enum(ScannerKind, native_enum=False, create_constraint=True),
        default=ScannerKind.static, server_default="mock",
    )
    languages: Mapped[list[str]] = mapped_column(JSON, default=list)
    technologies: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")
    warnings: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")
    context_status: Mapped[str] = mapped_column(String(24), default="pending", server_default="not_indexed")
    context_summary: Mapped[dict] = mapped_column(JSON, default=dict, server_default="{}")
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint("confidence BETWEEN 0 AND 1", name="finding_confidence_range"),
        UniqueConstraint("job_id", "fingerprint", name="uq_finding_job_fingerprint"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    finding_type: Mapped[str] = mapped_column(String(64), index=True)
    engine: Mapped[str] = mapped_column(String(32), default="mock", server_default="mock")
    analysis_kind: Mapped[str] = mapped_column(String(32), default="discovery", server_default="discovery")
    rule_id: Mapped[str | None] = mapped_column(ForeignKey("security_rules.id", name="fk_findings_rule_id"), index=True)
    cwe: Mapped[str | None] = mapped_column(String(32))
    fingerprint: Mapped[str | None] = mapped_column(String(64))
    end_line: Mapped[int | None]
    column: Mapped[int | None]
    end_column: Mapped[int | None]
    severity: Mapped[Severity] = mapped_column(
        Enum(Severity, native_enum=False, create_constraint=True), index=True
    )
    confidence: Mapped[float]
    status: Mapped[ReviewStatus] = mapped_column(
        Enum(ReviewStatus, native_enum=False, create_constraint=True), default=ReviewStatus.pending, index=True
    )
    title: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text)
    recommendation: Mapped[str] = mapped_column(Text)
    file_path: Mapped[str] = mapped_column(String(512))
    line: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class FindingEvidence(Base):
    __tablename__ = "finding_evidence"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), index=True)
    file_path: Mapped[str] = mapped_column(String(512))
    line: Mapped[int]
    snippet: Mapped[str] = mapped_column(Text)


class FindingReview(Base):
    __tablename__ = "finding_reviews"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), index=True)
    status: Mapped[ReviewStatus] = mapped_column(Enum(ReviewStatus, native_enum=False, create_constraint=True))
    note: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    event: Mapped[str] = mapped_column(String(48))
    message: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CodeFile(Base):
    __tablename__ = "code_files"
    __table_args__ = (
        UniqueConstraint("snapshot_id", "file_path", name="uq_code_file_snapshot_path"),
        CheckConstraint("size_bytes >= 0 AND line_count >= 0", name="code_file_size_range"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("repository_snapshots.id"), index=True)
    file_path: Mapped[str] = mapped_column(String(512))
    language: Mapped[str | None] = mapped_column(String(32), index=True)
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int]
    line_count: Mapped[int]
    parse_status: Mapped[str] = mapped_column(String(32), index=True)
    reason: Mapped[str | None] = mapped_column(String(240))
    root_type: Mapped[str | None] = mapped_column(String(64))
    named_node_count: Mapped[int | None]
    parse_error_count: Mapped[int] = mapped_column(default=0)


class SecurityRule(Base):
    __tablename__ = "security_rules"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    version: Mapped[str] = mapped_column(String(24))
    title: Mapped[str] = mapped_column(String(160))
    analysis_kind: Mapped[str] = mapped_column(String(32))
    languages: Mapped[list[str]] = mapped_column(JSON)
    finding_type: Mapped[str] = mapped_column(String(64))
    severity: Mapped[Severity] = mapped_column(Enum(Severity, native_enum=False, create_constraint=True))
    confidence: Mapped[float]
    cwe: Mapped[str] = mapped_column(String(32))
    description: Mapped[str] = mapped_column(Text)
    recommendation: Mapped[str] = mapped_column(Text)


class CodeSymbol(Base):
    __tablename__ = "code_symbols"
    __table_args__ = (
        UniqueConstraint("file_id", "start_byte", "kind", name="uq_code_symbol_location"),
        CheckConstraint("start_byte >= 0 AND end_byte >= start_byte AND line >= 1 AND end_line >= line", name="code_symbol_range"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("repository_snapshots.id"), index=True)
    file_id: Mapped[str] = mapped_column(ForeignKey("code_files.id"), index=True)
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("code_symbols.id", name="fk_code_symbol_parent"), index=True)
    name: Mapped[str] = mapped_column(String(256), index=True)
    qualified_name: Mapped[str] = mapped_column(String(2048))
    module: Mapped[str] = mapped_column(String(512))
    language: Mapped[str] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(24), index=True)
    signature: Mapped[str] = mapped_column(String(1000))
    column: Mapped[int]
    end_column: Mapped[int]
    line: Mapped[int]
    end_line: Mapped[int]
    start_byte: Mapped[int]
    end_byte: Mapped[int]
    parameters: Mapped[list[str]] = mapped_column(JSON)
    parameter_types: Mapped[dict[str, str]] = mapped_column(JSON)
    is_definition: Mapped[bool]
    is_static: Mapped[bool]


class CodeRelation(Base):
    __tablename__ = "code_relations"
    __table_args__ = (
        CheckConstraint("start_byte >= 0 AND end_byte >= start_byte AND line >= 1", name="code_relation_range"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("repository_snapshots.id"), index=True)
    file_id: Mapped[str] = mapped_column(ForeignKey("code_files.id"), index=True)
    source_id: Mapped[str] = mapped_column(ForeignKey("code_symbols.id", name="fk_code_relation_source"), index=True)
    target_id: Mapped[str | None] = mapped_column(ForeignKey("code_symbols.id", name="fk_code_relation_target"), index=True)
    target_name: Mapped[str] = mapped_column(String(512))
    kind: Mapped[str] = mapped_column(String(24), index=True)
    resolution: Mapped[str] = mapped_column(String(32), index=True)
    candidates: Mapped[list[str]] = mapped_column(JSON)
    security_role: Mapped[str | None] = mapped_column(String(24), index=True)
    security_category: Mapped[str | None] = mapped_column(String(32))
    line: Mapped[int]
    column: Mapped[int]
    end_line: Mapped[int]
    start_byte: Mapped[int]
    end_byte: Mapped[int]


class DataFlow(Base):
    __tablename__ = "data_flows"
    __table_args__ = (UniqueConstraint("snapshot_id", "fingerprint", name="uq_data_flow_fingerprint"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("repository_snapshots.id"), index=True)
    source_id: Mapped[str] = mapped_column(ForeignKey("code_relations.id", name="fk_data_flow_source"), index=True)
    sink_id: Mapped[str] = mapped_column(ForeignKey("code_relations.id", name="fk_data_flow_sink"), index=True)
    symbol_id: Mapped[str] = mapped_column(ForeignKey("code_symbols.id"), index=True)
    category: Mapped[str] = mapped_column(String(32))
    path: Mapped[list[str]] = mapped_column(JSON)
    fingerprint: Mapped[str] = mapped_column(String(64))


class AgentRun(Base):
    __tablename__ = "agent_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    active_key: Mapped[str | None] = mapped_column(String(36), unique=True)
    status: Mapped[str] = mapped_column(String(24), default="queued", index=True)
    mode: Mapped[str] = mapped_column(String(24))
    provider: Mapped[str] = mapped_column(String(24))
    model: Mapped[str] = mapped_column(String(200))
    max_candidates: Mapped[int]
    context_budget: Mapped[int]
    trace_enabled: Mapped[bool] = mapped_column(default=False, server_default=false())
    trace_bytes: Mapped[int] = mapped_column(default=0, server_default="0")
    trace_truncated: Mapped[bool] = mapped_column(default=False, server_default=false())
    model_calls: Mapped[int] = mapped_column(default=0)
    tool_calls: Mapped[int] = mapped_column(default=0)
    summary: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    warnings: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AgentAssessment(Base):
    __tablename__ = "agent_assessments"
    __table_args__ = (UniqueConstraint("run_id", "candidate_id", name="uq_agent_assessment_candidate"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_runs.id"), index=True)
    candidate_id: Mapped[str] = mapped_column(String(36))
    finding_id: Mapped[str | None] = mapped_column(ForeignKey("findings.id"), index=True)
    verdict: Mapped[str] = mapped_column(String(32))
    severity: Mapped[Severity] = mapped_column(Enum(Severity, native_enum=False))
    confidence: Mapped[float]
    rationale: Mapped[str] = mapped_column(Text)
    recommendation: Mapped[str] = mapped_column(Text)
    evidence: Mapped[list[dict]] = mapped_column(JSON)
    evidence_complete: Mapped[bool]


class AgentEvent(Base):
    __tablename__ = "agent_events"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_runs.id"), index=True)
    event: Mapped[str] = mapped_column(String(48))
    message: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AgentTrace(Base):
    __tablename__ = "agent_traces"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_runs.id"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    model_call: Mapped[int | None]
    tool_call_id: Mapped[str | None] = mapped_column(String(200))
    tool_name: Mapped[str | None] = mapped_column(String(100))
    payload: Mapped[dict] = mapped_column(JSON)
    payload_bytes: Mapped[int]
    truncated: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    active_key: Mapped[str | None] = mapped_column(String(36), unique=True)
    status: Mapped[str] = mapped_column(String(24), default="queued", index=True)
    options: Mapped[dict] = mapped_column(JSON)
    storage_key: Mapped[str | None] = mapped_column(String(80))
    artifacts: Mapped[dict] = mapped_column(JSON, default=dict)
    snapshot_sha256: Mapped[str | None] = mapped_column(String(64))
    metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    warnings: Mapped[list[str]] = mapped_column(JSON, default=list)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class VerificationRun(Base):
    __tablename__ = "verification_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), index=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    review_id: Mapped[str] = mapped_column(ForeignKey("finding_reviews.id"))
    active_finding_key: Mapped[str | None] = mapped_column(String(36), unique=True)
    active_environment_key: Mapped[str | None] = mapped_column(String(64), unique=True)
    environment_id: Mapped[str] = mapped_column(String(64))
    environment_name: Mapped[str] = mapped_column(String(120))
    case_id: Mapped[str] = mapped_column(String(64))
    mode: Mapped[str] = mapped_column(String(24))
    status: Mapped[str] = mapped_column(String(24), default="queued", index=True)
    outcome: Mapped[str | None] = mapped_column(String(32))
    authorization_reference: Mapped[str] = mapped_column(String(200))
    authorization_note: Mapped[str] = mapped_column(String(1000))
    configuration_sha256: Mapped[str] = mapped_column(String(64))
    repository_sha256: Mapped[str] = mapped_column(String(64))
    request_sha256: Mapped[str | None] = mapped_column(String(64))
    response_sha256: Mapped[str | None] = mapped_column(String(64))
    evidence: Mapped[list[dict]] = mapped_column(JSON, default=list)
    summary: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    @property
    def lease_active(self):
        return self.active_environment_key is not None


class VerificationEvent(Base):
    __tablename__ = "verification_events"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("verification_runs.id"), index=True)
    event: Mapped[str] = mapped_column(String(48))
    message: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
