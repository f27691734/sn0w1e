"""Retired table definitions only, retained to protect historical databases.

No task runners, Agent workflows, APIs, tools or writes live here. Existing
Alembic revisions remain authoritative; dropping historical data is a separate
administrative action and is not part of source cleanup.
"""
from datetime import datetime, timezone
from uuid import uuid4
from sqlalchemy import JSON, CheckConstraint, DateTime, Enum, ForeignKey, String, Text, UniqueConstraint, false
from sqlalchemy.orm import Mapped, mapped_column
from app.db import Base
from app.models import Severity

def utcnow():return datetime.now(timezone.utc)
def new_id():return str(uuid4())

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



class VerificationEvent(Base):
    __tablename__ = "verification_events"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("verification_runs.id"), index=True)
    event: Mapped[str] = mapped_column(String(48))
    message: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


def now():
    return datetime.now(timezone.utc)


class AuditRun(Base):
    __tablename__ = "agent_v2_runs"
    __table_args__ = (
        CheckConstraint("status IN ('queued','running','paused','incomplete','completed','failed','cancelled')", name="v2_run_status"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("repository_snapshots.id"), index=True)
    status: Mapped[str] = mapped_column(String(24), index=True)
    state: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class EvidenceRecord(Base):
    __tablename__ = "agent_v2_evidence"
    __table_args__ = (
        UniqueConstraint("run_id", "file_id", "start_byte", "end_byte", name="uq_v2_evidence_bytes"),
        CheckConstraint("line >= 1 AND end_line >= line", name="v2_evidence_lines"),
        CheckConstraint("start_byte >= 0 AND end_byte > start_byte", name="v2_evidence_bytes"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), index=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("repository_snapshots.id"))
    file_id: Mapped[str] = mapped_column(ForeignKey("code_files.id"))
    line: Mapped[int]
    end_line: Mapped[int]
    start_byte: Mapped[int]
    end_byte: Mapped[int]
    source: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class EventRecord(Base):
    __tablename__ = "agent_v2_events"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), index=True)
    payload: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class MetadataEvidenceRecord(Base):
    __tablename__ = "agent_v2_metadata_evidence"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), index=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("repository_snapshots.id"))
    data: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ProfileVersion(Base):
    __tablename__ = "agent_v2_profiles"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), unique=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("repository_snapshots.id"), index=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    profile: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class GitHistory(Base):
    __tablename__ = "agent_v2_git_histories"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), unique=True)
    status: Mapped[str] = mapped_column(String(24))
    source_id: Mapped[str | None] = mapped_column(String(64))
    inventory: Mapped[dict] = mapped_column(JSON)
    planned: Mapped[int]
    limitations: Mapped[list] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (CheckConstraint("planned >= 0", name="v2_git_planned"),
        CheckConstraint("status IN ('unavailable','running','completed','incomplete')", name="v2_git_history_status"))


class GitCommitRecord(Base):
    __tablename__ = "agent_v2_git_commits"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    history_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_git_histories.id"), index=True)
    oid: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(24), default="pending")
    data: Mapped[dict | None] = mapped_column(JSON)
    error_code: Mapped[str | None] = mapped_column(String(64))
    __table_args__ = (UniqueConstraint("history_id", "oid", name="uq_v2_history_oid"),
        CheckConstraint("status IN ('pending','completed','failed')", name="v2_git_commit_status"))


class ThreatModelVersion(Base):
    __tablename__ = "agent_v2_threat_models"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("agent_v2_threat_models.id"))
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), unique=True)
    profile_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_profiles.id"))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("repository_snapshots.id"), index=True)
    model: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class CoverageFile(Base):
    __tablename__ = "agent_v2_coverage_files"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), index=True)
    code_file_id: Mapped[str | None] = mapped_column(ForeignKey("code_files.id"))
    ordinal: Mapped[int]
    path: Mapped[str] = mapped_column(String(512))
    language: Mapped[str | None] = mapped_column(String(32))
    size_bytes: Mapped[int]
    sha256: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(24))
    reason: Mapped[str | None] = mapped_column(String(240))
    priority: Mapped[int]
    risk_reasons: Mapped[list] = mapped_column(JSON)
    deep_required: Mapped[bool] = mapped_column(default=False)
    __table_args__ = (UniqueConstraint("run_id", "path", name="uq_v2_coverage_path"),
        CheckConstraint("size_bytes >= 0 AND priority >= 0", name="v2_coverage_bounds"),
        CheckConstraint("status IN ('pending','partial','reviewed','empty','simulated','blocked','failed','excluded','unsupported')", name="v2_coverage_status"))


class AuditUnit(Base):
    __tablename__ = "agent_v2_audit_units"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    coverage_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_coverage_files.id"), index=True)
    ordinal: Mapped[int]
    start_byte: Mapped[int]
    end_byte: Mapped[int]
    status: Mapped[str] = mapped_column(String(24), default="pending")
    reason: Mapped[str | None] = mapped_column(String(64))
    evidence_id: Mapped[str | None] = mapped_column(ForeignKey("agent_v2_evidence.id"))
    result: Mapped[dict | None] = mapped_column(JSON)
    __table_args__ = (UniqueConstraint("coverage_id", "ordinal", name="uq_v2_unit_ordinal"),
        CheckConstraint("start_byte >= 0 AND end_byte > start_byte", name="v2_unit_bytes"),
        CheckConstraint("status IN ('pending','reviewed','simulated','failed')", name="v2_unit_status"))


class AuditTask(Base):
    __tablename__ = "agent_v2_tasks"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), index=True)
    key: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(24), index=True)
    status: Mapped[str] = mapped_column(String(24), default="pending", index=True)
    priority: Mapped[int]
    payload: Mapped[dict] = mapped_column(JSON)
    checkpoint: Mapped[dict] = mapped_column(JSON, default=dict)
    checkpoint_revision: Mapped[int] = mapped_column(default=0)
    attempts: Mapped[int] = mapped_column(default=0)
    generation: Mapped[int] = mapped_column(default=0)
    owner: Mapped[str | None] = mapped_column(String(36))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    error_code: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (UniqueConstraint("run_id", "key", name="uq_v2_task_key"),
        CheckConstraint("status IN ('pending','running','completed','failed','cancelled')", name="v2_task_status"),
        CheckConstraint("attempts >= 0 AND generation >= 0 AND checkpoint_revision >= 0", name="v2_task_counters"))


class AuditClaim(Base):
    __tablename__ = "agent_v2_claims"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), index=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_tasks.id"), unique=True)
    claim: Mapped[dict] = mapped_column(JSON)
    paths: Mapped[dict] = mapped_column(JSON)
    cvss: Mapped[dict | None] = mapped_column(JSON)
    finding_id: Mapped[str | None] = mapped_column(ForeignKey("findings.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ChallengeRecord(Base):
    __tablename__ = "agent_v2_challenges"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), index=True)
    claim_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_claims.id"), unique=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_tasks.id"), unique=True)
    result: Mapped[dict] = mapped_column(JSON)


class ReflectionRecord(Base):
    __tablename__ = "agent_v2_reflections"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), index=True)
    cluster_id: Mapped[str] = mapped_column(String(64))
    task_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_tasks.id"), unique=True)
    claim_ids: Mapped[list] = mapped_column(JSON)
    result: Mapped[dict] = mapped_column(JSON)
    __table_args__ = (UniqueConstraint("run_id", "cluster_id", name="uq_v2_reflection_cluster"),)


class AuditReport(Base):
    __tablename__ = "agent_v2_reports"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), index=True)
    kind: Mapped[str] = mapped_column(String(24))
    result_version: Mapped[str] = mapped_column(String(80))
    document: Mapped[dict] = mapped_column(JSON)
    storage_key: Mapped[str] = mapped_column(String(80))
    artifacts: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (UniqueConstraint("run_id", "kind", "result_version", name="uq_v2_report_version"),
        CheckConstraint("kind IN ('vulnerability','compliance')", name="v2_report_kind"))


class AuditTrace(Base):
    __tablename__ = "agent_v2_traces"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_runs.id"), index=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("agent_v2_tasks.id"), index=True)
    kind: Mapped[str] = mapped_column(String(24))
    payload: Mapped[dict] = mapped_column(JSON)
    size_bytes: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
