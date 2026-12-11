from datetime import datetime, timezone

from sqlalchemy import JSON, CheckConstraint, DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


def now():
    return datetime.now(timezone.utc)


class Operation(Base):
    __tablename__ = "security_agent_operations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("repository_snapshots.id"), index=True)
    status: Mapped[str] = mapped_column(String(40), index=True)
    state: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class WorkItem(Base):
    __tablename__ = "security_agent_work_items"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    operation_id: Mapped[str] = mapped_column(ForeignKey("security_agent_operations.id"), index=True)
    phase: Mapped[int]
    session_id: Mapped[str] = mapped_column(String(36), unique=True)
    status: Mapped[str] = mapped_column(String(40), index=True)
    checkpoint: Mapped[dict] = mapped_column(JSON, default=dict)
    artifact_state: Mapped[dict] = mapped_column(JSON, default=dict, server_default="{}")
    recon_state: Mapped[dict] = mapped_column(JSON, default=dict, server_default="{}")
    threat_state: Mapped[dict] = mapped_column(JSON, default=dict, server_default="{}")
    audit_state: Mapped[dict] = mapped_column(JSON, default=dict, server_default="{}")
    generation: Mapped[int] = mapped_column(default=0)
    recoveries: Mapped[int] = mapped_column(default=0)
    active_seconds: Mapped[float] = mapped_column(default=0.0)
    owner: Mapped[str | None] = mapped_column(String(36))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        UniqueConstraint("operation_id", "phase", name="uq_security_agent_phase"),
        CheckConstraint("phase BETWEEN 1 AND 3", name="security_agent_active_phase"),
        CheckConstraint("generation >= 0 AND recoveries >= 0", name="security_agent_work_counters"),
    )


class Event(Base):
    __tablename__ = "security_agent_events"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    operation_id: Mapped[str] = mapped_column(ForeignKey("security_agent_operations.id"), index=True)
    session_id: Mapped[str] = mapped_column(String(36))
    phase: Mapped[int]
    kind: Mapped[str] = mapped_column(String(48))
    private: Mapped[bool] = mapped_column(default=False)
    simulation: Mapped[bool]
    payload: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ArtifactRecord(Base):
    __tablename__ = "security_agent_artifacts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    operation_id: Mapped[str] = mapped_column(ForeignKey("security_agent_operations.id"), index=True)
    work_id: Mapped[str] = mapped_column(ForeignKey("security_agent_work_items.id"), index=True)
    phase: Mapped[int]
    path: Mapped[str] = mapped_column(String(200))
    revision: Mapped[int]
    status: Mapped[str] = mapped_column(String(16), index=True)
    metadata_json: Mapped[dict] = mapped_column(JSON)
    content_hash: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int]
    reference_ids: Mapped[list] = mapped_column(JSON, default=list)
    errors: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (UniqueConstraint("operation_id", "phase", "path", "revision", name="uq_security_artifact_revision"),
        CheckConstraint("status IN ('draft','invalid','validated')", name="security_artifact_status"),
        CheckConstraint("revision >= 1 AND size_bytes > 0 AND size_bytes <= 1048576", name="security_artifact_size"))


class ManifestRecord(Base):
    __tablename__ = "security_agent_manifests"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    operation_id: Mapped[str] = mapped_column(ForeignKey("security_agent_operations.id"), index=True)
    work_id: Mapped[str] = mapped_column(ForeignKey("security_agent_work_items.id"), unique=True)
    phase: Mapped[int]
    manifest: Mapped[dict] = mapped_column(JSON)
    content_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (UniqueConstraint("operation_id", "phase", name="uq_security_artifact_manifest"),)
