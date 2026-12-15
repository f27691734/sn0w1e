from sqlalchemy import JSON, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from ..db import Base


class ReviewJob(Base):
    __tablename__ = "code_review_jobs"
    __table_args__ = (Index("ix_code_review_queue", "status", "created"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner: Mapped[str] = mapped_column(String(48), index=True)
    project: Mapped[str] = mapped_column(String(120))
    archive_key: Mapped[str] = mapped_column(String(40))
    archive_hash: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(24))
    stage: Mapped[str] = mapped_column(String(24))
    created: Mapped[int] = mapped_column(Integer)
    updated: Mapped[int] = mapped_column(Integer)
    lease_until: Mapped[int] = mapped_column(Integer, default=0)
    claim: Mapped[str | None] = mapped_column(String(36))
    error: Mapped[str | None] = mapped_column(String(80))
    simulation: Mapped[bool]
    manifest: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))
    checkpoint: Mapped[dict] = mapped_column(JSON)


class Decision(Base):
    __tablename__ = "code_review_decisions"
    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("code_review_jobs.id"), index=True)
    control_id: Mapped[str] = mapped_column(String(48))
    reviewer: Mapped[str] = mapped_column(String(48))
    nature: Mapped[str | None] = mapped_column(String(24))
    feedback: Mapped[str | None] = mapped_column(String(24))
    review_seconds: Mapped[int | None]
    verdict: Mapped[str] = mapped_column(String(24))
    note: Mapped[str] = mapped_column(Text)
    rating: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))
    created: Mapped[int] = mapped_column(Integer)


class ProjectModule(Base):
    __tablename__ = "code_review_modules"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("code_review_jobs.id"), index=True)
    label: Mapped[str] = mapped_column(String(512))
    profile: Mapped[dict] = mapped_column(JSON)
    plan: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))


class ProjectFile(Base):
    __tablename__ = "code_review_files"
    __table_args__ = (Index("ix_review_files_status", "job_id", "status"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("code_review_jobs.id"), index=True)
    module_id: Mapped[str] = mapped_column(ForeignKey("code_review_modules.id"), index=True)
    path: Mapped[str] = mapped_column(String(512))
    status: Mapped[str] = mapped_column(String(24))
    reason: Mapped[str | None] = mapped_column(String(80))
    size: Mapped[int] = mapped_column(Integer)
    language: Mapped[str | None] = mapped_column(String(32))
    sha256: Mapped[str | None] = mapped_column(String(64))
    lines: Mapped[int | None] = mapped_column(Integer)


class ProjectUnit(Base):
    __tablename__ = "code_review_units"
    __table_args__ = (Index("ix_review_units_status", "job_id", "status"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("code_review_jobs.id"), index=True)
    file_id: Mapped[str] = mapped_column(ForeignKey("code_review_files.id"), index=True)
    start: Mapped[int] = mapped_column(Integer)
    end: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(24))
    reason: Mapped[str | None] = mapped_column(String(80))
    assessment: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))
    challenge: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))


class ProjectFinding(Base):
    __tablename__ = "code_review_findings"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("code_review_jobs.id"), index=True)
    unit_id: Mapped[str] = mapped_column(ForeignKey("code_review_units.id"), index=True)
    disposition: Mapped[str] = mapped_column(String(24))
    result: Mapped[dict] = mapped_column(JSON)


class ReviewCall(Base):
    """One attempt, including rejected responses. No request or response text."""
    __tablename__ = "code_review_calls"
    __table_args__ = (Index("ix_review_call_timeline", "job_id", "started"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("code_review_jobs.id"))
    unit_id: Mapped[str | None] = mapped_column(String(48))
    stage: Mapped[str] = mapped_column(String(24))
    kind: Mapped[str] = mapped_column(String(16))
    started: Mapped[int] = mapped_column()
    elapsed_ms: Mapped[int | None]
    status: Mapped[str] = mapped_column(String(16))
    error: Mapped[str | None] = mapped_column(String(96))
    metrics: Mapped[dict] = mapped_column(JSON)
