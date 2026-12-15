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
    verdict: Mapped[str] = mapped_column(String(24))
    note: Mapped[str] = mapped_column(Text)
    created: Mapped[int] = mapped_column(Integer)
