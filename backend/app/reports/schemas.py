from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..models import ReviewStatus, Severity

ReportFormat = Literal["html", "pdf", "json", "sarif"]


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    statuses: list[ReviewStatus] = Field(default_factory=lambda: list(ReviewStatus), min_length=1, max_length=3)
    severities: list[Severity] = Field(default_factory=lambda: list(Severity), min_length=1, max_length=4)
    include_ai: bool = True

    @field_validator("statuses", "severities")
    @classmethod
    def unique(cls, values):
        return list(dict.fromkeys(values))


class Artifact(BaseModel):
    size: int
    sha256: str


class ReportView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    job_id: str
    project_name: str
    status: str
    options: dict
    artifacts: dict[str, Artifact]
    snapshot_sha256: str | None
    metrics: dict
    warnings: list[str]
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ReportSnapshot(BaseModel):
    schema_version: Literal["1.0", "1.1"] = "1.1"
    report_id: str
    generated_at: str
    location_column_encoding: Literal["utf8_byte_one_based"] = "utf8_byte_one_based"
    project: dict
    scan: dict
    repository: dict
    selection: dict
    metrics: dict
    warnings: list[str]
    findings: list[dict]
    files: list[dict]
    flows: list[dict]
    agent_runs: list[dict]
    verifications: list[dict] = Field(default_factory=list)
    v2: dict | None = None
