from datetime import datetime
from typing import Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import JobStatus, ReviewStatus, ScannerKind, Severity

T = TypeVar("T")


class Envelope(BaseModel, Generic[T]):
    data: T


class Record(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class ScanRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    project_name: str = Field(min_length=1, max_length=120)
    standards: bool = True
    discovery: bool = True
    scanner: ScannerKind = ScannerKind.static


class JobView(Record):
    id: str
    status: JobStatus
    progress: int
    standards: bool
    discovery: bool
    scanner: ScannerKind
    languages: list[str]
    technologies: list[str]
    warnings: list[str]
    context_status: str
    context_summary: dict
    error: str | None
    created_at: datetime
    finished_at: datetime | None


class JobRow(JobView):
    project_name: str


class FindingView(Record):
    id: str
    job_id: str
    finding_type: str
    engine: str
    analysis_kind: str
    rule_id: str | None
    cwe: str | None
    end_line: int | None
    column: int | None
    end_column: int | None
    severity: Severity
    confidence: float
    status: ReviewStatus
    title: str
    file_path: str
    line: int


class EvidenceView(Record):
    file_path: str
    line: int
    snippet: str


class ReviewView(Record):
    id: str
    status: ReviewStatus
    note: str
    created_at: datetime


class FindingDetail(FindingView):
    description: str
    recommendation: str
    evidence: list[EvidenceView]
    reviews: list[ReviewView]


class ReviewRequest(BaseModel):
    status: ReviewStatus
    note: str = Field(default="", max_length=2000)

    @field_validator("note")
    @classmethod
    def valid_note(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("Note contains a null character.")
        return value


class EventView(Record):
    id: int
    event: str
    message: str
    created_at: datetime


class TrendPoint(BaseModel):
    date: str
    count: int


class DashboardView(BaseModel):
    jobs: int
    findings: int
    job_statuses: dict[str, int]
    severities: dict[str, int]
    finding_types: dict[str, int]
    trend: list[TrendPoint]


class CodeFileView(Record):
    id: str
    file_path: str
    language: str | None
    sha256: str
    size_bytes: int
    line_count: int
    parse_status: str
    reason: str | None
    root_type: str | None
    named_node_count: int | None
    parse_error_count: int


class SecurityRuleView(Record):
    id: str
    version: str
    title: str
    analysis_kind: str
    languages: list[str]
    finding_type: str
    severity: Severity
    confidence: float
    cwe: str
    description: str
    recommendation: str
