from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..models import Severity


class StartAudit(BaseModel):
    mode: Literal["both", "standards", "discovery"] = "both"
    max_candidates: int = Field(default=8, ge=1, le=20)
    context_budget: int = Field(default=24000, ge=4096, le=64000)
    trace_enabled: bool = False


class Assessment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    candidate_id: UUID
    verdict: Literal["likely_vulnerable", "likely_false_positive", "needs_review"]
    severity: Severity
    confidence: float = Field(ge=0, le=1, allow_inf_nan=False)
    rationale: str = Field(min_length=1, max_length=4000)
    recommendation: str = Field(min_length=1, max_length=2000)
    evidence_ids: list[str] = Field(min_length=1, max_length=32)

    @field_validator("rationale", "recommendation")
    @classmethod
    def valid_text(cls, value):
        if "\x00" in value or not value.strip():
            raise ValueError("Invalid analysis text.")
        return value


class AnalysisOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    summary: str = Field(min_length=1, max_length=3000)
    assessments: list[Assessment] = Field(max_length=20)


class RunView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    job_id: str
    status: str
    mode: str
    provider: str
    model: str
    max_candidates: int
    trace_enabled: bool
    trace_bytes: int
    trace_truncated: bool
    context_budget: int
    model_calls: int
    tool_calls: int
    summary: str | None
    error: str | None
    warnings: list[str]
    created_at: datetime
    finished_at: datetime | None


class AssessmentView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    run_id: str
    candidate_id: str
    finding_id: str | None
    verdict: str
    severity: Severity
    confidence: float
    rationale: str
    recommendation: str
    evidence: list[dict]
    evidence_complete: bool


class AgentEventView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    event: str
    message: str
    created_at: datetime


class TraceSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    kind: str
    model_call: int | None
    tool_call_id: str | None
    tool_name: str | None
    payload_bytes: int
    truncated: bool
    created_at: datetime


class TraceDetail(TraceSummary):
    payload: dict


class TracePage(BaseModel):
    enabled: bool
    saved_bytes: int
    truncated: bool
    entries: list[TraceSummary]
