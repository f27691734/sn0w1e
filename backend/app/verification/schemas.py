from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from .config import StrictModel


class StartVerification(StrictModel):
    environment_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    case_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    acknowledge_isolated: Literal[True]
    authorization_reference: str = Field(min_length=3, max_length=200)
    authorization_note: str = Field(min_length=10, max_length=1000)
    authorization_token: SecretStr = Field(min_length=32, max_length=256)

    @field_validator("authorization_note", "authorization_reference")
    @classmethod
    def plain_text(cls, text, info):
        text = text.strip()
        minimum = 10 if info.field_name == "authorization_note" else 3
        if "\x00" in text or len(text) < minimum:
            raise ValueError("Invalid authorization text.")
        return text


class CancelVerification(StrictModel):
    authorization_token: SecretStr = Field(min_length=32, max_length=256)


class TraceEvent(StrictModel):
    evidence_id: str = Field(min_length=1, max_length=100)
    trace_id: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_.:-]+$")
    sequence: int = Field(ge=1, le=10000)
    observed: bool
    note: str = Field(min_length=1, max_length=1000)

    @field_validator("note")
    @classmethod
    def safe_note(cls, value):
        if "\x00" in value:
            raise ValueError("Invalid trace note.")
        return value


class HarnessReceipt(StrictModel):
    protocol: Literal["audit-verification/1"]
    run_id: str
    nonce: str = Field(min_length=32, max_length=64)
    request_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    repository_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    case_id: str
    mode: Literal["fixture", "instrumented"]
    non_destructive: Literal[True]
    completed_at: datetime
    outcome: Literal["reproduced", "not_reproduced", "inconclusive"]
    summary: str = Field(min_length=1, max_length=2000)
    events: list[TraceEvent] = Field(default_factory=list, max_length=32)

    @field_validator("summary")
    @classmethod
    def safe_summary(cls, value):
        if "\x00" in value:
            raise ValueError("Invalid receipt summary.")
        return value


class VerificationView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    finding_id: str
    job_id: str
    environment_id: str
    environment_name: str
    case_id: str
    mode: str
    status: str
    lease_active: bool
    outcome: str | None
    authorization_reference: str
    authorization_note: str
    review_id: str
    configuration_sha256: str
    repository_sha256: str
    request_sha256: str | None
    response_sha256: str | None
    evidence: list[dict]
    summary: str | None
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class EventView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    event: str
    message: str
    created_at: datetime
