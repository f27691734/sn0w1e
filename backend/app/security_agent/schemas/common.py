from enum import IntEnum, StrEnum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Phase(IntEnum):
    information_collection = 1
    threat_surface = 2
    vulnerability_identification = 3


class ResultStatus(StrEnum):
    complete = "complete"
    paginated = "paginated"
    truncated = "truncated"
    unsupported = "unsupported"
    denied = "denied"
    failed = "failed"


class ModelIdentity(Contract):
    provider: str = Field(min_length=1, max_length=32)
    model: str = Field(min_length=1, max_length=200)
    simulation: bool
    configuration_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    protocol: str = "security-agent-core/1.0"


class ArtifactReadWindow(Contract):
    artifact_id: UUID
    start_byte: int = Field(ge=0)
    end_byte: int = Field(gt=0)
    total_bytes: int = Field(gt=0)

    @model_validator(mode="after")
    def bounds(self):
        if not self.start_byte < self.end_byte <= self.total_bytes:
            raise ValueError("Invalid artifact read window")
        return self


class ToolResult(Contract):
    tool_id: str
    call_id: str
    status: ResultStatus
    data: dict[str, Any] = Field(default_factory=dict)
    next_cursor: str | None = None
    evidence_ids: tuple[UUID, ...] = ()
    source_reference_ids: tuple[UUID, ...] = ()
    upstream_artifact_ids: tuple[UUID, ...] = ()
    artifact_windows: tuple[ArtifactReadWindow, ...] = ()
    error_code: str | None = Field(default=None, pattern=r"^[a-z_]{1,80}$")
    limitations: tuple[str, ...] = ()

    @model_validator(mode="after")
    def honest_status(self):
        if self.status == ResultStatus.paginated and self.next_cursor is None:
            raise ValueError("Paginated results require a continuation cursor.")
        if self.status in {ResultStatus.denied, ResultStatus.failed} and not self.error_code:
            raise ValueError("Rejected tools require a stable error code.")
        if self.status in {ResultStatus.denied, ResultStatus.failed, ResultStatus.unsupported} and (self.evidence_ids or self.source_reference_ids or self.upstream_artifact_ids or self.artifact_windows):
            raise ValueError("Unavailable results cannot disclose evidence.")
        return self


class StageSubmission(Contract):
    """An intent to validate artifacts; never a declaration of completion."""
    operation_id: UUID
    session_id: UUID
    phase: Phase
    simulation: bool
    artifact_paths: tuple[str, ...] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def scoped_paths(self):
        prefix = f"stages/phase-{int(self.phase)}/"
        if len(set(self.artifact_paths)) != len(self.artifact_paths):
            raise ValueError("Duplicate artifact paths.")
        for path in self.artifact_paths:
            if (not path.startswith(prefix) or not path.endswith(".md") or "\\" in path
                    or any(part in {"", ".", ".."} for part in path.split("/"))
                    or any(ord(char) < 32 for char in path) or len(path) > 200):
                raise ValueError("Artifact path is outside this phase.")
        return self
