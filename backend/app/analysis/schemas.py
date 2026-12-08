from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field

from ..models import Severity


class NormalizedFinding(BaseModel):
    engine: Literal["semgrep"] = "semgrep"
    rule_id: str
    analysis_kind: Literal["standards", "discovery"]
    finding_type: str
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    cwe: str
    title: str
    description: str
    recommendation: str
    file_path: str
    line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    column: int = Field(ge=1)
    end_column: int = Field(ge=1)
    snippet: str
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")


@dataclass
class IndexedFile:
    file_path: str
    language: str | None
    sha256: str
    size_bytes: int
    line_count: int
    parse_status: str
    reason: str | None = None
    root_type: str | None = None
    named_node_count: int | None = None
    parse_error_count: int = 0


@dataclass
class StaticResult:
    files: list[IndexedFile]
    languages: list[str]
    technologies: list[str]
    findings: list[NormalizedFinding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    semgrep_seconds: float = 0
    semgrep_executed: bool = False
    context: object | None = None
