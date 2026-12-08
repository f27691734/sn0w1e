from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


class SymbolView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    file_id: str
    file_path: str
    parent_id: str | None
    name: str
    qualified_name: str
    language: str
    kind: str
    signature: str
    column: int
    end_column: int
    line: int
    end_line: int
    start_byte: int
    end_byte: int
    parameters: list[str]
    is_definition: bool


class RelationView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    file_path: str
    source_id: str
    target_id: str | None
    target_name: str
    kind: str
    resolution: str
    candidates: list[str]
    security_role: str | None
    security_category: str | None
    line: int
    column: int
    end_line: int


class FlowView(BaseModel):
    id: str
    category: str
    symbol_id: str
    status: Literal["requires_review"] = "requires_review"
    precision: Literal["approximate"] = "approximate"
    source: RelationView
    sink: RelationView
    path: list[RelationView]
    sanitizer_contexts: list[str]


class ContextRequest(BaseModel):
    seed_symbol_ids: list[UUID] = Field(default_factory=list, max_length=10)
    finding_id: UUID | None = None
    exclude_symbol_ids: list[UUID] = Field(default_factory=list, max_length=100)
    token_budget: int = Field(default=4096, ge=256, le=32000)
    depth: int = Field(default=1, ge=0, le=3)
    focus_line: int | None = Field(default=None, ge=1, le=2_097_153)
    include_callers: bool = True
    include_callees: bool = True

    @model_validator(mode="after")
    def require_anchor(self):
        if not self.seed_symbol_ids and self.finding_id is None:
            raise ValueError("Select a symbol or finding.")
        return self


class ContextSnippet(BaseModel):
    symbol_id: str
    qualified_name: str
    file_path: str
    line: int
    end_line: int
    sha256: str
    start_byte: int
    end_byte: int
    column: int
    reason: str
    content: str
    truncated: bool


class ContextResponse(BaseModel):
    text: str
    estimated_tokens: int
    token_budget: int
    estimator: Literal["utf8_byte_upper_bound"] = "utf8_byte_upper_bound"
    depth: int
    truncated: bool
    snippets: list[ContextSnippet]
    relations: list[RelationView]
    warnings: list[str]
