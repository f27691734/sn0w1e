from uuid import UUID
from typing import Any
from pydantic import Field, model_validator
from ..schemas.common import Contract


class Empty(Contract):
    pass


class Page(Contract):
    cursor: int = Field(default=0, ge=0)
    limit: int = Field(default=2, ge=1, le=20)


class TaskDetail(Page):
    task_id: UUID


class SymbolQuery(Page):
    query: str = Field(default="", max_length=128)
    file_id: UUID | None = None


class Target(Page):
    file_id: UUID | None = None
    symbol_id: UUID | None = None

    @model_validator(mode="after")
    def anchor(self):
        if self.file_id is None and self.symbol_id is None:
            raise ValueError("A frozen file/symbol ID is required")
        return self


class Read(Contract):
    file_id: UUID | None = None
    symbol_id: UUID | None = None
    offset: int | None = Field(default=None, ge=0)
    byte_limit: int = Field(default=2800, ge=128, le=4000)

    @model_validator(mode="after")
    def anchor(self):
        if self.file_id is None and self.symbol_id is None:
            raise ValueError("A frozen file/symbol ID is required")
        return self


class Search(Contract):
    query: str = Field(min_length=1, max_length=128)
    file_id: UUID | None = None
    file_cursor: int = Field(default=0, ge=0)
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=3, ge=1, le=10)


class EvidenceRef(Contract):
    evidence_id: UUID


class Register(EvidenceRef):
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)


class Data(Contract):
    payload: dict[str, Any]


class PageData(Contract):
    items: tuple[dict, ...]
    total: int
    indexes: tuple[int, ...] = ()


class SourceData(Contract):
    file_id: UUID
    path: str
    start_byte: int
    end_byte: int
    start_line: int
    end_line: int
    content: str
    evidence_id: UUID
    next_offset: int | None
    partial: bool


class WritePage(Contract):
    cursor: int = Field(default=0, ge=0)
