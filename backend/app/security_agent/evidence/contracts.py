from datetime import datetime
from typing import Any, Literal
from uuid import UUID
from pydantic import Field, model_validator
from ..schemas.common import Contract


class DocumentRef(Contract):
    id: UUID
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    size: int = Field(gt=0, le=33554432)


class MetadataEvidence(Contract):
    id: UUID
    operation_id: UUID
    snapshot_id: UUID
    snapshot_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    upstream_manifest_id: UUID
    kind: Literal[
        "project_metadata",
        "component_metadata",
        "interface_declaration",
        "configuration_declaration",
        "dependency_metadata",
        "import_metadata",
        "history_metadata",
        "limitation_metadata",
        "file_metadata",
    ]
    source_path: str | None = None
    source_file_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    source_line: int | None = Field(default=None, ge=1)
    payload: dict[str, Any]
    content_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    collected_at: datetime
    tool_version: Literal["phase1-frozen-metadata/1.0"] = "phase1-frozen-metadata/1.0"
    verification_scope: Literal["snapshot_metadata_only"] = "snapshot_metadata_only"
    simulation: bool

    @model_validator(mode="after")
    def location(self):
        if self.source_line and (not self.source_path or not self.source_file_sha256):
            raise ValueError("A location requires a verified file.")
        return self
