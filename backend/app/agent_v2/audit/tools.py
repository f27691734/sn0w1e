import json
from typing import Literal
from uuid import UUID, uuid4

from pydantic import Field

from ..contracts import Contract, EventDetail, EventKind
from ..errors import V2Error


class SymbolList(Contract):
    file_id: UUID | None = None
    after: UUID | None = None
    limit: int = Field(default=20, ge=1, le=30)


class SymbolRead(Contract):
    symbol_id: UUID
    offset: int = Field(default=0, ge=0, le=2097152)
    size: int = Field(default=4000, ge=128, le=8000)


class Neighbors(Contract):
    symbol_id: UUID
    direction: Literal["callers", "callees"]
    after: UUID | None = None
    limit: int = Field(default=20, ge=1, le=30)


class Paths(Contract):
    symbol_id: UUID
    direction: Literal["callers", "callees"]
    depth: int = Field(default=3, ge=1, le=6)
    limit: int = Field(default=8, ge=1, le=12)


class Expand(Contract):
    symbol_id: UUID
    direction: Literal["callers", "callees", "both"] = "both"
    byte_budget: int = Field(default=6000, ge=256, le=12000)


class Window(Contract):
    file_id: UUID
    start_byte: int = Field(ge=0, le=2097152)
    end_byte: int = Field(gt=0, le=2097152)


class Flows(Contract):
    symbol_id: UUID
    after: UUID | None = None
    limit: int = Field(default=5, ge=1, le=10)


class SharedPage(Contract):
    after: int = Field(default=0, ge=0, le=50000)
    limit: int = Field(default=8, ge=1, le=8)


SCHEMAS = {"list_symbols": SymbolList, "read_symbol": SymbolRead, "neighbors": Neighbors, "trace_paths": Paths,
    "expand_context": Expand, "read_window": Window, "security_markers": SymbolList, "data_flows": Flows,
    "get_threat_model": SharedPage, "get_project_profile": SharedPage}
DESCRIPTIONS = {
    "list_symbols": "Page existing symbols. Prefer structure over guessing file names.",
    "read_symbol": "Read a verified byte window within an existing symbol. Continue using next_offset.",
    "neighbors": "Page indexed callers or callees, including unresolved and declared-type qualifications.",
    "trace_paths": "Explore multiple indexed call paths in either direction. Paths do not prove taint or runtime reachability.",
    "expand_context": "Reuse the shared Context Engine to expand callers/callees and bind verified source evidence.",
    "read_window": "Read exact UTF-8 byte boundaries from a snapshot file. No paths or excerpts accepted.",
    "security_markers": "Page sources, sinks and potential controls. A sanitizer marker does not prove effective protection.",
    "data_flows": "Read existing approximate static data-flow paths; verify parameters and controls in source.",
    "get_threat_model": "Page the fixed shared Threat Model: actors, principals, attack surfaces, trust boundaries, controls and unknowns. Source references are freshly bound to this audit.",
    "get_project_profile": "Page the fixed metadata-only Project Profile, stack, assumptions, unknowns and Git summary.",
}


def definitions():
    return [{"type": "function", "function": {"name": name, "description": DESCRIPTIONS[name],
        "parameters": schema.model_json_schema()}} for name, schema in SCHEMAS.items()]


class AuditTools:
    def __init__(self, context, emit, shared=None):
        self.context, self.emit, self.shared = context, emit, shared

    def call(self, name, arguments):
        operation = uuid4()
        self.emit(EventKind.requested, EventDetail(operation="context", operation_id=operation))
        try:
            if name not in SCHEMAS:
                raise V2Error("tool_not_allowed")
            args = SCHEMAS[name].model_validate_json(arguments).model_dump()
            method = {"list_symbols": self.context.symbols, "read_symbol": self.context.read_symbol,
                "neighbors": self.context.neighbors, "trace_paths": self.context.paths,
                "expand_context": self.context.expand, "security_markers": self.context.markers,
                "data_flows": self.context.flows,
                "get_threat_model": self.shared.threat_page if self.shared else None,
                "get_project_profile": self.shared.profile_page if self.shared else None}.get(name)
            if name == "read_window":
                if args["end_byte"] - args["start_byte"] > 8000:
                    raise V2Error("tool_window_too_large")
                identifier = self.context.evidence.register_window(self.context.run_id, args["file_id"], args["start_byte"], args["end_byte"])
                result = {"evidence_id": str(identifier), "source": self.context.repository.source_window(
                    self.context.snapshot_id, args["file_id"], args["start_byte"], args["end_byte"]).model_dump(mode="json")}
            else:
                if "symbol_id" in args and name not in {"data_flows"}:
                    args["identifier"] = args.pop("symbol_id")
                result = method(**args)
            self.emit(EventKind.returned, EventDetail(operation="context", operation_id=operation))
            return result
        except Exception as exc:
            code = exc.code if isinstance(exc, V2Error) else "tool_arguments_or_context_invalid"
            self.emit(EventKind.gateway_failed, EventDetail(operation="context", operation_id=operation, error_code=code))
            return {"error": code}


def references(value):
    """Only collect IDs from a delivered program-produced tool response."""
    evidence, paths = set(), {}
    def visit(item):
        if isinstance(item, dict):
            if "evidence_id" in item:
                evidence.add(UUID(item["evidence_id"]))
            if item.get("precision") == "indexed_call_structure":
                paths[item["id"]] = item
            for child in item.values():
                visit(child)
        elif isinstance(item, list):
            for child in item:
                visit(child)
    visit(value)
    return evidence, paths
