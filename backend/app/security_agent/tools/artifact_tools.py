from typing import Literal
from uuid import UUID

from pydantic import Field, model_validator

from ..artifacts.presentation import render_segments
from ..core.errors import AgentError
from ..schemas.common import Contract, Phase, ResultStatus
from ..core.config import LARGE_INPUT_BYTES
from .registry import ToolSpec


class Empty(Contract):
    pass


class WriteArtifact(Contract):
    path: str = Field(max_length=200)
    content: str | None = Field(default=None, min_length=1, max_length=LARGE_INPUT_BYTES)
    sections: dict[str, str] | None = Field(default=None, min_length=1, max_length=32)
    mode: Literal["replace", "append", "repair"] = "replace"
    expected_hash: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")

    @model_validator(mode="after")
    def one_format(self):
        if (self.content is None) == (self.sections is None):
            raise ValueError("Choose either sections or content.")
        if self.mode == "repair" and (not self.sections or not self.expected_hash):
            raise ValueError("Repair needs sections and expected_hash.")
        return self


class ArtifactPath(Contract):
    path: str = Field(max_length=200)
    offset: int = Field(default=0, ge=0)
    byte_limit: int = Field(default=4000, ge=128, le=6000)


class UpstreamId(Contract):
    artifact_id: UUID
    offset: int = Field(default=0, ge=0)
    byte_limit: int = Field(default=4000, ge=128, le=6000)


class WriteResult(Contract):
    artifact_id: UUID
    path: str
    revision: int
    content_hash: str
    status: str


class DraftResult(WriteResult):
    normalized: bool
    outline: dict


class ReadResult(WriteResult):
    markdown: str
    errors: list[dict]
    start_byte: int
    end_byte: int
    total_bytes: int
    next_offset: int | None


class ContractResult(Contract):
    contract: dict
    repair_count: int
    writable_paths: tuple[str, ...]
    upstream_artifacts: tuple[dict, ...]


def describe(row):
    return {"artifact_id": row.id, "path": row.path, "revision": row.revision,
        "content_hash": row.content_hash, "status": row.status}


def attach_artifact_tools(registry, workspace):
    def check(context):
        context.check_deadline()
        if context.operation_id != str(workspace.operation.operation_id) or context.phase != workspace.operation.phase:
            raise AgentError("artifact_tool_scope_invalid")

    def specification(args, context):
        check(context)
        writable = workspace.execution.writable_paths
        return {"status": "complete", "data": {"contract": workspace.contract.model_dump(mode="json"),
            "repair_count": workspace.execution.repair_count,
            "writable_paths": writable if writable is not None else tuple(item.path for item in workspace.contract.required_artifacts),
            "upstream_artifacts": tuple(describe(row) for row in workspace.upstream.values())}}

    def write(args, context):
        check(context)
        if workspace.operation.request.execution_kind in {"information_collection", "threat_surface", "full_audit"} and args.path == "stages/phase-1/file-inventory.md":
            raise AgentError("recon_inventory_requires_program_writer")
        if int(workspace.operation.phase)==3 and args.path in {"stages/phase-3/coverage-ledger.md","stages/phase-3/finding-records.md"}:
            raise AgentError("audit_ledger_requires_program_writer")
        requirement = next((item for item in workspace.contract.required_artifacts if item.path == args.path), None)
        if requirement is None:
            raise AgentError("artifact_write_not_authorized")
        content = render_segments(args.sections, requirement) if args.sections else args.content
        writer = workspace.writer()
        row = writer.write(args.path, content, args.mode, args.expected_hash, model_document=True)
        return {"status": "complete", "data": {**describe(row), **writer.feedback}}

    def page(row, raw, args, upstream=False):
        low, high = args.offset, min(len(raw), args.offset + args.byte_limit)
        if not 0 <= low < high <= len(raw):
            raise AgentError("artifact_read_offset_invalid")
        while high > low:
            try:
                text = raw[low:high].decode()
                break
            except UnicodeDecodeError as exc:
                if exc.start == 0 and exc.reason == "invalid start byte":
                    raise AgentError("artifact_read_offset_invalid") from None
                high -= 1
        if high == low:
            raise AgentError("artifact_read_offset_invalid")
        more = high < len(raw)
        return {"status": "paginated" if more else "complete", "next_cursor": str(high) if more else None,
            "data": {**describe(row), "markdown": text, "errors": row.errors, "start_byte": low, "end_byte": high,
                "total_bytes": len(raw), "next_offset": high if more else None},
            "upstream_artifact_ids": (row.id,) if upstream else (),
            "artifact_windows": ({"artifact_id": row.id, "start_byte": low, "end_byte": high, "total_bytes": len(raw)},)}

    def read(args, context):
        check(context)
        if args.path not in {item.path for item in workspace.contract.required_artifacts}:
            raise AgentError("artifact_read_not_authorized")
        row = workspace.writer().latest(args.path)
        if row is None:
            raise AgentError("artifact_not_found")
        return page(row, workspace.store.read(row), args)

    def upstream(args, context):
        check(context)
        row, content, _ = workspace.read_upstream(args.artifact_id)
        return page(row, content.encode(), args, True)

    for name, description, schema, output, handler in (
        ("get_artifact_contract", "读取当前阶段固定 YAML 契约及本轮允许修复的路径。", Empty, ContractResult, specification),
        ("write_artifact", f"写入草稿。sections 为章节名到正文的对象，或 content 为 Markdown，二选一。每次参数总计最多 {LARGE_INPUT_BYTES} UTF-8 字节。长文按章节分批。append 或 repair 传最新 expected_hash。repair 只用 sections 补缺节和空节。outline 仅预检。", WriteArtifact, DraftResult, write),
        ("read_artifact", "读取当前阶段的文件与校验错误，不读取其他阶段草稿。", ArtifactPath, ReadResult, read),
        ("read_upstream_artifact", "只读授权且完整校验的上游产物；不接受任意文件路径。", UpstreamId, ReadResult, upstream),
    ):
        registry.register(ToolSpec(name, description, schema, output, frozenset(Phase), "artifact_scope", 10,
            "verified_metadata_and_authorized_manifest_only", handler))

    def receipt(result):
        if result.tool_id in {"list_repository_files", "get_file_metadata"} and result.status in {ResultStatus.complete, ResultStatus.paginated}:
            identifier = workspace.receipt(result.tool_id, result.data)
            return result.model_copy(update={"source_reference_ids": (identifier,)})
        return result
    registry.prepare_result = receipt
    registry.on_disclosed = workspace.disclose
    return registry
