from uuid import UUID

from pydantic import Field

from ..core.errors import AgentError
from ..schemas.common import Contract, Phase
from .registry import ToolRegistry, ToolSpec


class FilesRequest(Contract):
    cursor: int = Field(default=0, ge=0, le=5000)
    limit: int = Field(default=20, ge=1, le=50)


class MetadataRequest(Contract):
    file_id: UUID


class ResourceRequest(Contract):
    path: str = Field(min_length=1, max_length=200)


class FileMetadata(Contract):
    file_id: UUID
    path: str
    language: str
    size: int
    supported: bool
    content_hash: str | None
    hash_status: str
    code_file_id: UUID | None


class FilesPage(Contract):
    items: tuple[FileMetadata, ...]
    total: int
    body_access: str


class SkillResource(Contract):
    path: str
    content: str


def core_tools(repository, state, loader):
    registry = ToolRegistry()
    def inventory(context):
        context.check_deadline()
        result = repository.inventory(state.snapshot_id, state.snapshot_sha256, check=context.check_deadline)
        context.check_deadline()
        return result
    def list_files(args, context):
        rows = inventory(context)
        end = min(len(rows), args.cursor + args.limit)
        return {"status": "paginated" if end < len(rows) else "complete",
            "next_cursor": str(end) if end < len(rows) else None,
            "data": {"items": rows[args.cursor:end], "total": len(rows), "body_access": "not_read"}}
    def metadata(args, context):
        row = next((item for item in inventory(context) if item["file_id"] == str(args.file_id)), None)
        if row is None:
            raise AgentError("file_outside_snapshot")
        return {"status": "complete", "data": row}
    def resource(args, context):
        content = loader.resource(state.phase, args.path)
        return {"status": "complete", "data": {"path": args.path, "content": content}}
    for name, description, input_schema, output_schema, phases, handler in (
        ("list_repository_files", "分页枚举当前快照资产；不读取普通函数体。", FilesRequest, FilesPage, {Phase.information_collection}, list_files),
        ("get_file_metadata", "读取当前快照中一个稳定 File ID 的元数据。", MetadataRequest, FileMetadata, {Phase.information_collection}, metadata),
        ("load_skill_resource", "按需加载当前阶段白名单中的服务器 Skill 文档。", ResourceRequest, SkillResource, set(Phase), resource),
    ):
        registry.register(ToolSpec(name, description, input_schema, output_schema, frozenset(phases),
            "metadata_read" if name != "load_skill_resource" else "trusted_skill_read", 10,
            "metadata_only_not_code_evidence", handler))
    return registry
