"""Phase 2 whitelist: frozen declarations, shared hypotheses and artifact tools only."""

import json
from uuid import UUID
from typing import Literal
from pydantic import Field

from ..core.errors import AgentError
from ..schemas.common import Contract, Phase
from ..tools.registry import ToolSpec
from .contracts import ThreatContext


class Empty(Contract):
    pass


class Page(Contract):
    cursor: int = Field(default=0, ge=0)
    limit: int = Field(default=2, ge=1, le=20)


class EvidenceRequest(Contract):
    evidence_id: UUID


class PageResult(Contract):
    items: tuple[dict, ...]
    indexes: tuple[int, ...]
    total: int
    context_version: UUID | None = None
    body_access: Literal["not_disclosed"] = "not_disclosed"


class Saved(Contract):
    saved: Literal[True] = True
    context_version: UUID
    version_id: UUID | None = None
    interface_count: int | None = None


def evidence_ids(value):
    result = set()
    if isinstance(value, dict):
        if value.get("evidence_id"):
            result.add(UUID(value["evidence_id"]))
        result.update(UUID(row) for row in value.get("evidence_ids", []))
        for item in value.values():
            result.update(evidence_ids(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            result.update(evidence_ids(item))
    return result


def attach_threat_tools(registry, threat, task=None):
    def page(rows, args, context, refs=None):
        context.check_deadline()
        end = min(len(rows), args.cursor + args.limit)
        selected = rows[args.cursor : end]
        budget = threat.operation.request.policy.tool_result_bytes
        while True:
            ids = set(refs or ()) | evidence_ids(selected)
            if len(selected) <= 1 or len(json.dumps(selected,ensure_ascii=False).encode()) + 42*len(ids) + 500 <= budget:
                break
            end -= 1
            selected = selected[:-1]
        for identifier in ids:
            threat.evidence.get(identifier)
        return {
            "status": "paginated" if end < len(rows) else "complete",
            "next_cursor": str(end) if end < len(rows) else None,
            "evidence_ids": tuple(sorted(ids, key=str)),
            "data": {
                "items": selected,
                "indexes": list(range(args.cursor, end)),
                "total": len(rows),
                "context_version": str(threat.state.context_version)
                if threat.state.context_version
                else None,
            },
        }

    def profile(args, context):
        value = threat.inputs().profile
        rows = [
            {"field": field, "value": row, "evidence_id": value["evidence_id"]}
            for field, items in value.items()
            if field not in {"evidence_id", "components"}
            for row in (items if isinstance(items, list) else [items])
        ]
        return page(rows, args, context)

    def components(args, context):
        return page(list(threat.inputs().components), args, context)

    def files(args, context):
        return page(list(threat.inputs().files), args, context)

    def interfaces(args, context):
        rows = [
            row.model_dump(mode="json")
            for row in threat.inputs().interfaces
            if task is None or row.interface_id in task.interface_ids
        ]
        return page(rows, args, context)

    def metadata(args, context, kinds):
        rows = [
            row.model_dump(mode="json") | {"evidence_id": str(row.id)}
            for row in threat.inputs().evidence
            if row.kind in kinds
        ]
        return page(rows, args, context)

    def shared(args, context):
        return page(threat.context_records(), args, context)

    def results(args, context):
        return page(threat.result_records(), args, context)

    def read_evidence(args, context):
        record = threat.evidence.get(args.evidence_id)
        if task is not None:
            permitted = set(threat.state.main_evidence_ids) | {
                row.evidence_id
                for row in threat.inputs().interfaces
                if row.interface_id in task.interface_ids
            }
            if args.evidence_id not in permitted:
                raise AgentError("threat_task_evidence_denied")
        return page(
            [record.model_dump(mode="json") | {"evidence_id": str(record.id)}],
            Page(),
            context,
        )

    def accept(args, context):
        context.check_deadline()
        threat.accept_context(args)
        return {
            "status": "complete",
            "data": {"context_version": str(threat.state.context_version)},
        }

    def publish(args, context):
        context.check_deadline()
        model = threat.publish_model()
        return {
            "status": "complete",
            "data": {
                "context_version": str(model.context_version),
                "version_id": str(model.version_id),
                "interface_count": model.interface_count,
            },
        }

    specs = [
        (
            "get_interface_inventory",
            "分页读取当前任务/全仓接口声明；不读取内部传播。",
            Page,
            PageResult,
            interfaces,
        ),
        (
            "get_metadata_evidence",
            "只读取已授权元数据证据；不是函数行为或漏洞证据。",
            EvidenceRequest,
            PageResult,
            read_evidence,
        ),
    ]
    if task:
        specs += [
            (
                "get_threat_context",
                "分页读取全部共享威胁上下文，必须读完，不能修改。",
                Page,
                PageResult,
                shared,
            )
        ]
    else:
        specs += [
            (
                "get_project_profile",
                "分页读取Phase 1画像；保留事实/推断/未知。",
                Page,
                PageResult,
                profile,
            ),
            (
                "get_component_map",
                "分页读取组件边界，职责不能仅由目录推断。",
                Page,
                PageResult,
                components,
            ),
            (
                "get_file_inventory",
                "分页读取完整资产元数据，不读取函数体。",
                Page,
                PageResult,
                files,
            ),
            (
                "identify_attacker_candidates",
                "读取接口/配置声明，供模型识别身份和权限；没有预设Web类型。",
                Page,
                PageResult,
                lambda a, c: metadata(
                    a, c, {"interface_declaration", "configuration_declaration"}
                ),
            ),
            (
                "identify_trust_boundaries",
                "读取部署、导入和接口声明，供模型推断边界，不能声称调用链成立。",
                Page,
                PageResult,
                lambda a, c: metadata(
                    a,
                    c,
                    {
                        "interface_declaration",
                        "configuration_declaration",
                        "import_metadata",
                    },
                ),
            ),
            (
                "identify_untrusted_inputs",
                "读取外部接口声明，模型分类网络/用户/文件/IPC/消息/命令行等输入。",
                Page,
                PageResult,
                interfaces,
            ),
            (
                "map_sensitive_operations",
                "读取依赖/配置/声明，模型识别敏感操作类别；禁止构造可达Sink。",
                Page,
                PageResult,
                lambda a, c: metadata(
                    a,
                    c,
                    {
                        "dependency_metadata",
                        "configuration_declaration",
                        "interface_declaration",
                    },
                ),
            ),
            (
                "get_security_control_metadata",
                "读取控制注册线索，不能判断有效性。",
                Page,
                PageResult,
                lambda a, c: metadata(
                    a,
                    c,
                    {
                        "configuration_declaration",
                        "dependency_metadata",
                        "import_metadata",
                        "interface_declaration",
                    },
                ),
            ),
            (
                "submit_threat_context",
                "冻结证据约束的项目级威胁上下文。安全控制状态仅declared/registered/unknown/not_identified。",
                ThreatContext,
                Saved,
                accept,
            ),
            (
                "get_threat_task_results",
                "分页读完所有接口评估和场景假设；不共享独立任务对话。",
                Page,
                PageResult,
                results,
            ),
            (
                "publish_threat_model",
                "汇总完整接口覆盖、独立任务和证据，发布不可变JSON版本；不确认漏洞。",
                Empty,
                Saved,
                publish,
            ),
        ]
    for name, description, schema, output, handler in specs:
        registry.register(
            ToolSpec(
                name,
                description,
                schema,
                output,
                frozenset({Phase.threat_surface}),
                "frozen_metadata_threat_analysis",
                15,
                "program_evidence_only_not_function_behavior",
                handler,
            )
        )
    previous = registry.on_disclosed

    def disclose(result):
        previous(result)
        if result.status not in {"complete", "paginated"}:
            return
        if task:
            current = next(row for row in threat.state.tasks if row.id == task.id)
            changes = {
                "delivered_evidence_ids": tuple(
                    sorted(
                        set(current.delivered_evidence_ids) | set(result.evidence_ids),
                        key=str,
                    )
                )
            }
            if result.tool_id == "get_interface_inventory":
                changes["delivered_interface_ids"] = tuple(
                    sorted(
                        set(current.delivered_interface_ids)
                        | {UUID(row["interface_id"]) for row in result.data["items"]},
                        key=str,
                    )
                )
            if result.tool_id == "get_threat_context":
                indexes = set(current.delivered_context_indexes) | set(
                    result.data["indexes"]
                )
                changes.update(
                    delivered_context_indexes=tuple(sorted(indexes)),
                    context_read=indexes == set(range(len(threat.context_records()))),
                )
            threat.task_update(current, **changes)
        else:
            threat.update(
                main_evidence_ids=tuple(
                    sorted(
                        set(threat.state.main_evidence_ids) | set(result.evidence_ids),
                        key=str,
                    )
                )
            )
            if result.tool_id == "get_threat_task_results":
                threat.update(
                    result_indexes=tuple(
                        sorted(
                            set(threat.state.result_indexes)
                            | set(result.data["indexes"])
                        )
                    )
                )

    registry.on_disclosed = disclose
    return registry
