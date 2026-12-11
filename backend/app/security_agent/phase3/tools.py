"""Phase 3 allowlist. No executable code, arbitrary paths, shell, remote fetch or review writes."""

import json
from uuid import UUID
from .contracts import CandidateDraft, InvestigationStep, PlanBatch
from .tool_schemas import (
    Empty,
    Page,
    TaskDetail,
    SymbolQuery,
    Target,
    Read,
    Search,
    EvidenceRef,
    Register,
    Data,
    PageData,
    SourceData,
    WritePage,
)
from .artifacts import append
from ..core.errors import AgentError
from ..schemas.common import Phase
from ..tools.registry import ToolSpec


def ids_in(value):
    identifiers = set()
    if isinstance(value, dict):
        if value.get("evidence_id"):
            identifiers.add(UUID(value["evidence_id"]))
        identifiers.update(UUID(v) for v in value.get("evidence_ids", []))
        for v in value.values():
            identifiers.update(ids_in(v))
    elif isinstance(value, (tuple, list)):
        for v in value:
            identifiers.update(ids_in(v))
    return identifiers


def attach_audit_tools(registry, audit, task=None):
    def current():
        return next(t for t in audit.state.tasks if t.id == task.id) if task else None

    def page(rows, args, context, evidence=()):
        context.check_deadline()
        end = min(len(rows), args.cursor + args.limit)
        selected = rows[args.cursor : end]
        refs = set(evidence) | ids_in(selected)
        return {
            "status": "paginated" if end < len(rows) else "complete",
            "next_cursor": str(end) if end < len(rows) else None,
            "evidence_ids": tuple(sorted(refs, key=str)),
            "data": {
                "items": selected,
                "total": len(rows),
                "indexes": list(range(args.cursor, end)),
            },
        }

    def data(value, evidence=()):
        return {
            "status": "complete",
            "evidence_ids": tuple(evidence),
            "data": {"payload": value},
        }

    def target(args):
        symbol = audit.symbol(args.symbol_id) if args.symbol_id else None
        asset = (
            audit.asset(args.file_id)
            if args.file_id
            else next(a for a in audit.inputs().files if a.path == symbol["file_path"])
        )
        if symbol and symbol["file_path"] != asset.path:
            raise AgentError("code_symbol_file_mismatch")
        return asset, symbol

    def clip(raw, start, end):
        end = min(len(raw), end)
        while end > start:
            try:
                raw[start:end].decode("utf-8")
                return end
            except UnicodeDecodeError:
                end -= 1
        if start == end == len(raw):
            return end
        raise AgentError("code_read_offset_invalid")

    def source(args, context, tool):
        context.check_deadline()
        asset, symbol = target(args)
        raw = audit.gateway.read(asset)
        low, high = (
            (symbol["start_byte"], symbol["end_byte"]) if symbol else (0, len(raw))
        )
        if (
            task
            and task.kind == "baseline"
            and asset.file_id == task.file_id
            and symbol is None
        ):
            low, high = task.start_byte, task.end_byte
        start = low if args.offset is None else args.offset
        if not low <= start <= high or start == high and low != high:
            raise AgentError("code_read_offset_invalid")
        end = (
            clip(raw, start, min(high, start + args.byte_limit))
            if high > start
            else start
        )
        kind = (
            "security_control"
            if tool == "find_security_controls"
            else "configuration"
            if asset.file_type in {"configuration", "deployment", "build", "dependency"}
            else "code"
        )
        record = audit.evidence.issue(
            kind,
            asset,
            start,
            end,
            tool,
            {"partial": end < high, "scope_start": low, "scope_end": high},
        )
        return {
            "status": "paginated" if end < high else "complete",
            "next_cursor": str(end) if end < high else None,
            "evidence_ids": (record.id,),
            "data": {
                "file_id": str(asset.file_id),
                "path": asset.path,
                "start_byte": start,
                "end_byte": end,
                "start_line": record.location.start_line,
                "end_line": record.location.end_line,
                "content": record.excerpt,
                "evidence_id": str(record.id),
                "next_offset": end if end < high else None,
                "partial": end < high,
            },
        }

    def symbols(args, context):
        if args.file_id:
            audit.asset(args.file_id)
        rows = [
            r
            for r in audit.inputs().symbols
            if args.query.casefold() in r["qualified_name"].casefold()
            and (
                args.file_id is None or r["file_path"] == audit.asset(args.file_id).path
            )
        ]
        return page(list(rows), args, context)

    def relation_record(relation, tool):
        asset = next(a for a in audit.inputs().files if a.path == relation["file_path"])
        raw = audit.gateway.read(asset)
        start, end = (
            relation["start_byte"],
            clip(
                raw,
                relation["start_byte"],
                min(relation["end_byte"], relation["start_byte"] + 3500),
            ),
        )
        related = []
        if relation["target_id"]:
            destination = audit.symbol(relation["target_id"])
            file = next(
                a for a in audit.inputs().files if a.path == destination["file_path"]
            )
            content = audit.gateway.read(file)
            stop = clip(
                content,
                destination["start_byte"],
                min(destination["end_byte"], destination["start_byte"] + 250),
            )
            related.append(
                audit.evidence.location(file, destination["start_byte"], stop)
            )
        record = audit.evidence.issue(
            "call" if relation["kind"] == "call" else "code",
            asset,
            start,
            end,
            tool,
            {
                "relation": relation,
                "partial_code": end < relation["end_byte"],
                "resolution": relation["resolution"],
            },
            tuple(related),
        )
        return {
            "relation": relation,
            "evidence_id": str(record.id),
            "code_excerpt": record.excerpt,
            "location": record.location.model_dump(mode="json"),
        }

    def relations(args, context, direction):
        asset, symbol = target(args)
        anchors = (
            {symbol["id"]}
            if symbol
            else {
                s["id"] for s in audit.inputs().symbols if s["file_path"] == asset.path
            }
        )
        rows = []
        for r in audit.inputs().relations:
            if direction == "references":
                match = r["kind"] == "reference" and (
                    r["target_id"] in anchors
                    or r["source_id"] in anchors
                    or set(r["candidates"]) & anchors
                )
            elif direction == "callers":
                match = r["kind"] == "call" and (
                    r["target_id"] in anchors or set(r["candidates"]) & anchors
                )
            else:
                match = r["kind"] == "call" and r["source_id"] in anchors
            if match:
                rows.append(r)
        end = min(len(rows), args.cursor + args.limit)
        selected = [
            relation_record(r, "get_" + direction) for r in rows[args.cursor : end]
        ]
        context.check_deadline()
        return {
            "status": "paginated" if end < len(rows) else "complete",
            "next_cursor": str(end) if end < len(rows) else None,
            "evidence_ids": tuple(UUID(row["evidence_id"]) for row in selected),
            "data": {
                "items": selected,
                "total": len(rows),
                "indexes": list(range(args.cursor, end)),
            },
        }

    def flows(args, context):
        asset, symbol = target(args)
        anchors = (
            {symbol["id"]}
            if symbol
            else {
                s["id"] for s in audit.inputs().symbols if s["file_path"] == asset.path
            }
        )
        relation_ids = {
            r["id"] for r in audit.inputs().relations if r["source_id"] in anchors
        }
        rows = [
            f
            for f in audit.inputs().flows
            if f["symbol_id"] in anchors or set(f["path"]) & relation_ids
        ]
        end = min(len(rows), args.cursor + args.limit)
        selected = []
        evidence = []
        for flow in rows[args.cursor : end]:
            relation = next(
                r for r in audit.inputs().relations if r["id"] == flow["sink_id"]
            )
            file = next(
                a for a in audit.inputs().files if a.path == relation["file_path"]
            )
            raw = audit.gateway.read(file)
            stop = clip(
                raw,
                relation["start_byte"],
                min(relation["end_byte"], relation["start_byte"] + 3000),
            )
            source_relation = next(
                r for r in audit.inputs().relations if r["id"] == flow["source_id"]
            )
            src = next(
                a
                for a in audit.inputs().files
                if a.path == source_relation["file_path"]
            )
            src_raw = audit.gateway.read(src)
            src_stop = clip(
                src_raw,
                source_relation["start_byte"],
                min(source_relation["end_byte"], source_relation["start_byte"] + 250),
            )
            record = audit.evidence.issue(
                "dataflow",
                file,
                relation["start_byte"],
                stop,
                "get_dataflow",
                {"flow": flow, "precision": "approximate"},
                (
                    audit.evidence.location(
                        src, source_relation["start_byte"], src_stop
                    ),
                ),
            )
            selected.append(
                {
                    "flow": flow,
                    "evidence_id": str(record.id),
                    "limitation": "静态近似依赖，不证明路径可达、校验有效或攻击者实际控制。",
                }
            )
            evidence.append(record.id)
        context.check_deadline()
        return {
            "status": "paginated" if end < len(rows) else "complete",
            "next_cursor": str(end) if end < len(rows) else None,
            "evidence_ids": evidence,
            "data": {
                "items": selected,
                "total": len(rows),
                "indexes": list(range(args.cursor, end)),
            },
        }

    def controls(args, context):
        result = source(args, context, "find_security_controls")
        value = result["data"]
        text = value["content"]
        terms = (
            "auth",
            "permission",
            "tenant",
            "owner",
            "valid",
            "sanitize",
            "escape",
            "middleware",
            "filter",
            "interceptor",
            "csrf",
            "integrity",
            "signature",
            "limit",
            "parameter",
        )
        rows = [
            {"line": value["start_line"] + i, "code": line[:500]}
            for i, line in enumerate(text.splitlines())
            if any(term in line.casefold() for term in terms)
        ][:30]
        return {
            "status": result["status"],
            "next_cursor": result.get("next_cursor"),
            "evidence_ids": result["evidence_ids"],
            "data": {
                "payload": {
                    "window": value,
                    "declaration_or_keyword_candidates": rows,
                    "effectiveness": "unknown",
                    "limitations": [
                        "关键字和声明仅作为线索；必须调查定义、注册、作用域、执行顺序、内部/异步路径及实际敏感操作。"
                    ],
                }
            },
        }

    def search(args, context):
        files = [
            a
            for a in audit.inputs().files
            if a.in_scope
            and a.supported
            and (args.file_id is None or a.file_id == args.file_id)
        ]
        if args.file_id:
            audit.asset(args.file_id)
        items = []
        file_index = args.file_cursor
        offset = args.offset
        checked = 0
        while file_index < len(files) and len(items) < args.limit and checked < 20:
            context.check_deadline()
            asset = files[file_index]
            try:
                raw = audit.gateway.read(asset)
            except AgentError:
                items.append(
                    {
                        "path": asset.path,
                        "status": "failed",
                        "reason": "读取或编码失败，不能解释为无匹配。",
                    }
                )
                file_index += 1
                offset = 0
                checked += 1
                continue
            needle = args.query.encode()
            position = raw.find(needle, offset)
            if position < 0:
                file_index += 1
                offset = 0
                checked += 1
                continue
            start = raw.rfind(b"\n", 0, position) + 1
            end = raw.find(b"\n", position)
            end = clip(raw, start, min(len(raw) if end < 0 else end, start + 3500))
            record = audit.evidence.issue(
                "code",
                asset,
                start,
                end,
                "search_code",
                {
                    "query": args.query,
                    "matching_byte": position,
                    "partial": end < position + len(needle),
                },
            )
            items.append(
                {
                    "path": asset.path,
                    "location": record.location.model_dump(mode="json"),
                    "excerpt": record.excerpt,
                    "evidence_id": str(record.id),
                }
            )
            offset = position + max(1, len(needle))
        more = file_index < len(files)
        return {
            "status": "paginated" if more else "complete",
            "next_cursor": json.dumps({"file_cursor": file_index, "offset": offset})
            if more
            else None,
            "evidence_ids": tuple(
                UUID(r["evidence_id"]) for r in items if r.get("evidence_id")
            ),
            "data": {"items": items, "total": len(files), "indexes": []},
        }

    def entries(args, context):
        rows = audit.inputs().static_results["entry_points"]
        end = min(len(rows), args.cursor + args.limit)
        selected = []
        refs = []
        for row in rows[args.cursor : end]:
            value = dict(row)
            asset = next(a for a in audit.inputs().files if a.path == row["path"])
            if row["line"] is not None:
                try:
                    raw = audit.gateway.read(asset)
                    lines = raw.splitlines(keepends=True)
                    start = sum(map(len, lines[: row["line"] - 1]))
                    stop = clip(raw, start, min(len(raw), start + 1800))
                    record = audit.evidence.issue(
                        "interface",
                        asset,
                        start,
                        stop,
                        "search_entry_points",
                        {"declaration": row, "reachability": "not_proven"},
                    )
                    value["evidence_id"] = str(record.id)
                    refs.append(record.id)
                except AgentError:
                    value["limitation"] = "入口声明代码读取失败，不能证明可达性。"
            selected.append(value)
        context.check_deadline()
        return {
            "status": "paginated" if end < len(rows) else "complete",
            "next_cursor": str(end) if end < len(rows) else None,
            "evidence_ids": refs,
            "data": {
                "items": selected,
                "total": len(rows),
                "indexes": list(range(args.cursor, end)),
            },
        }

    def static(args, context):
        context.check_deadline()
        asset = audit.asset(args.file_id) if args.file_id else None
        result = audit.inputs().static_results
        rows = [
            r
            for r in result["semgrep"]["findings"]
            if asset is None or r["file_path"] == asset.path
        ]
        end = min(len(rows), args.cursor + args.limit)
        items = []
        refs = []
        for row in rows[args.cursor : end]:
            file = next(a for a in audit.inputs().files if a.path == row["file_path"])
            raw = audit.gateway.read(file)
            lines = raw.splitlines(keepends=True)
            start = sum(map(len, lines[: row["line"] - 1]))
            stop = clip(
                raw, start, min(sum(map(len, lines[: row["end_line"]])), start + 3500)
            )
            record = audit.evidence.issue(
                "code",
                file,
                start,
                stop,
                "get_static_scan_results",
                {"rule_id": row["rule_id"], "precision": "static_rule_candidate"},
            )
            items.append({**row, "evidence_id": str(record.id)})
            refs.append(record.id)
        return {
            "status": "paginated" if end < len(rows) else "complete",
            "next_cursor": str(end) if end < len(rows) else None,
            "evidence_ids": refs,
            "data": {
                "payload": {
                    "semgrep": {
                        k: v for k, v in result["semgrep"].items() if k != "findings"
                    },
                    "codeql": result["codeql"],
                    "items": items,
                    "total": len(rows),
                }
            },
        }

    def shared(args, context):
        return page(audit.context_records(current()), args, context)

    def verify(args, context):
        context.check_deadline()
        disclosed = current().delivered_evidence_ids
        if str(args.evidence_id) in audit.state.evidence:
            record = audit.evidence.get(args.evidence_id, disclosed)
        else:
            from ..evidence.store import MetadataEvidenceStore

            meta = MetadataEvidenceStore(
                audit.operation, audit.inputs().metadata_evidence
            )
            meta.verified(args.evidence_id, disclosed)
            record = meta.get(args.evidence_id)
        return data(
            {"record": record.model_dump(mode="json"), "verified": True}, (record.id,)
        )

    def register(args, context):
        context.check_deadline()
        record = audit.evidence.narrow(
            args.evidence_id,
            current().delivered_evidence_ids,
            args.start_line,
            args.end_line,
        )
        return data(
            {"record": record.model_dump(mode="json"), "verified": True}, (record.id,)
        )

    def step(args, context):
        context.check_deadline()
        audit.record_step(current(), args)
        return data({"recorded": True, "steps": len(current().steps)})

    def candidate(args, context):
        context.check_deadline()
        row = audit.create_candidate(current(), args)
        return data(
            {
                "candidate_id": str(row.id),
                "classification": row.classification,
                "classification_notes": row.classification_notes,
                "review_required": True,
            }
        )

    def overview(args, context):
        context.check_deadline()
        return data(
            {
                "assets": len(audit.inputs().files),
                "code_files": sum(
                    a.supported and a.in_scope for a in audit.inputs().files
                ),
                "seeds": len(audit.inputs().seeds),
                "tasks": len(audit.state.tasks),
                "candidate_count": len(audit.candidates()),
                "threat_model_version": audit.inputs().threat_model["version_id"],
                "simulation": audit.operation.identity.simulation,
                "metadata_evidence_id": audit.inputs().profile["evidence_id"],
                "static_status": audit.inputs().static_results["semgrep"]["status"],
                "limitations": audit.inputs().limitations,
            },
            (UUID(audit.inputs().profile["evidence_id"]),),
        )

    def plan(args, context):
        context.check_deadline()
        audit.accept_plan(args)
        return data({"saved": True, "planned": len(audit.state.plans)})

    def freeze(args, context):
        context.check_deadline()
        audit.finalize_plan()
        return data({"frozen": True, "tasks": len(audit.state.tasks)})

    def results(args, context):
        rows = [
            {
                key: value
                for key, value in row.items()
                if key not in {"hypothesis", "unresolved_paths", "role"}
            }
            for row in audit.result_records()
        ]
        for row in rows:
            row["summary_is_excerpt"] = True
            row["summary_preview"] = row.pop("summary")[:80]
            row["details_available"] = True
        start = args.cursor
        end = min(len(rows), start + args.limit)
        for index in range(start, end):
            result = audit.state.tasks[index].result
            rows[index]["evidence_ids"] = (
                [str(v) for v in result.evidence_ids[:1]] if result else []
            )
        return page(rows, args, context)

    def task_detail(args, context):
        row = next((t for t in audit.state.tasks if t.id == args.task_id), None)
        if row is None:
            raise AgentError("audit_task_not_authorized")
        values = [
            {
                "field": "scope",
                "value": row.model_dump(
                    mode="json",
                    include={
                        "id",
                        "kind",
                        "file_id",
                        "start_byte",
                        "end_byte",
                        "role",
                        "priority",
                        "hypothesis",
                        "depends_on",
                        "error_code",
                    },
                ),
            }
        ]
        if row.result:
            values.append(
                {
                    "field": "summary",
                    "value": row.result.summary,
                    "evidence_ids": list(map(str, row.result.evidence_ids)),
                }
            )
            values.extend(
                {"field": "category_check", "value": c.model_dump(mode="json")}
                for c in row.result.checks
            )
            values.extend(
                {"field": "parameter_validation", "value": c.model_dump(mode="json")}
                for c in row.result.parameter_validation
            )
            values.extend(
                {"field": "security_control", "value": c.model_dump(mode="json")}
                for c in row.result.security_controls
            )
            values.extend(
                {"field": "unresolved", "value": v} for v in row.result.unresolved_paths
            )
            values.extend(
                {"field": "limitation", "value": v} for v in row.result.limitations
            )
        values.extend(
            {"field": "investigation_step", "value": c.model_dump(mode="json")}
            for c in row.steps
        )
        return page(values, args, context)

    def publish(args, context):
        context.check_deadline()
        bundle = audit.publish_bundle()
        return data(
            {
                "published": True,
                "candidates": len(bundle["candidates"]),
                "has_coverage_gaps": bundle["has_coverage_gaps"],
            }
        )

    def write_page(args, context, kind):
        context.check_deadline()
        result, refs = append(audit, kind, args.cursor)
        return data(result, refs)

    specs = [
        (
            "get_project_context",
            "分页读完当前任务共享的画像与版本化威胁上下文，不共享其他会话历史。",
            Page,
            PageData,
            shared,
        )
    ]
    if task:
        specs += [
            (
                "list_files",
                "分页读取同一快照全部资产；低风险文件不免检。",
                Page,
                PageData,
                lambda a, c: page(
                    [r.model_dump(mode="json") for r in audit.inputs().files], a, c
                ),
            ),
            (
                "read_file",
                "读取实际代码窗口；大文件分页，必须按next_offset继续，不将部分页当完整文件。",
                Read,
                SourceData,
                lambda a, c: source(a, c, "read_file"),
            ),
            (
                "read_file_window",
                "读取同快照真实UTF-8字节窗口，位置及摘要由程序确定。",
                Read,
                SourceData,
                lambda a, c: source(a, c, "read_file_window"),
            ),
            (
                "get_function_source",
                "按程序Symbol ID读取函数；offset为返回的绝对字节位置，分页直至函数结束。",
                Read,
                SourceData,
                lambda a, c: source(a, c, "get_function_source"),
            ),
            (
                "search_code",
                "有界字面量搜索，非正则；next_cursor含file_cursor及offset，失败不表示无匹配。",
                Search,
                PageData,
                search,
            ),
            (
                "search_symbols",
                "按已解析的符号名/文件ID检索，不根据同名猜测调用。",
                SymbolQuery,
                PageData,
                symbols,
            ),
            (
                "get_callers",
                "查询所有已解析调用者和候选；保留unresolved、ambiguous及声明类型精度。",
                Target,
                PageData,
                lambda a, c: relations(a, c, "callers"),
            ),
            (
                "get_callees",
                "查询被调用者、实际调用位置及语法参数表达式映射；保留未解析边。",
                Target,
                PageData,
                lambda a, c: relations(a, c, "callees"),
            ),
            (
                "get_symbol_references",
                "读取真实静态引用，无法解析的引用不伪装调用关系。",
                Target,
                PageData,
                lambda a, c: relations(a, c, "references"),
            ),
            (
                "get_dataflow",
                "读取现有Context Engine近似依赖；非路径敏感，不能证明校验有效或实际可达。",
                Target,
                PageData,
                flows,
            ),
            (
                "find_security_controls",
                "读取真实代码和控制声明/关键字线索。控制是否生效必须结合注册、作用域、路径、顺序和异步传播调查。",
                Read,
                Data,
                controls,
            ),
            (
                "search_entry_points",
                "读取Phase 2实际接口及程序绑定的函数；未解析绑定必须保留。",
                Page,
                PageData,
                entries,
            ),
            (
                "get_static_scan_results",
                "分页获取真实Semgrep辅助候选及工具状态；CodeQL未接入时明确unsupported。无命中仍须主动审计。",
                SymbolQuery,
                Data,
                static,
            ),
            (
                "register_evidence",
                "只从已经交付的代码Evidence缩小真实行范围；禁止传入路径、内容、调用关系或自造ID。",
                Register,
                Data,
                register,
            ),
            (
                "verify_evidence",
                "重新读取快照并核对已交付证据的位置和内容，不能凭空创建证据。",
                EvidenceRef,
                Data,
                verify,
            ),
            (
                "record_investigation_step",
                "记录假设、所需证据、工具结果解释和下一问题；深度调查至少两次且中间必须有新工具结果。",
                InvestigationStep,
                Data,
                step,
            ),
            (
                "create_finding_candidate",
                "只创建代码调查候选；不接受路径/行号/代码片段/人工状态。必须先完成调查循环，无安全影响内容禁止发布。",
                CandidateDraft,
                Data,
                candidate,
            ),
        ]
    else:
        specs += [
            (
                "get_audit_overview",
                "读取资产、候选、共享威胁版本和静态工具状态摘要。",
                Empty,
                Data,
                overview,
            ),
            (
                "get_audit_planning_inputs",
                "分页读取五种调查驱动的实际程序种子。模型确定风险优先级、专业角色和假设，不得遗漏种子。",
                Page,
                PageData,
                lambda a, c: page(
                    [r.model_dump(mode="json") for r in audit.inputs().seeds], a, c
                ),
            ),
            (
                "submit_audit_plan",
                "分批保存模型的风险排序和调查假设；不能改变程序范围和驱动类型。",
                PlanBatch,
                Data,
                plan,
            ),
            (
                "finalize_audit_plan",
                "完整读完上游和规划所有种子后冻结计划，系统执行全量基础审计与主动调查。",
                Empty,
                Data,
                freeze,
            ),
            (
                "get_audit_task_detail",
                "按当前Operation内真实Task ID分页读取完整检查、控制、调查步骤与未解决问题，不共享对话。",
                TaskDetail,
                PageData,
                task_detail,
            ),
            (
                "get_audit_task_results",
                "分页读完所有独立任务的状态、摘要预览、未解析计数和候选ID。详情按get_audit_task_detail扩展，摘要不是完整分析。",
                Page,
                PageData,
                results,
            ),
            (
                "get_coverage_gaps",
                "分页读取结构化覆盖限制、未解析路径、失败及工具截断历史；observed为历史记录，不代表仍有未读字节。",
                Page,
                PageData,
                lambda a, c: page(
                    [gap.model_dump(mode="json") for gap in audit.gaps()], a, c
                ),
            ),
            (
                "publish_audit_bundle",
                "校验任务、覆盖和证据后发布不可变结构化调查包；不是最终漏洞报告。",
                Empty,
                Data,
                publish,
            ),
            (
                "append_coverage_ledger",
                "按next_cursor分页写全部资产覆盖、失败和未知情况，不能由模型替换台账。",
                WritePage,
                Data,
                lambda a, c: write_page(a, c, "coverage"),
            ),
            (
                "append_finding_records",
                "按next_cursor逐项写证据约束的中文候选；无候选也写明确范围与限制，代码位置由程序填写。",
                WritePage,
                Data,
                lambda a, c: write_page(a, c, "finding"),
            ),
        ]

    def scoped_handler(handler):
        def checked(args, context):
            if (
                context.operation_id != str(audit.operation.operation_id)
                or int(context.phase) != 3
            ):
                raise AgentError("audit_tool_scope_invalid")
            return handler(args, context)

        return checked

    for name, description, schema, output, handler in specs:
        registry.register(
            ToolSpec(
                name,
                description,
                schema,
                output,
                frozenset({Phase.vulnerability_identification}),
                "snapshot_code_audit" if task else "audit_orchestration",
                25,
                "program_verified_snapshot_evidence_only",
                scoped_handler(handler),
            )
        )
    previous = registry.on_disclosed

    def disclose(result):
        previous(result)
        if result.status not in {"complete", "paginated"}:
            if task:
                from .contracts import ToolIssue

                row = current()
                audit.task_update(
                    row,
                    attempted_methods=tuple(
                        sorted(set(row.attempted_methods) | {result.tool_id})
                    ),
                    tool_issues=(
                        *row.tool_issues,
                        ToolIssue(
                            tool_id=result.tool_id,
                            call_id=result.call_id,
                            status=result.status,
                            error_code=result.error_code,
                        ),
                    ),
                )
            return
        if task:
            row = current()
            changes = {
                "delivered_evidence_ids": tuple(
                    sorted(
                        set(row.delivered_evidence_ids) | set(result.evidence_ids),
                        key=str,
                    )
                ),
                "tool_ids": (*row.tool_ids, result.tool_id),
                "attempted_methods": tuple(
                    sorted(set(row.attempted_methods) | {result.tool_id})
                ),
            }
            if result.tool_id in {
                "read_file",
                "read_file_window",
                "get_function_source",
            }:
                window = result.data
                values = dict(row.delivered_windows)
                key = window["file_id"]
                values[key] = tuple(
                    sorted(
                        set(values.get(key, ()))
                        | {(window["start_byte"], window["end_byte"])}
                    )
                )
                changes["delivered_windows"] = values
            if (
                result.tool_id == "load_skill_resource"
                and result.data.get("path")
                == "roles/identification/" + row.role + ".md"
            ):
                changes["role_loaded"] = True
            if result.tool_id == "get_project_context":
                changes["delivered_context_indexes"] = tuple(
                    sorted(
                        set(row.delivered_context_indexes) | set(result.data["indexes"])
                    )
                )
            audit.task_update(row, **changes)
        else:
            changes = {
                "main_evidence_ids": tuple(
                    sorted(
                        set(audit.state.main_evidence_ids) | set(result.evidence_ids),
                        key=str,
                    )
                )
            }
            if result.tool_id == "get_audit_planning_inputs":
                changes["planning_indexes"] = tuple(
                    sorted(
                        set(audit.state.planning_indexes) | set(result.data["indexes"])
                    )
                )
            if result.tool_id == "get_project_context":
                changes["main_context_indexes"] = tuple(
                    sorted(
                        set(audit.state.main_context_indexes)
                        | set(result.data["indexes"])
                    )
                )
            if result.tool_id == "get_audit_task_results":
                changes["result_indexes"] = tuple(
                    sorted(
                        set(audit.state.result_indexes) | set(result.data["indexes"])
                    )
                )
            audit.update(**changes)

    registry.on_disclosed = disclose
    return registry
