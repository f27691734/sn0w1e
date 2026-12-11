"""Explicit Phase 3 protocol simulation; never fabricates real vulnerabilities or safe conclusions."""

import json
from uuid import uuid4
from app.llm.adapter import FunctionCall, ModelMessage, ToolCall
from ..phase3.contracts import CATEGORIES


def response(initial, messages):
    results = [json.loads(m["content"]) for m in messages if m.get("role") == "tool"]

    def call(name, **arguments):
        return ModelMessage(
            tool_calls=[
                ToolCall(
                    id="sim-audit-" + uuid4().hex,
                    function=FunctionCall(
                        name=name, arguments=json.dumps(arguments, ensure_ascii=False)
                    ),
                )
            ]
        )

    def pages(name):
        return [
            r
            for r in results
            if r["tool_id"] == name and r["status"] in {"complete", "paginated"}
        ]

    def all_pages(name, limit=2, **arguments):
        seen = pages(name)
        if not seen or seen[-1].get("next_cursor"):
            return call(
                name,
                cursor=int(seen[-1]["next_cursor"]) if seen else 0,
                limit=limit,
                **arguments,
            )

    task = initial.get("task")
    if task:
        if not pages("load_skill_resource"):
            return call(
                "load_skill_resource",
                path="roles/identification/" + task["role"] + ".md",
            )
        action = all_pages("get_project_context")
        if action:
            return action
        name = (
            "get_function_source"
            if task.get("symbol_id") and task["kind"] != "baseline"
            else "read_file_window"
        )
        target = (
            {"symbol_id": task["symbol_id"]}
            if name == "get_function_source"
            else {"file_id": task["file_id"]}
        )
        history = pages(name)
        if not history or history[-1]["data"]["next_offset"] is not None:
            args = {**target, "byte_limit": 2800}
            if history:
                args["offset"] = history[-1]["data"]["next_offset"]
            elif name != "get_function_source":
                args["offset"] = task["start_byte"]
            return call(name, **args)
        body_id = history[0]["data"]["evidence_id"]
        if task["kind"] == "baseline":
            seen = pages("get_static_scan_results")
            if not seen or seen[-1].get("next_cursor"):
                return call(
                    "get_static_scan_results",
                    file_id=task["file_id"],
                    cursor=int(seen[-1]["next_cursor"]) if seen else 0,
                    limit=2,
                )
        else:
            if not pages("record_investigation_step"):
                return call(
                    "record_investigation_step",
                    hypothesis="模拟：依据任务假设检查输入与危险操作，但不替代真实模型判断。",
                    needed_evidence="需要调用者、被调用者和安全控制的代码证据。",
                    interpretation="模拟会话已经读取真实代码，尚不作漏洞结论。",
                    next_question="继续查询双向关系并检查参数约束和控制。",
                    evidence_ids=[body_id],
                )
            relation_target = (
                {"symbol_id": task["symbol_id"]}
                if task.get("symbol_id")
                else {"file_id": task["file_id"]}
            )
            for tool in ("get_callers", "get_callees", "get_dataflow"):
                action = all_pages(tool, 2, **relation_target)
                if action:
                    return action
        if not pages("find_security_controls"):
            args = (
                {"symbol_id": task["symbol_id"]}
                if task.get("symbol_id") and task["kind"] != "baseline"
                else {"file_id": task["file_id"], "offset": task["start_byte"]}
            )
            return call("find_security_controls", **args)
        control_id = pages("find_security_controls")[0]["data"]["payload"]["window"][
            "evidence_id"
        ]
        if task["kind"] != "baseline" and len(pages("record_investigation_step")) < 2:
            return call(
                "record_investigation_step",
                hypothesis="模拟：复核双向调用与控制线索，保留实际可达性未知。",
                needed_evidence="需要控制注册、作用域与参数处理的语义分析。",
                interpretation="模拟已获取程序关系及代码窗口，工具未解析部分不能视为安全。",
                next_question="汇总本次模拟调查范围和未解决问题，等待真实模型评估。",
                evidence_ids=[body_id, control_id],
            )
        control = {
            "control_type": "模拟待核实",
            "variable_or_principal": "未知主体或参数",
            "condition": "模拟仅记录实际代码，校验条件待真实模型判断。",
            "downstream_scope": "当前代码区间和工具已返回的关系，未核实所有路径。",
            "effectiveness": "unknown",
            "explanation": "模拟不判断安全控制或参数校验是否有效。",
            "evidence_ids": [control_id],
            "unresolved": ["需要真实模型和人工进一步核对。"],
        }
        return ModelMessage(
            content=json.dumps(
                {
                    "operation_id": initial["operation_id"],
                    "session_id": initial["session_id"],
                    "phase": 3,
                    "task_id": task["task_id"],
                    "simulation": initial["simulation"],
                    "summary": "模拟任务已读取实际代码并执行受限工具交互；不代表已经完成真实模型语义审计或发现漏洞。",
                    "outcome": "inconclusive",
                    "checks": [
                        {
                            "category": category,
                            "status": "unknown",
                            "reason": "模拟仅验证读取和结构化审阅契约，安全语义待真实模型研判。",
                            "evidence_ids": [body_id],
                        }
                        for category in CATEGORIES
                    ]
                    if task["kind"] == "baseline"
                    else [],
                    "parameter_validation": [control],
                    "security_controls": [control],
                    "candidate_ids": [],
                    "evidence_ids": [body_id, control_id],
                    "needs_deep_investigation": False,
                    "unresolved_paths": [
                        "模拟不宣称调用路径、运行时分派和输入控制能力已经完整证明。"
                    ],
                    "limitations": ["明确的协议模拟，不替代真实漏洞发现质量验收。"],
                },
                ensure_ascii=False,
            )
        )
    synthesis = any(
        m.get("role") == "user"
        and m.get("content", "").startswith("AUDIT_SYNTHESIS_CHECKPOINT\n")
        for m in messages
    )
    if not synthesis:
        for artifact in initial["upstream_artifacts"]:
            history = [
                r
                for r in pages("read_upstream_artifact")
                if r["data"]["artifact_id"] == artifact["artifact_id"]
            ]
            if not history or history[-1]["data"]["next_offset"] is not None:
                return call(
                    "read_upstream_artifact",
                    artifact_id=artifact["artifact_id"],
                    offset=history[-1]["data"]["next_offset"] if history else 0,
                )
    if not pages("get_audit_overview"):
        return call("get_audit_overview")
    action = all_pages("get_project_context")
    if action:
        return action
    if not synthesis:
        action = all_pages("get_audit_planning_inputs", 10)
        if action:
            return action
        saved = {
            item["seed_id"]
            for result in results
            if result["tool_id"] == "submit_audit_plan"
            and result["status"] == "complete"
            for message in messages
            if message.get("role") == "assistant"
            for tool in message.get("tool_calls", [])
            if tool["function"]["name"] == "submit_audit_plan"
            and tool["id"] == result["call_id"]
            for item in json.loads(tool["function"]["arguments"])["items"]
        }
        for page in pages("get_audit_planning_inputs"):
            rows = [r for r in page["data"]["items"] if r["id"] not in saved]
            if rows:
                return call(
                    "submit_audit_plan",
                    operation_id=initial["operation_id"],
                    session_id=initial["session_id"],
                    simulation=initial["simulation"],
                    items=[
                        {
                            "seed_id": r["id"],
                            "priority": r["priority"],
                            "role": r["role"],
                            "hypothesis": "模拟规划：" + r["hypothesis"],
                            "depth": "deep"
                            if r["priority"] >= 75
                            or r["id"]
                            == next(
                                s["id"]
                                for p in pages("get_audit_planning_inputs")
                                for s in p["data"]["items"]
                                if s["strategy"] == r["strategy"]
                            )
                            else "baseline_only",
                            "deferral_reason": "模拟：普通低风险声明由全量基础审阅覆盖；发现风险后升级调查，不代表已判定安全。",
                        }
                        for r in rows
                    ],
                )
        if not pages("finalize_audit_plan"):
            return call("finalize_audit_plan")
    action = all_pages("get_audit_task_results", 8)
    if action:
        return action
    if not pages("publish_audit_bundle"):
        return call("publish_audit_bundle")
    for tool in ("append_coverage_ledger", "append_finding_records"):
        history = pages(tool)
        if not history or history[-1]["data"]["payload"]["next_cursor"] is not None:
            return call(
                tool,
                cursor=history[-1]["data"]["payload"]["next_cursor"] if history else 0,
            )
    completed = {r["data"]["path"] for r in pages("write_artifact")}
    reference = pages("get_audit_overview")[0]["data"]["payload"][
        "metadata_evidence_id"
    ]
    for requirement in initial["artifact_contract"]["required_artifacts"]:
        if requirement["path"] in completed or requirement["path"].endswith(
            ("coverage-ledger.md", "finding-records.md")
        ):
            continue
        text = "# 静态代码调查（明确标记的模拟执行）\n\n"
        for heading in requirement["required_sections"]:
            text += f"## {heading}\n\n模拟协议执行了全量区间读取和独立调查任务，真实任务状态及缺口见结构化调查包和程序覆盖台账；没有声称通过真实模型漏洞发现验收。候选仅供人工复核，未执行任何动态验证。[冻结项目信息](evidence://{reference})\n\n"
        return call("write_artifact", path=requirement["path"], content=text)
    return ModelMessage(
        content=json.dumps(
            {
                "operation_id": initial["operation_id"],
                "session_id": initial["session_id"],
                "phase": 3,
                "simulation": initial["simulation"],
                "artifact_paths": [
                    r["path"]
                    for r in initial["artifact_contract"]["required_artifacts"]
                ],
            }
        )
    )
