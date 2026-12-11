"""Protocol simulation only. Does not impersonate a model's security judgment."""

import json
from uuid import uuid4
from app.llm.adapter import FunctionCall, ModelMessage, ToolCall


def response(initial, messages):
    results = [
        json.loads(row["content"]) for row in messages if row.get("role") == "tool"
    ]

    def call(name, **arguments):
        return ModelMessage(
            tool_calls=[
                ToolCall(
                    id="sim-threat-" + uuid4().hex,
                    function=FunctionCall(
                        name=name, arguments=json.dumps(arguments, ensure_ascii=False)
                    ),
                )
            ]
        )

    def pages(name):
        return [
            row
            for row in results
            if row["tool_id"] == name and row["status"] in {"complete", "paginated"}
        ]

    def read_all(name, limit=2):
        history = pages(name)
        if not history or history[-1].get("next_cursor"):
            return call(
                name,
                cursor=int(history[-1]["next_cursor"]) if history else 0,
                limit=limit,
            )

    if initial.get("task"):
        for name in ("get_threat_context", "get_interface_inventory"):
            action = read_all(name)
            if action:
                return action
        surfaces = []
        for page in pages("get_interface_inventory"):
            for row in page["data"]["items"]:
                evidence = row["evidence_id"]
                statement = {
                    "text": "模拟：接口声明已读取，入口约束与实际可达性尚待真实模型研判。",
                    "basis": "unknown",
                    "evidence_ids": [evidence],
                    "assumptions": ["未调查普通函数体与安全控制有效性。"],
                }
                surfaces.append(
                    {
                        "interface_id": row["interface_id"],
                        "component_id": row["component_id"],
                        "disposition": "uncertain",
                        "assessment": statement,
                        "input_sources": [
                            {
                                "key": "unknown-input",
                                "input_type": "unknown",
                                "data_form": "模拟：声明入口数据形态待研判",
                                "attacker_control": "unknown",
                                "trust_level": "unknown",
                                "assessment": statement,
                            }
                        ],
                        "risk_priority": "unknown",
                    }
                )
        return ModelMessage(
            content=json.dumps(
                {
                    "operation_id": initial["operation_id"],
                    "session_id": initial["session_id"],
                    "phase": 2,
                    "task_id": initial["task"]["task_id"],
                    "context_version": initial["task"]["context_version"],
                    "simulation": initial["simulation"],
                    "surfaces": surfaces,
                    "scenarios": [],
                    "unknowns": [
                        "模拟执行只验收接口覆盖和工具契约，不替代真实威胁分析。"
                    ],
                },
                ensure_ascii=False,
            )
        )
    synthesis = any(row.get('role') == 'user' and row.get('content', '').startswith('THREAT_SYNTHESIS_CHECKPOINT\n') for row in messages)
    for artifact in (() if synthesis else initial["upstream_artifacts"]):
        history = [
            row
            for row in pages("read_upstream_artifact")
            if row["data"]["artifact_id"] == artifact["artifact_id"]
        ]
        if not history or history[-1]["data"]["next_offset"] is not None:
            return call(
                "read_upstream_artifact",
                artifact_id=artifact["artifact_id"],
                offset=history[-1]["data"]["next_offset"] if history else 0,
            )
    # Real mode uses the model to infer these entities. Mock explicitly retains unknowns.
    for name in ("get_project_profile", "get_component_map"):
        action = read_all(name)
        if action:
            return action
    if not synthesis and not pages("submit_threat_context"):
        return call(
            "submit_threat_context",
            attackers=[],
            boundaries=[],
            sensitive_operations=[],
            controls=[],
            unknowns=["模拟模式不生成真实攻击者、信任边界、敏感操作或安全控制判断。"],
        )
    action = read_all("get_threat_task_results", 2)
    if action:
        return action
    if not pages("publish_threat_model"):
        return call("publish_threat_model")
    evidence = pages("get_project_profile")[0]["data"]["items"][0]["evidence_id"]
    upstream = initial["upstream_artifacts"][0]["artifact_id"]
    completed = {row["data"]["path"] for row in pages("write_artifact")}
    for requirement in initial["artifact_contract"]["required_artifacts"]:
        if requirement["path"] not in completed:
            count = pages("publish_threat_model")[-1]["data"]["interface_count"]
            version = pages("publish_threat_model")[-1]["data"]["version_id"]
            text = "# 威胁面分析（明确标记的模拟结果）\n\n"
            for title in requirement["required_sections"]:
                text += f"## {title}\n\n模拟协议已对 {count} 个接口逐一保存声明级评估，结构化版本 {version}。攻击身份、权限、边界、数据形态、控制和场景前提仍为未知，需真实模型分析；未读取普通函数体、未确认漏洞。[画像元数据](evidence://{evidence}) [上游产物](artifact://{upstream})\n\n"
            return call("write_artifact", path=requirement["path"], content=text)
    return ModelMessage(
        content=json.dumps(
            {
                "operation_id": initial["operation_id"],
                "session_id": initial["session_id"],
                "phase": 2,
                "simulation": initial["simulation"],
                "artifact_paths": [
                    row["path"]
                    for row in initial["artifact_contract"]["required_artifacts"]
                ],
            }
        )
    )
