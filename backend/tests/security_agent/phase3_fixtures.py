"""Protocol fixtures only, including a deliberately small A-E response oracle."""

import json
from uuid import uuid4
import httpx
from app.llm.adapter import OpenAIAdapter, ModelMessage, FunctionCall, ToolCall
from app.llm.config import LLMSettings
from app.security_agent.gateways.model_gateway import ModelGateway
from app.security_agent.gateways.recon_mock import response as recon
from app.security_agent.gateways.threat_mock import response as threat
from app.security_agent.gateways.audit_mock import response as audit
from app.security_agent.schemas.common import ModelIdentity


def wire_phase3(protocol="native", mutator=None):
    calls = []

    def respond(request):
        payload = json.loads(request.content)
        messages = payload["messages"]
        initial = json.loads(
            next(m["content"] for m in messages if m["role"] == "user")
        )
        calls.append((initial, payload))
        result = {1: recon, 2: threat, 3: audit}[initial["phase"]](initial, messages)
        if mutator:
            result = mutator(result, initial, messages)
        if protocol == "json_actions":
            action = (
                {
                    "action": "tools",
                    "calls": [
                        {
                            "name": t.function.name,
                            "arguments": json.loads(t.function.arguments),
                        }
                        for t in result.tool_calls
                    ],
                }
                if result.tool_calls
                else {
                    "action": "submit_artifacts",
                    "submission": json.loads(result.content),
                }
            )
            message = {"content": json.dumps(action, ensure_ascii=False)}
        else:
            message = result.model_dump(mode="json", exclude_none=True)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "tool_calls"
                        if message.get("tool_calls")
                        else "stop",
                        "message": message,
                    }
                ]
            },
        )

    config = LLMSettings(
        provider="openai",
        base_url="https://phase3-protocol.invalid/v1",
        model="phase3-response-fixture",
        api_key="phase3-fixture-only",
    )
    model = ModelGateway(
        ModelIdentity(
            provider="openai",
            model=config.model,
            simulation=False,
            configuration_hash="f" * 64,
        ),
        OpenAIAdapter(config, httpx.MockTransport(respond)),
        protocol,
    )
    return model, calls


def sample(case):
    from pathlib import Path

    directory = (
        Path(__file__).resolve().parents[3] / "docs/security-agent/fixtures/ae" / case
    )
    return {path.name: path.read_text() for path in sorted(directory.glob("*.py"))}


def draft_for(
    primary,
    body_ids,
    entry_symbols=(),
    paths=(),
    classification="potential_vulnerability",
):
    control = {
        "control_type": "参数或权限约束",
        "variable_or_principal": "请求参数value与调用主体",
        "condition": "已观察到的代码约束需要结合所有入口和部署配置继续核实。",
        "downstream_scope": "已读取的Controller和Service路径；尚不保证完整部署路径。",
        "effectiveness": "unknown",
        "explanation": "类型校验不保证SQL语义安全，控制作用范围与全局权限仍需人工核实。",
        "evidence_ids": [primary],
        "unresolved": ["全局权限与真实部署未知。"],
    }
    return {
        "title": "用户输入参与SQL拼接，存在注入风险",
        "summary": "请求参数经Controller传入Service并拼接到查询字符串，形成待核实的SQL注入候选。",
        "vulnerability_type": "sql_injection",
        "cwe": "CWE-89",
        "classification": classification,
        "severity": "high",
        "confidence": 0.8,
        "primary_evidence_id": primary,
        "evidence_ids": list(dict.fromkeys([primary, *body_ids])),
        "attacker_profile": "可以访问声明接口的调用方，实际权限有待核实。",
        "attack_surface": "Controller声明接口及Service调用路径。",
        "entry_symbol_ids": list(entry_symbols),
        "source_evidence_ids": body_ids[-1:] if entry_symbols else [],
        "sink_evidence_ids": [primary],
        "call_paths": list(paths),
        "parameter_propagation": "参数value传入Service；SQL拼接与参数化调用根据实际已读代码区分。",
        "parameter_validation": [control],
        "security_controls": [control],
        "trigger_conditions": ["调用方能访问声明入口且输入未经过有效SQL语义隔离。"],
        "security_impact": "可能改变查询条件并越权读取数据。",
        "remediation": "使用参数化查询并核实资源归属、权限及输入约束。",
        "root_cause": "查询结构与未经SQL语义隔离的输入字符串混合，当前代码片段需要进一步核实边界。",
        "secure_alternative": "将查询语句和参数列表分离，使用数据库驱动的参数绑定。",
        "impact_details": {
            "confidentiality": "可能越权读取数据。",
            "integrity": "写入能力取决于数据库权限，尚未核实。",
        },
        "evidence_claims": [
            {
                "claim": "所引代码中可观察到查询构造或调用，安全语义仍需人工核实。",
                "evidence_id": primary,
                "relation": "supports",
            }
        ],
        "cvss_metric_rationale": {
            "AV": "按已声明的网络入口提出，实际部署未知。",
            "AC": "假设输入可直接参与查询结构，仍需复核。",
            "PR": "假设需要低权限访问，实际认证配置未知。",
            "UI": "假设不依赖额外用户交互。",
            "S": "假设影响同一安全授权范围。",
            "C": "按潜在查询数据泄露提出。",
            "I": "写入影响仅为待核实假设。",
            "A": "当前没有可验证的可用性影响。",
        },
        "assumptions": [
            "本测试夹具只验收程序证据与协议，不代表真实模型已经得出此判断。"
        ],
        "unknowns": ["实际部署权限和数据库配置未知。"],
        "cvss_metrics": {
            "AV": "N",
            "AC": "L",
            "PR": "L",
            "UI": "N",
            "S": "U",
            "C": "H",
            "I": "L",
            "A": "N",
        },
    }


def ae_oracle(case):
    """A controlled response generator, never wired into the application runtime."""

    def mutate(result, initial, messages):
        task = initial.get("task")
        if (
            initial["phase"] != 3
            or not task
            or task["kind"] != "sink"
            or result.tool_calls
        ):
            return result
        returned = [
            json.loads(m["content"]) for m in messages if m.get("role") == "tool"
        ]
        source = [
            r["data"]
            for r in returned
            if r["tool_id"] in {"get_function_source", "read_file_window"}
            and r["status"] in {"complete", "paginated"}
        ]
        if not source or not any(
            r["path"] == "service.py" and "execute(" in r["content"] for r in source
        ):
            return result
        unsafe = case in {"A", "C", "E"}
        if not unsafe:
            return result
        callers = [
            item
            for r in returned
            if r["tool_id"] == "get_callers"
            and r["status"] in {"complete", "paginated"}
            for item in r["data"]["items"]
        ]
        caller = next(
            (
                item
                for item in callers
                if item["relation"]["file_path"] == "controller.py"
            ),
            None,
        )
        if caller and not any(row["path"] == "controller.py" for row in source):
            return ModelMessage(
                tool_calls=[
                    ToolCall(
                        id="ae-read-caller-" + uuid4().hex,
                        function=FunctionCall(
                            name="get_function_source",
                            arguments=json.dumps(
                                {"symbol_id": caller["relation"]["source_id"]}
                            ),
                        ),
                    )
                ]
            )
        created = [
            r
            for r in returned
            if r["tool_id"] == "create_finding_candidate" and r["status"] == "complete"
        ]
        if not created:
            body = [r["evidence_id"] for r in source]
            sinks = [
                item
                for r in returned
                if r["tool_id"] == "get_callees"
                and r["status"] in {"complete", "paginated"}
                for item in r["data"]["items"]
                if item["relation"].get("security_role") == "sink"
            ]
            primary = sinks[0]["evidence_id"] if sinks else body[0]
            paths = [[caller["evidence_id"], primary]] if caller and sinks else []
            draft = draft_for(
                primary,
                body,
                entry_symbols=[caller["relation"]["source_id"]] if caller else [],
                paths=paths,
            )
            return ModelMessage(
                tool_calls=[
                    ToolCall(
                        id="ae-candidate-" + uuid4().hex,
                        function=FunctionCall(
                            name="create_finding_candidate",
                            arguments=json.dumps(draft, ensure_ascii=False),
                        ),
                    )
                ]
            )
        value = json.loads(result.content)
        value["candidate_ids"] = [r["data"]["payload"]["candidate_id"] for r in created]
        value["outcome"] = "candidate"
        value["summary"] = (
            "协议夹具根据已读Service代码提交安全候选；真实性与位置必须由程序验证，不证明真实模型质量。"
        )
        return ModelMessage(content=json.dumps(value, ensure_ascii=False))

    return mutate
