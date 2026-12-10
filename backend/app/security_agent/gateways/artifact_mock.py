"""Explicit simulated document production to exercise the real artifact tools."""
import json
from uuid import uuid4

from app.llm.adapter import FunctionCall, ModelMessage, ToolCall


def response(initial, messages):
    from ..schemas.common import StageSubmission
    results = [json.loads(item["content"]) for item in messages if item.get("role") == "tool"]
    source = next((item for item in results if item.get("source_reference_ids")), None)
    if source is None:
        return ModelMessage(tool_calls=[ToolCall(id="mock-inventory-" + uuid4().hex,
            function=FunctionCall(name="list_repository_files", arguments='{"limit":20}'))])
    contract = initial["artifact_contract"]
    successful = {item["data"]["path"] for item in results if item["tool_id"] == "write_artifact" and item["status"] == "complete"}
    remaining = [item for item in contract["required_artifacts"] if item["path"] not in successful]
    if remaining:
        identifier = source["source_reference_ids"][0]
        calls = []
        for item in remaining[:2]:
            content = "# 模拟产物：Artifact Engine 契约演示\n\n"
            for section in item["required_sections"]:
                content += "## " + section + "\n\n此段为明确标记的模拟契约测试内容，仅验证文件写入和来源引用。尚未执行项目理解或安全审计，不能据此作出业务事实或安全结论。"
                content += f"[程序元数据来源](source://{identifier})\n\n"
            calls.append(ToolCall(id="mock-write-" + uuid4().hex,
                function=FunctionCall(name="write_artifact", arguments=json.dumps({"path": item["path"], "content": content}, ensure_ascii=False))))
        return ModelMessage(tool_calls=calls)
    output = StageSubmission(operation_id=initial["operation_id"], session_id=initial["session_id"], phase=initial["phase"],
        simulation=True, artifact_paths=[item["path"] for item in contract["required_artifacts"]])
    return ModelMessage(content=output.model_dump_json())
