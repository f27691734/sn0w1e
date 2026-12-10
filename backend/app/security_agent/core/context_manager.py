import json

from ..schemas.common import ResultStatus, ToolResult


def wire_size(messages, tools):
    return len(json.dumps({"messages": messages, "tools": tools}, ensure_ascii=False).encode())


def bounded_result(result, messages, tools, policy):
    data = result.model_dump(mode="json")
    encoded = json.dumps(data, ensure_ascii=False)
    wire = {"role": "tool", "tool_call_id": result.call_id, "content": encoded}
    if len(encoded.encode()) > policy.tool_result_bytes or wire_size([*messages, wire], tools) > policy.context_bytes - 2000:
        result = ToolResult(tool_id=result.tool_id, call_id=result.call_id, status=ResultStatus.truncated,
            limitations=("工具结果未完整交付，没有新增可引用证据。请请求更小的分页或窗口；不能解释为无风险。",))
        wire["content"] = result.model_dump_json()
    return wire, result
