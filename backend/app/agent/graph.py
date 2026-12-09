import json
import time
from typing import TypedDict

from langgraph.graph import END, START, StateGraph
from pydantic import ValidationError

from ..llm.adapter import LLMError
from .schemas import AnalysisOutput
from .skills import SYSTEM_PROMPT
from .tools import tool_specs

MAX_MODEL_CALLS = 6
MAX_TOOL_CALLS = 12


class AgentState(TypedDict, total=False):
    messages: list[dict]
    model_calls: int
    tool_calls: int
    output: AnalysisOutput
    route: str
    pending: list
    warnings: list[str]


class Investigation:
    def __init__(self, adapter, tools, emit, checkpoint, trace=None):
        self.adapter, self.tools, self.emit, self.checkpoint = adapter, tools, emit, checkpoint
        self.specs = tool_specs()
        self.deadline = time.monotonic() + 240
        self.trace = trace

    def size(self, messages):
        return len(json.dumps({"messages": messages, "tools": self.specs}, ensure_ascii=False).encode())

    def model(self, state):
        if time.monotonic() > self.deadline:
            raise LLMError("Agent 超过执行时间预算。")
        calls = state["model_calls"] + 1
        if calls > MAX_MODEL_CALLS or self.size(state["messages"]) > self.tools.budget:
            raise LLMError("Agent 达到模型调用或上下文预算上限，请调整候选数量。")
        self.emit("model_requested", f"请求第 {calls} 次模型分析。")
        self.checkpoint(calls, state["tool_calls"])
        if self.trace:
            self.trace.model_call = calls
        allow_tools = calls < MAX_MODEL_CALLS and state["tool_calls"] < MAX_TOOL_CALLS
        message = self.adapter.complete(state["messages"], self.specs if allow_tools else [])
        self.emit("model_completed", f"第 {calls} 次模型响应完成。")
        if not allow_tools and message.tool_calls:
            raise LLMError("模型在调用预算结束后继续请求工具。")
        return {"messages": state["messages"] + [message.wire()], "model_calls": calls,
                "pending": message.tool_calls, "route": "tools" if message.tool_calls else "validate"}

    def tools_node(self, state):
        messages = list(state["messages"])
        count = state["tool_calls"]
        warnings = list(state["warnings"])
        ids = set()
        for call in state["pending"]:
            if call.id in ids:
                raise LLMError("模型返回重复的工具调用 ID。")
            ids.add(call.id)
            count += 1
            self.emit("tool_requested", f"请求只读工具 {call.function.name}。")
            if self.trace:
                self.trace.record("tool_request", {"arguments": call.function.arguments},
                    tool_call_id=call.id, tool_name=call.function.name)
            if count > MAX_TOOL_CALLS or time.monotonic() > self.deadline:
                result = {"error": "Tool execution budget exhausted. Return final JSON now."}
            else:
                result = self.tools.execute(call.function.name, call.function.arguments)
            content = json.dumps(result, ensure_ascii=False)
            wire = {"role": "tool", "tool_call_id": call.id, "content": content}
            # Keep tool results atomic so partial JSON never disguises missing evidence.
            if len(content.encode()) > 16000 or self.size(messages + [wire]) > self.tools.budget - 3000:
                wire["content"] = json.dumps({"error": "Context budget exhausted. Use a smaller request or return final JSON."})
                warnings.append("部分工具结果超过上下文预算，模型未获得该结果。")
            elif isinstance(result, dict) and "error" not in result:
                self.tools.disclosed.update(item["id"] for item in result.get("evidence", []))
            messages.append(wire)
            if self.trace:
                self.trace.record("tool_result", {"raw_result": result, "delivered_message": wire,
                    "delivered_in_full": wire["content"] == content}, tool_call_id=call.id, tool_name=call.function.name)
            self.emit("tool_completed", f"只读工具 {call.function.name} 返回{'错误或预算限制' if '"error"' in wire['content'] else '成功'}。")
        self.checkpoint(state["model_calls"], min(count, MAX_TOOL_CALLS))
        if count >= MAX_TOOL_CALLS or state["model_calls"] >= MAX_MODEL_CALLS - 1:
            messages.append({"role": "user", "content": "工具预算即将结束。请基于已获得证据输出最终 JSON，缺失证据选择 needs_review。"})
        return {"messages": messages, "tool_calls": count, "warnings": list(dict.fromkeys(warnings))}

    def validate(self, state):
        try:
            output = AnalysisOutput.model_validate_json(state["messages"][-1].get("content") or "")
            seen = set()
            for item in output.assessments:
                identifier = str(item.candidate_id)
                if identifier not in self.tools.candidates or identifier in seen:
                    raise ValueError("Unknown or duplicate candidate.")
                seen.add(identifier)
                if not set(item.evidence_ids) <= self.tools.disclosed:
                    raise ValueError("Evidence was not provided to the model.")
                candidate = self.tools.candidates[identifier]
                if not set(item.evidence_ids).intersection(candidate["evidence_ids"]):
                    raise ValueError("Evidence does not support this candidate.")
            if not output.assessments and self.tools.candidates:
                raise ValueError("No candidate assessment returned.")
            warnings = list(state["warnings"])
            if seen != set(self.tools.candidates):
                warnings.append("模型未覆盖全部候选，请查看本次结果并补充审计。")
            if self.trace:
                self.trace.record("validation", {"accepted": True, "output": output.model_dump(mode="json"), "warnings": warnings})
            return {"output": output, "route": "done", "warnings": warnings}
        except (ValueError, ValidationError) as exc:
            if self.trace:
                errors = exc.errors(include_input=False, include_context=False, include_url=False) if isinstance(exc, ValidationError) else [{"message": str(exc)}]
                self.trace.record("validation", {"accepted": False, "errors": errors})
            self.emit("validation_rejected", "模型输出未通过结构、候选或证据引用校验。")
            if state["model_calls"] >= MAX_MODEL_CALLS:
                raise LLMError("模型输出未通过 Pydantic 与证据引用校验。") from None
            return {"route": "repair", "messages": state["messages"] + [{"role": "user", "content":
                "输出校验失败。请严格按最终 JSON Schema 返回，candidate_id 必须来自本次候选，evidence_ids 必须已提供并关联候选。不要输出文件路径或行号字段。"}]}

    def run(self, initial, warnings):
        graph = StateGraph(AgentState)
        graph.add_node("model", self.model)
        graph.add_node("tools", self.tools_node)
        graph.add_node("validate", self.validate)
        graph.add_edge(START, "model")
        graph.add_conditional_edges("model", lambda state: state["route"], {"tools": "tools", "validate": "validate"})
        graph.add_edge("tools", "model")
        graph.add_conditional_edges("validate", lambda state: state["route"], {"repair": "model", "done": END})
        return graph.compile().invoke({
            "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                         {"role": "user", "content": json.dumps(initial, ensure_ascii=False)}],
            "model_calls": 0, "tool_calls": 0, "warnings": warnings,
        }, config={"recursion_limit": 24})
