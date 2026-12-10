import json
from typing import TypedDict
from uuid import UUID

from langgraph.graph import StateGraph, START, END

from ..errors import V2Error
from .checkpoint import TaskGraphSaver
from .contracts import LoopState
from .tools import definitions, references


class Channels(TypedDict):
    state: dict
    response: dict


class ProfessionalLoop:
    """A real model -> tools -> model loop, suspended durably after each tool turn."""
    def __init__(self, task_id, gateway, tools, output_schema, request, reserve, trace, emit):
        self.task_id, self.gateway, self.tools = task_id, gateway, tools
        self.output_schema, self.request = output_schema, request
        self.reserve, self.trace, self.emit = reserve, trace, emit

    def model(self, channels):
        state = LoopState.model_validate(channels["state"])
        if state.rounds >= self.request.max_rounds:
            raise V2Error("audit_round_budget_exhausted")
        self.reserve()
        response = self.gateway.complete(list(state.messages), definitions(), self.request.context_byte_budget, self.emit, self.trace)
        state = LoopState.model_validate({**state.model_dump(), "rounds": state.rounds + 1,
            "messages": [*state.messages, response.wire()]})
        return {"state": state.model_dump(mode="json"), "response": response.model_dump(mode="json")}

    def tool_step(self, channels):
        state = LoopState.model_validate(channels["state"])
        messages, evidence, paths = list(state.messages), set(state.evidence_ids), dict(state.paths)
        calls = channels["response"].get("tool_calls", [])
        if state.tools_used + len(calls) > self.request.max_tools:
            raise V2Error("audit_tool_budget_exhausted")
        if len({call["id"] for call in calls}) != len(calls):
            raise V2Error("audit_duplicate_tool_call")
        for call in calls:
            function = call["function"]
            result = self.tools.call(function["name"], function["arguments"])
            content = json.dumps(result, ensure_ascii=False)
            message = {"role": "tool", "tool_call_id": call["id"], "content": content}
            size = len(json.dumps({"messages": [*messages, message], "tools": definitions()}, ensure_ascii=False).encode())
            if size > self.request.context_byte_budget:
                result = {"error": "tool_result_exceeds_context_budget", "hint": "Request a smaller window, page or path count. No evidence from this omitted result is available."}
                message["content"] = json.dumps(result)
            else:
                extra_evidence, extra_paths = references(result)
                evidence.update(extra_evidence); paths.update(extra_paths)
            self.trace("tool_result", {"name": function["name"], "result": result})
            messages.append(message)
        updated = LoopState.model_validate({**state.model_dump(), "messages": messages, "evidence_ids": sorted(evidence, key=str),
            "paths": paths, "tools_used": state.tools_used + len(calls)})
        return {"state": updated.model_dump(mode="json")}

    def validate(self, channels):
        state = LoopState.model_validate(channels["state"])
        try:
            result = self.output_schema.model_validate_json(channels["response"]["content"])
        except Exception:
            raise V2Error("audit_output_invalid") from None
        references = set(result.evidence_ids)
        if hasattr(result, "counterexamples"):
            for example in result.counterexamples:
                references.update(example.evidence_ids)
        if (str(result.task_id) != str(self.task_id) or result.simulation != self.gateway.identity.simulation
                or references - set(state.evidence_ids)):
            raise V2Error("audit_output_scope_invalid")
        if hasattr(result, "path_ids") and set(map(str, result.path_ids)) - state.paths.keys():
            raise V2Error("audit_path_reference_invalid")
        return {"state": LoopState.model_validate({**state.model_dump(), "final": result.model_dump(mode="json")}).model_dump(mode="json")}

    def step(self, initial, checkpoint):
        saver = TaskGraphSaver(self.task_id, checkpoint)
        graph = StateGraph(Channels)
        graph.add_node("model", self.model); graph.add_node("tools", self.tool_step); graph.add_node("validate", self.validate)
        graph.add_edge(START, "model")
        graph.add_conditional_edges("model", lambda value: "tools" if value["response"].get("tool_calls") else "validate")
        graph.add_edge("tools", "model"); graph.add_edge("validate", END)
        compiled = graph.compile(checkpointer=saver, interrupt_after=["tools"])
        config = {"configurable": {"thread_id": str(self.task_id)}, "recursion_limit": 6}
        result = compiled.invoke(None if checkpoint else {"state": LoopState.model_validate(initial).model_dump(mode="json"), "response": {}},
            config, durability="sync")
        return LoopState.model_validate(result["state"]), saver.export()
