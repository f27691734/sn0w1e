import json

import pytest
from sqlalchemy import select

from app.security_agent.models import Event, WorkItem
from helpers import drain
from phase1_fixtures import project, start_phase1, wire_phase1


@pytest.mark.parametrize("protocol", ["native", "json_actions"])
def test_profile_and_long_document_inputs(repository, protocol):
    attempts = []
    def mutate(result, initial, messages):
        if initial.get("task") or not result.tool_calls:
            return result
        fn = result.tool_calls[0].function
        args = json.loads(fn.arguments)
        if fn.name == "submit_project_profile":
            attempts.append(fn.name)
            args.pop("build_systems")
            args.pop("frameworks")
            args["languages"][0]["value"] = " java "
        elif fn.name == "write_artifact":
            value = "长文档测试" * 1200
            if protocol == "native":
                args["content"] += value
            else:
                from app.security_agent.artifacts.validator import sections
                items, _ = sections(args.pop("content"))
                items[next(iter(items))] += value
                args["sections"] = items
        fn.arguments = json.dumps(args, ensure_ascii=False)
        return result

    repo = project(repository, {"Item.java": "public class Item {}"})
    model, _ = wire_phase1(protocol, mutate)
    identifier, _ = start_phase1(repo, model, context_bytes=128000)
    state = drain(repo, identifier, model, 200)
    assert state.status == "phase_1_completed", state.error_code
    assert len(attempts) == 1
    with repo[0]() as session:
        profile = session.scalar(select(WorkItem)).recon_state["profile"]
        assert profile["languages"][0]["value"] == "Java"
        assert "build_systems、frameworks" in profile["unknowns"][-1]
        assert profile["build_systems"] == profile["frameworks"] == []
        assert all(e.payload["error_code"] is None for e in session.scalars(
            select(Event).where(Event.kind == "tool_returned")))


def test_private_values_stay_out_of_public_diagnostics(repository):
    attempts = []
    def mutate(result, initial, messages):
        if initial.get("task") or not result.tool_calls:
            return result
        fn = result.tool_calls[0].function
        args = json.loads(fn.arguments)
        if fn.name == "submit_project_profile":
            attempts.append(fn.name)
            args["frameworks"] = [{"name": "未识别", "basis": "unknown"}]
            if len(attempts) == 1:
                args["frameworks"][0].pop("name")
            elif len(attempts) == 2:
                args["languages"][0]["value"] = "PRIVATE"
                args["components"][0]["declared_dependencies"] = ["PRIVATE"]
            elif len(attempts) == 3:
                args["languages"][0]["value"] = "PRIVATE"
            fn.arguments = json.dumps(args, ensure_ascii=False)
        return result

    model, calls = wire_phase1(mutator=mutate)
    identifier, _ = start_phase1(repository, model)
    state = drain(repository, identifier, model, 200)
    assert state.status == "phase_1_completed" and len(attempts) == 4
    results = [json.loads(m["content"]) for _, body in calls for m in body["messages"] if m["role"] == "tool"]
    for code in ("recon_component_dependency_unverified", "recon_language_profile_invalid"):
        item = next(r for r in results if r.get("error_code") == code)
        assert any("summary.languages" in v for v in item["limitations"])
    with repository[0]() as session:
        errors = [e.payload for e in session.scalars(select(Event).where(Event.kind == "tool_returned").order_by(Event.id))
                  if e.payload.get("error_code")]
        assert "PRIVATE" not in str(errors)
        assert errors[0]["input_diagnostic"]["issues"] == ["frameworks.0.value: missing"]
        assert [e["input_diagnostic"]["fields"] for e in errors] == [
            ["frameworks"], ["languages", "components"], ["languages"]]
        assert session.scalar(select(WorkItem)).recon_state["profile"]["frameworks"][0]["value"] == "未识别"


def test_write_byte_limit_never_calls_handler():
    from app.security_agent.tools.registry import ToolRegistry, ToolSpec
    from app.security_agent.tools.artifact_tools import WriteArtifact, DraftResult

    registry = ToolRegistry()
    registry.register(ToolSpec("write_artifact", "fixture", WriteArtifact, DraftResult,
                               frozenset({1}), "doc", 1, "test", lambda *_: pytest.fail()))
    raw = json.dumps({"path": "doc", "content": "超" * 16000}, ensure_ascii=False)
    result = registry.execute("op", 1, "call", "write_artifact", raw)
    assert result.error_code == "tool_input_invalid"
    assert str(len(raw.encode())) in result.limitations[0] and "expected_hash" in result.limitations[0]
