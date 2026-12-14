"""Replay a Phase 1 document failure through the HTTP model adapter and API."""
import json
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.llm.adapter import FunctionCall, ModelMessage, ToolCall
from app.security_agent.artifacts.writer import append_markdown
from app.security_agent.artifacts.store import ArtifactStore
from app.security_agent.artifacts.validator import parse_document, sections
from app.security_agent.models import ArtifactRecord, Event, WorkItem
from helpers import drain
from phase1_fixtures import project, start_phase1, wire_phase1

PATH = "stages/phase-1/project-profile.md"


def tool(name, **args):
    return ModelMessage(tool_calls=[ToolCall(id=str(uuid4()), function=FunctionCall(
        name=name, arguments=json.dumps(args, ensure_ascii=False)))])


def fixture(actions, title="Inferences", fact=None, *, tight_append=False):
    def mutate(message, initial, messages):
        if initial.get("task"):
            return message
        if message.tool_calls:
            call = message.tool_calls[0].function
            args = json.loads(call.arguments)
            if fact and call.name == "submit_project_profile":
                args["facts"][0]["value"] = fact
                return tool(call.name, **args)
            if call.name == "write_artifact" and args["path"] == PATH:
                args["content"] = args["content"].replace("## " + title, "### " + title)
                if tight_append:
                    args["content"] = args["content"].rstrip()
                return tool(call.name, **args)
            return message
        action = actions.pop(0) if actions else "submit"
        if action == "read":
            return tool("read_artifact", path=PATH)
        if action == "defaults":
            return tool("read_artifact", path=PATH, offset=0, byte_limit=4000)
        if action == "append":
            results = [json.loads(m["content"]) for m in messages if m.get("role") == "tool"]
            digest = next(r["data"]["content_hash"] for r in reversed(results)
                          if r.get("data", {}).get("path") == PATH)
            prefix = "" if tight_append else "\n\n"
            return tool("write_artifact", path=PATH, mode="append", expected_hash=digest,
                        content=f"{prefix}## {title}\n\n模拟整理：程序已生成完整资产目录并执行独立元数据子任务。")
        return message
    return wire_phase1(mutator=mutate)


def validated(session):
    return {r.path: (r.id, r.content_hash) for r in session.scalars(
        select(ArtifactRecord).where(ArtifactRecord.status == "validated"))}


def test_read_budget_scoped_to_attempt_and_revision(repository):
    model, calls = fixture(["read", "read", "submit", "read", "submit", "read", "read",
                            "append", "read", "read", "submit"])
    identifier, _ = start_phase1(repository, model)
    state = drain(repository, identifier, model, 200)
    assert state.status == "phase_1_completed", state.error_code
    with repository[0]() as session:
        assert len(validated(session)) == 5
        assert session.scalar(select(WorkItem)).artifact_state["repair_count"] == 2
        counts = [e.payload["count"] for e in session.scalars(select(Event).where(Event.kind == "tool_repeated"))]
        assert counts == [2, 2, 2]
    assert "## Inferences" in calls[-5][1]["messages"][-1]["content"]
    assert "expected_hash=" in calls[-4][1]["messages"][-1]["content"]
    assert "如已写完" in calls[-1][1]["messages"][-1]["content"]


def test_repeat_limit_still_applies_to_same_revision_with_default_parameters(repository):
    model, _ = fixture(["submit", "read", "defaults", "read"])
    identifier, _ = start_phase1(repository, model)
    state = drain(repository, identifier, model, 200)
    assert state.status == "paused" and state.error_code == "artifact_contract_failed"
    with repository[0]() as session:
        work = session.scalar(select(WorkItem))
        assert work.artifact_state["issues"][-1]["code"] == "repeated_tool_budget_exhausted"
        assert work.artifact_state["repair_count"] == 1
        assert work.artifact_state["writable_paths"] == [PATH]
        assert len(validated(session)) == 4


@pytest.mark.parametrize("protocol", ["native", "json_actions"])
def test_four_bad_citations_then_missing_facts_revalidates_all_documents(repository, protocol):
    repository = project(repository, {
        f"src/Item{i}.java": f'public class Item{i} {{ String name() {{ return "BODY_CANARY"; }} }}'
        for i in range(4)
    })
    drafts = {}
    repaired = set()

    def mutate(message, initial, messages):
        if initial.get("task"):
            return message
        if message.tool_calls:
            call = message.tool_calls[0].function
            if call.name != "write_artifact":
                return message
            args = json.loads(call.arguments)
            if args["path"] == PATH:
                args["content"] = args["content"].replace("## Facts", "### Facts")
            drafts[args["path"]] = args.copy()
            args["content"] = args["content"].replace("[程序来源](source://", "source://")
            return tool(call.name, **args)
        if any(m["content"].startswith("上一次输出未通过") for m in messages if m["role"] == "user"):
            for path, args in drafts.items():
                if path not in repaired:
                    repaired.add(path)
                    return tool("write_artifact", **args)
        return message

    model, calls = wire_phase1(protocol=protocol, mutator=mutate)
    identifier, _ = start_phase1(repository, model)
    state = drain(repository, identifier, model, 200)
    assert state.status == "phase_1_completed" and state.artifact_manifest_id, state.error_code
    assert len(repaired) == 4
    assert all("BODY_CANARY" not in json.dumps(payload) for _, payload in calls)
    assert any("使用完整 Markdown 链接" in m["content"]
               for initial, payload in calls if not initial.get("task")
               for m in payload["messages"] if m["role"] == "system")
    assert any("不要裸写地址" in m["content"] for m in calls[-1][1]["messages"] if m["role"] == "user")
    with repository[0]() as session:
        work = session.scalar(select(WorkItem))
        assert work.artifact_state["repair_count"] == 1
        assert len(validated(session)) == 5
        assert all(t["status"] == "complete" for t in work.recon_state["tasks"])
        assert not calls[-1][0].get("task")
        assert "如已写完" in calls[-1][1]["messages"][-1]["content"]
        events = session.scalars(select(Event).where(Event.kind == "profile_facts_rendered")).all()
        assert [e.payload["revision"] for e in events] == [3]
        original, corrected, final = session.scalars(select(ArtifactRecord).where(
            ArtifactRecord.path == PATH).order_by(ArtifactRecord.revision)).all()
        assert {i["code"] for i in original.errors} == {"artifact_section_missing", "artifact_reference_syntax_invalid"}
        assert [i["code"] for i in corrected.errors] == ["artifact_section_missing"]
        assert final.status == "validated"
        _, body = parse_document(ArtifactStore().read(final))
        _, before = parse_document(ArtifactStore().read(corrected))
        assert body.startswith(before)
        fact = work.recon_state["profile"]["facts"][0]
        rendered = sections(body)[0]["Facts"]
        assert fact["value"] in rendered and fact["source_reference_ids"][0] in rendered


@pytest.mark.parametrize("fact", ["太短", "未核实的文件位置 example.java:456", "伪造链接 [说明](source://fake)"])
def test_unsafe_or_incomplete_facts_stay_in_normal_repair(repository, fact):
    model, _ = fixture(["submit"] * 4, title="Facts", fact=fact)
    identifier, _ = start_phase1(repository, model)
    state = drain(repository, identifier, model, 200)
    assert state.status == "paused" and not state.artifact_manifest_id
    with repository[0]() as session:
        assert not session.scalar(select(Event).where(Event.kind == "profile_facts_rendered"))
        work = session.scalar(select(WorkItem))
        assert work.artifact_state["repair_count"] == 3
        assert len(validated(session)) == 4


def test_facts_heading_at_append_boundary(repository):
    model, _ = fixture(["submit", "append", "submit"], title="Facts", fact="太短", tight_append=True)
    identifier, _ = start_phase1(repository, model)
    state = drain(repository, identifier, model, 200)
    assert state.status == "phase_1_completed", state.error_code
    with repository[0]() as session:
        revisions = session.scalars(select(ArtifactRecord).where(
            ArtifactRecord.path == PATH).order_by(ArtifactRecord.revision)).all()
        first, final = [parse_document(ArtifactStore().read(row))[1] for row in revisions]
        assert not first.endswith("\n")
        assert final.startswith(first + "\n\n## Facts\n")
        assert "Facts" in sections(final)[0]
        assert len(validated(session)) == 5


def test_consecutive_headings_and_exact_continuations():
    body = "First paragraph"
    for title in ("Facts", "Inferences", "Unknowns"):
        body = append_markdown(body, f"## {title}\nParagraph without trailing newline")
    assert list(sections(body)[0]) == ["Facts", "Inferences", "Unknowns"]
    for before, fragment in [
        ("text", " continued"), ("text", "\n## Facts"), ("text\n", "## Facts"),
        ("text", "### Facts"), ("text", "literal ## Facts"), ("text", "##fragment"),
    ]:
        assert append_markdown(before, fragment) == before + fragment
    fenced = append_markdown("```md", "## Facts\n```")
    assert "Facts" not in sections(fenced)[0]
