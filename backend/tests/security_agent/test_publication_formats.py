"""Document presentation changes must never invent content or waive validation."""
import json
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.strict_json import decode_json, InvalidJSON
from app.security_agent.artifacts.contract_loader import contract
from app.security_agent.artifacts.manifest import StageCompletionGate
from app.security_agent.artifacts.presentation import normalize, outline, render_segments
from app.security_agent.artifacts.references import ReferenceResolver
from app.security_agent.artifacts.store import ArtifactStore
from app.security_agent.artifacts.validator import sections
from app.security_agent.core.errors import AgentError
from app.security_agent.core.skill_loader import SkillLoader
from app.security_agent.models import ArtifactRecord, Event, WorkItem
from app.security_agent.schemas.json_payload import json_payload, remove_trailing_commas
from app.security_agent.tools.artifact_tools import WriteArtifact
from artifact_fixtures import start_artifacts, wire_artifacts
from helpers import drain
from phase1_fixtures import project, start_phase1, wire_phase1
from phase3_fixtures import wire_phase3
from test_phase3_pipeline import start_phase3


def documents(phase):
    return contract(SkillLoader(), phase)[0].required_artifacts


@pytest.mark.parametrize("phase", [1, 2, 3])
def test_all_yaml_sections_render_and_round_trip(phase):
    for req in documents(phase):
        body = "已由系统记录格式测试，本材料没有提供具体业务结论。"
        fields = {t: body for t in reversed(req.required_sections)}
        canonical = render_segments(fields, req)
        assert list(sections(canonical)[0]) == list(req.required_sections)
        assert normalize(canonical, req) == canonical
        for headings in ("## 1. **{}**：", "##{}", "### {}", "__{}__"):
            raw = "\ufeff" + "\r\n\r\n".join(headings.format(t.lower()) + "\r\n\r\n" + body
                                            for t in req.required_sections)
            assert normalize(raw, req) == canonical
        assert outline(canonical, req) == {"missing": [], "incomplete": []}


def test_no_guessing_content_or_markup():
    req = documents(1)[0]
    for text in ("<!--\n## 事实\n-->", "~~~\n## 事实\n~~~", "正文 ## 事实", "    ## 事实", "### Facts"):
        assert normalize(text, req) == text
        assert "Facts" in outline(text, req)["missing"]
    assert normalize("## Facts（事实）", req) == "## Facts"
    assert outline("## Facts\nTODO", req)["incomplete"] == ["Facts"]
    with pytest.raises(AgentError, match="duplicate"):
        normalize("## Facts\nabc\n## 事实\ndef", req)
    for entries in ({"Facts": "  "}, {"Facts": "value", "事实": "again"}, {"foreign": "value"},
                    {"Facts": "body\n## Unknowns"}, {"Facts": "长" * 16001}):
        with pytest.raises(AgentError):
            render_segments(entries, req)
    for fields in ({}, {"sections": {}}, {"sections": {"Facts": "x"}, "content": "y"}):
        with pytest.raises(ValueError):
            WriteArtifact(path=req.path, **fields)


def test_reference_presentation_cannot_create_authority():
    req = documents(1)[0]
    identifier = str(uuid4())
    for kind in ("source", "evidence", "artifact"):
        raw = kind + "://" + identifier
        assert normalize(raw, req) == "[引用](" + raw + ")"
        assert normalize("[引用] ( " + raw.upper() + " )", req) == "[引用](" + raw + ")"
    resolver = ReferenceResolver(None, None, {})
    with pytest.raises(AgentError, match="syntax"):
        resolver.check("[引用](source://" + "-" * 36 + ")")
    with pytest.raises(AgentError, match="evidence_reference_invalid"):
        resolver.check(normalize("evidence://" + identifier, req))


def test_final_json_preserves_literals_and_rejects_ambiguous_values():
    raw = '\ufeff~~~JSON\r\n{"a":[1,], "b":",}",}\r\n~~~'
    assert decode_json(remove_trailing_commas(json_payload(raw))) == {"a": [1], "b": ",}"}
    for bad in ('{"a":1,"a":2,}', '[,]', '[1,,]', '{"a":,}', '{}{}', '{"x":NaN,}', '说明\n{}'):
        with pytest.raises(InvalidJSON):
            decode_json(remove_trailing_commas(json_payload(bad)))


def test_repair_records_classify_repeats_and_lock_accepted_revisions(repository):
    model, _ = wire_artifacts("never_fix")
    identifier, _ = start_artifacts(repository, model)
    assert drain(repository, identifier, model).status == "paused"
    with repository[0]() as session:
        events = session.scalars(select(Event).where(
            Event.kind == "artifact_contract_rejected").order_by(Event.id)).all()
        assert [e.payload["same_issues"] for e in events] == [False, True, True, True]
        assert events[-1].payload["blocked"]
        for event in events:
            assert len(event.payload["validated_paths"]) == 4
            assert len(event.payload["writable_paths"]) == 1


def test_schema_correction_preserves_task_session(repository):
    broken = []
    def once(result, initial, messages):
        if initial.get("task") and not result.tool_calls and not broken:
            broken.append(initial["session_id"])
            data = json.loads(result.content)
            del data["unknowns"]
            result.content = json.dumps(data)
        return result

    model, calls = wire_phase1(mutator=once)
    identifier, _ = start_phase1(repository, model)
    assert drain(repository, identifier, model, count=400).status == "phase_1_completed"
    assert any("unknowns/missing" in payload["messages"][-1]["content"]
               for initial, payload in calls if initial["session_id"] == broken[0])


@pytest.mark.parametrize("protocol", ["native", "json_actions"])
def test_mixed_output_styles_through_three_document_manifests(repository, protocol):
    converted = set()

    def mutate(result, initial, messages):
        if initial.get("task"):
            return result
        for call in result.tool_calls:
            if call.function.name != "write_artifact":
                continue
            args = json.loads(call.function.arguments)
            fields, _ = sections(args["content"])
            if initial["phase"] not in converted:
                converted.add(initial["phase"])
                args.pop("content")
                args["sections"] = fields
            else:
                args["content"] = "\n".join(f"## **{key.lower()}**：\n{value}" for key, value in fields.items())
            call.function.arguments = json.dumps(args, ensure_ascii=False)
        if not result.tool_calls:
            data = json.loads(result.content)
            data["artifact_paths"] = data["artifact_paths"][:1]
            result.content = json.dumps(data)
        return result

    model, _ = wire_phase3(protocol, mutate)
    repository = project(repository, {"empty.py": "# documentation fixture\n"})
    identifier, _ = start_phase3(repository, model)
    state = drain(repository, identifier, model, count=1400)
    assert state.status == "phase_3_completed", state.error_code
    assert converted == {1, 2, 3}
    with repository[0]() as session:
        assert len(session.scalars(select(ArtifactRecord).where(ArtifactRecord.status == "validated")).all()) == 15
        assert all(work.artifact_state["repair_count"] == 0 for work in session.scalars(select(WorkItem)))
        for kind in ("artifact_format_normalized", "stage_submission_normalized"):
            assert set(session.scalars(select(Event.phase).where(Event.kind == kind))) == {1, 2, 3}
        gate = StageCompletionGate(session, ArtifactStore())
        manifest = gate.verify(state.artifact_manifest_id, state)
        file = ArtifactStore().root / identifier / "manifests" / str(manifest.id) / manifest.entries[0].path
        file.write_bytes(b"")
        with pytest.raises(AgentError, match="integrity"):
            gate.verify(state.artifact_manifest_id, state)


def test_typed_repair_only_changes_failed_sections_and_requires_current_revision(repository):
    from app.security_agent.artifacts.contracts import ArtifactContractError
    from app.security_agent.artifacts.validator import parse_document
    from app.security_agent.schemas.common import StageSubmission
    from test_artifact_contracts import workspace, body

    identifier, _ = start_artifacts(repository)
    with repository[0].begin() as session:
        ws, ref = workspace(repository, session, identifier)
        req, *other = ws.contract.required_artifacts
        for spec in other:
            ws.writer().write(spec.path, body(spec, ref))
        original = body(req, ref, lambda content, title: "TODO" if title == "Facts" else content)
        original = original.split("## Unknowns")[0]
        row = ws.writer().write(req.path, original)
        submission = StageSubmission(operation_id=identifier, session_id=ws.operation.session_id,
                                     phase=1, simulation=True, artifact_paths=[req.path] + [r.path for r in other])
        with pytest.raises(ArtifactContractError) as caught:
            ws.validate_submission(submission)
        ws.repair(caught.value)
        assert "mode=repair" in ws.repair_hint()["content"]
        new = "本段仅说明文档测试，保留原始来源以供复核。\n```\nexample\n```"
        def patch(fields, digest):
            return ws.writer().write(req.path, render_segments(fields, req), "repair", digest,
                                     model_document=True)
        with pytest.raises(AgentError, match="conflict"):
            patch({"Facts": new}, "0" * 64)
        with pytest.raises(AgentError, match="patch_invalid"):
            patch({"Components": new}, row.content_hash)
        final = patch({"Facts": new, "Unknowns": new}, row.content_hash)
        patched = parse_document(ws.store.read(final))[1]
        assert new in patched and "TODO" not in patched
        assert patched.split("## Facts")[0] == original.split("## Facts")[0]
        assert sections(patched)[0]["Components"] == sections(original)[0]["Components"]
        assert parse_document(ws.store.read(row))[1] == original
        assert len(ws.validate_submission(submission).entries) == 5


def test_no_hidden_control_headings_and_no_invalid_closers():
    for body in ("<!--\n## Facts", "```md\n```not-a-closer\n## Facts"):
        with pytest.raises(ValueError):
            sections(body)
    assert "Facts" not in sections("```\n```md\n## Facts\n```")[0]


def test_damaged_draft_is_not_treated_as_model_format_failure(repository):
    from app.security_agent.schemas.common import StageSubmission
    from test_artifact_contracts import workspace, body

    identifier, _ = start_artifacts(repository)
    with repository[0].begin() as session:
        ws, ref = workspace(repository, session, identifier)
        req = ws.contract.required_artifacts[0]
        row = ws.writer().write(req.path, body(req, ref))
        submission = StageSubmission(operation_id=identifier, session_id=ws.operation.session_id,
                                     phase=1, simulation=True, artifact_paths=[req.path])
        with pytest.raises(AgentError, match="scope_invalid"):
            ws.validate_submission(submission.model_copy(update={"session_id": uuid4()}))
        ws.store.revision_path(identifier, row.id, 1, row.path).write_bytes(b"")
        with pytest.raises(AgentError, match="integrity_invalid"):
            ws.validate_submission(submission)
        assert ws.execution.repair_count == 0


def test_final_json_separator_rule_does_not_allow_invalid_tool_actions():
    from app.security_agent.core.config import ExecutionPolicy
    from helpers import wire_model

    def complete(raw):
        model, _ = wire_model(lambda *_: {"content": raw}, protocol="json_actions")
        return model.complete([{"role": "user", "content": "{}"}], [], ExecutionPolicy(),
                              lambda: None, lambda *_: None)

    result = complete('{"action":"submit_artifacts","submission":{"title":"x",},}')
    assert json.loads(result.content) == {"title": "x"}
    with pytest.raises(AgentError, match="model_action_invalid"):
        complete('{"action":"tools","calls":[{"name":"test","arguments":{},}],}')


def test_model_repairs_missing_section_in_same_session_without_reread(repository):
    from test_document_recovery import PATH, tool, validated

    repaired = []
    def mutate(message, initial, messages):
        if initial.get("task"):
            return message
        if message.tool_calls:
            call = message.tool_calls[0].function
            args = json.loads(call.arguments)
            if call.name == "write_artifact" and args["path"] == PATH:
                args["content"] = args["content"].replace("## Inferences", "### Inferences")
                return tool(call.name, **args)
        elif not repaired and "mode=repair" in messages[-1]["content"]:
            repaired.append(initial["session_id"])
            digest = messages[-1]["content"].split("expected_hash=")[-1][:64]
            return tool("write_artifact", path=PATH, mode="repair", expected_hash=digest,
                        sections={"Inferences": "模拟整理：仅根据已交付的元数据汇总项目资料，仍需人工复核。"})
        return message

    model, calls = wire_phase1(mutator=mutate)
    identifier, _ = start_phase1(repository, model)
    state = drain(repository, identifier, model, 200)
    assert state.status == "phase_1_completed", state.error_code
    assert repaired == [calls[-1][0]["session_id"]]
    with repository[0]() as session:
        assert len(validated(session)) == 5
        assert session.scalar(select(WorkItem)).artifact_state["repair_count"] == 1
