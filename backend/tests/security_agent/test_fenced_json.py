"""Regression for the GLM response envelope observed in the user's deployment."""

import json
import httpx
import pytest
from sqlalchemy import select
from pydantic import BaseModel, ConfigDict, ValidationError
from app.security_agent.schemas.json_payload import json_payload
from app.security_agent.models import WorkItem, Event
from app.security_agent.phase3.workspace import AuditWorkspace
from app.security_agent.artifacts.workspace import ArtifactWorkspace
from app.security_agent.artifacts.store import ArtifactStore
from app.security_agent.core.skill_loader import SkillLoader
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from phase1_fixtures import project, start_phase1, wire_phase1
from phase3_fixtures import sample, wire_phase3
from test_phase3_pipeline import start_phase3
from helpers import drain


class Probe(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: int


@pytest.mark.parametrize(
    "text",
    [
        '{"value":1}',
        '```json\n{"value":1}\n```',
        ' \n```JSON\r\n{"value":1}\r\n```\n',
        '```\n{"value":1}\n```',
    ],
)
def test_complete_single_json_envelope(text):
    assert Probe.model_validate_json(json_payload(text)).value == 1


@pytest.mark.parametrize(
    "text",
    [
        '说明\n```json\n{"value":1}\n```',
        '```json\n{"value":1}\n```\n其他文字',
        '```python\n{"value":1}\n```',
        '```json\n{"value":1}',
        '```json\n{"value":1}\n```\n```json\n{"value":2}\n```',
        '```json\n{"value":1,"review_status":"confirmed"}\n```',
        '```json\n[{"value":1}]\n```',
        '```json\n{"value":}\n```',
    ],
)
def test_no_prose_extraction_schema_relaxation_or_truncated_repair(text):
    with pytest.raises(ValidationError):
        Probe.model_validate_json(json_payload(text))


@pytest.mark.parametrize("protocol", ["native", "json_actions"])
def test_fenced_responses_complete_all_three_stages_without_bypassing_evidence(
    repository, protocol
):
    repository = project(repository, sample("B"))
    model, _ = wire_phase3(protocol)
    original = model.adapter.transport

    def respond(request):
        result = original.handle_request(request)
        body = json.loads(result.content)
        message = body["choices"][0]["message"]
        if message.get("content") is not None:
            message["content"] = "```json\n" + message["content"] + "\n```"
        return httpx.Response(200, json=body)

    model.adapter.transport = httpx.MockTransport(respond)
    identifier, _ = start_phase3(repository, model)
    state = drain(repository, identifier, model, count=1400)
    assert state.status == "phase_3_completed", state.model_dump()
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 3
            )
        )
        audit = AuditWorkspace(
            ArtifactWorkspace(session, ArtifactStore(), state, work, SkillLoader()),
            RepositoryGateway(session, repository[1]),
            SkillLoader(),
        )
        assert all(
            row["status"] == "reviewed" and row["reviewed_bytes"] == row["size"]
            for row in audit.coverage()
        )
        assert not audit.candidates()


def test_invalid_fenced_schema_remains_failed_with_sanitized_diagnostics(repository):
    def mutate(result, initial, messages):
        if initial.get("task") and not result.tool_calls:
            value = json.loads(result.content)
            del value["unknowns"]
            result.content = "```json\n" + json.dumps(value) + "\n```"
        return result

    model, _ = wire_phase1(mutator=mutate)
    identifier, _ = start_phase1(repository, model)
    state = drain(repository, identifier, model, count=400)
    assert state.error_code == "recon_tasks_incomplete"
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 1
            )
        )
        assert all(
            task["error_code"] == "recon_task_output_invalid"
            for task in work.recon_state["tasks"]
        )
        assert all(
            {"path": "unknowns", "type": "missing"} in task["validation_errors"]
            for task in work.recon_state["tasks"]
        )
        events = session.scalars(
            select(Event).where(
                Event.operation_id == identifier, Event.kind == "recon_task_failed"
            )
        ).all()
        assert events and all(
            event.payload["validation_errors"]
            == [{"path": "unknowns", "type": "missing"}]
            for event in events
        )


def test_fenced_foreign_identity_is_still_rejected(repository):
    from uuid import uuid4

    def mutate(result, initial, messages):
        if initial.get("task") and not result.tool_calls:
            value = json.loads(result.content)
            value["operation_id"] = str(uuid4())
            result.content = "```json\n" + json.dumps(value) + "\n```"
        return result

    model, _ = wire_phase1(mutator=mutate)
    identifier, _ = start_phase1(repository, model)
    state = drain(repository, identifier, model, count=400)
    assert state.error_code == "recon_tasks_incomplete"
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 1
            )
        )
        assert all(
            task["status"] == "failed" and task["observations"] is None
            for task in work.recon_state["tasks"]
        )
