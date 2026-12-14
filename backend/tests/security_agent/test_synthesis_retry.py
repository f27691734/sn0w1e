import copy
import json
import httpx
import pytest
from sqlalchemy import select
from app.security_agent.models import WorkItem, Event, Operation
from app.security_agent.core.operation import read, save
from app.security_agent.core.state import evolve
from app.security_agent.gateways.model_diagnostics import response_summary
from phase1_fixtures import start_phase1, wire_phase1
from helpers import drain
from test_security_api import client as _client

client = _client


@pytest.mark.parametrize("failure", ["http_503", "read_timeout"])
def test_failed_main_model_call_resumes_checkpoint_without_rescanning_children(
    repository, client, monkeypatch, failure
):
    model, _ = wire_phase1()
    original = model.adapter.transport
    failing = [True]

    def respond(request):
        messages = json.loads(request.content)["messages"]
        initial = json.loads(
            next(m["content"] for m in messages if m["role"] == "user")
        )
        if (
            failing[0]
            and not initial.get("task")
            and any(m["role"] == "tool" for m in messages)
        ):
            if failure == "read_timeout":
                raise httpx.ReadTimeout(
                    "private model endpoint and credential", request=request
                )
            return httpx.Response(
                503,
                json={
                    "error": {
                        "message": "private source and key must not enter diagnostics"
                    }
                },
            )
        return original.handle_request(request)

    model.adapter.transport = httpx.MockTransport(respond)
    identifier, _ = start_phase1(repository, model)
    state = drain(repository, identifier, model, count=500)
    assert state.status == "failed" and state.error_code == "model_request_failed"
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(WorkItem.operation_id == identifier)
        )
        children = copy.deepcopy(work.recon_state)
        checkpoint = copy.deepcopy(work.checkpoint)
        sid = work.session_id
        assert checkpoint and all(t["status"] == "complete" for t in children["tasks"])
        events = session.scalars(
            select(Event).where(
                Event.operation_id == identifier, Event.kind == "model_call_failed"
            )
        ).all()
        assert events and all(not e.private for e in events)
        if failure == "read_timeout":
            assert all(e.payload["cause"] == "ReadTimeout" for e in events)
        else:
            assert all(e.payload["http_status"] == 503 for e in events)
        assert "private source" not in str([e.payload for e in events])
        assert "private model" not in str([e.payload for e in events])
    prefix = "/api/v1/security-agent/operations/" + identifier
    with repository[0].begin() as session:
        row = session.get(Operation, identifier)
        save(
            row,
            evolve(read(row), model_attempts=state.request.policy.max_model_attempts),
        )
    assert client.post(prefix + "/retry-synthesis").status_code == 409
    with repository[0].begin() as session:
        save(session.get(Operation, identifier), state)
    detail = client.get(prefix).json()["data"]
    assert detail["can_retry_synthesis"]
    if failure == "read_timeout":
        model.adapter.config = model.adapter.config.model_copy(
            update={"read_timeout": 600}
        )
    monkeypatch.setattr("app.security_agent.api.configured_model", lambda *args: model)
    assert client.post(prefix + "/retry-synthesis").status_code == 202
    assert client.post(prefix + "/retry-synthesis").status_code == 409
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(WorkItem.operation_id == identifier)
        )
        assert (
            work.recon_state == children
            and work.checkpoint == checkpoint
            and work.session_id == sid
        )
        assert (
            read(session.get(Operation, identifier)).model_attempts
            == state.model_attempts
        )
    failing[0] = False
    result = drain(repository, identifier, model, count=500)
    assert result.status == "phase_1_completed", result.model_dump()
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(WorkItem.operation_id == identifier)
        )
        assert work.recon_state["tasks"] == children["tasks"]


def test_safe_summary_keeps_failure_metadata_not_remote_text():
    summary = response_summary(
        {
            "status_code": 200,
            "body_complete": True,
            "body": json.dumps(
                {
                    "choices": [
                        {
                            "finish_reason": "length",
                            "message": {
                                "content": "PRIVATE_CODE",
                                "tool_calls": [{}] * 5,
                            },
                        }
                    ]
                }
            ),
        }
    )
    assert (
        summary["finish_reason"] == "length"
        and summary["tool_call_count"] == 5
        and summary["content_chars"] == 12
    )
    assert "PRIVATE_CODE" not in str(summary)


def test_valid_json_with_invalid_envelope_is_not_reported_as_invalid_json():
    summary = response_summary({"status_code": 200, "body": "[]"})
    assert summary["response_json_valid"] is True
    assert summary["response_envelope_valid"] is False


@pytest.mark.parametrize("protocol", ["native", "json_actions"])
def test_bad_final_submission_can_resume_with_drafts(repository, client, monkeypatch, protocol):
    from app.security_agent.models import ArtifactRecord
    attempts = []

    def corrupt_once(result, initial, messages):
        if initial.get("task") or result.tool_calls:
            return result
        assert messages[-1]["role"] == "user"
        hint = json.loads(messages[-1]["content"].splitlines()[-1])
        if protocol == "json_actions":
            hint = hint["submission"]
        assert set(hint["artifact_paths"]) == set(json.loads(result.content)["artifact_paths"])
        attempts.append(hint)
        if len(attempts) == 1:
            return result.model_copy(update={"content": '{"PRIVATE_KEY":"PRIVATE_VALUE"}'})
        return result.model_copy(update={"content": json.dumps(hint)})

    model, _ = wire_phase1(protocol, corrupt_once)
    identifier, _ = start_phase1(repository, model)
    prefix = "/api/v1/security-agent/operations/" + identifier
    state = drain(repository, identifier, model, count=500)
    assert state.error_code == "stage_submission_invalid"
    # Reproduce an earlier model failure retained for the same session.
    from app.security_agent.observability.events import event
    with repository[0].begin() as session:
        event(session, state, "model_call_failed", {"cause": "ValidationError"})
    query = select(ArtifactRecord).where(ArtifactRecord.operation_id == identifier)
    with repository[0]() as session:
        work = session.scalar(select(WorkItem).where(WorkItem.operation_id == identifier))
        children = copy.deepcopy(work.recon_state["tasks"])
        drafts = {row.id for row in session.scalars(query) if row.status == "draft"}
        assert len(drafts) == 5
    detail = client.get(prefix).json()["data"]
    assert detail["can_retry_synthesis"] and detail["model_failure"] is None
    assert "PRIVATE" not in str(detail["submission_failure"])
    assert {"field": "artifact_paths", "type": "missing"} in detail["submission_failure"]["issues"]
    monkeypatch.setattr("app.security_agent.api.configured_model", lambda *args: model)
    assert client.post(prefix + "/retry-synthesis").status_code == 202
    assert client.post(prefix + "/retry-synthesis").status_code == 409
    state = drain(repository, identifier, model, count=500)
    assert state.status == "phase_1_completed", state.error_code
    assert len(attempts) == 2 and attempts[0] == attempts[1]
    with repository[0]() as session:
        work = session.scalar(select(WorkItem).where(WorkItem.operation_id == identifier))
        assert work.recon_state["tasks"] == children
        assert {row.id for row in session.scalars(query) if row.status == "validated"} == drafts
