"""Adversarial transport fixtures. No credentials, deployed targets or live models."""
import json
from uuid import uuid4

import httpx
import pytest
from billiard.exceptions import SoftTimeLimitExceeded
from sqlalchemy import select

from app.llm import MAX_TOOL_CALLS_PER_RESPONSE
from app.llm.adapter import OpenAIAdapter, LLMError
from app.llm.config import LLMSettings
from app.security_agent.core.config import ExecutionPolicy
from app.security_agent.core.errors import AgentError, LeaseLost
from app.security_agent.core.orchestrator import step
from app.security_agent.gateways.model_gateway import ModelGateway
from app.security_agent.models import Event, WorkItem
from app.security_agent.schemas.common import Contract, Phase
from app.security_agent.tools.registry import ToolRegistry, ToolSpec
from app.strict_json import decode_json, InvalidJSON
from helpers import drain, start, wire_model
from phase1_fixtures import start_phase1, wire_phase1
from test_security_api import client as _client

client = _client


@pytest.mark.parametrize("raw", [
    '{"a": 1, "a": 2}', '{"x":[{"k":1,"k":2}]}', '{"x": NaN}', '{"x": 1e9999}',
    '{"x": -Infinity}', '{"x":"\\ud800"}', '[]{}', pytest.param('[' * 3000 + ']' * 3000, id='deep'),
])
def test_invalid_values_arent_normalized(raw):
    with pytest.raises(InvalidJSON):
        decode_json(raw)


@pytest.mark.parametrize("packet", [
    {"choices": [None]}, {"choices": []}, {"choices": [{}, {}]},
    {"choices": [{"finish_reason":"tool_calls","message":{"content":"ok"}}]},
    {"choices": [{"finish_reason":"stop","message":{"role":"user","content":"ok"}}]},
    {"choices": [{"finish_reason":"stop","message":{"content":"  "}}]},
    {"error":{"code":"invalid_request_error"},"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]},
])
def test_http_200_does_not_prove_complete_response(packet):
    settings = LLMSettings(provider="openai", model="fixture", base_url="https://example.invalid")
    adapter = OpenAIAdapter(settings, httpx.MockTransport(lambda _: httpx.Response(200,json=packet)))
    with pytest.raises(LLMError):
        adapter.complete([], [])


def batch(count, protocol):
    if protocol == "json_actions":
        return {"content": json.dumps({"action":"tools","calls":[{"name":"test", "arguments":{}}] * count})}
    return {"tool_calls":[{"id":str(uuid4()),"function":{"name":"test","arguments":"{}"}}
                          for _ in range(count)]}


@pytest.mark.parametrize("count", [6, MAX_TOOL_CALLS_PER_RESPONSE])
def test_json_actions_uses_same_cap(count):
    model, _ = wire_model(lambda *_: batch(count, "json_actions"), protocol="json_actions")
    assert len(model.complete([{"role":"user","content":"{}"}], [], ExecutionPolicy(), lambda:None, lambda *_:None).tool_calls) == count


@pytest.mark.parametrize("protocol", ["native", "json_actions"])
@pytest.mark.parametrize("problem", ["tool_batch_limit", "json_invalid"])
def test_correction_commits_without_executing_partial_actions(repository, client, protocol, problem):
    once = [True]

    def mutate(message, *_):
        if once:
            once.pop()
            if problem == "tool_batch_limit":
                return batch(MAX_TOOL_CALLS_PER_RESPONSE + 1, protocol)
            return {"content": "PRIVATE invalid JSON"}
        return message

    model, calls = wire_model(mutate, protocol=protocol)
    identifier, _ = start(repository, model)
    state = step(repository[0], identifier, repository[1], model)
    assert state.status == "running" and state.model_attempts == 1
    with repository[0]() as session:
        work = session.scalar(select(WorkItem))
        saved = work.checkpoint["records"][-1]["checkpoint"]["channel_values"]["session"]
        assert saved["pending_correction"] == problem
        assert saved["iterations"] == 1 and saved["tools_used"] == 0
        assert "PRIVATE" not in str(saved["messages"])
        assert session.scalar(select(Event).where(Event.kind == "tool_requested")) is None
    path = "/api/v1/security-agent/operations/" + identifier
    assert client.post(path + "/control", json={"action":"pause"}).is_success
    assert client.post(path + "/control", json={"action":"resume"}).is_success
    state = drain(repository, identifier, model)
    assert state.status == "awaiting_artifact_validation"
    assert len(calls) == state.model_attempts == 4
    assert "PRIVATE" not in str(calls[1])
    assert "上" in calls[1]["messages"][-1]["content"]
    with repository[0]() as session:
        assert len(session.scalars(select(Event).where(Event.kind == "format_correction_scheduled")).all()) == 1
        assert all("PRIVATE" not in str(e.payload) for e in session.scalars(select(Event)))


@pytest.mark.parametrize("limit", [1, 8])
def test_no_retry_loop_or_budget_bypass(repository, client, limit):
    model, calls = wire_model(lambda *_: {"content": "PRIVATE"}, protocol="json_actions")
    identifier, _ = start(repository, model, max_model_attempts=limit)
    state = drain(repository, identifier, model)
    assert state.error_code == "model_action_invalid"
    assert len(calls) == state.model_attempts == min(2, limit)
    detail = client.get("/api/v1/security-agent/operations/" + identifier).json()["data"]
    assert detail["context_usage"]["total_bytes"] > 0
    assert detail["model_failure"]["reason"] == "json_invalid"
    assert "PRIVATE" not in str(detail)


def test_one_child_correction_does_not_reset_sibling_sessions(repository):
    affected = []

    def mutate(message, initial, messages):
        if initial.get("task") and not message.tool_calls and not affected:
            affected.append(initial["session_id"])
            return message.model_copy(update={"content":"unparseable"})
        return message

    model, _ = wire_phase1(mutator=mutate)
    identifier, _ = start_phase1(repository, model)
    assert drain(repository, identifier, model, count=300).status == "phase_1_completed"
    with repository[0]() as session:
        events = session.scalars(select(Event).where(Event.kind == "format_correction_scheduled")).all()
        assert [event.session_id for event in events] == affected and len(affected) == 1


def test_repeated_invalid_batch_never_runs_first_handler(repository, monkeypatch):
    executed = []
    monkeypatch.setattr(ToolRegistry, "execute", lambda *args: executed.append(True))
    model, _ = wire_model(lambda *_:batch(3, "native"))
    identifier, _ = start(repository, model)
    assert drain(repository, identifier, model).error_code == "repeated_tool_budget_exhausted"
    assert not executed


@pytest.mark.parametrize("stop", [LeaseLost, SoftTimeLimitExceeded])
def test_tool_registry_preserves_control_signal(stop):
    def interrupt(*args):
        raise stop()

    registry = ToolRegistry()
    registry.register(ToolSpec("test", "test", Contract, Contract, frozenset({Phase.information_collection}),
                               "read", 1, "none", interrupt))
    with pytest.raises(stop):
        registry.execute(uuid4(), 1, "call", "test", "{}")


def test_stream_batch_limit_reports_safe_code():
    packet = {"choices": [{"delta":{"tool_calls":[{"index":MAX_TOOL_CALLS_PER_RESPONSE}]}}]}
    raw = ("data: " + json.dumps(packet) + "\n\n").encode()
    settings = LLMSettings(provider="openai", model="fixture", base_url="https://example.invalid")
    response = httpx.Response(200, content=raw, headers={"content-type":"text/event-stream"})
    gateway = ModelGateway(None, OpenAIAdapter(settings, httpx.MockTransport(lambda _:response), stream=True))
    events = []
    with pytest.raises(AgentError) as caught:
        gateway.complete([], [], ExecutionPolicy(), lambda:None, lambda k, v:events.append((k,v)))
    assert caught.value.correction == "tool_batch_limit"
    assert events[-1][1]["limit"] == MAX_TOOL_CALLS_PER_RESPONSE


def test_ambiguous_fields_never_trigger_repair_or_acceptance(repository):
    def ambiguous(message, *_):
        if message.get("content"):
            message["content"] = '{"phase":2,' + message["content"][1:]
        return message

    model, _ = wire_model(ambiguous)
    identifier, _ = start(repository, model)
    assert drain(repository, identifier, model).error_code == "stage_submission_invalid"
    with repository[0]() as db:
        assert db.scalar(select(Event).where(Event.kind == "format_correction_scheduled")) is None
        failure = db.scalar(select(Event).where(Event.kind == "stage_submission_rejected"))
        assert failure.payload["issues"] == [{"field":"submission","type":"duplicate_key"}]


def test_untrusted_field_names_do_not_reach_public_errors(repository):
    def mutate(message, initial, messages):
        if initial.get("task") and not message.tool_calls:
            contents = json.loads(message.content)
            contents["PRIVATE_FIELD"] = "PRIVATE_VALUE"
            return message.model_copy(update={"content": json.dumps(contents)})
        return message

    model, _ = wire_phase1(mutator=mutate)
    identifier, _ = start_phase1(repository, model)
    assert drain(repository, identifier, model).error_code == "recon_tasks_incomplete"
    with repository[0]() as db:
        entries = db.scalars(select(Event).where(Event.private.is_(False))).all()
        assert any(e.kind == "recon_task_failed" for e in entries)
        assert "PRIVATE" not in str([e.payload for e in entries])
