import json

import httpx
import pytest
from sqlalchemy import func, select

from app.agent.worker import run_audit
from app.agent import trace as trace_module
from app.agent.trace import TraceRecorder, scrub
from app.llm.adapter import MockAdapter, OpenAIAdapter
from app.llm.config import settings
from app.models import AgentRun, AgentTrace
from test_agent import ready, start
from test_workflow import workflow

KEY = "sk-trace-test-credential-" + "z" * 32


def configure(monkeypatch):
    monkeypatch.setenv("AUDIT_LLM_PROVIDER", "openai")
    monkeypatch.setenv("AUDIT_LLM_BASE_URL", "https://model.invalid/v1")
    monkeypatch.setenv("AUDIT_LLM_MODEL", "trace-test")
    monkeypatch.setenv("AUDIT_LLM_API_KEY", KEY)


def final_message(payload, verdict="needs_review"):
    candidate = json.loads(payload["messages"][1]["content"])["candidates"][0]
    return {"content": json.dumps({"summary": "Trace acceptance test", "assessments": [{
        "candidate_id": candidate["id"], "verdict": verdict, "severity": "high", "confidence": .9,
        "rationale": "Synthetic model response", "recommendation": "Review the indexed path",
        "evidence_ids": candidate["evidence_ids"]}]})}


def response(message, finish="stop"):
    return httpx.Response(200, json={"id": "chatcmpl-trace", "usage": {"total_tokens": 123},
        "choices": [{"finish_reason": finish, "message": message}]})


def trace_details(client, run):
    page = client.get(f"/api/v1/agent-runs/{run}/trace")
    assert page.status_code == 200 and page.headers["cache-control"] == "no-store"
    assert all("payload" not in row for row in page.json()["data"]["entries"])
    result = []
    for row in page.json()["data"]["entries"]:
        detail = client.get(f"/api/v1/agent-runs/{run}/trace/{row['id']}")
        assert detail.headers["cache-control"] == "no-store"
        result.append(detail.json()["data"])
    return page.json()["data"], result


def test_trace_is_off_by_default_and_cannot_be_retroactively_enabled(ready):
    client, storage, factory, _, _ = ready
    run = start(ready)
    run_audit(run, storage, factory)
    page, rows = trace_details(client, run)
    assert not page["enabled"] and rows == [] and page["saved_bytes"] == 0
    assert client.patch(f"/api/v1/agent-runs/{run}", json={"trace_enabled":True}).status_code == 405
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(AgentTrace)) == 0


def test_real_wire_requests_responses_tools_and_rounds_are_recorded(ready, monkeypatch):
    client, storage, factory, _, _ = ready
    configure(monkeypatch)
    requests = []
    def handle(request):
        assert request.headers["authorization"] == "Bearer " + KEY
        payload = json.loads(request.content)
        requests.append(payload)
        if len(requests) == 1:
            candidate = json.loads(payload["messages"][1]["content"])["candidates"][0]
            return response({"tool_calls": [{"id": "trace-flow", "type": "function", "function": {
                "name": "get_flows", "arguments": json.dumps({"candidate_id": candidate["id"]})}}]}, "tool_calls")
        return response(final_message(payload))
    run = start(ready, trace_enabled=True)
    adapter = OpenAIAdapter(settings(), httpx.MockTransport(handle))
    run_audit(run, storage, factory, adapter)
    page, rows = trace_details(client, run)
    assert page["enabled"] and not page["truncated"] and page["saved_bytes"] > 0
    assert [row["kind"] for row in rows] == ["model_request", "model_response", "tool_request", "tool_result",
        "model_request", "model_response", "validation", "final_result"]
    assert rows[0]["payload"]["request"] == requests[0]
    assert rows[4]["payload"]["request"] == requests[1]
    assert rows[0]["model_call"] == 1 and rows[4]["model_call"] == 2
    assert json.loads(rows[1]["payload"]["body"])["usage"]["total_tokens"] == 123
    assert rows[3]["payload"]["delivered_in_full"]
    assert rows[3]["tool_name"] == "get_flows" and rows[3]["tool_call_id"] == "trace-flow"
    assert KEY not in json.dumps(rows)
    assert "Authorization" not in rows[0]["payload"] and "headers" not in rows[0]["payload"]
    assert client.get(f"/api/v1/agent-runs/{run}").json()["data"]["status"] == "completed"
    # An entry from one run cannot be fetched through a different run.
    other = start(ready)
    assert client.get(f"/api/v1/agent-runs/{other}/trace/{rows[0]['id']}").status_code == 404
    run_audit(other, storage, factory, adapter)
    assert trace_details(client, other)[1] == []
    assert len(trace_details(client, run)[1]) == len(rows)
    after = client.get(f"/api/v1/agent-runs/{run}/trace", params={"after":rows[1]["id"], "limit":2}).json()["data"]
    assert [item["id"] for item in after["entries"]] == [item["id"] for item in rows[2:4]]


@pytest.mark.parametrize("kind", ["http_error", "malformed", "timeout", "too_large"])
def test_failures_keep_partial_trace_without_leaking_credentials(ready, monkeypatch, kind):
    client, storage, factory, _, _ = ready
    configure(monkeypatch)
    def handle(request):
        if kind == "timeout":
            raise httpx.ReadTimeout("must-not-expose-" + KEY, request=request)
        if kind == "http_error":
            return httpx.Response(401, json={"error": {"message": "Bearer " + KEY, "api_key": KEY}})
        if kind == "too_large":
            return httpx.Response(200, content=b"x" * (2 * 1024 * 1024 + 1))
        return httpx.Response(200, text="bad json " + KEY)
    run = start(ready, trace_enabled=True)
    run_audit(run, storage, factory, OpenAIAdapter(settings(), httpx.MockTransport(handle)))
    page, rows = trace_details(client, run)
    assert client.get(f"/api/v1/agent-runs/{run}").json()["data"]["status"] == "failed"
    assert rows[0]["kind"] == "model_request" and rows[-1]["kind"] == "model_error"
    assert KEY not in json.dumps(rows)
    if kind != "timeout":
        body = next(row["payload"] for row in rows if row["kind"] == "model_response")
        assert body["body_complete"] == (kind != "too_large")
    if kind == "http_error":
        assert next(row["payload"]["status_code"] for row in rows if row["kind"] == "model_response") == 401


def test_repair_prompt_and_program_downgrade_are_visible(ready, monkeypatch):
    client, storage, factory, _, _ = ready
    configure(monkeypatch)
    requests = []
    def handle(request):
        payload = json.loads(request.content); requests.append(payload)
        return response({"content":"invalid final JSON"}) if len(requests) == 1 else response(final_message(payload, "likely_vulnerable"))
    run = start(ready, trace_enabled=True)
    run_audit(run, storage, factory, OpenAIAdapter(settings(), httpx.MockTransport(handle)))
    _, rows = trace_details(client, run)
    validations = [row["payload"]["accepted"] for row in rows if row["kind"] == "validation"]
    assert validations == [False, True]
    assert "输出校验失败" in requests[1]["messages"][-1]["content"]
    raw = [row for row in rows if row["kind"] == "model_response"][-1]
    content = json.loads(json.loads(raw["payload"]["body"])["choices"][0]["message"]["content"])
    assert content["assessments"][0]["verdict"] == "likely_vulnerable"
    assert rows[-1]["payload"]["assessments"][0]["verdict"] == "needs_review"
    assert rows[-1]["payload"]["assessments"][0]["evidence_complete"] is False


def test_budget_rejected_tool_result_is_distinguished_from_model_input(ready, monkeypatch):
    client, storage, factory, _, _ = ready
    from app.agent.tools import RepositoryTools
    huge = {"text": "大" * 6000}
    monkeypatch.setattr(RepositoryTools, "execute", lambda *args: huge)
    run = start(ready, trace_enabled=True)
    run_audit(run, storage, factory, MockAdapter())
    _, rows = trace_details(client, run)
    tool = next(row["payload"] for row in rows if row["kind"] == "tool_result")
    assert tool["raw_result"] == huge and tool["delivered_in_full"] is False
    assert "error" in json.loads(tool["delivered_message"]["content"])
    requests = [row for row in rows if row["kind"] == "model_request"]
    assert json.loads(requests[1]["payload"]["request"]["messages"][-1]["content"]) == json.loads(tool["delivered_message"]["content"])


def test_redaction_handles_nested_json_keys_unicode_and_does_not_mutate_inputs():
    value = {"Authorization":"Bearer abc", "body":json.dumps({KEY:"value", "data":[KEY, {"api_key":"another-secret"}]})}
    before = json.dumps(value)
    safe = scrub(value, [KEY])
    assert KEY not in json.dumps(safe) and "another-secret" not in json.dumps(safe)
    assert json.dumps(value) == before
    escaped = ''.join('\\u%04x' % ord(char) for char in KEY)
    safe = scrub({"body":'{"content":"'+escaped+'"}'}, [KEY])
    assert json.loads(safe["body"])["content"] == "[REDACTED]"


def test_trace_limits_are_explicit_and_never_change_audit_budget(ready, monkeypatch):
    client, _, factory, _, _ = ready
    run = start(ready, trace_enabled=True)
    monkeypatch.setattr(trace_module, "MAX_ENTRY_BYTES", 4096)
    monkeypatch.setattr(trace_module, "MAX_RUN_BYTES", 9000)
    recorder = TraceRecorder(factory, run)
    recorder.record("tool_result", {"text":"x" * 6000})
    for _ in range(10):
        recorder.record("model_response", {"body":"a" * 3000})
    page, rows = trace_details(client, run)
    assert page["truncated"] and page["saved_bytes"] <= 9000
    assert rows[0]["truncated"] and all(row["payload_bytes"] <= 4096 for row in rows)
    assert any("总大小" in row["payload"].get("notice", "") for row in rows)
    assert client.get(f"/api/v1/agent-runs/{run}").json()["data"]["context_budget"] == 24000


def test_no_candidates_still_records_final_result(ready, monkeypatch):
    client, storage, factory, _, _ = ready
    from app.agent.tools import RepositoryTools
    # An empty selection should not manufacture a model request.
    monkeypatch.setattr(RepositoryTools, "prepare", lambda self: ({}, []))
    run = start(ready, trace_enabled=True)
    run_audit(run, storage, factory)
    _, rows = trace_details(client, run)
    assert [row["kind"] for row in rows] == ["final_result"]
    assert client.get(f"/api/v1/agent-runs/{run}").json()["data"]["model_calls"] == 0
