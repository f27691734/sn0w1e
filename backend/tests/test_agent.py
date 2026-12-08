import json
from datetime import timedelta
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select

from app.agent import api as agent_api
from app.agent.worker import run_audit
from app.llm.adapter import LLMError, ModelMessage, OpenAIAdapter
from app.llm.config import LLMSettings
from app.models import AgentAssessment, AgentRun, Finding, SecurityRule, utcnow
from app.analysis.rules import rule_records
from app.worker import run_scan
from test_context_engine import PYTHON_PROJECT
from test_workflow import archive_bytes, upload, workflow


@pytest.fixture
def ready(workflow, monkeypatch):
    client, storage, factory, _ = workflow
    monkeypatch.setenv("AUDIT_LLM_PROVIDER", "mock")
    monkeypatch.delenv("AUDIT_LLM_MODEL", raising=False)
    monkeypatch.delenv("AUDIT_LLM_API_KEY", raising=False)
    with factory.begin() as session:
        session.add_all(SecurityRule(**item) for item in rule_records())
    job = upload(client, archive_bytes(PYTHON_PROJECT.items()), scanner="static").json()["data"]["id"]
    run_scan(job, storage, factory)
    enqueued = []
    monkeypatch.setattr(agent_api, "enqueue_audit", enqueued.append)
    return client, storage, factory, job, enqueued


def start(ready, **options):
    client, _, _, job, _ = ready
    response = client.post(f"/api/v1/scans/{job}/agent-runs", json=options)
    assert response.status_code == 202, response.text
    return response.json()["data"]["id"]


def test_mock_graph_async_history_and_human_review_remain_independent(ready):
    client, storage, factory, job, enqueued = ready
    finding = client.get("/api/v1/findings", params={"job_id": job}).json()["data"][0]
    client.post(f"/api/v1/findings/{finding['id']}/reviews", json={"status": "confirmed", "note": "human review"})
    run_id = start(ready)
    assert enqueued == [run_id]
    assert client.post(f"/api/v1/scans/{job}/agent-runs", json={}).status_code == 409
    run_audit(run_id, storage, factory)
    run_audit(run_id, storage, factory)
    run = client.get(f"/api/v1/agent-runs/{run_id}").json()["data"]
    assert (run["status"], run["model_calls"], run["tool_calls"]) == ("completed", 2, 1)
    result = client.get(f"/api/v1/agent-runs/{run_id}/assessments").json()["data"]
    assert len(result) == 1 and result[0]["verdict"] == "needs_review"
    assert result[0]["confidence"] == 0
    assert result[0]["evidence"][0]["file_path"] == "pkg/runner.py"
    detail = client.get(f"/api/v1/findings/{finding['id']}").json()["data"]
    assert detail["status"] == "confirmed" and detail["confidence"] == finding["confidence"]
    assert detail["reviews"][0]["note"] == "human review"
    assert len(client.get(f"/api/v1/findings/{finding['id']}/analyses").json()["data"]) == 1
    events = client.get(f"/api/v1/agent-runs/{run_id}/events").json()["data"]
    assert {event["event"] for event in events} >= {"queued", "started", "tool_requested", "tool_completed", "completed"}
    assert start(ready) != run_id


def configure_openai(monkeypatch):
    monkeypatch.setenv("AUDIT_LLM_PROVIDER", "openai")
    monkeypatch.setenv("AUDIT_LLM_BASE_URL", "https://model.invalid/v1")
    monkeypatch.setenv("AUDIT_LLM_MODEL", "internal-model")
    monkeypatch.setenv("AUDIT_LLM_API_KEY", "test-only-key")


def test_openai_protocol_tool_call_and_program_bound_evidence(ready, monkeypatch):
    client, storage, factory, job, _ = ready
    configure_openai(monkeypatch)
    requests = []
    def handle(request):
        assert str(request.url) == "https://model.invalid/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer test-only-key"
        payload = json.loads(request.content)
        assert payload["stream"] is False and payload["model"] == "internal-model"
        requests.append(payload)
        initial = json.loads(payload["messages"][1]["content"])
        candidate = initial["candidates"][0]
        if len(requests) == 1:
            message = {"tool_calls": [{"id": "flow-1", "type": "function", "function": {
                "name": "get_flows", "arguments": json.dumps({"candidate_id": candidate["id"]})}}]}
            finish = "tool_calls"
        else:
            evidence = json.loads(next(msg["content"] for msg in payload["messages"] if msg["role"] == "tool"))["evidence"]
            message = {"content": json.dumps({"summary": "Cross-file dependency investigated", "assessments": [{
                "candidate_id": candidate["id"], "verdict": "likely_vulnerable", "severity": "high", "confidence": .9,
                "rationale": "HTTP input reaches shell through execute(command).", "recommendation": "Disable shell.",
                "evidence_ids": candidate["evidence_ids"] + [entry["id"] for entry in evidence],
            }]})}
            finish = "stop"
        return httpx.Response(200, json={"choices": [{"finish_reason": finish, "message": message}]})
    from app.llm.config import settings
    run_id = start(ready)
    run_audit(run_id, storage, factory, OpenAIAdapter(settings(), httpx.MockTransport(handle)))
    result = client.get(f"/api/v1/agent-runs/{run_id}/assessments").json()["data"]
    assert len(requests) == 2
    assert result[0]["evidence_complete"] and result[0]["verdict"] == "likely_vulnerable"
    assert {entry["role"] for entry in result[0]["evidence"]} >= {"source", "sink"}
    assert "test-only-key" not in client.get(f"/api/v1/agent-runs/{run_id}").text
    assert "test-only-key" not in client.get("/api/v1/agent/config").text
    finding = client.get("/api/v1/findings", params={"job_id": job}).json()["data"][0]
    assert finding["status"] == "pending" and finding["confidence"] == .7


@pytest.mark.parametrize("mode", ["fabricated_evidence", "invented_position", "wrong_candidate"])
def test_invalid_model_outputs_fail_without_partial_findings(ready, mode):
    client, storage, factory, job, _ = ready
    class InvalidAdapter:
        def complete(self, messages, tools):
            candidate = json.loads(messages[1]["content"])["candidates"][0]
            item = {"candidate_id": candidate["id"], "verdict": "likely_vulnerable", "severity": "critical",
                    "confidence": 1, "rationale": "invalid model output", "recommendation": "check",
                    "evidence_ids": candidate["evidence_ids"]}
            if mode == "fabricated_evidence": item["evidence_ids"] = ["relation:invented"]
            if mode == "wrong_candidate": item["candidate_id"] = str(uuid4())
            if mode == "invented_position": item["line"] = 100
            return ModelMessage(content=json.dumps({"summary": "invalid", "assessments": [item]}))
    run_id = start(ready)
    run_audit(run_id, storage, factory, InvalidAdapter())
    result = client.get(f"/api/v1/agent-runs/{run_id}").json()["data"]
    assert result["status"] == "failed" and result["model_calls"] == 6
    assert client.get(f"/api/v1/agent-runs/{run_id}/assessments").json()["data"] == []
    assert len(client.get("/api/v1/findings", params={"job_id": job}).json()["data"]) == 1


def test_missing_flow_evidence_downgrades_model_verdict(ready):
    client, storage, factory, _, _ = ready
    class Incomplete:
        def complete(self, messages, tools):
            item = json.loads(messages[1]["content"])["candidates"][0]
            return ModelMessage(content=json.dumps({"summary": "Incomplete evidence", "assessments": [{
                "candidate_id": item["id"], "verdict": "likely_false_positive", "confidence": .99, "severity": "low",
                "rationale": "No source reviewed", "recommendation": "Check source", "evidence_ids": item["evidence_ids"],
            }]}))
    run_id = start(ready)
    run_audit(run_id, storage, factory, Incomplete())
    item = client.get(f"/api/v1/agent-runs/{run_id}/assessments").json()["data"][0]
    assert item["verdict"] == "needs_review" and not item["evidence_complete"]


def test_read_only_tools_reject_cross_snapshot_and_unknown_tools(ready):
    _, storage, factory, job, _ = ready
    from app.agent.tools import RepositoryTools
    from app.models import ScanJob
    with factory() as session:
        tools = RepositoryTools(session, session.get(ScanJob, job), storage, "both", 8, 24000)
        tools.prepare()
        assert "error" in tools.execute("shell", '{"command":"echo unsafe"}')
        assert "error" in tools.execute("get_context", json.dumps({"symbol_id": str(uuid4())}))
        assert "error" in tools.execute("get_flows", json.dumps({"candidate_id": str(uuid4())}))
        assert tools.execute("get_security_skill", '{"name":"discovery"}')["version"] == "1"


def test_dispatch_failure_and_stale_task_are_recoverable(ready, monkeypatch):
    client, _, factory, job, _ = ready
    def fail(_): raise ConnectionError("secret broker URL")
    monkeypatch.setattr(agent_api, "enqueue_audit", fail)
    run_id = start(ready)
    run = client.get(f"/api/v1/agent-runs/{run_id}").json()["data"]
    assert run["status"] == "failed" and "secret" not in run["error"]
    monkeypatch.setattr(agent_api, "enqueue_audit", lambda _: None)
    stale = start(ready)
    with factory.begin() as session:
        run = session.get(AgentRun, stale)
        run.status, run.started_at = "running", utcnow() - timedelta(minutes=11)
    assert client.get(f"/api/v1/agent-runs/{stale}").json()["data"]["status"] == "failed"
    assert start(ready) != stale


@pytest.mark.parametrize("response", [
    httpx.Response(401, text="private upstream error"),
    httpx.Response(302, headers={"Location": "https://other.invalid"}),
    httpx.Response(200, json={"choices": [{"finish_reason": "length", "message": {"content": "truncated"}}]}),
    httpx.Response(200, text="invalid json"),
])
def test_adapter_rejects_errors_redirects_and_truncated_output(response):
    config = LLMSettings(provider="openai", base_url="https://model.invalid/v1", model="test", api_key="secret-key")
    adapter = OpenAIAdapter(config, httpx.MockTransport(lambda _: response))
    with pytest.raises(LLMError) as error:
        adapter.complete([], [])
    assert "secret-key" not in str(error.value) and "private upstream" not in str(error.value)


@pytest.mark.parametrize("url", ["file:///tmp/x", "https://user:password@model/v1", "https://model/v1?key=secret"])
def test_adapter_configuration_rejects_unsafe_url_formats(url):
    with pytest.raises(ValueError):
        LLMSettings(provider="openai", base_url=url, model="test")


def test_real_adapter_result_creates_deduplicated_flow_finding(ready, monkeypatch):
    client, storage, factory, _, _ = ready
    configure_openai(monkeypatch)
    project = {**PYTHON_PROJECT, "pkg/runner.py": 'import os\ndef execute(command):\n os.system(command)\n'}
    job = upload(client, archive_bytes(project.items()), scanner="static").json()["data"]["id"]
    run_scan(job, storage, factory)
    assert client.get("/api/v1/findings", params={"job_id": job}).json()["data"] == []
    class Positive:
        def complete(self, messages, tools):
            initial = json.loads(messages[1]["content"])
            candidate = initial["candidates"][0]
            return ModelMessage(content=json.dumps({"summary": "Flow investigated", "assessments": [{
                "candidate_id": candidate["id"], "verdict": "likely_vulnerable", "severity": "high", "confidence": .8,
                "rationale": "HTTP input reaches os.system", "recommendation": "Avoid shell interpretation",
                "evidence_ids": candidate["evidence_ids"],
            }]}))
    for _ in range(2):
        response = client.post(f"/api/v1/scans/{job}/agent-runs", json={"mode": "discovery"})
        assert response.status_code == 202
        run_audit(response.json()["data"]["id"], storage, factory, Positive())
    findings = client.get("/api/v1/findings", params={"job_id": job, "engine": "ai"}).json()["data"]
    assert len(findings) == 1
    finding = findings[0]
    assert (finding["file_path"], finding["line"], finding["status"]) == ("pkg/runner.py", 3, "pending")
    assert len(client.get(f"/api/v1/findings/{finding['id']}/analyses").json()["data"]) == 2


def test_openai_timeout_has_no_mock_fallback():
    def timeout(request):
        raise httpx.ReadTimeout("private URL and secret", request=request)
    adapter = OpenAIAdapter(LLMSettings(provider="openai", base_url="https://model.invalid/v1", model="test"),
                            httpx.MockTransport(timeout))
    with pytest.raises(LLMError) as error:
        adapter.complete([], [])
    assert "private URL" not in str(error.value)


def test_dispatch_ack_failure_preserves_completed_audit(ready, monkeypatch):
    client, storage, factory, job, _ = ready
    def accepted_but_ack_failed(identifier):
        run_audit(identifier, storage, factory)
        raise ConnectionError("broker acknowledgement lost")
    monkeypatch.setattr(agent_api, "enqueue_audit", accepted_but_ack_failed)
    response = client.post(f"/api/v1/scans/{job}/agent-runs", json={})
    assert response.status_code == 202 and response.json()["data"]["status"] == "completed"
