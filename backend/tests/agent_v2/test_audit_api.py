import json
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select

from app.agent_v2.audit import api as native
from app.agent_v2.audit.contracts import ClaimOutput
from app.agent_v2.audit.service import TaskProcessor, run_one
from app.agent_v2.models import AuditTask, AuditRun, AuditReport
from app.db import get_session
from app.main import app
from app.storage import get_storage
from test_project_audit import start, drain


@pytest.fixture
def client(repository, monkeypatch):
    factory, storage, *_ = repository
    monkeypatch.setenv("AUDIT_AGENT_V2_ENABLED", "true")
    monkeypatch.setenv("AUDIT_LLM_PROVIDER", "mock")
    monkeypatch.setenv("AUDIT_AGENT_ENGINE", "v2")
    monkeypatch.setattr(native, "dispatch", lambda *args: None)
    def sessions():
        with factory() as session:
            yield session
    app.dependency_overrides[get_session] = sessions
    app.dependency_overrides[get_storage] = lambda: storage
    try:
        with TestClient(app) as connection:
            yield connection
    finally:
        app.dependency_overrides.clear()


def test_config_selected_ui_facade_and_native_state_remain_compatible(repository, client, tmp_path):
    identifier, model = start(repository, {"a.py": "def a(x):\n return x + 1\n"}, trace_enabled=True)
    drain(repository, identifier, model, tmp_path)
    with repository[0]() as session:
        job_id = session.get(AuditRun, identifier).state["request"]["job_id"]
    config = client.get("/api/v1/agent/config").json()["data"]
    assert config["engine_version"] == "v2"
    legacy_view = client.get(f"/api/v1/agent-runs/{identifier}")
    assert legacy_view.status_code == 200 and legacy_view.json()["data"]["engine_version"] == "v2"
    assert client.get(f"/api/v1/scans/{job_id}/agent-runs").json()["data"][0]["id"] == identifier
    assessments = client.get(f"/api/v1/agent-runs/{identifier}/assessments").json()["data"]
    assert assessments and assessments[0]["evidence"][0]["snippet"]
    assert client.get(f"/api/v1/agent-runs/{identifier}/events").json()["data"]
    trace = client.get(f"/api/v1/agent-runs/{identifier}/trace")
    assert trace.headers["cache-control"] == "no-store"
    entry = trace.json()["data"]["entries"][0]
    detail = client.get(f"/api/v1/agent-runs/{identifier}/trace/{entry['id']}").json()["data"]
    assert "payload" in detail
    native_view = client.get(f"/api/v1/agent-v2/runs/{identifier}").json()["data"]
    assert native_view["state"]["stage"] == "project_audit"
    listed = client.get("/api/v1/agent-v2/project-audits", params={"job_id": job_id}).json()["data"]
    assert listed[0]["id"] == identifier
    coverage = client.get(f"/api/v1/agent-v2/runs/{identifier}/coverage").json()["data"]
    assert not coverage["metrics"]["baseline_complete"]
    files = client.get(f"/api/v1/agent-v2/runs/{identifier}/coverage-files").json()["data"]
    assert files
    units = client.get(f"/api/v1/agent-v2/runs/{identifier}/audit-units", params={"file_id": files[0]["id"]}).json()["data"]
    assert units
    quality = client.get(f"/api/v1/agent-v2/runs/{identifier}/quality").json()["data"]
    assert quality["recall"] is None and quality["reviewed_precision"] is None and quality["challenged_claims"]
    tasks = client.get(f"/api/v1/agent-v2/runs/{identifier}/tasks", params={"limit": 1}).json()["data"]
    checkpoint = client.get(f"/api/v1/agent-v2/runs/{identifier}/tasks/{tasks[0]['id']}/checkpoint").json()["data"]
    assert "messages" not in checkpoint and "graph" not in checkpoint
    assert client.get(f"/api/v1/agent-v2/runs/{uuid4()}/tasks/{tasks[0]['id']}/checkpoint").status_code == 404
    assert client.post(f"/api/v1/agent-v2/runs/{identifier}/control", json={"action": "cancel"}).status_code == 409
    started = client.post(f"/api/v1/scans/{job_id}/agent-runs", json={"max_candidates": 1})
    assert started.status_code == 202 and started.json()["data"]["max_candidates"] == 0
    assert client.post(f"/api/v1/scans/{job_id}/agent-runs", json={"mode": "discovery"}).status_code == 422


def test_acceptance_is_durable_when_broker_is_down_and_does_not_call_model(repository, client, monkeypatch):
    identifier, _ = start(repository, {"a.py": "x=1\n"})
    with repository[0]() as session:
        job_id = session.get(AuditRun, identifier).state["request"]["job_id"]
    def unavailable(*args):
        raise RuntimeError("fixture broker unavailable")
    monkeypatch.setattr(native, "dispatch", unavailable)
    response = client.post("/api/v1/agent-v2/project-audits", json={"job_id": job_id})
    assert response.status_code == 202
    assert not response.json()["data"]["dispatched"]
    assert response.json()["data"]["state"]["model_calls"] == 0
    new_id = response.json()["data"]["id"]
    assert client.post(f"/api/v1/agent-v2/runs/{new_id}/recover").status_code == 503
    with repository[0]() as session:
        assert session.get(AuditRun, new_id).status == "queued"
    assert client.post("/api/v1/agent-v2/project-audits", json={"job_id": job_id, "human_status": "confirmed"}).status_code == 422


def test_report_pair_exports_are_verified_and_refresh_keeps_previous_version(repository, client, monkeypatch, tmp_path):
    identifier, model = start(repository, {"a.py": "x=1\n"})
    drain(repository, identifier, model, tmp_path)
    monkeypatch.setenv("AUDIT_REPORT_ROOT", str(tmp_path / "reports"))
    reports = client.get(f"/api/v1/agent-v2/runs/{identifier}/reports").json()["data"]
    assert len(reports) == 2
    for report in reports:
        for format in ("html", "pdf", "json", "sarif"):
            response = client.get(f"/api/v1/agent-v2/runs/{identifier}/reports/{report['id']}/{format}")
            assert response.status_code == 200 and response.content
        assert client.get(f"/api/v1/agent-v2/runs/{uuid4()}/reports/{report['id']}/json").status_code == 404
    refreshed = client.post(f"/api/v1/agent-v2/runs/{identifier}/reports")
    assert refreshed.status_code == 202
    state = drain(repository, identifier, model, tmp_path)
    assert state.status == "completed"
    new = client.get(f"/api/v1/agent-v2/runs/{identifier}/reports").json()["data"]
    assert len(new) == 4 and len({row["result_version"] for row in new}) == 2


def test_human_false_positive_is_preserved_in_new_report_and_sarif_only_after_human_review(repository, client, monkeypatch, tmp_path):
    from audit_fixtures import protocol_gateway
    from r3_fixtures import real_gateway
    model, _ = protocol_gateway()
    baseline, _ = real_gateway()
    identifier, _ = start(repository, {"a.py": "value=1\n"}, model=model)
    drain(repository, identifier, model, tmp_path, baseline)
    monkeypatch.setenv("AUDIT_REPORT_ROOT", str(tmp_path / "reports"))
    with repository[0]() as session:
        first = session.scalar(select(AuditReport).where(AuditReport.run_id == identifier, AuditReport.kind == "vulnerability"))
        assert first.document["findings"][0]["engine"] == "ai"
        finding_id = first.document["findings"][0]["id"]
        original = client.get(f"/api/v1/agent-v2/runs/{identifier}/reports/{first.id}/sarif").json()
        assert all(not result.get("suppressions") for result in original["runs"][0]["results"])
    review = client.post(f"/api/v1/findings/{finding_id}/reviews", json={"status": "false_positive", "note": "Human verified control"})
    assert review.status_code == 201
    assert client.post(f"/api/v1/agent-v2/runs/{identifier}/reports").status_code == 202
    drain(repository, identifier, model, tmp_path, baseline)
    with repository[0]() as session:
        versions = session.scalars(select(AuditReport).where(AuditReport.run_id == identifier, AuditReport.kind == "vulnerability").order_by(AuditReport.created_at)).all()
        assert versions[0].document["findings"][0]["status"] == "pending"
        assert versions[-1].document["findings"][0]["status"] == "false_positive"
        latest = client.get(f"/api/v1/agent-v2/runs/{identifier}/reports/{versions[-1].id}/sarif").json()
        assert latest["runs"][0]["results"][0]["suppressions"][0]["justification"] == "Human verified control"
