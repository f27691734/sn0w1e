from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from app.db import get_session
from app.main import app
from app.storage import get_storage
from app.agent_v2.gateways.model import ModelGateway
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.service import simulate_run


def test_native_api_is_disabled_by_default_and_v1_config_remains_available(monkeypatch):
    monkeypatch.delenv("AUDIT_AGENT_V2_ENABLED", raising=False)
    monkeypatch.setenv("AUDIT_LLM_PROVIDER", "mock")
    with TestClient(app) as client:
        assert client.get("/api/v1/agent-v2/capabilities").status_code == 503
        assert client.post("/api/v1/agent-v2/runs", json={"snapshot_id": str(uuid4())}).status_code == 503
        assert client.get("/api/v1/agent/config").json()["data"]["mock"] is True


def test_native_mock_create_query_events_and_evidence(repository, monkeypatch):
    factory, storage, snapshot, file, *_ = repository
    monkeypatch.setenv("AUDIT_AGENT_V2_ENABLED", "true")
    def sessions():
        with factory() as session:
            yield session
    app.dependency_overrides[get_session] = sessions
    app.dependency_overrides[get_storage] = lambda: storage
    try:
        with TestClient(app) as client:
            capability = client.get("/api/v1/agent-v2/capabilities").json()["data"]
            assert capability["metadata_only_available"] and capability["audit_available"]
            assert capability["milestone"] == "R7"
            result = client.post("/api/v1/agent-v2/runs", json={"snapshot_id": snapshot.id,
                "evidence_requests": [{"file_id": file.id, "line": 1, "end_line": 1}]})
            assert result.status_code == 201, result.text
            row = result.json()["data"]
            assert row["state"]["status"] == "queued"
            identifier = row["id"]
            assert client.post("/api/v1/agent-v2/runs", json={"snapshot_id": str(uuid4())}).status_code == 404
            assert client.post("/api/v1/agent-v2/runs", json={"snapshot_id": snapshot.id, "execution_mode": "real"}).status_code == 422
            with factory.begin() as session:
                simulate_run(session, UUID(identifier), LocalRepositoryGateway(session, storage), ModelGateway())
            data = client.get(f"/api/v1/agent-v2/runs/{identifier}").json()["data"]
            assert data["state"]["result"]["payload"]["analysis_performed"] is False
            page = client.get(f"/api/v1/agent-v2/runs/{identifier}/events", params={"limit": 2}).json()["data"]
            next_page = client.get(f"/api/v1/agent-v2/runs/{identifier}/events", params={"after": page[-1]["id"]}).json()["data"]
            assert page[-1]["id"] < next_page[0]["id"]
            evidence = client.get(f"/api/v1/agent-v2/runs/{identifier}/evidence").json()["data"]
            assert evidence[0]["file_path"] == file.file_path
            assert client.get(f"/api/v1/agent-v2/runs/{uuid4()}/evidence").status_code == 404
    finally:
        app.dependency_overrides.clear()
