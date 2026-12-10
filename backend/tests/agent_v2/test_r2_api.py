import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from app.db import get_session
from app.main import app
from app.storage import get_storage
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.gateways.security_index import SecurityIndexGateway
from app.agent_v2.threat_model.contracts import ThreatModelInput
from app.agent_v2.threat_model.service import create_threat_run, run_threat_model
from r2_fixtures import prepare_profile, PROJECTS


def test_native_r2_api_is_queued_and_exposes_read_only_pinned_context(repository, monkeypatch):
    factory, storage, *_ = repository
    snapshot, profile = prepare_profile(repository, PROJECTS["Python"])
    monkeypatch.setenv("AUDIT_AGENT_V2_ENABLED", "true")
    def sessions():
        with factory() as session:
            yield session
    app.dependency_overrides[get_session] = sessions
    app.dependency_overrides[get_storage] = lambda: storage
    try:
        with TestClient(app) as client:
            created = client.post("/api/v1/agent-v2/threat-model-runs", json={"profile_version_id": profile.id})
            assert created.status_code == 201, created.text
            identifier = created.json()["data"]["id"]
            assert created.json()["data"]["state"]["status"] == "queued"
            assert client.get(f"/api/v1/agent-v2/runs/{identifier}/threat-model").status_code == 409
            with factory.begin() as session:
                run_threat_model(session, UUID(identifier), LocalRepositoryGateway(session, storage), SecurityIndexGateway(session))
            model = client.get(f"/api/v1/agent-v2/runs/{identifier}/threat-model").json()["data"]
            assert model["profile_version_id"] == profile.id
            assert not model["security_audit_performed"] and not model["simulation"]
            version = model["version_id"]
            body = {"version_id": version, "snapshot_id": snapshot.id, "profile_version_id": profile.id}
            assert client.post("/api/v1/agent-v2/threat-context", json=body).json()["data"] == model
            assert client.get(f"/api/v1/agent-v2/threat-models/{version}").json()["data"] == model
            assert client.get(f"/api/v1/agent-v2/profiles/{profile.id}").json()["data"]["version_id"] == profile.id
            assert client.post("/api/v1/agent-v2/threat-context", json={**body, "snapshot_id": str(uuid4())}).status_code == 409
            assert client.patch(f"/api/v1/agent-v2/threat-models/{version}", json={"status": "confirmed"}).status_code == 405
            assert client.get(f"/api/v1/agent-v2/threat-models/{uuid4()}").status_code == 404
            assert client.post("/api/v1/agent-v2/threat-model-runs", json={"profile_version_id": profile.id, "finding_status": "false_positive"}).status_code == 422
    finally:
        app.dependency_overrides.clear()


def test_r2_cli_runs_with_v1_imports_and_new_parsing_blocked(repository):
    factory, storage, _, _, _, database = repository
    _, profile = prepare_profile(repository, PROJECTS["Python"])
    with factory.begin() as session:
        row = create_threat_run(session, LocalRepositoryGateway(session, storage), ThreatModelInput(profile_version_id=UUID(profile.id)))
        identifier = row.id
    program = """
import importlib.abc, sys
class BlockV1(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'app.agent' or fullname.startswith('app.agent.'):
            raise AssertionError('V2 imported V1')
sys.meta_path.insert(0, BlockV1())
from app.analysis.parsing import AstParser
def forbidden(*args):
    raise AssertionError('R2 attempted parsing')
AstParser.parse = forbidden
from app.agent_v2.cli import main
sys.argv = ['r2', sys.argv[1]]
raise SystemExit(main())
"""
    result = subprocess.run([sys.executable, "-c", program, identifier], cwd=Path(__file__).resolve().parents[2],
        env={**os.environ, "AUDIT_DATABASE_URL": f"sqlite:///{database}", "AUDIT_STORAGE_ROOT": str(storage.root),
             "AUDIT_AGENT_V2_ENABLED": "true"}, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    state = json.loads(result.stdout)
    assert state["stage"] == "threat_model" and state["status"] == "completed"
    assert state["model_calls"] == 0
