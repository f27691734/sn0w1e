import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from app.agent_v2.baseline.service import run_baseline_batch
from app.agent_v2.gateways.baseline_model import baseline_model
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.db import get_session
from app.main import app
from app.storage import get_storage
from r3_fixtures import prepare_baseline, create


def test_native_coverage_api_is_paged_scoped_and_does_not_dispatch(repository, monkeypatch):
    factory, storage, *_ = repository
    _, _, threat = prepare_baseline(repository, {"a.py": "value=1\n" * 5, "b.py": "value=2\n"})
    monkeypatch.setenv("AUDIT_AGENT_V2_ENABLED", "true")
    monkeypatch.setenv("AUDIT_LLM_PROVIDER", "mock")
    def sessions():
        with factory() as session:
            yield session
    app.dependency_overrides[get_session] = sessions
    app.dependency_overrides[get_storage] = lambda: storage
    try:
        with TestClient(app) as client:
            created = client.post("/api/v1/agent-v2/baseline-runs", json={"threat_model_version_id": str(threat.version_id), "chunk_lines": 1})
            assert created.status_code == 201, created.text
            identifier = created.json()["data"]["id"]
            assert created.json()["data"]["state"]["status"] == "queued"
            assert not client.get(f"/api/v1/agent-v2/runs/{identifier}/coverage").json()["data"]["initialized"]
            with factory.begin() as session:
                run_baseline_batch(session, UUID(identifier), LocalRepositoryGateway(session, storage), baseline_model("simulation"), 1)
            first = client.get(f"/api/v1/agent-v2/runs/{identifier}/coverage-files", params={"limit": 1}).json()["data"]
            second = client.get(f"/api/v1/agent-v2/runs/{identifier}/coverage-files", params={"after": first[0]["ordinal"]}).json()["data"]
            assert len(first) == len(second) == 1 and first[0]["id"] != second[0]["id"]
            units = client.get(f"/api/v1/agent-v2/runs/{identifier}/audit-units", params={"file_id": first[0]["id"], "limit": 1})
            assert units.status_code == 200 and units.json()["data"]
            assert client.get(f"/api/v1/agent-v2/runs/{identifier}/audit-units", params={"file_id": str(uuid4())}).status_code == 404
            assert client.post("/api/v1/agent-v2/baseline-runs", json={"threat_model_version_id": str(threat.version_id), "execution_mode": "model"}).status_code == 503
            assert client.post("/api/v1/agent-v2/baseline-runs", json={"threat_model_version_id": str(threat.version_id), "finding_status": "false_positive"}).status_code == 422
    finally:
        app.dependency_overrides.clear()


def test_simulation_cli_runs_with_v1_and_new_scans_blocked(repository):
    factory, storage, _, _, _, database = repository
    _, _, threat = prepare_baseline(repository, {"low.py": "value = 1\n"})
    identifier = create(repository, threat, baseline_model("simulation"))
    program = """
import importlib.abc, sys
class BlockV1(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'app.agent' or fullname.startswith('app.agent.'):
            raise AssertionError('V1 dependency')
sys.meta_path.insert(0, BlockV1())
from app.analysis.parsing import AstParser
def forbidden(*args):
    raise AssertionError('R3 reparsed source')
AstParser.parse = forbidden
from app.agent_v2.cli import main
sys.argv = ['r3', sys.argv[1]]
raise SystemExit(main())
"""
    response = subprocess.run([sys.executable, "-c", program, identifier], cwd=Path(__file__).resolve().parents[2],
        env={**os.environ, "AUDIT_DATABASE_URL": f"sqlite:///{database}", "AUDIT_STORAGE_ROOT": str(storage.root),
             "AUDIT_AGENT_V2_ENABLED": "true"}, capture_output=True, text=True, timeout=30)
    assert response.returncode == 0, response.stdout + response.stderr
    state = json.loads(response.stdout)
    assert state["result"]["simulation"] and not state["result"]["payload"]["metrics"]["baseline_complete"]
