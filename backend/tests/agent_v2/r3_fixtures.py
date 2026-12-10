from uuid import UUID

import httpx
from sqlalchemy import select

from app.agent_v2.baseline.contracts import BaselineInput, BaselineModelInput, CheckId, ModelIdentity, UnitOutput
from app.agent_v2.baseline.service import create_baseline_run, run_baseline_batch
from app.agent_v2.gateways.baseline_model import BaselineModelGateway
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.models import ThreatModelVersion
from app.llm.adapter import OpenAIAdapter
from app.llm.config import LLMSettings
from r2_fixtures import prepare_profile
from test_r2_model import execute


def prepare_baseline(repository, files, language="Python", indexed=True):
    factory, storage, *_ = repository
    snapshot, profile = prepare_profile(repository, files, language, indexed=indexed)
    with factory.begin() as session:
        _, threat = execute(session, storage, profile.id)
    return snapshot, profile, threat


def real_gateway(handler=None):
    calls = []
    def respond(request):
        import json
        assert request.headers["authorization"] == "Bearer test-only-r3-key"
        payload = json.loads(request.content)
        assert not payload.get("tools") and payload["stream"] is False
        stage = BaselineModelInput.model_validate_json(payload["messages"][1]["content"])
        calls.append(stage)
        if handler:
            return handler(stage, request)
        result = UnitOutput(run_id=stage.run_id, unit_id=stage.unit_id, simulation=False, checks=[{
            "check_id": check, "assessment": "no_issue_observed", "rationale": "HTTP protocol fixture only.",
            "evidence_id": stage.evidence_id} for check in CheckId])
        return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": result.model_dump_json()}}]})
    config = LLMSettings(provider="openai", base_url="https://fixture.invalid/v1", model="r3-protocol-fixture", api_key="test-only-r3-key")
    identity = ModelIdentity(provider="openai", model=config.model, config_digest="a" * 64, simulation=False)
    return BaselineModelGateway(identity, OpenAIAdapter(config, httpx.MockTransport(respond))), calls


def create(repository, threat, gateway, **options):
    factory, storage, *_ = repository
    with factory.begin() as session:
        row = create_baseline_run(session, LocalRepositoryGateway(session, storage), gateway,
            BaselineInput(threat_model_version_id=threat.version_id, execution_mode="simulation" if gateway.identity.simulation else "model", **options))
    return row.id


def batch(repository, identifier, gateway, batch_units=100):
    factory, storage, *_ = repository
    with factory.begin() as session:
        return run_baseline_batch(session, UUID(identifier), LocalRepositoryGateway(session, storage), gateway, batch_units)
