import json
from uuid import uuid4

import httpx

from app.llm.adapter import OpenAIAdapter
from app.llm.config import LLMSettings
from app.security_agent.core.operation import create
from app.security_agent.core.orchestrator import step
from app.security_agent.core.state import OperationRequest
from app.security_agent.gateways.model_gateway import ModelGateway, configured_model
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from app.security_agent.schemas.common import ModelIdentity


def wire_model(mutator=None, protocol="native", status_sequence=()):
    requests = []
    statuses = list(status_sequence)
    credential = 'fixture-key-"escaped"-test'
    def respond(request):
        assert request.headers["authorization"] == "Bearer " + credential
        payload = json.loads(request.content)
        requests.append(payload)
        if statuses:
            status = statuses.pop(0)
            if status != 200:
                return httpx.Response(status, text="redacted failure body")
        messages = payload["messages"]
        initial = json.loads(next(item["content"] for item in messages if item["role"] == "user"))
        results = [json.loads(item["content"]) for item in messages if item["role"] == "tool"]
        calls = None
        if not results:
            calls = [{"name": "list_repository_files", "arguments": {"limit": 20}}]
        elif len(results) == 1:
            file_id = results[0]["data"]["items"][0]["file_id"]
            calls = [{"name": "get_file_metadata", "arguments": {"file_id": file_id}}]
        else:
            output = {"operation_id": initial["operation_id"], "session_id": initial["session_id"], "phase": initial["phase"],
                "simulation": False, "artifact_paths": ["stages/phase-1/project-profile.md"]}
        if protocol == "json_actions":
            content = {"action": "tools", "calls": calls} if calls else {"action": "submit_artifacts", "submission": output}
            message = {"content": json.dumps(content, ensure_ascii=False)}
        elif calls:
            message = {"content": None, "tool_calls": [{"id": "wire-" + uuid4().hex, "type": "function", "function": {
                "name": item["name"], "arguments": json.dumps(item["arguments"])}} for item in calls]}
        else:
            message = {"content": json.dumps(output)}
        if mutator:
            message = mutator(message, initial, results)
        return httpx.Response(200, json={"choices": [{"finish_reason": "tool_calls" if message.get("tool_calls") else "stop", "message": message}],
            "usage": {"prompt_tokens": 123, "completion_tokens": 45}})
    config = LLMSettings(provider="openai", base_url="https://protocol-fixture.invalid/v1", model="core-wire-fixture", api_key=credential)
    model = ModelGateway(ModelIdentity(provider="openai", model=config.model, simulation=False, configuration_hash="a"*64),
        OpenAIAdapter(config, httpx.MockTransport(respond)), protocol)
    return model, requests


def start(repository, model=None, **policy):
    factory, storage, snapshot = repository
    request = OperationRequest(snapshot_id=snapshot.id, execution_kind="core_probe", execution_mode="model" if model and not model.identity.simulation else "simulation", policy=policy)
    model = model or configured_model(request.execution_mode, request.policy)
    with factory.begin() as session:
        row = create(session, RepositoryGateway(session, storage), model, request)
    return row.id, model


def drain(repository, identifier, model, count=64):
    for _ in range(count):
        state = step(repository[0], identifier, repository[1], model)
        if state.status not in {"queued", "running"}:
            return state
    raise AssertionError("Core did not stop within its iteration budget")
