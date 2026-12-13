"""Full application upload budget regression, using the explicit model simulator."""
from io import BytesIO
from zipfile import ZipFile

from app.security_agent.gateways.model_gateway import configured_model
from app.security_agent.core.state import OperationRequest
from helpers import drain
from test_security_api import client as _client

client = _client


def test_hundred_java_files_complete_at_web_budget(repository, client):
    archive = BytesIO()
    with ZipFile(archive, "w") as bundle:
        for i in range(100):
            bundle.writestr(
                f"src/example/Value{i}.java",
                f"package example;\npublic class Value{i} {{ public int value() {{ return {i}; }} }}\n",
            )
    created = client.post(
        "/api/v1/security-agent/uploads",
        files={"archive": ("sample.zip", archive.getvalue(), "application/zip")},
        data={"project_name": "Example", "execution_mode": "simulation"},
    )
    assert created.status_code == 202
    data = created.json()["data"]
    request = OperationRequest.model_validate(data["state"]["request"])
    assert request.policy.context_bytes == 128000
    assert request.policy.auxiliary_static and not request.policy.trace_enabled
    model = configured_model(request.execution_mode, request.policy)
    result = drain(repository, data["id"], model, count=4096)
    assert result.status == "phase_3_completed", (result.phase, result.error_code)
    prefix = "/api/v1/security-agent/operations/" + data["id"]
    summary = client.get(prefix + "/phase-3").json()["data"]["summary"]
    assert summary["files_reviewed"] == summary["code_files"] == 100
    assert summary["reviewed_bytes"] == summary["code_bytes"]
    events = []
    while True:
        after = events[-1]["id"] if events else 0
        page = client.get(prefix + "/events", params={"after": after, "limit": 100}).json()["data"]
        events.extend(page["entries"])
        if page["next_after"] is None:
            break
        assert events[-1]["id"] > after
    assert len(events) > 100
    assert any(e["kind"] == "context_compacted" for e in events)
    assert not any(e["kind"] == "tool_returned" and e["payload"]["status"] == "truncated" for e in events)
    for phase in (1, 2, 3):
        counts = [e["payload"]["iteration"] for e in events if
                  e["phase"] == phase and e["kind"] == "checkpoint_saved" and e["payload"]["has_model_turn"]]
        assert counts and min(counts) > 0
