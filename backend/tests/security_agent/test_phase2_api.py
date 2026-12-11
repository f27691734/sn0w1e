import json
from uuid import uuid4
from sqlalchemy import select
from app.security_agent.models import WorkItem
from phase1_fixtures import project, start_phase1
from phase2_fixtures import wire_phase2
from helpers import drain
from test_security_api import client as _client_fixture, archive

client = _client_fixture


def test_upload_runs_phase1_to_phase2_and_both_artifact_manifests_remain_readable(
    repository, client
):
    result = client.post(
        "/api/v1/security-agent/uploads",
        data={"project_name": "Phase 2", "execution_scope":"threat_surface"},
        files={"archive": ("demo.zip", archive(), "application/zip")},
    )
    data = result.json()["data"]
    identifier = data["id"]
    assert (
        data["state"]["request"]["execution_kind"] == "threat_surface"
        and not data["requires_static_scan"]
    )
    from app.security_agent.gateways.model_gateway import configured_model
    from app.security_agent.core.config import ExecutionPolicy

    state = drain(
        repository,
        identifier,
        configured_model("simulation", ExecutionPolicy()),
        count=256,
    )
    assert state.status == "phase_2_completed", state.error_code
    prefix = "/api/v1/security-agent/operations/" + identifier
    detail = client.get(prefix).json()["data"]
    assert (
        detail["stage_completed"]
        and detail["threat_tasks"]["complete"] == detail["threat_tasks"]["total"]
    )
    assert client.get(prefix + "/phase-1").json()["data"]["stage_completed"]
    assert client.get(prefix + "/phase-1/files").status_code == 200
    assert client.get(prefix + "/phase-2").json()["data"]["stage_completed"]
    assert client.get(prefix + "/phase-2/tasks").json()["data"]["items"]
    for phase in (1, 2):
        response = client.get(prefix + "/manifest", params={"phase": phase})
        assert response.status_code == 200, response.text
        assert response.json()["data"]["manifest"]["phase"] == phase
    model = client.get(prefix + "/phase-2").json()["data"]["model"]
    evidence = client.get(prefix + "/phase-2/evidence/" + model["evidence_ids"][0])
    assert (
        evidence.status_code == 200 and evidence.headers["cache-control"] == "no-store"
    )
    assert evidence.json()["data"]["verification_scope"] == "snapshot_metadata_only"
    assert client.get(prefix + "/phase-2/evidence/" + str(uuid4())).status_code == 409


def test_failed_interface_task_is_isolated_and_retry_keeps_other_results_and_budget(
    repository, client
):
    repository = project(
        repository,
        {
            f"Api{i}.java": f"public class Api{i} {{ public void entry{i}() {{}} }}"
            for i in range(12)
        },
    )
    failed = []

    def mutate(result, initial, messages):
        if initial["phase"] == 2 and initial.get("task") and not result.tool_calls:
            if not failed:
                failed.append(initial["task"]["task_id"])
            if initial["task"]["task_id"] == failed[0]:
                value = json.loads(result.content)
                value["surfaces"][0]["assessment"]["evidence_ids"] = [str(uuid4())]
                return result.model_copy(update={"content": json.dumps(value)})
        return result

    model, _ = wire_phase2(mutator=mutate)
    identifier, _ = start_phase1(repository, model)
    assert drain(repository, identifier, model, count=256).status == "phase_1_completed"
    prefix = "/api/v1/security-agent/operations/" + identifier
    assert client.post(prefix + "/phase-2").status_code == 202
    state = drain(repository, identifier, model, count=512)
    assert state.status == "paused" and state.error_code == "threat_tasks_incomplete", (
        state.model_dump()
    )
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 2
            )
        )
        before = {
            row["id"]: row
            for row in work.threat_state["tasks"]
            if row["status"] == "complete"
        }
        bad = next(
            row for row in work.threat_state["tasks"] if row["status"] == "failed"
        )
        assert before and not work.threat_state["model_ref"]
    assert (
        client.post(prefix + "/control", json={"action": "resume"}).status_code == 409
    )
    assert (
        client.post(prefix + "/phase-2/tasks/" + str(uuid4()) + "/retry").status_code
        == 404
    )
    assert (
        client.post(prefix + "/phase-2/tasks/" + failed[0] + "/retry").status_code
        == 202
    )
    fresh, _ = wire_phase2()
    result = drain(repository, identifier, fresh, count=512)
    assert result.status == "phase_2_completed", result.model_dump()
    assert result.model_attempts > state.model_attempts
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 2
            )
        )
        after = {row["id"]: row for row in work.threat_state["tasks"]}
        assert all(after[key] == value for key, value in before.items())
        assert after[bad["id"]]["session_id"] != bad["session_id"]
        assert after[bad["id"]]["model_attempts"] > bad["model_attempts"]
