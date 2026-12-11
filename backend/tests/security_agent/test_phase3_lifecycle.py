import json
from uuid import uuid4
from sqlalchemy import select
from app.security_agent.core.operation import control
from app.security_agent.core.orchestrator import step
from app.security_agent.models import WorkItem, ArtifactRecord
from app.security_agent.gateways.model_gateway import configured_model
from app.security_agent.core.config import ExecutionPolicy
from phase1_fixtures import project
from phase3_fixtures import wire_phase3
from test_phase3_pipeline import start_phase3
from test_security_api import client as _client_fixture, archive
from helpers import drain

client = _client_fixture


def test_new_upload_defaults_to_three_stages_and_keeps_upstream_views(
    repository, client
):
    response = client.post(
        "/api/v1/security-agent/uploads",
        data={
            "project_name": "Three stages",
            "execution_mode": "simulation",
            "auxiliary_static": "false",
        },
        files={"archive": ("demo.zip", archive())},
    )
    assert response.status_code == 202, response.text
    data = response.json()["data"]
    identifier = data["id"]
    assert (
        data["state"]["request"]["execution_kind"] == "full_audit"
        and not data["requires_static_scan"]
    )
    model = configured_model("simulation", ExecutionPolicy())
    result = drain(repository, identifier, model, count=1000)
    assert result.status == "phase_3_completed", result.model_dump()
    prefix = "/api/v1/security-agent/operations/" + identifier
    for phase in (1, 2, 3):
        assert client.get(prefix + f"/phase-{phase}").status_code == 200
        manifest = client.get(prefix + "/manifest", params={"phase": phase})
        assert manifest.status_code == 200, manifest.text
        assert manifest.json()["data"]["manifest"]["phase"] == phase
    summary = client.get(prefix + "/phase-3").json()["data"]["summary"]
    assert (
        summary["files_reviewed"] == summary["code_files"]
        and summary["phase_completed"]
    )
    coverage = client.get(prefix + "/phase-3/coverage?limit=1")
    assert (
        coverage.status_code == 200 and coverage.headers["cache-control"] == "no-store"
    )
    assert client.get(prefix + "/phase-3/tasks").json()["data"]["items"]
    assert not client.get(prefix + "/phase-3/candidates").json()["data"]["items"]
    assert client.get(prefix + "/phase-3/candidates/" + str(uuid4())).status_code == 404
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 3
            )
        )
        assert work.audit_state["context_archives"]
        ids = list(work.audit_state["evidence"])
        evidence = client.get(prefix + "/phase-3/evidence/" + ids[0])
        assert evidence.status_code == 200
        assert (
            evidence.json()["data"]["verification_status"]
            == "verified_snapshot_content"
        )
    assert client.get(prefix + "/phase-3/evidence/" + str(uuid4())).status_code == 409


def test_failed_task_is_isolated_and_exact_retry_preserves_other_results_and_budget(
    repository, client
):
    repository = project(
        repository,
        {"a.py": "def one(x):\n return x\n", "b.py": "def two(x):\n return x\n"},
    )
    selected = []

    def mutate(result, initial, messages):
        if initial["phase"] == 3 and initial.get("task") and not result.tool_calls:
            if not selected:
                selected.append(initial["task"]["task_id"])
            if initial["task"]["task_id"] == selected[0]:
                data = json.loads(result.content)
                data["evidence_ids"] = [str(uuid4())]
                return result.model_copy(update={"content": json.dumps(data)})
        return result

    model, _ = wire_phase3(mutator=mutate)
    identifier, _ = start_phase3(repository, model)
    state = drain(repository, identifier, model, count=1000)
    assert state.status == "paused" and state.error_code == "audit_tasks_incomplete", (
        state.model_dump()
    )
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 3
            )
        )
        successful = {
            t["id"]: t for t in work.audit_state["tasks"] if t["status"] == "complete"
        }
        old = next(t for t in work.audit_state["tasks"] if t["status"] == "failed")
        assert successful and work.audit_state["bundle_ref"] is None
    prefix = "/api/v1/security-agent/operations/" + identifier
    assert (
        client.post(prefix + "/control", json={"action": "resume"}).status_code == 409
    )
    assert (
        client.post(prefix + "/phase-3/tasks/" + str(uuid4()) + "/retry").status_code
        == 404
    )
    assert (
        client.post(prefix + "/phase-3/tasks/" + selected[0] + "/retry").status_code
        == 202
    )
    fresh, _ = wire_phase3()
    after = drain(repository, identifier, fresh, count=1000)
    assert after.status == "phase_3_completed", after.model_dump()
    assert after.model_attempts > state.model_attempts
    with repository[0]() as session:
        tasks = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 3
            )
        ).audit_state["tasks"]
        values = {t["id"]: t for t in tasks}
        assert all(values[key] == value for key, value in successful.items())
        assert (
            values[old["id"]]["session_id"] != old["session_id"]
            and values[old["id"]]["model_attempts"] > old["model_attempts"]
        )


def test_pause_resume_child_checkpoint_and_compacted_main_are_durable(repository):
    identifier, model = start_phase3(repository)
    for _ in range(200):
        step(repository[0], identifier, repository[1], model)
        with repository[0]() as session:
            before = session.scalar(
                select(WorkItem).where(
                    WorkItem.operation_id == identifier, WorkItem.phase == 3
                )
            ).audit_state
        if before.get("task_checkpoint"):
            break
    else:
        raise AssertionError("Task checkpoint not reached")
    with repository[0].begin() as session:
        control(session, identifier, "pause")
    assert step(repository[0], identifier, repository[1], model).status == "paused"
    with repository[0].begin() as session:
        control(session, identifier, "resume")
    result = drain(repository, identifier, model, count=1000)
    assert result.status == "phase_3_completed", result.model_dump()
    with repository[0]() as session:
        after = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 3
            )
        ).audit_state
        assert (
            before["input_ref"] == after["input_ref"]
            and before["tasks"][0]["session_id"] == after["tasks"][0]["session_id"]
        )
        assert after["context_archives"] and after["resumed_main"]


def test_unreadable_utf8_records_explicit_gap_and_requires_explicit_gap_finalization(
    repository, client
):
    repository = project(
        repository, {"broken.py": b"\xff\xfe\x00", "safe.py": "def ok():\n return 1\n"}
    )
    identifier, model = start_phase3(repository)
    state = drain(repository, identifier, model, count=1000)
    assert state.status == "paused" and state.error_code == "audit_tasks_incomplete"
    prefix = "/api/v1/security-agent/operations/" + identifier
    rows = client.get(prefix + "/phase-3/coverage").json()["data"]["items"]
    gaps = client.get(prefix + "/phase-3/gaps")
    assert gaps.status_code == 200 and gaps.headers["Cache-Control"] == "no-store"
    broken_gaps = [
        item
        for item in gaps.json()["data"]["items"]
        if item["target"].startswith("broken.py")
    ]
    assert broken_gaps and all(
        {
            "gap_id",
            "target",
            "gap_type",
            "reason",
            "impact",
            "retryable",
            "resolution_status",
        }
        <= item.keys()
        for item in broken_gaps
    )
    broken = next(r for r in rows if r["path"] == "broken.py")
    assert (
        broken["status"] == "failed"
        and broken["failure_reasons"]
        and broken["attempted_methods"]
        and broken["reviewed_bytes"] == 0
    )
    assert client.post(prefix + "/phase-3/finalize-with-gaps").status_code == 202
    finished = drain(repository, identifier, model, count=1000)
    assert finished.status == "phase_3_completed_with_gaps", finished.model_dump()
    assert client.get(prefix + "/phase-3").json()["data"]["has_coverage_gaps"]
    with repository[0]() as session:
        assert (
            len(
                session.scalars(
                    select(ArtifactRecord).where(
                        ArtifactRecord.operation_id == identifier,
                        ArtifactRecord.phase == 3,
                    )
                ).all()
            )
            == 5
        )
