from copy import deepcopy
from datetime import timedelta
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import func, select

from app.agent_v2.audit.contracts import TaskCheckpoint
from app.agent_v2.audit.progress import progress
from app.agent_v2.audit.service import TaskProcessor, run_one
from app.agent_v2.audit.tasks import add_task, claim, control
from app.agent_v2.baseline.coverage import refresh_file
from app.agent_v2.contracts import EventDetail, EventKind
from app.agent_v2.events import record
from app.agent_v2.models import AuditRun, AuditTask, AuditUnit, CoverageFile, EventRecord
from app.agent_v2.service import read_state
from test_audit_api import client  # Reuse the isolated, no-dispatch API fixture.
from test_audit_runtime import at_investigations
from test_audit_postgres import TARGETS, pg_repository
from test_project_audit import start, drain


def in_baseline(repository):
    identifier, model = start(repository, {"a.py": "private_business_body = 1\n" * 70, "b.py": "b=1\n"})
    factory, storage, *_ = repository
    processor = TaskProcessor(storage, model)
    for _ in range(10):
        state = run_one(factory, identifier, processor)
        if state.phase == "baseline":
            break
    else:
        raise AssertionError("Fixture did not reach baseline")
    run_one(factory, identifier, processor)
    with factory() as session:
        task = session.scalar(select(AuditTask).where(AuditTask.run_id == identifier, AuditTask.kind == "baseline"))
        child = TaskCheckpoint.model_validate(task.checkpoint).child_run_id
    return identifier, str(child)


def test_queued_view_is_read_only_and_does_not_claim_future_work_done(repository, client):
    identifier, _ = start(repository, {"a.py": "x=1\n"})
    with repository[0]() as session:
        before = deepcopy(session.get(AuditRun, identifier).state)
        count = session.scalar(select(func.count()).select_from(EventRecord))
    response = client.get(f"/api/v1/agent-v2/runs/{identifier}/progress")
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    view = response.json()["data"]
    assert view["phase_number"] == 1 and view["coverage"] is None
    assert len(view["phases"]) == 9 and all(phase["status"] == "pending" for phase in view["phases"])
    assert "等待" in view["headline"] and view["next_work"] is None
    with repository[0]() as session:
        assert session.get(AuditRun, identifier).state == before
        assert session.scalar(select(func.count()).select_from(EventRecord)) == count


def test_piece_progress_and_grouped_failure_counts_keep_success_separate(repository, client):
    identifier, child = in_baseline(repository)
    with repository[0].begin() as session:
        file = session.scalar(select(CoverageFile).where(CoverageFile.run_id == child, CoverageFile.path == "a.py"))
        pending = session.scalars(select(AuditUnit).where(AuditUnit.coverage_id == file.id, AuditUnit.status == "pending")).all()
        assert len(pending) == 2
        for unit in pending:
            unit.status, unit.reason = "failed", "baseline_output_scope_invalid"
        session.flush()
        refresh_file(session, file, True)
    view = client.get(f"/api/v1/agent-v2/runs/{identifier}/progress").json()["data"]
    m = view["coverage"]["metrics"]
    assert m["units"] == 4 and m["failed_units"] == 2 and m["pending_units"] == 1
    assert m["reviewed_units"] == 0 and m["simulated_units"] == 1 and m["file_coverage"] == 0
    assert not m["baseline_complete"] and m["failed_files"] == 1
    assert view["phase_number"] == 3 and view["next_work"]["path"] == "b.py"
    assert view["issues"] == [{"phase": "baseline", "source": "unit", "error_code": "baseline_output_scope_invalid",
        "explanation": "模型返回的任务、片段、模拟标记或证据标识与请求不一致", "count": 2, "file_count": 1, "sample_paths": ["a.py"]}]
    assert "private_business_body" not in str(view)


def test_task_counts_include_every_page_and_future_stages_stay_unplanned(repository, client):
    identifier, _, _ = at_investigations(repository)
    with repository[0].begin() as session:
        for index in range(125):
            task = add_task(session, identifier, f"extra-{index}", "investigate")
            task.status = "completed"
        task = add_task(session, identifier, "failed-extra", "investigate")
        task.status, task.error_code = "failed", "audit_model_failed"
    with repository[0].begin() as session:
        assert claim(session, identifier)
    view = client.get(f"/api/v1/agent-v2/runs/{identifier}/progress").json()["data"]
    phases = {phase["key"]: phase for phase in view["phases"]}
    assert phases["investigate"]["tasks"] == {"total": 128, "pending": 1, "running": 1, "completed": 125, "failed": 1, "cancelled": 0}
    assert view["active_work"][0]["path"] in {"a.py", "b.py"}
    assert phases["challenge"]["tasks"]["total"] == 0 and phases["challenge"]["status"] == "pending"
    assert phases["baseline"]["status"] == "completed" and view["phase_number"] == 5


def test_cancel_keeps_progress_but_never_claims_success_or_more_active_work(repository, client):
    identifier, child = in_baseline(repository)
    with repository[0].begin() as session:
        control(session, identifier, "cancel")
    view = client.get(f"/api/v1/agent-v2/runs/{identifier}/progress").json()["data"]
    assert view["status"] == "cancelled" and "已取消" in view["headline"]
    assert view["next_work"] is None and view["active_work"] == []
    assert view["coverage"]["metrics"]["pending_units"] == 3
    assert view["phases"][2]["status"] == "cancelled"
    assert all(phase["status"] == "pending" for phase in view["phases"][3:])
    with repository[0]() as session:
        assert session.get(AuditRun, child) is not None


def test_diagnostics_start_at_latest_include_child_errors_and_page_without_leaks(repository, client):
    identifier, child = in_baseline(repository)
    other, _ = start(repository, {"other.py": "other_private_body=1\n"})
    with repository[0].begin() as session:
        state = read_state(session.get(AuditRun, child))
        unit = session.scalar(select(AuditUnit).join(CoverageFile).where(CoverageFile.run_id == child))
        for _ in range(125):
            record(session, state, EventKind.gateway_failed, EventDetail(operation="baseline_review",
                target_id=unit.id, error_code="baseline_model_failed"))
        record(session, read_state(session.get(AuditRun, other)), EventKind.failed, EventDetail(error_code="other_run_only"))
    path = f"/api/v1/agent-v2/runs/{identifier}/diagnostics"
    first = client.get(path)
    assert first.headers["cache-control"] == "no-store"
    page = first.json()["data"]
    assert len(page["entries"]) == 50
    ids = [item["id"] for item in page["entries"]]
    assert ids == sorted(ids, reverse=True)
    assert page["entries"][0]["error_code"] == "baseline_model_failed"
    assert page["entries"][0]["path"] in {"a.py", "b.py"}
    seen = set(ids)
    while page["next_before"]:
        page = client.get(path, params={"before": page["next_before"]}).json()["data"]
        ids = {item["id"] for item in page["entries"]}
        assert not seen & ids
        assert "other_run_only" not in str(page) and "private_body" not in str(page)
        seen.update(ids)
    assert len(seen) > 125
    assert client.get(path, params={"limit": 101}).status_code == 422
    assert client.get(path, params={"before": 0}).status_code == 422


def test_progress_rejects_non_project_and_missing_run(repository, client):
    identifier, child = in_baseline(repository)
    for endpoint in ("progress", "diagnostics"):
        assert client.get(f"/api/v1/agent-v2/runs/{child}/{endpoint}").status_code == 409
        assert client.get(f"/api/v1/agent-v2/runs/{uuid4()}/{endpoint}").status_code == 404


def test_completed_simulation_and_disabled_reflection_remain_explicit(repository, client, tmp_path):
    identifier, model = start(repository, {"a.py": "x=1\n"}, reflection_enabled=False)
    drain(repository, identifier, model, tmp_path)
    view = client.get(f"/api/v1/agent-v2/runs/{identifier}/progress").json()["data"]
    assert view["phase"] == "done" and view["status"] == "completed" and view["simulation"]
    assert not view["coverage"]["metrics"]["baseline_complete"]
    assert next(phase for phase in view["phases"] if phase["key"] == "reflection")["status"] == "skipped"
    assert view["active_work"] == [] and view["next_work"] is None


def test_terminal_elapsed_is_frozen_and_paused_work_does_not_look_cancelled(repository, client):
    identifier, _ = start(repository, {"a.py": "x=1\n"})
    with repository[0].begin() as session:
        control(session, identifier, "pause")
    with repository[0]() as session:
        row = session.get(AuditRun, identifier)
        paused = progress(session, row)
        assert paused.phases[0].status == "paused" and "可完成并保存" in paused.headline
    with repository[0].begin() as session:
        control(session, identifier, "cancel")
    with repository[0]() as session:
        row = session.get(AuditRun, identifier)
        from app.agent_v2.audit.progress import utc
        first = progress(session, row, clock=lambda: utc(row.updated_at) + timedelta(minutes=1))
        later = progress(session, row, clock=lambda: utc(row.updated_at) + timedelta(hours=1))
        assert first.elapsed_seconds == later.elapsed_seconds and later.idle_seconds > first.idle_seconds


def test_failed_baseline_moves_on_but_stage_and_coverage_remain_incomplete(repository, client):
    from audit_fixtures import protocol_gateway
    from r3_fixtures import real_gateway
    model, _ = protocol_gateway()
    baseline, _ = real_gateway(lambda *_: httpx.Response(200, json={"choices": [
        {"finish_reason": "stop", "message": {"content": "{}"}}]}))
    identifier, _ = start(repository, {"a.py": "a=1\n" * 70, "b.py": "b=1\n"}, model=model)
    processor = TaskProcessor(repository[1], model, baseline_gateway=baseline)
    for _ in range(20):
        state = run_one(repository[0], identifier, processor)
        if state.phase == "investigate":
            break
    else:
        raise AssertionError("Failed fragments blocked unrelated investigation planning")
    view = client.get(f"/api/v1/agent-v2/runs/{identifier}/progress").json()["data"]
    assert view["phases"][2]["status"] == "warning"
    assert view["coverage"]["metrics"]["file_coverage"] == 0
    assert view["coverage"]["metrics"]["failed_units"] == 4
    assert len(view["issues"]) == 1 and view["issues"][0]["count"] == 4 and view["issues"][0]["file_count"] == 2


@pytest.mark.parametrize("pg_repository", TARGETS, indirect=True)
def test_progress_and_diagnostics_queries_work_on_postgresql(pg_repository):
    from app.agent_v2.audit.progress import diagnostics
    identifier, _, _ = at_investigations(pg_repository)
    with pg_repository[0]() as session:
        row = session.get(AuditRun, identifier)
        view = progress(session, row)
        assert view.phase == "investigate" and view.coverage.metrics.simulated_files == 2
        assert view.phases[4].tasks.total == 2 and view.coverage.metrics.file_coverage == 0
        page = diagnostics(session, row, limit=2)
        assert len(page.entries) == 2 and page.next_before
