from datetime import timedelta
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID

import pytest
from sqlalchemy import select

from app.agent_v2.audit.contracts import TaskCheckpoint
from app.agent_v2.audit.service import TaskProcessor, run_one
from app.agent_v2.audit.tasks import claim, control, finish, utcnow
from app.agent_v2.errors import V2Error
from app.agent_v2.models import AuditRun, AuditTask, AuditClaim, AuditTrace
from app.agent_v2.service import read_state
from test_project_audit import start, drain


def at_investigations(repository, **options):
    identifier, model = start(repository, {"a.py": "def a(x):\n return x + 1\n", "b.py": "def b(x):\n return x + 2\n"}, **options)
    factory, storage, *_ = repository
    processor = TaskProcessor(storage, model)
    for _ in range(20):
        state = run_one(factory, identifier, processor)
        if state.phase == "investigate":
            return identifier, model, processor
    pytest.fail("Project did not reach investigation planning")


def test_native_checkpoint_resumes_in_new_process_with_v1_blocked(repository, tmp_path):
    identifier, model, processor = at_investigations(repository)
    factory, storage, _, _, _, database = repository
    run_one(factory, identifier, processor)
    with factory() as session:
        task = session.scalar(select(AuditTask).where(AuditTask.run_id == identifier, AuditTask.kind == "investigate", AuditTask.checkpoint_revision == 1))
        assert task and task.status == "pending"
        checkpoint = TaskCheckpoint.model_validate(task.checkpoint)
        assert checkpoint.graph["latest"]
        saved = checkpoint.graph["items"][checkpoint.graph["latest"]]["checkpoint"]["channel_values"]["state"]
        assert saved["rounds"] == 1 and saved["tools_used"] == 1 and saved["messages"][-1]["role"] == "tool"
    program = """
import importlib.abc, sys
class NoV1(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'app.agent' or fullname.startswith('app.agent.'):
            raise AssertionError('V2 must not import V1')
sys.meta_path.insert(0, NoV1())
from app.agent_v2.cli import main
sys.argv = ['v2', sys.argv[1], '--drain']
raise SystemExit(main())
"""
    result = subprocess.run([sys.executable, "-c", program, identifier], cwd=Path(__file__).resolve().parents[2],
        env={**os.environ, "AUDIT_AGENT_V2_ENABLED": "true", "AUDIT_DATABASE_URL": f"sqlite:///{database}",
            "AUDIT_STORAGE_ROOT": str(storage.root), "AUDIT_REPORT_ROOT": str(tmp_path / "reports")}, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    state = json.loads(result.stdout)
    assert state["status"] == "completed" and state["result"]["simulation"]
    with factory() as session:
        completed = session.get(AuditTask, task.id)
        assert completed.checkpoint_revision == 2
        assert completed.checkpoint["result"]["simulation"]


def test_expired_lease_is_fenced_and_new_owner_can_commit(repository):
    identifier, model, processor = at_investigations(repository, concurrency=1)
    factory = repository[0]
    with factory.begin() as session:
        old = claim(session, identifier)
    with factory.begin() as session:
        assert claim(session, identifier) is None
    future = utcnow() + timedelta(minutes=5)
    with factory.begin() as session:
        new = claim(session, identifier, clock=lambda: future)
        assert new.task_id == old.task_id and new.generation > old.generation and new.owner != old.owner
    with pytest.raises(V2Error, match="task_lease_lost"):
        with factory.begin() as session:
            finish(session, old, True, TaskCheckpoint(result={"stale": True}), clock=lambda: future)
    with factory.begin() as session:
        finish(session, new, False, TaskCheckpoint(result={"owner": "new"}), clock=lambda: future)
    with factory() as session:
        row = session.get(AuditTask, old.task_id)
        assert row.checkpoint["result"] == {"owner": "new"} and row.checkpoint_revision == 1


def test_pause_resume_cancel_rejects_inflight_output(repository):
    identifier, model, processor = at_investigations(repository)
    factory = repository[0]
    with factory.begin() as session:
        lease = claim(session, identifier)
        control(session, identifier, "pause")
    with factory.begin() as session:
        assert claim(session, identifier) is None
        # A paused run may finish its already in-flight step, then cannot claim.
        finish(session, lease, False, TaskCheckpoint())
        control(session, identifier, "resume")
    with factory.begin() as session:
        lease = claim(session, identifier)
        control(session, identifier, "cancel")
    with pytest.raises(V2Error, match="task_run_stopped"):
        with factory.begin() as session:
            finish(session, lease, True, TaskCheckpoint(result={"late": True}))
    with factory() as session:
        assert session.get(AuditTask, lease.task_id).status == "cancelled"
        assert read_state(session.get(AuditRun, identifier)).status == "cancelled"


def test_expired_recovery_has_bounded_failures_and_does_not_block_other_tasks(repository, tmp_path):
    identifier, model, processor = at_investigations(repository, concurrency=1)
    factory = repository[0]
    current = utcnow()
    first = None
    for _ in range(4):
        with factory.begin() as session:
            lease = claim(session, identifier, clock=lambda: current)
            if lease and first is None:
                first = lease.task_id
        current += timedelta(minutes=5)
    with factory() as session:
        task = session.get(AuditTask, first)
        assert task.status == "failed" and task.error_code == "task_recovery_exhausted"
    state = drain(repository, identifier, model, tmp_path)
    assert state.status == "incomplete" and state.result.tasks_failed == 1
    with factory() as session:
        assert session.scalar(select(AuditClaim).where(AuditClaim.run_id == identifier))


def test_reserved_model_budget_survives_uncommitted_crash(repository, tmp_path):
    identifier, model, processor = at_investigations(repository, investigation_max_calls=1)
    factory = repository[0]
    with factory.begin() as session:
        lease = claim(session, identifier)
    # Nothing is submitted by the vanished process; reservation remains durable.
    with factory() as session:
        assert read_state(session.get(AuditRun, identifier)).model_calls == 1
    future = utcnow() + timedelta(minutes=5)
    with factory.begin() as session:
        assert claim(session, identifier, clock=lambda: future) is None
    state = drain(repository, identifier, model, tmp_path)
    assert state.status == "incomplete" and state.model_calls == 1
    with factory() as session:
        assert not session.scalar(select(AuditClaim).where(AuditClaim.run_id == identifier))


@pytest.mark.parametrize("enabled", [True, False])
def test_trace_switch_and_redaction(repository, tmp_path, enabled):
    from audit_fixtures import protocol_gateway
    from r3_fixtures import real_gateway
    def echo(output, *_):
        output["rationale"] += " test-v2-wire-secret"
        return output
    model, _ = protocol_gateway(echo)
    baseline, _ = real_gateway()
    identifier, _ = start(repository, {"simple.py": "x = 1\n"}, model=model, trace_enabled=enabled)
    state = drain(repository, identifier, model, tmp_path, baseline)
    with repository[0]() as session:
        traces = session.scalars(select(AuditTrace).where(AuditTrace.run_id == identifier)).all()
        assert bool(traces) == enabled
        assert (state.trace_bytes > 0) == enabled
        assert all("test-v2-wire-secret" not in json.dumps(row.payload) for row in traces)
        assert all("test-v2-wire-secret" not in json.dumps(row.claim) for row in session.scalars(select(AuditClaim).where(AuditClaim.run_id == identifier)))
