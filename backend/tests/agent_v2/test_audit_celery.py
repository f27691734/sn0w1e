"""Actual Celery prefork/Beat + Redis + PostgreSQL smoke, on test services only."""
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import uuid4

from celery import Celery
import pytest
from sqlalchemy import select

from app.agent_v2.models import AuditRun, AuditTask, AuditReport
from app.agent_v2.service import read_state
from test_audit_postgres import pg_repository
from test_project_audit import start


TARGETS = [os.environ["AUDIT_V2_R7_TEST_DATABASE_URL"]] if os.getenv("AUDIT_V2_R7_TEST_DATABASE_URL") and os.getenv("AUDIT_V2_R7_REDIS_URL") else []


@pytest.mark.parametrize("pg_repository", TARGETS, indirect=True)
def test_real_celery_redis_dispatch_and_sweep_recover_queued_audit(pg_repository, tmp_path):
    factory, storage, *_ = pg_repository
    identifier, _ = start(pg_repository, {"api.py": "def first(x):\n return x + 1\n", "other.py": "def second(x):\n return x + 2\n"})
    broker = os.environ["AUDIT_V2_R7_REDIS_URL"]
    environment = {**os.environ, "AUDIT_DATABASE_URL": factory.audit_test_url, "CELERY_BROKER_URL": broker,
        "AUDIT_AGENT_V2_ENABLED": "true", "AUDIT_STORAGE_ROOT": str(storage.root), "AUDIT_REPORT_ROOT": str(tmp_path / "reports"),
        "AUDIT_LLM_PROVIDER": "mock", "LANGSMITH_TRACING": "false", "LANGCHAIN_TRACING_V2": "false"}
    client = Celery("r7-test", broker=broker)
    node = "r7-integration-" + uuid4().hex[:8] + "@test"
    log_path = tmp_path / "celery.log"
    with log_path.open("w") as log:
        process = subprocess.Popen([sys.executable, "-m", "celery", "-A", "app.worker:celery", "worker", "-Q", "agent",
            "--concurrency=2", "--beat", "--schedule=" + str(tmp_path / "beat.db"), "--without-gossip", "--without-mingle",
            "--without-heartbeat", "--loglevel=WARNING", "--hostname=" + node], cwd=Path(__file__).resolve().parents[2],
            env=environment, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                assert process.poll() is None, log_path.read_text()
                if client.control.ping(destination=[node], timeout=1):
                    break
            else:
                pytest.fail("Celery worker did not become ready: " + log_path.read_text())
            # The accepted audit has deliberately never been dispatched. A real
            # sweep message must recover it and enqueue professional step tasks.
            client.send_task("audit.v2.sweep", queue="agent")
            deadline = time.monotonic() + 40
            state = None
            while time.monotonic() < deadline:
                with factory() as session:
                    state = read_state(session.get(AuditRun, identifier))
                if state.status in {"completed", "incomplete", "failed"}:
                    break
                assert process.poll() is None, log_path.read_text()
                time.sleep(.25)
            with factory() as session:
                tasks = [(row.kind, row.status, row.error_code) for row in session.scalars(select(AuditTask).where(AuditTask.run_id == identifier))]
                assert state.status == "completed", (state.model_dump(), tasks, log_path.read_text())
                assert {row.kind for row in session.scalars(select(AuditReport).where(AuditReport.run_id == identifier))} == {"vulnerability", "compliance"}
                assert all(status == "completed" for _, status, _ in tasks)
        finally:
            client.close()
            process.terminate()
            try:
                process.wait(timeout=12)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait(timeout=5)
