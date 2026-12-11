from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import os
from pathlib import Path
import subprocess
import sys
from threading import Event
import time
from uuid import uuid4
from celery import Celery
import pytest
from sqlalchemy import select
from app.security_agent.core.operation import claim, control, read, utcnow, create
from app.security_agent.core.orchestrator import execute
from app.security_agent.core.state import OperationRequest
from app.security_agent.gateways.model_gateway import configured_model
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from app.security_agent.gateways.code_gateway import CodeGateway
from app.security_agent.models import Operation, WorkItem, ArtifactRecord
from app.security_agent.artifacts.store import ArtifactStore
from test_postgres_queue import core_pg_repository as _pg_fixture, TARGETS
from test_phase3_pipeline import start_phase3
from helpers import drain

core_pg_repository = _pg_fixture


@pytest.mark.parametrize("core_pg_repository", TARGETS, indirect=True)
@pytest.mark.parametrize("interrupt", ["cancel", "lease_expiry"])
def test_stale_phase3_indexing_rolls_back_documents_and_frozen_state(
    core_pg_repository, monkeypatch, interrupt
):
    repository = core_pg_repository
    identifier, model = start_phase3(repository)
    entered, released = Event(), Event()
    original = CodeGateway.collect

    def blocked(self, *args):
        value = original(self, *args)
        entered.set()
        assert released.wait(15)
        return value

    monkeypatch.setattr(CodeGateway, "collect", blocked)
    with repository[0].begin() as session:
        old = claim(session, identifier)
    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(execute, repository[0], old, repository[1], model)
        assert entered.wait(15)
        with repository[0].begin() as session:
            if interrupt == "cancel":
                control(session, identifier, "cancel")
            else:
                session.get(WorkItem, old.work_id).lease_until = utcnow() - timedelta(
                    seconds=1
                )
        if interrupt == "lease_expiry":
            with repository[0].begin() as session:
                new = claim(session, identifier)
        released.set()
        future.result(timeout=15)
    with repository[0]() as session:
        work = session.get(WorkItem, old.work_id)
        assert work.audit_state == {} and not work.checkpoint
        if interrupt == "cancel":
            assert work.status == "cancelled"
        else:
            assert work.owner == new.owner
    assert not list((ArtifactStore().root / identifier).glob("audit-input/*.json"))
    monkeypatch.setattr(CodeGateway, "collect", original)
    if interrupt == "lease_expiry":
        execute(repository[0], new, repository[1], model)
        result = drain(repository, identifier, model, count=1000)
        assert result.status == "phase_3_completed", result.model_dump()


@pytest.mark.parametrize("core_pg_repository", TARGETS, indirect=True)
def test_three_stages_complete_in_real_independent_celery_process_postgres_redis(
    core_pg_repository, tmp_path
):
    repository = core_pg_repository
    request = OperationRequest(
        snapshot_id=repository[2].id,
        execution_kind="full_audit",
        policy={
            "auxiliary_static": False,
            "max_model_attempts": 1024,
            "max_iterations": 128,
            "context_bytes": 128000,
        },
    )
    model = configured_model("simulation", request.policy)
    with repository[0].begin() as session:
        row = create(session, RepositoryGateway(session, repository[1]), model, request)
    identifier = row.id
    broker = os.environ["SECURITY_AGENT_TEST_REDIS_URL"]
    node = "phase3-" + uuid4().hex[:8] + "@test"
    environment = {
        **os.environ,
        "AUDIT_DATABASE_URL": repository[0].core_url,
        "CELERY_BROKER_URL": broker,
        "AUDIT_SECURITY_AGENT_ENABLED": "true",
        "AUDIT_STORAGE_ROOT": str(repository[1].root),
        "AUDIT_LLM_PROVIDER": "mock",
        "LANGSMITH_TRACING": "false",
        "LANGCHAIN_TRACING_V2": "false",
    }
    client = Celery("phase3-integration", broker=broker)
    log_path = tmp_path / "worker.log"
    with log_path.open("w") as log:
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "celery",
                "-A",
                "app.security_agent.worker:celery",
                "worker",
                "-Q",
                "security-agent",
                "--concurrency=2",
                "--without-gossip",
                "--without-mingle",
                "--without-heartbeat",
                "--loglevel=WARNING",
                "--hostname=" + node,
            ],
            cwd=Path(__file__).resolve().parents[2],
            env=environment,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                assert process.poll() is None, log_path.read_text()
                if client.control.ping(destination=[node], timeout=1):
                    break
            else:
                pytest.fail(log_path.read_text())
            client.send_task("audit.security_agent.recover", queue="security-agent")
            deadline = time.monotonic() + 85
            while time.monotonic() < deadline:
                with repository[0]() as session:
                    state = read(session.get(Operation, identifier))
                if state.status not in {
                    "queued",
                    "running",
                    "phase_1_completed",
                    "phase_2_completed",
                }:
                    break
                assert process.poll() is None, log_path.read_text()
                time.sleep(0.1)
            assert state.status == "phase_3_completed", (
                state.model_dump(),
                log_path.read_text(),
            )
            with repository[0]() as session:
                work = session.scalar(
                    select(WorkItem).where(
                        WorkItem.operation_id == identifier, WorkItem.phase == 3
                    )
                )
                assert (
                    work.audit_state["phase_completed"]
                    and work.audit_state["bundle_ref"]
                    and work.audit_state["context_archives"]
                )
                assert (
                    len(
                        session.scalars(
                            select(ArtifactRecord).where(
                                ArtifactRecord.operation_id == identifier
                            )
                        ).all()
                    )
                    == 15
                )
                assert (
                    session.scalar(select(WorkItem).where(WorkItem.phase > 3)) is None
                )
        finally:
            client.close()
            process.terminate()
            try:
                process.wait(timeout=12)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
