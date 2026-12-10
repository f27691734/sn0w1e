"""0007 → 0008 → 0007 preserves every legacy row, including V1 history."""
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID, uuid4

import pytest
from sqlalchemy import MetaData, create_engine, inspect, select, text
from sqlalchemy.orm import sessionmaker

from app.agent_v2.contracts import R0Input
from app.agent_v2.gateways.model import ModelGateway
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.service import create_run, simulate_run
from app.models import (AgentAssessment, AgentEvent, AgentRun, AgentTrace, AuditLog, Finding,
                        FindingEvidence, FindingReview, Project, Report, RepositorySnapshot, ScanJob)
from app.storage import LocalStorage


BACKEND = Path(__file__).resolve().parents[2]
TARGETS = ["sqlite"] + (["postgresql"] if os.getenv("AUDIT_V2_TEST_DATABASE_URL") else [])


def legacy_rows(engine, names):
    metadata = MetaData()
    metadata.reflect(bind=engine, only=names)
    with engine.connect() as connection:
        return {name: connection.execute(select(metadata.tables[name]).order_by(*metadata.tables[name].primary_key.columns)).all()
                for name in names}


@pytest.mark.parametrize("target", TARGETS)
def test_incremental_migration_and_downgrade_preserve_all_legacy_rows(tmp_path, target):
    url = f"sqlite:///{tmp_path / 'upgrade.db'}" if target == "sqlite" else os.environ["AUDIT_V2_TEST_DATABASE_URL"]
    engine = create_engine(url)
    assert inspect(engine).get_table_names() == [], "Use an empty disposable test database only."
    environment = {**os.environ, "AUDIT_DATABASE_URL": url}
    def migrate(command, revision=None):
        result = subprocess.run([sys.executable, "-m", "alembic", command, *([revision] if revision else [])],
            cwd=BACKEND, env=environment, capture_output=True, text=True, timeout=40)
        assert result.returncode == 0, result.stdout + result.stderr
    migrate("upgrade", "0007")
    factory = sessionmaker(engine, expire_on_commit=False)
    with factory.begin() as session:
        project = Project(name="Historical project")
        session.add(project); session.flush()
        snapshot = RepositorySnapshot(project_id=project.id, storage_key="historical.zip", sha256="a" * 64, size_bytes=1)
        session.add(snapshot); session.flush()
        job = ScanJob(snapshot_id=snapshot.id, status="completed", progress=100, scanner="static", standards=True, discovery=True)
        session.add(job); session.flush()
        finding = Finding(job_id=job.id, finding_type="command_injection", engine="semgrep", severity="high", confidence=.7,
            status="confirmed", title="Human confirmed", description="Keep", recommendation="Keep", file_path="main.py", line=1)
        session.add(finding); session.flush()
        session.add_all([FindingReview(finding_id=finding.id, status="confirmed", note="Human decision"),
            FindingEvidence(finding_id=finding.id, file_path="main.py", line=1, snippet="original evidence"),
            AuditLog(job_id=job.id, event="finding_reviewed", message="historical event"),
            Report(job_id=job.id, status="completed", options={}, storage_key="old-report", artifacts={"json": {"sha256": "b" * 64}})])
        old = AgentRun(job_id=job.id, status="completed", mode="both", provider="mock", model="old-model",
            max_candidates=8, context_budget=24000, summary="Old result", trace_enabled=True)
        session.add(old); session.flush()
        session.add_all([AgentAssessment(run_id=old.id, candidate_id=str(uuid4()), finding_id=finding.id,
            verdict="needs_review", severity="high", confidence=.5, rationale="Keep", recommendation="Keep", evidence=[], evidence_complete=False),
            AgentEvent(run_id=old.id, event="completed", message="Keep old event"),
            AgentTrace(run_id=old.id, kind="final_result", payload={"summary": "Keep old trace"}, payload_bytes=32)])
    names = sorted(set(inspect(engine).get_table_names()) - {"alembic_version"})
    before = legacy_rows(engine, names)
    migrate("upgrade", "0008")
    assert set(inspect(engine).get_table_names()) - set(names) - {"alembic_version"} == {
        "agent_v2_runs", "agent_v2_evidence", "agent_v2_events"}
    assert legacy_rows(engine, names) == before
    # Exercise the actual upgraded store, not only metadata.create_all().
    with factory.begin() as session:
        gateway = LocalRepositoryGateway(session, LocalStorage(tmp_path / "uploads"))
        run = create_run(session, gateway, R0Input(snapshot_id=UUID(snapshot.id)))
        simulate_run(session, UUID(run.id), gateway, ModelGateway())
        assert run.status == "completed"
    assert legacy_rows(engine, names) == before
    migrate("downgrade", "0007")
    assert legacy_rows(engine, names) == before
    assert not any(name.startswith("agent_v2_") for name in inspect(engine).get_table_names())
    migrate("upgrade", "head")
    migrate("check")
    with engine.connect() as connection:
        if target == "sqlite":
            assert connection.exec_driver_sql("PRAGMA foreign_key_check").all() == []
        assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0014"
    engine.dispose()
