from io import BytesIO
import hashlib
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID, uuid4
from zipfile import ZipFile

import pytest
from sqlalchemy import MetaData, create_engine, inspect, select
from sqlalchemy.orm import sessionmaker

from app.agent_v2.audit.contracts import AuditInput
from app.agent_v2.audit.service import create_project_audit, run_one, TaskProcessor
from app.agent_v2.gateways.audit_model import audit_model
from app.agent_v2.gateways.report import ReportGateway
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.models import AuditRun
from app.agent_v2.contracts import R0Input
from app.agent_v2.service import create_run
from app.models import Project, RepositorySnapshot, CodeFile, ScanJob, Finding, FindingReview
from app.reports.storage import ReportStorage
from app.storage import LocalStorage

BACKEND = Path(__file__).resolve().parents[2]
TARGETS = ["sqlite"] + (["postgresql"] if os.getenv("AUDIT_V2_R7_TEST_DATABASE_URL") else [])


@pytest.mark.parametrize("previous", ["0007", "0008", "0009", "0010", "0011"])
@pytest.mark.parametrize("target", TARGETS)
def test_r7_cumulative_upgrade_real_runtime_and_data_loss_guard(tmp_path, previous, target):
    base_url = os.environ.get("AUDIT_V2_R7_TEST_DATABASE_URL") if target == "postgresql" else f"sqlite:///{tmp_path / 'cumulative.db'}"
    admin = create_engine(base_url)
    schema = "r7_migration_" + uuid4().hex if target == "postgresql" else None
    if schema:
        with admin.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        engine = create_engine(base_url, connect_args={"options": f"-csearch_path={schema}"})
        url = base_url + ("&" if "?" in base_url else "?") + "options=-csearch_path%3D" + schema
    else:
        engine, url = admin, base_url
    environment = {**os.environ, "AUDIT_DATABASE_URL": url}
    def migrate(action, version=None, succeeds=True):
        result = subprocess.run([sys.executable, "-m", "alembic", action, *([version] if version else [])],
            cwd=BACKEND, env=environment, capture_output=True, text=True, timeout=45)
        assert (result.returncode == 0) == succeeds, result.stdout + result.stderr
        return result
    try:
        migrate("upgrade", previous)
        factory = sessionmaker(engine, expire_on_commit=False)
        storage = LocalStorage(tmp_path / "uploads")
        raw = "def f(value):\n return value + 1\n".encode()
        buffer = BytesIO()
        with ZipFile(buffer, "w") as archive:
            archive.writestr("service.py", raw)
        buffer.seek(0); saved = storage.save(buffer)
        with factory.begin() as session:
            project = Project(name="Existing human-reviewed data")
            session.add(project); session.flush()
            snapshot = RepositorySnapshot(project_id=project.id, storage_key=saved.key, sha256=saved.sha256, size_bytes=saved.size)
            session.add(snapshot); session.flush()
            session.add(CodeFile(snapshot_id=snapshot.id, file_path="service.py", language="Python", size_bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(), line_count=2, parse_status="not_indexed", parse_error_count=0))
            job = ScanJob(snapshot_id=snapshot.id, status="completed", scanner="static", progress=100, standards=True, discovery=True)
            session.add(job); session.flush()
            finding = Finding(job_id=job.id, finding_type="historic", severity="high", confidence=.75, status="confirmed",
                title="Keep human decision", description="Original", recommendation="Original", file_path="service.py", line=1)
            session.add(finding); session.flush()
            session.add(FindingReview(finding_id=finding.id, status="confirmed", note="Keep this review"))
            if previous >= "0008":
                create_run(session, LocalRepositoryGateway(session, storage), R0Input(snapshot_id=UUID(snapshot.id)))
        names = set(inspect(engine).get_table_names()) - {"alembic_version"}
        metadata = MetaData(); metadata.reflect(bind=engine, only=names)
        def rows():
            with engine.connect() as connection:
                return {name: connection.execute(select(metadata.tables[name]).order_by(*metadata.tables[name].primary_key.columns)).all() for name in names}
        before = rows()
        migrate("upgrade", "head"); migrate("check")
        assert rows() == before
        model = audit_model("simulation")
        with factory.begin() as session:
            audit = create_project_audit(session, LocalRepositoryGateway(session, storage), model, AuditInput(job_id=job.id))
        processor = TaskProcessor(storage, model, report_gateway=ReportGateway(ReportStorage(tmp_path / "reports")))
        for _ in range(50):
            state = run_one(factory, audit.id, processor)
            if state.status in {"completed", "incomplete", "failed"}:
                break
        assert state.status == "completed", state.model_dump()
        after = rows()
        assert all(row in after[name] for name in names for row in before[name])
        table_names = set(inspect(engine).get_table_names())
        refused = migrate("downgrade", "0011", succeeds=False)
        assert "downgrade would destroy audit records" in refused.stderr
        assert set(inspect(engine).get_table_names()) == table_names
        with factory() as session:
            assert session.get(Finding, finding.id).status == "confirmed"
            assert session.scalar(select(FindingReview)).note == "Keep this review"
            assert session.get(AuditRun, audit.id).status == "completed"
            assert session.execute(select(FindingReview)).all()
        with engine.connect() as connection:
            assert connection.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one() == "0013"
            if target == "sqlite":
                assert connection.exec_driver_sql("PRAGMA foreign_key_check").all() == []
    finally:
        engine.dispose()
        if schema:
            with admin.begin() as connection:
                connection.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
        admin.dispose()
