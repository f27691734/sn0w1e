from datetime import datetime, timezone
import hashlib
from io import BytesIO
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID, uuid4
from zipfile import ZipFile

import pytest
from sqlalchemy import MetaData, Table, create_engine, inspect, select
from sqlalchemy.orm import sessionmaker

from app.agent_v2.baseline.contracts import BaselineInput
from app.agent_v2.baseline.service import create_baseline_run, run_baseline_batch
from app.agent_v2.contracts import R0Input, SourceRange
from app.agent_v2.evidence import EvidenceStore
from app.agent_v2.gateways.baseline_model import baseline_model
from app.agent_v2.gateways.metadata import MetadataGateway
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.gateways.security_index import SecurityIndexGateway
from app.agent_v2.models import EvidenceRecord, ProfileVersion, ThreatModelVersion
from app.agent_v2.recon.contracts import ReconInput
from app.agent_v2.recon.service import create_recon_run, run_recon_batch
from app.agent_v2.service import create_run
from app.agent_v2.threat_model.contracts import ThreatModelInput
from app.agent_v2.threat_model.service import create_threat_run, run_threat_model
from app.models import CodeFile, Project, RepositorySnapshot
from app.storage import LocalStorage


BACKEND = Path(__file__).resolve().parents[2]
TARGETS = ["sqlite"] + (["postgresql"] if os.getenv("AUDIT_V2_R3_TEST_DATABASE_URL") else [])


@pytest.mark.parametrize("previous", ["0007", "0008", "0009", "0010"])
@pytest.mark.parametrize("target", TARGETS)
def test_cumulative_upgrade_backfills_existing_evidence_without_changing_old_payloads(tmp_path, previous, target):
    url = f"sqlite:///{tmp_path / 'migration.db'}" if target == "sqlite" else os.environ["AUDIT_V2_R3_TEST_DATABASE_URL"]
    engine = create_engine(url)
    if target == "postgresql":
        schema = "r3_from_" + previous
        with engine.begin() as connection:
            assert connection.exec_driver_sql("SELECT schema_name FROM information_schema.schemata WHERE schema_name=%s", (schema,)).first() is None
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        engine.dispose()
        engine = create_engine(url, connect_args={"options": f"-csearch_path={schema}"})
        migrate_url = url + ("&" if "?" in url else "?") + "options=-csearch_path%3D" + schema
    else:
        migrate_url = url
    environment = {**os.environ, "AUDIT_DATABASE_URL": migrate_url}
    def migrate(command, version=None):
        result = subprocess.run([sys.executable, "-m", "alembic", command, *([version] if version else [])], cwd=BACKEND,
            env=environment, capture_output=True, text=True, timeout=40)
        assert result.returncode == 0, result.stdout + result.stderr
    migrate("upgrade", previous)
    factory = sessionmaker(engine, expire_on_commit=False)
    storage = LocalStorage(tmp_path / "uploads")
    raw = "value='程序证据'\n".encode()
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("a.py", raw)
    buffer.seek(0); saved = storage.save(buffer)
    legacy_id = None
    with factory.begin() as session:
        project = Project(name="Preserve deployment")
        session.add(project); session.flush()
        snapshot = RepositorySnapshot(project_id=project.id, storage_key=saved.key, sha256=saved.sha256, size_bytes=saved.size)
        session.add(snapshot); session.flush()
        file = CodeFile(snapshot_id=snapshot.id, file_path="a.py", language="Python", sha256=hashlib.sha256(raw).hexdigest(),
            size_bytes=len(raw), line_count=1, parse_status="not_indexed", parse_error_count=0)
        session.add(file); session.flush()
        if previous >= "0008":
            repository = LocalRepositoryGateway(session, storage)
            run = create_run(session, repository, R0Input(snapshot_id=UUID(snapshot.id)))
            source = repository.source(UUID(snapshot.id), SourceRange(file_id=UUID(file.id), line=1, end_line=1))
            old_table = Table("agent_v2_evidence", MetaData(), autoload_with=session.connection())
            legacy_id, legacy_run = str(uuid4()), run.id
            session.execute(old_table.insert().values(id=legacy_id, run_id=run.id, snapshot_id=snapshot.id, file_id=file.id,
                line=1, end_line=1, source=source.model_dump(mode="json"), created_at=datetime.now(timezone.utc)))
    names = set(inspect(engine).get_table_names()) - {"alembic_version"}
    metadata = MetaData(); metadata.reflect(bind=engine, only=names)
    def rows():
        with engine.connect() as connection:
            return {name: connection.execute(select(metadata.tables[name]).order_by(*metadata.tables[name].primary_key.columns)).all() for name in names}
    before = rows()
    # Preserve the historical R3 exact-table/backfill check, then exercise the
    # cumulative current head after downgrade below.
    migrate("upgrade", "0011")
    assert rows() == before
    if previous == "0010":
        assert set(inspect(engine).get_table_names()) - names - {"alembic_version"} == {"agent_v2_coverage_files", "agent_v2_audit_units"}
    with factory.begin() as session:
        repository = LocalRepositoryGateway(session, storage)
        if legacy_id:
            evidence = session.get(EvidenceRecord, legacy_id)
            assert evidence.start_byte == 0 and evidence.end_byte == len(raw)
            assert evidence.source == source.model_dump(mode="json")
            EvidenceStore(session, repository).verify_references(UUID(legacy_run), UUID(snapshot.id), (UUID(legacy_id),))
        gateway = MetadataGateway(session, storage)
        recon = create_recon_run(session, gateway, ReconInput(snapshot_id=UUID(snapshot.id)))
        run_recon_batch(session, UUID(recon.id), gateway, lambda *_: None)
        profile = session.scalar(select(ProfileVersion))
        modeling = create_threat_run(session, repository, ThreatModelInput(profile_version_id=UUID(profile.id)))
        run_threat_model(session, UUID(modeling.id), repository, SecurityIndexGateway(session))
        threat = session.scalar(select(ThreatModelVersion))
        model = baseline_model("simulation")
        baseline = create_baseline_run(session, repository, model, BaselineInput(threat_model_version_id=UUID(threat.id)))
        run_baseline_batch(session, UUID(baseline.id), repository, model)
        assert baseline.status == "completed" and not baseline.state["result"]["payload"]["metrics"]["baseline_complete"]
    migrate("downgrade", "0010")
    after = rows()
    assert all(row in after[name] for name in names for row in before[name])
    migrate("upgrade", "head"); migrate("check")
    with engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one() == "0012"
        if target == "sqlite":
            assert connection.exec_driver_sql("PRAGMA foreign_key_check").all() == []
    engine.dispose()


def test_downgrade_refuses_to_merge_distinct_same_line_evidence(tmp_path):
    from app.agent_v2.contracts import RunStatus
    from app.agent_v2.service import read_state, save_state
    from app.agent_v2.state import transition
    # A real fixture database is migrated instead of using create_all.
    database = tmp_path / "guard.db"
    environment = {**os.environ, "AUDIT_DATABASE_URL": f"sqlite:///{database}"}
    result = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=BACKEND, env=environment, capture_output=True, timeout=40)
    assert result.returncode == 0
    engine = create_engine(f"sqlite:///{database}")
    factory = sessionmaker(engine, expire_on_commit=False)
    storage = LocalStorage(tmp_path / "uploads")
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("a.py", "x" * 1000)
    buffer.seek(0); saved = storage.save(buffer)
    with factory.begin() as session:
        project = Project(name="Guard")
        session.add(project); session.flush()
        snapshot = RepositorySnapshot(project_id=project.id, storage_key=saved.key, sha256=saved.sha256, size_bytes=saved.size)
        session.add(snapshot); session.flush()
        file = CodeFile(snapshot_id=snapshot.id, file_path="a.py", language="Python", sha256=hashlib.sha256(b"x" * 1000).hexdigest(), size_bytes=1000,
            line_count=1, parse_status="not_indexed", parse_error_count=0)
        session.add(file); session.flush()
        repository = LocalRepositoryGateway(session, storage)
        run = create_run(session, repository, R0Input(snapshot_id=UUID(snapshot.id)))
        save_state(run, transition(read_state(run), RunStatus.running))
        store = EvidenceStore(session, repository)
        store.register_window(UUID(run.id), UUID(file.id), 0, 128)
        store.register_window(UUID(run.id), UUID(file.id), 128, 256)
    result = subprocess.run([sys.executable, "-m", "alembic", "downgrade", "0010"], cwd=BACKEND, env=environment, capture_output=True, text=True, timeout=40)
    assert result.returncode != 0 and "Downgrade would lose" in result.stderr
    with engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT COUNT(*) FROM agent_v2_evidence").scalar_one() == 2
        assert connection.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one() == "0011"
    engine.dispose()
