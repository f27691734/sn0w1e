from io import BytesIO
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID
from zipfile import ZipFile

import pytest
from sqlalchemy import MetaData, create_engine, inspect, select
from sqlalchemy.orm import sessionmaker

from app.agent_v2.contracts import R0Input
from app.agent_v2.gateways.metadata import MetadataGateway
from app.agent_v2.gateways.model import ModelGateway
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.models import ProfileVersion
from app.agent_v2.recon.contracts import ReconInput
from app.agent_v2.recon.service import create_recon_run, run_recon_batch
from app.agent_v2.service import create_run, simulate_run
from app.models import Project, RepositorySnapshot
from app.storage import LocalStorage


BACKEND = Path(__file__).resolve().parents[2]
TARGETS = ["sqlite"] + (["postgresql"] if os.getenv("AUDIT_V2_R1_TEST_DATABASE_URL") else [])


@pytest.mark.parametrize("previous", ["0007", "0008"])
@pytest.mark.parametrize("target", TARGETS)
def test_cumulative_r1_upgrade_preserves_legacy_and_r0_rows(tmp_path, previous, target):
    # PostgreSQL validation uses one independently named empty schema per case.
    url = f"sqlite:///{tmp_path / 'upgrade.db'}" if target == "sqlite" else os.environ["AUDIT_V2_R1_TEST_DATABASE_URL"]
    engine = create_engine(url)
    schema = f"r1_from_{previous}" if target == "postgresql" else None
    if schema:
        with engine.begin() as connection:
            assert connection.exec_driver_sql("SELECT schema_name FROM information_schema.schemata WHERE schema_name=%s", (schema,)).first() is None
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        engine.dispose()
        engine = create_engine(url, connect_args={"options": f"-csearch_path={schema}"})
        separator = "&" if "?" in url else "?"
        migrate_url = url + separator + "options=-csearch_path%3D" + schema
    else:
        migrate_url = url
    environment = {**os.environ, "AUDIT_DATABASE_URL": migrate_url}
    def migrate(command, revision=None):
        result = subprocess.run([sys.executable, "-m", "alembic", command, *([revision] if revision else [])],
            cwd=BACKEND, env=environment, capture_output=True, text=True, timeout=40)
        assert result.returncode == 0, result.stdout + result.stderr
    migrate("upgrade", previous)
    storage = LocalStorage(tmp_path / "uploads")
    stream = BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr("service.py", "def business(): return 'must not read'\n")
        archive.writestr("pyproject.toml", '[project]\nname="migrated"\n')
    stream.seek(0)
    saved = storage.save(stream)
    factory = sessionmaker(engine, expire_on_commit=False)
    with factory.begin() as session:
        project = Project(name="Existing deployment")
        session.add(project); session.flush()
        snapshot = RepositorySnapshot(project_id=project.id, storage_key=saved.key, sha256=saved.sha256, size_bytes=saved.size)
        session.add(snapshot); session.flush()
        if previous == "0008":
            gateway = LocalRepositoryGateway(session, storage)
            old = create_run(session, gateway, R0Input(snapshot_id=UUID(snapshot.id)))
            simulate_run(session, UUID(old.id), gateway, ModelGateway())
    names = set(inspect(engine).get_table_names()) - {"alembic_version"}
    metadata = MetaData(); metadata.reflect(bind=engine, only=names)
    def rows():
        with engine.connect() as connection:
            return {name: connection.execute(select(metadata.tables[name]).order_by(*metadata.tables[name].primary_key.columns)).all() for name in names}
    before = rows()
    migrate("upgrade", "0009")
    assert rows() == before
    if previous == "0008":
        assert set(inspect(engine).get_table_names()) - names - {"alembic_version"} == {
            "agent_v2_profiles", "agent_v2_metadata_evidence", "agent_v2_git_histories", "agent_v2_git_commits"}
    with factory.begin() as session:
        gateway = MetadataGateway(session, storage)
        run = create_recon_run(session, gateway, ReconInput(snapshot_id=UUID(snapshot.id)))
        run_recon_batch(session, UUID(run.id), gateway, lambda *_: pytest.fail("Unexpected Git"))
        assert run.status == "completed"
        profile = session.scalar(select(ProfileVersion))
        assert profile.profile["security_audit_performed"] is False
    if previous == "0008":
        # Remove only R1 stores, keeping old V2 states in their R0 format.
        with factory.begin() as session:
            from app.agent_v2.models import AuditRun, EventRecord
            from sqlalchemy import delete
            session.execute(delete(EventRecord).where(EventRecord.run_id == run.id))
        migrate("downgrade", "0008")
        with factory.begin() as session:
            from app.agent_v2.models import AuditRun
            session.delete(session.get(AuditRun, run.id))
        assert rows() == before
    migrate("upgrade", "head")
    migrate("check")
    engine.dispose()
