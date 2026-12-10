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
from app.agent_v2.gateways.security_index import SecurityIndexGateway
from app.agent_v2.models import ProfileVersion, ThreatModelVersion
from app.agent_v2.recon.contracts import ReconInput
from app.agent_v2.recon.service import create_recon_run, run_recon_batch
from app.agent_v2.service import create_run, simulate_run
from app.agent_v2.threat_model.contracts import ThreatModelInput
from app.agent_v2.threat_model.service import create_threat_run, run_threat_model
from app.models import Project, RepositorySnapshot
from app.storage import LocalStorage


BACKEND = Path(__file__).resolve().parents[2]
TARGETS = ["sqlite"] + (["postgresql"] if os.getenv("AUDIT_V2_R2_TEST_DATABASE_URL") else [])


@pytest.mark.parametrize("previous", ["0007", "0008", "0009"])
@pytest.mark.parametrize("target", TARGETS)
def test_r2_cumulative_upgrade_preserves_previous_rows(tmp_path, previous, target):
    url = f"sqlite:///{tmp_path / 'r2-upgrade.db'}" if target == "sqlite" else os.environ["AUDIT_V2_R2_TEST_DATABASE_URL"]
    engine = create_engine(url)
    if target == "postgresql":
        schema = f"r2_from_{previous}"
        with engine.begin() as connection:
            assert connection.exec_driver_sql("SELECT schema_name FROM information_schema.schemata WHERE schema_name=%s", (schema,)).first() is None
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        engine.dispose()
        engine = create_engine(url, connect_args={"options": f"-csearch_path={schema}"})
        migration_url = url + ("&" if "?" in url else "?") + "options=-csearch_path%3D" + schema
    else:
        migration_url = url
    environment = {**os.environ, "AUDIT_DATABASE_URL": migration_url}
    def migrate(command, revision=None):
        result = subprocess.run([sys.executable, "-m", "alembic", command, *([revision] if revision else [])],
            cwd=BACKEND, env=environment, capture_output=True, text=True, timeout=40)
        assert result.returncode == 0, result.stdout + result.stderr
    migrate("upgrade", previous)
    factory = sessionmaker(engine, expire_on_commit=False)
    storage = LocalStorage(tmp_path / "uploads")
    stream = BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr("service.py", "def f(): return 'metadata-only profile'\n")
    stream.seek(0)
    saved = storage.save(stream)
    with factory.begin() as session:
        project = Project(name="Existing deployment")
        session.add(project); session.flush()
        snapshot = RepositorySnapshot(project_id=project.id, storage_key=saved.key, sha256=saved.sha256, size_bytes=saved.size)
        session.add(snapshot); session.flush()
        if previous >= "0008":
            gateway = LocalRepositoryGateway(session, storage)
            old = create_run(session, gateway, R0Input(snapshot_id=UUID(snapshot.id)))
            simulate_run(session, UUID(old.id), gateway, ModelGateway())
        if previous == "0009":
            gateway = MetadataGateway(session, storage)
            recon = create_recon_run(session, gateway, ReconInput(snapshot_id=UUID(snapshot.id)))
            run_recon_batch(session, UUID(recon.id), gateway, lambda *_: None)
    names = set(inspect(engine).get_table_names()) - {"alembic_version"}
    metadata = MetaData(); metadata.reflect(bind=engine, only=names)
    def rows():
        with engine.connect() as connection:
            return {name: connection.execute(select(metadata.tables[name]).order_by(*metadata.tables[name].primary_key.columns)).all() for name in names}
    before = rows()
    migrate("upgrade", "0010")
    assert rows() == before
    if previous == "0009":
        assert set(inspect(engine).get_table_names()) - names - {"alembic_version"} == {"agent_v2_threat_models"}
    with factory.begin() as session:
        profile = session.scalar(select(ProfileVersion))
        if profile is None:
            gateway = MetadataGateway(session, storage)
            recon = create_recon_run(session, gateway, ReconInput(snapshot_id=UUID(snapshot.id)))
            run_recon_batch(session, UUID(recon.id), gateway, lambda *_: None)
            profile = session.scalar(select(ProfileVersion))
        repository_gateway = LocalRepositoryGateway(session, storage)
        row = create_threat_run(session, repository_gateway, ThreatModelInput(profile_version_id=UUID(profile.id)))
        run_threat_model(session, UUID(row.id), repository_gateway, SecurityIndexGateway(session))
        assert row.status == "incomplete"  # No structural index was fabricated.
        assert session.scalar(select(ThreatModelVersion)).model["security_audit_performed"] is False
    migrate("downgrade", "0009")
    after = rows()
    assert all(row in after[name] for name in names for row in before[name])
    migrate("upgrade", "head"); migrate("check")
    with engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one() == "0012"
        if target == "sqlite":
            assert connection.exec_driver_sql("PRAGMA foreign_key_check").all() == []
    engine.dispose()
