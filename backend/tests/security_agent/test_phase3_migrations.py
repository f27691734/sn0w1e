import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4
import pytest
from sqlalchemy import create_engine, MetaData, select, inspect
from sqlalchemy.orm import sessionmaker

from app.security_agent.models import WorkItem
from app.security_agent.artifacts.store import ArtifactStore
from app.security_agent.phase3.transition import begin_phase_three
from test_phase2_pipeline import start_phase2
from helpers import drain

BACKEND = Path(__file__).resolve().parents[2]
TARGETS = ["sqlite"] + (
    ["postgresql"] if os.getenv("SECURITY_AGENT_TEST_DATABASE_URL") else []
)


@pytest.mark.parametrize("target", TARGETS)
def test_upgrade_preserves_both_upstream_stages_and_runs_phase3_and_protects_downgrade(
    repository, tmp_path, target
):
    identifier, model = start_phase2(repository)
    assert drain(repository, identifier, model, count=256).status == "phase_2_completed"
    url = (
        os.environ["SECURITY_AGENT_TEST_DATABASE_URL"]
        if target == "postgresql"
        else f"sqlite:///{tmp_path / 'audit-upgrade.db'}"
    )
    admin = create_engine(url)
    schema = "phase3_migration_" + uuid4().hex if target == "postgresql" else None
    if schema:
        with admin.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        url += "?options=-csearch_path%3D" + schema
    engine = create_engine(url)

    def migrate(action, version=None, success=True):
        result = subprocess.run(
            [sys.executable, "-m", "alembic", action, *([version] if version else [])],
            cwd=BACKEND,
            env={**os.environ, "AUDIT_DATABASE_URL": url},
            capture_output=True,
            text=True,
            timeout=45,
        )
        assert (result.returncode == 0) == success, result.stdout + result.stderr
        return result

    try:
        migrate("upgrade", "0016")
        old = MetaData()
        old.reflect(bind=engine)
        tables = [
            "projects",
            "repository_snapshots",
            "security_agent_operations",
            "security_agent_work_items",
            "security_agent_events",
            "security_agent_artifacts",
            "security_agent_manifests",
        ]
        from app.db import Base

        with (
            repository[0].kw["bind"].connect() as source,
            engine.begin() as target_connection,
        ):
            for name in tables:
                table = old.tables[name]
                rows = [
                    {key: value for key, value in row.items() if key in table.c}
                    for row in source.execute(
                        select(Base.metadata.tables[name])
                    ).mappings()
                ]
                if rows:
                    target_connection.execute(table.insert(), rows)
            if schema:
                # Copying explicit event IDs is a fixture import, so synchronize
                # PostgreSQL's serial sequence before exercising normal inserts.
                target_connection.exec_driver_sql(
                    "SELECT setval(pg_get_serial_sequence('security_agent_events','id'), COALESCE(MAX(id),1), COUNT(*)>0) FROM security_agent_events"
                )

        def previous():
            with engine.connect() as connection:
                return {
                    name: connection.execute(
                        select(old.tables[name]).order_by(
                            *old.tables[name].primary_key.columns
                        )
                    ).all()
                    for name in tables
                }

        before = previous()
        names = set(inspect(engine).get_table_names())
        migrate("upgrade", "head")
        migrate("check")
        assert previous() == before and set(inspect(engine).get_table_names()) == names | {
            "code_review_jobs", "code_review_decisions", "code_review_modules",
            "code_review_files", "code_review_units", "code_review_findings", "code_review_calls"
        }
        factory = sessionmaker(engine, expire_on_commit=False)
        with factory.begin() as session:
            assert session.scalar(select(WorkItem)).audit_state == {}
            begin_phase_three(session, identifier, ArtifactStore())
        result = drain(
            (factory, repository[1], repository[2]), identifier, model, count=256
        )
        assert result.status == "phase_3_completed", result.error_code
        migrate("downgrade", "0017")
        refused = migrate("downgrade", "0016", False)
        assert "downgrade would destroy audit records" in refused.stderr
        assert "audit_state" in {
            column["name"]
            for column in inspect(engine).get_columns("security_agent_work_items")
        }
        with engine.connect() as connection:
            assert (
                connection.exec_driver_sql(
                    "SELECT version_num FROM alembic_version"
                ).scalar_one()
                == "0017"
            )
        with factory() as session:
            assert session.scalar(
                select(WorkItem).where(WorkItem.phase == 1)
            ).recon_state["phase_completed"]
            assert session.scalar(
                select(WorkItem).where(WorkItem.phase == 2)
            ).threat_state["phase_completed"]
    finally:
        engine.dispose()
        if schema:
            with admin.begin() as connection:
                connection.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
        admin.dispose()
