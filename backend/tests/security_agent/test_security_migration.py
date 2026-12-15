import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4

import pytest
from sqlalchemy import create_engine,inspect,MetaData,select

BACKEND=Path(__file__).resolve().parents[2]
TARGETS=['sqlite']+(['postgresql'] if os.getenv('SECURITY_AGENT_TEST_DATABASE_URL') else [])


@pytest.mark.parametrize('target',TARGETS)
def test_fresh_database_and_incremental_migration_only_add_core_tables(tmp_path,target):
    url=os.environ['SECURITY_AGENT_TEST_DATABASE_URL'] if target=='postgresql' else f'sqlite:///{tmp_path / "migration.db"}'
    admin=create_engine(url)
    schema='security_core_migration_'+uuid4().hex if target=='postgresql' else None
    if schema:
        with admin.begin() as connection:connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        url+='?options=-csearch_path%3D'+schema
    engine=create_engine(url)
    def migrate(action,target=None):
        run=subprocess.run([sys.executable,'-m','alembic',action,*([target] if target else [])],cwd=BACKEND,
            env={**os.environ,'AUDIT_DATABASE_URL':url},capture_output=True,text=True,timeout=45)
        assert run.returncode==0,run.stdout+run.stderr
    try:
        migrate('upgrade','0012')
        with engine.begin() as connection:
            connection.exec_driver_sql("INSERT INTO projects(id,name,created_at) VALUES ('legacy-project','Keep existing project','2026-12-10')")
        metadata=MetaData();metadata.reflect(bind=engine)
        names=set(metadata.tables)-{'alembic_version'}
        def old_rows():
            with engine.connect() as connection:return {name:connection.execute(select(metadata.tables[name]).order_by(*metadata.tables[name].primary_key.columns)).all() for name in names}
        before=old_rows()
        migrate('upgrade','head');migrate('check')
        assert old_rows()==before
        added=set(inspect(engine).get_table_names())-names-{'alembic_version'}
        assert added=={'security_agent_operations','security_agent_work_items','security_agent_events','security_agent_artifacts','security_agent_manifests','code_review_jobs','code_review_decisions','code_review_modules','code_review_files','code_review_units','code_review_findings','code_review_calls'}
        migrate('downgrade','0012')
        assert old_rows()==before
        migrate('upgrade','head')
        assert old_rows()==before
    finally:
        engine.dispose()
        if schema:
            with admin.begin() as connection:connection.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
        admin.dispose()


def test_downgrade_preserves_nonempty_new_core_store(tmp_path):
    url=f'sqlite:///{tmp_path / "nonempty.db"}'
    engine=create_engine(url)
    environment={**os.environ,'AUDIT_DATABASE_URL':url}
    def migrate(action,target):
        return subprocess.run([sys.executable,'-m','alembic',action,target],cwd=BACKEND,env=environment,capture_output=True,text=True,timeout=45)
    assert migrate('upgrade','0017').returncode==0
    with engine.begin() as connection:
        connection.exec_driver_sql("INSERT INTO projects VALUES ('p','Core project','2026-12-10')")
        connection.exec_driver_sql("INSERT INTO repository_snapshots(id,project_id,storage_key,sha256,size_bytes,created_at) VALUES ('s','p','fixture.zip',?,1,'2026-12-10')",('0'*64,))
        connection.exec_driver_sql("INSERT INTO security_agent_operations(id,snapshot_id,status,state,created_at,updated_at) VALUES ('o','s','queued','{}','2026-12-10','2026-12-10')")
    before=set(inspect(engine).get_table_names())
    result=migrate('downgrade','0012')
    assert result.returncode!=0 and 'downgrade would destroy audit records' in result.stderr
    assert set(inspect(engine).get_table_names())==before
    with engine.connect() as connection:
        assert connection.exec_driver_sql('SELECT id FROM security_agent_operations').all()==[('o',)]
        assert connection.exec_driver_sql('SELECT version_num FROM alembic_version').scalar_one()=='0017'
    engine.dispose()
