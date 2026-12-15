from datetime import datetime,timezone
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4

import pytest
from sqlalchemy import create_engine,MetaData,inspect,select
from sqlalchemy.orm import sessionmaker

from app.security_agent.core.operation import create,read
from app.security_agent.core.skill_loader import SkillLoader
from app.security_agent.core.state import OperationRequest,OperationState
from app.security_agent.gateways.model_gateway import configured_model
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from app.security_agent.models import Operation,WorkItem,ArtifactRecord,ManifestRecord
from helpers import drain

BACKEND=Path(__file__).resolve().parents[2]
TARGETS=['sqlite']+(['postgresql'] if os.getenv('SECURITY_AGENT_TEST_DATABASE_URL') else [])


@pytest.mark.parametrize('target',TARGETS)
def test_phase1_incremental_migration_preserves_artifact_core_and_runs_recon(repository,tmp_path,target):
    url=os.environ['SECURITY_AGENT_TEST_DATABASE_URL'] if target=='postgresql' else f'sqlite:///{tmp_path / "phase1-migration.db"}'
    admin=create_engine(url);schema='phase1_upgrade_'+uuid4().hex if target=='postgresql' else None
    if schema:
        with admin.begin() as connection:connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        url+='?options=-csearch_path%3D'+schema
    engine=create_engine(url)
    def migrate(action,version=None,success=True):
        result=subprocess.run([sys.executable,'-m','alembic',action,*([version] if version else [])],cwd=BACKEND,
            env={**os.environ,'AUDIT_DATABASE_URL':url},capture_output=True,text=True,timeout=45)
        assert (result.returncode==0)==success,result.stdout+result.stderr
        return result
    try:
        migrate('upgrade','0014')
        old=MetaData();old.reflect(bind=engine)
        snapshot=repository[2];created=datetime.now(timezone.utc)
        request=OperationRequest(snapshot_id=snapshot.id,execution_kind='core_probe')
        model=configured_model('simulation',request.policy)
        state=OperationState(operation_id=uuid4(),session_id=uuid4(),project_id=snapshot.project_id,snapshot_id=snapshot.id,
            snapshot_sha256=snapshot.sha256,request=request,identity=model.identity,skill_hash=SkillLoader().fingerprint(1))
        checkpoint={'previous_checkpoint':'preserved byte-for-byte','nested':{'messages':['original']}}
        work_id=str(uuid4())
        with engine.begin() as connection:
            connection.execute(old.tables['projects'].insert().values(id=snapshot.project_id,name='Historical Core',created_at=created))
            connection.execute(old.tables['repository_snapshots'].insert().values(id=snapshot.id,project_id=snapshot.project_id,
                storage_key=snapshot.storage_key,sha256=snapshot.sha256,size_bytes=snapshot.size_bytes,created_at=created))
            connection.execute(old.tables['security_agent_operations'].insert().values(id=str(state.operation_id),snapshot_id=snapshot.id,
                status='queued',state=state.model_dump(mode='json'),created_at=created,updated_at=created))
            connection.execute(old.tables['security_agent_work_items'].insert().values(id=work_id,operation_id=str(state.operation_id),phase=1,
                session_id=str(state.session_id),status='pending',checkpoint=checkpoint,generation=0,recoveries=0,active_seconds=0.0))
        migrate('upgrade','head');migrate('check')
        factory=sessionmaker(engine,expire_on_commit=False)
        with factory() as session:
            assert session.get(WorkItem,work_id).checkpoint==checkpoint
            assert session.get(WorkItem,work_id).artifact_state=={}
            assert session.get(WorkItem,work_id).recon_state=={}
            assert session.get(Operation,str(state.operation_id)).state==state.model_dump(mode='json')
            assert session.scalar(select(ArtifactRecord)) is None and session.scalar(select(ManifestRecord)) is None
        request=OperationRequest(snapshot_id=snapshot.id,execution_kind="information_collection")
        with factory.begin() as session:
            current=create(session,RepositoryGateway(session,repository[1]),model,request)
        result=drain((factory,repository[1],snapshot),current.id,model)
        assert result.status=='phase_1_completed',result.error_code
        migrate('downgrade','0017')
        names=set(inspect(engine).get_table_names())
        failed=migrate('downgrade','0014',False)
        assert 'downgrade would destroy audit records' in failed.stderr
        assert set(inspect(engine).get_table_names())==names
        with factory() as session:
            assert session.get(WorkItem,work_id).checkpoint==checkpoint
            assert len(session.scalars(select(ArtifactRecord)).all())==5
            assert session.scalar(select(ManifestRecord))
            work=session.scalar(select(WorkItem).where(WorkItem.operation_id==current.id))
            assert work.recon_state["phase_completed"] and work.recon_state["profile"]
    finally:
        engine.dispose()
        if schema:
            with admin.begin() as connection:connection.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
        admin.dispose()
