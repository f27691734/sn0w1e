from pathlib import Path
import os
import subprocess
import sys
from uuid import uuid4

import pytest
from sqlalchemy import create_engine,MetaData,select
from sqlalchemy.orm import sessionmaker
from app.models import Project,RepositorySnapshot,ScanJob,Finding,FindingReview,Severity,ReviewStatus
from app.persistence.retired_schema import AgentRun,AgentAssessment,AgentTrace,AuditRun,VerificationRun

BACKEND=Path(__file__).resolve().parents[1]
TARGETS=['sqlite']+(['postgresql'] if os.getenv('SECURITY_AGENT_TEST_DATABASE_URL') else [])

@pytest.mark.parametrize('target',TARGETS)
def test_retired_history_and_human_data_survive_current_upgrade_without_schema_drift(tmp_path,target):
    url=os.environ['SECURITY_AGENT_TEST_DATABASE_URL'] if target=='postgresql' else f'sqlite:///{tmp_path/"history.db"}'
    admin=create_engine(url);schema='cleanup_'+uuid4().hex if target=='postgresql' else None
    if schema:
        with admin.begin() as connection:connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
        url+='?options=-csearch_path%3D'+schema
    engine=create_engine(url)
    def migrate(command,target=None):
        result=subprocess.run([sys.executable,'-m','alembic',command,*([target] if target else [])],cwd=BACKEND,
            env={**os.environ,'AUDIT_DATABASE_URL':url},capture_output=True,text=True,timeout=45)
        assert result.returncode==0,result.stdout+result.stderr
    try:
        migrate('upgrade','0012')
        ids=[str(uuid4()) for _ in range(8)];factory=sessionmaker(engine)
        with factory.begin() as session:
            session.add(Project(id=ids[0],name='Keep historical project'));session.flush()
            session.add(RepositorySnapshot(id=ids[1],project_id=ids[0],storage_key='a'*32+'.zip',sha256='0'*64,size_bytes=1));session.flush()
            session.add(ScanJob(id=ids[2],snapshot_id=ids[1],standards=True,discovery=True,status='completed',progress=100));session.flush()
            session.add(Finding(id=ids[3],job_id=ids[2],finding_type='historical',severity=Severity.high,confidence=.9,status=ReviewStatus.confirmed,title='Keep finding',description='Keep description',recommendation='Keep advice',file_path='source.py',line=1));session.flush()
            session.add(FindingReview(id=ids[4],finding_id=ids[3],status=ReviewStatus.confirmed,note='Human decision must survive'));session.flush()
            session.add(AgentRun(id=ids[5],job_id=ids[2],active_key=ids[2],status='running',mode='audit',provider='openai',model='historical',max_candidates=5,context_budget=10000));session.flush()
            session.add(AgentAssessment(run_id=ids[5],candidate_id=ids[3],finding_id=ids[3],verdict='needs_review',severity=Severity.high,confidence=.5,rationale='Historical reason',recommendation='Historical advice',evidence=[],evidence_complete=False))
            session.add(AgentTrace(run_id=ids[5],kind='model_response',payload={'retained':'raw history'},payload_bytes=20,truncated=False))
            session.add(AuditRun(id=ids[6],snapshot_id=ids[1],status='paused',state={'retained':'v2 checkpoint'}))
            session.add(VerificationRun(id=ids[7],finding_id=ids[3],job_id=ids[2],review_id=ids[4],environment_id='retired',environment_name='Historical environment',case_id='retired',mode='protocol_demo',status='completed',authorization_reference='historical',authorization_note='Keep record',configuration_sha256='0'*64,repository_sha256='0'*64))
        metadata=MetaData();metadata.reflect(bind=engine)
        names=set(metadata.tables)-{'alembic_version'}
        def records():
            with engine.connect() as connection:return {name:connection.execute(select(metadata.tables[name]).order_by(*metadata.tables[name].primary_key.columns)).all() for name in names}
        before=records();migrate('upgrade','head');migrate('check')
        assert records()==before
        assert {'agent_runs','agent_v2_runs','verification_runs','finding_reviews'}<=names
    finally:
        engine.dispose()
        if schema:
            with admin.begin() as connection:connection.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
        admin.dispose()
