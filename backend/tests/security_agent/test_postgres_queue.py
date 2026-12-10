from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import uuid4

from celery import Celery
import pytest
from sqlalchemy import create_engine,select
from sqlalchemy.orm import sessionmaker

from app.db import Base
from app.models import Project,RepositorySnapshot
from app.security_agent.core.operation import claim,control,fence,read,utcnow
from app.security_agent.core.orchestrator import execute
from app.security_agent.core.errors import LeaseLost
from app.security_agent.models import Operation,WorkItem
from helpers import start

TARGETS=[os.environ['SECURITY_AGENT_TEST_DATABASE_URL']] if os.getenv('SECURITY_AGENT_TEST_DATABASE_URL') else []


@pytest.fixture
def core_pg_repository(repository,request):
    url=request.param;schema='security_core_runtime_'+uuid4().hex
    admin=create_engine(url)
    with admin.begin() as connection:connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    scoped=url+'?options=-csearch_path%3D'+schema
    engine=create_engine(scoped,pool_size=6);factory=sessionmaker(engine,expire_on_commit=False)
    factory.core_url=scoped
    Base.metadata.create_all(engine)
    snapshot=repository[2]
    with factory.begin() as session:
        session.add(Project(id=snapshot.project_id,name='Core queue fixture'));session.flush()
        session.add(RepositorySnapshot(**{column.name:getattr(snapshot,column.name) for column in RepositorySnapshot.__table__.columns}))
    try:yield factory,repository[1],snapshot
    finally:
        engine.dispose()
        with admin.begin() as connection:connection.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
        admin.dispose()


@pytest.mark.parametrize('core_pg_repository',TARGETS,indirect=True)
def test_concurrent_admission_expiry_and_stale_worker_fencing(core_pg_repository):
    repository=core_pg_repository
    identifier,model=start(repository)
    def take():
        with repository[0].begin() as session:return claim(session,identifier)
    with ThreadPoolExecutor(2) as pool:leases=list(pool.map(lambda _:take(),range(2)))
    assert sum(value is not None for value in leases)==1
    old=next(value for value in leases if value)
    with repository[0].begin() as session:
        work=session.get(WorkItem,old.work_id);work.lease_until=utcnow()-timedelta(seconds=1)
    new=take();assert new.generation>old.generation
    execute(repository[0],old,repository[1],model)
    with repository[0]() as session:
        assert session.get(WorkItem,new.work_id).owner==new.owner
        assert read(session.get(Operation,identifier)).model_attempts==0
    execute(repository[0],new,repository[1],model)
    with repository[0]() as session:assert session.get(WorkItem,new.work_id).checkpoint


@pytest.mark.parametrize('core_pg_repository',TARGETS,indirect=True)
def test_actual_celery_dispatch_recovers_queued_core_without_static_scan(core_pg_repository,tmp_path):
    assert os.getenv('SECURITY_AGENT_TEST_REDIS_URL'),'Configure a disposable Redis URL for this integration test.'
    repository=core_pg_repository;identifier,_=start(repository)
    broker=os.environ['SECURITY_AGENT_TEST_REDIS_URL']
    environment={**os.environ,'AUDIT_DATABASE_URL':repository[0].core_url,'CELERY_BROKER_URL':broker,
        'AUDIT_SECURITY_AGENT_ENABLED':'true','AUDIT_STORAGE_ROOT':str(repository[1].root),'AUDIT_LLM_PROVIDER':'mock',
        'LANGSMITH_TRACING':'false','LANGCHAIN_TRACING_V2':'false'}
    node='security-core-'+uuid4().hex[:8]+'@test';log_path=tmp_path/'worker.log'
    client=Celery('core-integration',broker=broker)
    with log_path.open('w') as log:
        process=subprocess.Popen([sys.executable,'-m','celery','-A','app.security_agent.worker:celery','worker','-Q','security-agent','--concurrency=2',
            '--without-gossip','--without-mingle','--without-heartbeat','--loglevel=WARNING','--hostname='+node],
            cwd=Path(__file__).resolve().parents[2],env=environment,stdout=log,stderr=subprocess.STDOUT)
        try:
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                assert process.poll() is None,log_path.read_text()
                if client.control.ping(destination=[node],timeout=1):break
            else:pytest.fail('Core worker unavailable: '+log_path.read_text())
            client.send_task('audit.security_agent.recover',queue='security-agent')
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                with repository[0]() as session:state=read(session.get(Operation,identifier))
                if state.status not in {'queued','running'}:break
                assert process.poll() is None,log_path.read_text()
                time.sleep(.15)
            assert state.status=='awaiting_artifact_validation',(state.model_dump(),log_path.read_text())
            assert state.model_attempts==2
        finally:
            client.close();process.terminate()
            try:process.wait(timeout=12)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)


@pytest.mark.parametrize('core_pg_repository',TARGETS,indirect=True)
@pytest.mark.parametrize('action',['pause','cancel'])
def test_control_during_real_inflight_turn(core_pg_repository,action):
    from threading import Event as ThreadEvent
    from app.security_agent.core.orchestrator import step
    repository=core_pg_repository;identifier,model=start(repository)
    entered,released=ThreadEvent(),ThreadEvent();original=model.adapter
    class Waiting:
        def complete(self,messages,tools):
            entered.set();assert released.wait(timeout=10)
            return original.complete(messages,tools)
    model.adapter=Waiting()
    with ThreadPoolExecutor(1) as pool:
        future=pool.submit(step,repository[0],identifier,repository[1],model)
        assert entered.wait(timeout=10)
        with repository[0].begin() as session:control(session,identifier,action)
        released.set();result=future.result(timeout=10)
    assert result.status==('paused' if action=='pause' else 'cancelled')
    with repository[0]() as session:
        work=session.scalar(select(WorkItem).where(WorkItem.operation_id==identifier))
        assert bool(work.checkpoint)==(action=='pause')
