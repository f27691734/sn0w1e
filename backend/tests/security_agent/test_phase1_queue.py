from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import os
from pathlib import Path
import subprocess
import sys
from threading import Event
import time
from uuid import uuid4

from celery import Celery
import pytest
from sqlalchemy import select

from app.security_agent.core.operation import claim,read,utcnow
from app.security_agent.core.orchestrator import execute
from app.security_agent.models import Operation,WorkItem,ArtifactRecord
from app.security_agent.artifacts.store import ArtifactStore
from test_postgres_queue import core_pg_repository,TARGETS
from phase1_fixtures import start_phase1,wire_phase1
from helpers import drain


@pytest.mark.parametrize('core_pg_repository',TARGETS,indirect=True)
def test_phase1_stale_collection_rolls_back_cache_and_task_checkpoint(core_pg_repository,monkeypatch):
    repository=core_pg_repository;model,_=wire_phase1();identifier,_=start_phase1(repository,model)
    from app.security_agent.gateways.recon_gateway import ReconGateway
    entered,released=Event(),Event();original=ReconGateway.collect
    def blocked(self,*args):
        value=original(self,*args)
        entered.set();assert released.wait(12)
        return value
    monkeypatch.setattr(ReconGateway,'collect',blocked)
    with repository[0].begin() as session:old=claim(session,identifier)
    with ThreadPoolExecutor(1) as pool:
        future=pool.submit(execute,repository[0],old,repository[1],model)
        assert entered.wait(12)
        with repository[0].begin() as session:session.get(WorkItem,old.work_id).lease_until=utcnow()-timedelta(seconds=1)
        with repository[0].begin() as session:new=claim(session,identifier)
        released.set();future.result(timeout=12)
    with repository[0]() as session:
        work=session.get(WorkItem,new.work_id)
        assert work.recon_state=={} and work.checkpoint=={} and work.owner==new.owner
    assert not list(ArtifactStore().root.rglob('recon/*.json'))
    monkeypatch.setattr(ReconGateway,'collect',original)
    fresh,_=wire_phase1();execute(repository[0],new,repository[1],fresh)
    assert drain(repository,identifier,fresh,count=200).status=='phase_1_completed'


@pytest.mark.parametrize('core_pg_repository',TARGETS,indirect=True)
def test_phase1_completes_in_real_independent_worker_with_postgres_and_redis(core_pg_repository,tmp_path):
    repository=core_pg_repository;identifier,_=start_phase1(repository)
    broker=os.environ['SECURITY_AGENT_TEST_REDIS_URL'];node='phase1-'+uuid4().hex[:8]+'@test'
    environment={**os.environ,'AUDIT_DATABASE_URL':repository[0].core_url,'CELERY_BROKER_URL':broker,
        'AUDIT_SECURITY_AGENT_ENABLED':'true','AUDIT_STORAGE_ROOT':str(repository[1].root),'AUDIT_LLM_PROVIDER':'mock',
        'LANGSMITH_TRACING':'false','LANGCHAIN_TRACING_V2':'false'}
    client=Celery('phase1-integration',broker=broker);log_path=tmp_path/'worker.log'
    with log_path.open('w') as log:
        process=subprocess.Popen([sys.executable,'-m','celery','-A','app.security_agent.worker:celery','worker','-Q','security-agent',
            '--concurrency=2','--without-gossip','--without-mingle','--without-heartbeat','--loglevel=WARNING','--hostname='+node],
            cwd=Path(__file__).resolve().parents[2],env=environment,stdout=log,stderr=subprocess.STDOUT)
        try:
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                assert process.poll() is None,log_path.read_text()
                if client.control.ping(destination=[node],timeout=1):break
            else:pytest.fail(log_path.read_text())
            client.send_task('audit.security_agent.recover',queue='security-agent')
            deadline=time.monotonic()+40
            while time.monotonic()<deadline:
                with repository[0]() as session:state=read(session.get(Operation,identifier))
                if state.status not in {'queued','running'}:break
                assert process.poll() is None,log_path.read_text()
                time.sleep(.1)
            assert state.status=='phase_1_completed',(state.model_dump(),log_path.read_text())
            with repository[0]() as session:
                work=session.scalar(select(WorkItem))
                assert work.recon_state['phase_completed'] and work.recon_state['profile']
                assert len(session.scalars(select(ArtifactRecord)).all())==5
        finally:
            client.close();process.terminate()
            try:process.wait(timeout=12)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
