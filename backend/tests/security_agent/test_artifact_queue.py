from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import os
from pathlib import Path
import subprocess
import sys
from threading import Event as ThreadEvent
import time
from uuid import uuid4

from celery import Celery
import pytest
from sqlalchemy import select

from app.security_agent.core.operation import claim,read,utcnow
from app.security_agent.core.orchestrator import execute,step
from app.security_agent.models import Operation,WorkItem,ArtifactRecord,ManifestRecord
from app.security_agent.artifacts.store import ArtifactStore
from artifact_fixtures import start_artifacts,wire_artifacts
from helpers import drain
from test_postgres_queue import core_pg_repository,TARGETS


@pytest.mark.parametrize('core_pg_repository',TARGETS,indirect=True)
@pytest.mark.parametrize('mode',['write','finalize'])
def test_stale_artifact_writer_rolls_back_files_rows_and_checkpoint(core_pg_repository,mode):
    repository=core_pg_repository
    model,_=wire_artifacts();identifier,_=start_artifacts(repository,model)
    assert step(repository[0],identifier,repository[1],model).status=='running'
    if mode=='finalize':
        for _ in range(6):
            with repository[0]() as session:
                if len(session.scalars(select(ArtifactRecord)).all())==5:break
            step(repository[0],identifier,repository[1],model)
    with repository[0]() as session:
        before={row.id:(row.content_hash,row.status) for row in session.scalars(select(ArtifactRecord))}
    entered,released=ThreadEvent(),ThreadEvent();original=model.adapter
    class Block:
        def complete(self,messages,tools):
            entered.set();assert released.wait(timeout=12)
            return original.complete(messages,tools)
    model.adapter=Block()
    with repository[0].begin() as session:old=claim(session,identifier)
    with ThreadPoolExecutor(1) as pool:
        future=pool.submit(execute,repository[0],old,repository[1],model)
        assert entered.wait(timeout=12)
        with repository[0].begin() as session:
            work=session.get(WorkItem,old.work_id);work.lease_until=utcnow()-timedelta(seconds=1)
        with repository[0].begin() as session:new=claim(session,identifier)
        assert new.generation>old.generation
        released.set();future.result(timeout=12)
    with repository[0]() as session:
        after={row.id:(row.content_hash,row.status) for row in session.scalars(select(ArtifactRecord))}
        assert after==before
        assert session.scalar(select(ManifestRecord)) is None
        assert session.get(WorkItem,new.work_id).owner==new.owner
    assert len(list(ArtifactStore().root.rglob('*.md')))==len(before)
    fresh,_=wire_artifacts()
    execute(repository[0],new,repository[1],fresh)
    state=drain(repository,identifier,fresh)
    assert state.status=='artifacts_validated'


@pytest.mark.parametrize('core_pg_repository',TARGETS,indirect=True)
def test_artifact_engine_runs_in_actual_independent_celery_worker(core_pg_repository,tmp_path):
    repository=core_pg_repository;identifier,_=start_artifacts(repository)
    broker=os.environ['SECURITY_AGENT_TEST_REDIS_URL']
    environment={**os.environ,'AUDIT_DATABASE_URL':repository[0].core_url,'CELERY_BROKER_URL':broker,
        'AUDIT_SECURITY_AGENT_ENABLED':'true','AUDIT_STORAGE_ROOT':str(repository[1].root),
        'AUDIT_LLM_PROVIDER':'mock','LANGSMITH_TRACING':'false','LANGCHAIN_TRACING_V2':'false'}
    client=Celery('artifact-integration',broker=broker);node='artifact-'+uuid4().hex[:8]+'@test'
    log_path=tmp_path/'worker.log'
    with log_path.open('w') as log:
        process=subprocess.Popen([sys.executable,'-m','celery','-A','app.security_agent.worker:celery','worker',
            '-Q','security-agent','--concurrency=2','--without-gossip','--without-mingle','--without-heartbeat',
            '--loglevel=WARNING','--hostname='+node],cwd=Path(__file__).resolve().parents[2],env=environment,stdout=log,stderr=subprocess.STDOUT)
        try:
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                assert process.poll() is None,log_path.read_text()
                if client.control.ping(destination=[node],timeout=1):break
            else:pytest.fail(log_path.read_text())
            client.send_task('audit.security_agent.recover',queue='security-agent')
            deadline=time.monotonic()+25
            while time.monotonic()<deadline:
                with repository[0]() as session:state=read(session.get(Operation,identifier))
                if state.status not in {'queued','running'}:break
                assert process.poll() is None,log_path.read_text()
                time.sleep(.15)
            assert state.status=='artifacts_validated',(state.model_dump(),log_path.read_text())
            with repository[0]() as session:
                records=session.scalars(select(ArtifactRecord)).all()
                assert len(records)==5 and all(row.status=='validated' for row in records)
                assert session.scalar(select(ManifestRecord))
        finally:
            client.close();process.terminate()
            try:process.wait(timeout=12)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
