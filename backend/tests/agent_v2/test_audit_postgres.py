"""Run explicitly against a disposable PostgreSQL URL; never a deployment DB."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import os
from threading import Barrier, Event
from uuid import UUID, uuid4

import pytest
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import sessionmaker

from app.db import Base
from app.models import CodeFile, Project, RepositorySnapshot
from app.agent_v2.audit.service import execute_lease, TaskProcessor
from app.agent_v2.audit.tasks import claim, utcnow
from app.agent_v2.audit.contracts import TaskCheckpoint
from app.agent_v2.evidence import EvidenceStore
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.models import AuditTask, AuditRun, EventRecord, EvidenceRecord
from app.agent_v2.contracts import EventDetail, EventKind
from app.agent_v2.events import record
from app.agent_v2.service import read_state
from test_audit_runtime import at_investigations
from test_project_audit import drain


TARGETS = [os.environ["AUDIT_V2_R7_TEST_DATABASE_URL"]] if os.getenv("AUDIT_V2_R7_TEST_DATABASE_URL") else []


@pytest.fixture
def pg_repository(repository, request):
    url = request.param
    schema = "r7_runtime_" + uuid4().hex
    admin = create_engine(url)
    with admin.begin() as connection:
        connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    engine = create_engine(url, connect_args={"options": f"-csearch_path={schema}"}, pool_size=6)
    factory = sessionmaker(engine, expire_on_commit=False)
    factory.audit_test_url = url + ("&" if "?" in url else "?") + "options=-csearch_path%3D" + schema
    Base.metadata.create_all(engine)
    old_factory, storage, snapshot, file, source, database = repository
    with old_factory() as session:
        project = session.get(Project, snapshot.project_id)
    with factory.begin() as session:
        session.add(Project(id=project.id, name=project.name)); session.flush()
        session.add(RepositorySnapshot(**{column.name: getattr(snapshot, column.name) for column in RepositorySnapshot.__table__.columns})); session.flush()
        session.add(CodeFile(**{column.name: getattr(file, column.name) for column in CodeFile.__table__.columns}))
    try:
        yield factory, storage, snapshot, file, source, database
    finally:
        engine.dispose()
        with admin.begin() as connection:
            connection.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
        admin.dispose()


@pytest.mark.parametrize("pg_repository", TARGETS, indirect=True)
def test_postgres_concurrent_admission_and_overlapping_model_steps(pg_repository, tmp_path):
    identifier, model, processor = at_investigations(pg_repository, concurrency=2)
    factory = pg_repository[0]
    def take():
        with factory.begin() as session:
            return claim(session, identifier)
    with ThreadPoolExecutor(2) as pool:
        leases = list(pool.map(lambda _: take(), range(2)))
    assert len({lease.task_id for lease in leases}) == 2
    assert take() is None
    original = model.adapter
    entered = Barrier(2)
    class ConcurrentAdapter:
        def complete(self, messages, tools):
            entered.wait(timeout=15)
            return original.complete(messages, tools)
    model.adapter = ConcurrentAdapter()
    with ThreadPoolExecutor(2) as pool:
        outcomes = list(pool.map(lambda lease: execute_lease(factory, lease, processor), leases))
    assert outcomes == [None, None]
    model.adapter = original
    with factory() as session:
        assert all(session.get(AuditTask, lease.task_id).checkpoint_revision == 1 for lease in leases)
        assert read_state(session.get(AuditRun, identifier)).model_calls == 2
    state = drain(pg_repository, identifier, model, tmp_path)
    assert state.status == "completed"


@pytest.mark.parametrize("pg_repository", TARGETS, indirect=True)
def test_postgres_concurrent_evidence_anchor_registration_is_idempotent(pg_repository):
    identifier, model, processor = at_investigations(pg_repository)
    factory, storage, *_ = pg_repository
    with factory() as session:
        state = read_state(session.get(AuditRun, identifier))
        task = session.scalar(select(AuditTask).where(AuditTask.run_id == identifier, AuditTask.kind == "investigate"))
        file_id = UUID(task.payload["file_id"])
    gate = Barrier(2)
    def save():
        with factory.begin() as session:
            store = EvidenceStore(session, LocalRepositoryGateway(session, storage))
            gate.wait(timeout=10)
            return store.register_window(UUID(identifier), file_id, 0, 8)
    with ThreadPoolExecutor(2) as pool:
        values = list(pool.map(lambda _: save(), range(2)))
    assert values[0] == values[1]
    with factory() as session:
        assert len(session.scalars(select(EvidenceRecord).where(EvidenceRecord.run_id == identifier)).all()) == 1


@pytest.mark.parametrize("pg_repository", TARGETS, indirect=True)
def test_postgres_inflight_stale_worker_rolls_back_all_output(pg_repository):
    identifier, model, _ = at_investigations(pg_repository)
    factory = pg_repository[0]
    with factory.begin() as session:
        lease = claim(session, identifier)
    entered, release = Event(), Event()
    def slow_processor(session, task, state):
        record(session, state, EventKind.returned, EventDetail(operation="model", target_id="stale_probe"))
        entered.set()
        assert release.wait(timeout=15)
        return True, TaskCheckpoint(result={"must_not_commit": True})
    with ThreadPoolExecutor(1) as pool:
        running = pool.submit(execute_lease, factory, lease, slow_processor)
        assert entered.wait(timeout=10)
        with factory.begin() as session:
            session.execute(update(AuditTask).where(AuditTask.id == lease.task_id).values(lease_until=utcnow() - timedelta(seconds=1)))
        with factory.begin() as session:
            newer = claim(session, identifier)
        assert newer and newer.task_id == lease.task_id and newer.generation > lease.generation
        release.set()
        assert running.result(timeout=15) == "task_lease_lost"
    with factory() as session:
        task = session.get(AuditTask, lease.task_id)
        assert task.checkpoint_revision == 0 and task.owner == newer.owner
        assert all(row.payload["detail"].get("target_id") != "stale_probe" for row in session.scalars(select(EventRecord).where(EventRecord.run_id == identifier)))
