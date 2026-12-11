from datetime import timedelta

import pytest
from sqlalchemy import select

from app.security_agent.core.config import ExecutionPolicy
from app.security_agent.core.errors import LeaseLost
from app.security_agent.core.operation import claim, fence, read, utc, utcnow
from app.security_agent.gateways.transport_limits import turn_time_limits, lease_seconds
from app.security_agent.models import Operation, WorkItem
from helpers import start
from test_model_read_timeout import configure


def test_long_read_extends_worker_and_existing_operation_lease_without_budget_reset(
    repository, monkeypatch
):
    configure(monkeypatch)
    monkeypatch.setenv("AUDIT_LLM_READ_TIMEOUT", "600")
    identifier, _ = start(repository)
    now = utcnow()
    with repository[0].begin() as session:
        before = read(session.get(Operation, identifier))
        old = claim(session, identifier, clock=lambda: now)
        work = session.get(WorkItem, old.work_id)
        soft, hard = turn_time_limits()
        assert soft == 2280 and hard == 2295
        assert utc(work.lease_until) == now + timedelta(seconds=2325)
        assert (
            before.request.policy
            == read(session.get(Operation, identifier)).request.policy
        )
    with repository[0].begin() as session:
        assert (
            claim(session, identifier, clock=lambda: now + timedelta(seconds=301))
            is None
        )
    with repository[0].begin() as session:
        new = claim(session, identifier, clock=lambda: now + timedelta(seconds=2326))
        assert new.generation > old.generation
    with repository[0]() as session:
        with pytest.raises(LeaseLost):
            fence(session, old, clock=lambda: now + timedelta(seconds=2326))
        state = read(session.get(Operation, identifier))
        assert state.model_attempts == before.model_attempts


def test_short_read_keeps_existing_worker_and_lease_limits(monkeypatch):
    configure(monkeypatch)
    assert turn_time_limits() == (210, 225)
    assert lease_seconds(ExecutionPolicy(lease_seconds=240)) == 240


def test_old_delivery_limits_requeue_before_work_claim(repository, monkeypatch):
    from app.security_agent import worker

    configure(monkeypatch)
    monkeypatch.setenv("AUDIT_LLM_READ_TIMEOUT", "600")
    identifier, _ = start(repository)
    monkeypatch.setattr(worker, "SessionLocal", repository[0])
    dispatched = []
    monkeypatch.setattr(worker, "enqueue", dispatched.append)
    worker.core_step.push_request(timelimit=(225, 210))
    try:
        worker.core_step.run(identifier)
    finally:
        worker.core_step.pop_request()
    assert dispatched == [identifier]
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(WorkItem.operation_id == identifier)
        )
        assert work.status == "pending" and work.owner is None
        assert read(session.get(Operation, identifier)).model_attempts == 0


def test_enqueued_messages_carry_current_limits(monkeypatch):
    from app.security_agent import worker

    configure(monkeypatch)
    monkeypatch.setenv("AUDIT_LLM_READ_TIMEOUT", "600")
    published = []
    monkeypatch.setattr(
        worker.core_step, "apply_async", lambda **kwargs: published.append(kwargs)
    )
    worker.enqueue("operation-fixture")
    assert published == [
        {
            "args": ["operation-fixture"],
            "queue": "security-agent",
            "soft_time_limit": 2280,
            "time_limit": 2295,
        }
    ]
