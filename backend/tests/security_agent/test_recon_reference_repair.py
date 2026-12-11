import json
from uuid import uuid4
import pytest
from sqlalchemy import select
from app.security_agent.models import WorkItem, Event
from phase1_fixtures import start_phase1, wire_phase1
from helpers import drain


@pytest.mark.parametrize("always_bad", [False, True])
def test_reference_repair_is_same_session_bounded_and_preserves_evidence_checks(
    repository, always_bad
):
    rejected = {}

    def mutate(result, initial, messages):
        if initial.get("task") and not result.tool_calls:
            key = initial["task"]["task_id"]
            count = rejected.get(key, 0)
            rejected[key] = count + 1
            if always_bad or count == 0:
                value = json.loads(result.content)
                value["project_types"][0]["source_reference_ids"] = [str(uuid4())]
                return result.model_copy(update={"content": json.dumps(value)})
        return result

    model, calls = wire_phase1(mutator=mutate)
    identifier, _ = start_phase1(repository, model, max_model_attempts=256)
    state = drain(repository, identifier, model, count=500)
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(WorkItem.operation_id == identifier)
        )
        tasks = work.recon_state["tasks"]
        events = session.scalars(
            select(Event).where(
                Event.operation_id == identifier,
                Event.kind == "recon_task_reference_repair_requested",
            )
        ).all()
        assert events and all(not e.payload["budgets_reset"] for e in events)
        for task in tasks:
            messages = [
                payload
                for initial, payload in calls
                if initial.get("task", {}).get("task_id") == task["task_id"]
            ]
            sessions = {
                json.loads(
                    next(
                        m["content"] for m in payload["messages"] if m["role"] == "user"
                    )
                )["session_id"]
                for payload in messages
            }
            assert sessions == {task["session_id"]}
            notices = [
                json.loads(message["content"].split("\n", 1)[1])
                for payload in messages
                for message in payload["messages"]
                if message.get("role") == "user"
                and message.get("content", "").startswith("RECON_REFERENCE_REPAIR\n")
            ]
            assert notices and all(
                notice["allowed_source_reference_ids"] for notice in notices
            )
            delivered = {
                identifier
                for payload in messages
                for message in payload["messages"]
                if message.get("role") == "tool"
                for identifier in json.loads(message["content"]).get(
                    "source_reference_ids", []
                )
            }
            assert all(
                set(notice["allowed_source_reference_ids"]) <= delivered
                for notice in notices
            )
            assert task["repair_attempts"] == (2 if always_bad else 1)
            assert rejected[task["task_id"]] == (3 if always_bad else 2)
        if always_bad:
            assert state.error_code == "recon_tasks_incomplete"
            assert all(
                t["status"] == "failed"
                and t["observations"] is None
                and t["error_code"] == "recon_source_not_disclosed"
                for t in tasks
            )
        else:
            assert state.status == "phase_1_completed", state.model_dump()
            assert all(
                t["status"] == "complete" and t["validation_errors"] == []
                for t in tasks
            )
