"""Sanitized reproductions of nested validation and trace rotation failures."""
import json
from uuid import uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from app.security_agent.core.operation import create
from app.security_agent.core.state import OperationRequest
from app.security_agent.core.validation import diagnostics
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from app.security_agent.models import Event, WorkItem
from app.security_agent.phase2.contracts import Statement, SurfaceBatchResult
from helpers import drain
from phase1_fixtures import project
from phase2_fixtures import wire_phase2


def sample(count):
    statement = dict(text="PRIVATE", basis="unknown", evidence_ids=[uuid4()])
    nested = dict(key="sample", input_type="unknown", data_form="test", trust_level="unknown",
                  attacker_control="unknown", assessment=statement)
    item = dict(interface_id=uuid4(), component_id=uuid4(), disposition="uncertain",
                assessment={**statement, "assumptions": ["test"]}, risk_priority="unknown",
                input_sources=[nested])
    return dict(operation_id=uuid4(), session_id=uuid4(), task_id=uuid4(), context_version=uuid4(),
                simulation=True, surfaces=[item] * count, scenarios=[], unknowns=["unknown"])


@pytest.mark.parametrize("count", [4, 7])
def test_nested_assumptions_cascade(count):
    data = sample(count)
    # Keep one valid sibling as in the two retained real-world error patterns.
    item = data["surfaces"][0]
    child = item["input_sources"][0]
    data["surfaces"].insert(0, {**item, "input_sources": [{**child, "assessment": item["assessment"]}]})
    with pytest.raises(ValidationError) as err:
        SurfaceBatchResult.model_validate(data)
    issues, report, recoverable = diagnostics(err.value, SurfaceBatchResult)
    assert recoverable and report["primary"] == report["related"] == count
    assert report["total"] == 2 * count
    assert issues[-1] == {"path": f"surfaces.{count}.input_sources.0.assessment.assumptions",
                         "type": "assumptions_required"}
    assert report["groups"][0]["count"] == count
    assert "PRIVATE" not in str((issues, report))


def test_schema_and_diagnostic_bounds():
    schema = Statement.model_json_schema()
    assert schema["then"]["properties"]["assumptions"]["minItems"] == 1
    for basis in ("unknown", "inferred"):
        with pytest.raises(ValidationError):
            Statement(text="test", basis=basis, evidence_ids=[uuid4()], assumptions=["  "])
    data = sample(1)
    data.update({f"PRIVATE_KEY{i}": "SECRET" for i in range(100)})
    with pytest.raises(ValidationError) as err:
        SurfaceBatchResult.model_validate(data)
    issues, report, recoverable = diagnostics(err.value, SurfaceBatchResult)
    assert not recoverable and len(issues) == 64 and report["omitted"] > 0
    assert "PRIVATE" not in str((issues, report))


@pytest.mark.parametrize("protocol,repeat", [("native", False), ("json_actions", True)])
def test_bounded_correction_and_private_trace_independence(repository, protocol, repeat):
    attempts = []
    def mutate(result, initial, messages):
        if initial["phase"] != 2 or not initial.get("task") or result.tool_calls:
            return result
        attempts.append(initial["session_id"])
        if len(attempts) == 1 and protocol == "native":
            result.content = "PRIVATE malformed JSON"
        elif repeat or len(attempts) == 2:
            value = json.loads(result.content)
            item = value["surfaces"][0]["input_sources"][0]["assessment"]
            item["text"] = "PRIVATE"
            del item["assumptions"]
            result.content = json.dumps(value)
        return result

    repo = project(repository, {"app.py":"from fastapi import FastAPI\napp=FastAPI()\n@app.get('/items')\ndef items():\n return 0\n"})
    model, calls = wire_phase2(protocol, mutate)
    req = OperationRequest(snapshot_id=repo[2].id, execution_mode="model", execution_kind="threat_surface",
                           policy={"trace_enabled": False})
    with repo[0].begin() as db:
        identifier = create(db, RepositoryGateway(db, repo[1]), model, req).id
    state = drain(repo, identifier, model, count=400)
    assert len(set(attempts)) == 1 and len(attempts) == (2 if repeat else 3)
    assert state.status == ("paused" if repeat else "phase_2_completed"), state.error_code
    assert any("assessment.assumptions" in str(body["messages"][-1]) for _, body in calls)
    with repo[0]() as db:
        events = db.scalars(select(Event).where(Event.kind == "output_validation_failed")).all()
        assert events and all(not e.private and "PRIVATE" not in str(e.payload) for e in events)
        if repeat:
            work = db.scalar(select(WorkItem).where(WorkItem.phase == 2))
            assert not work.threat_state["task_checkpoint"]
            assert work.threat_state["tasks"][0]["validation_errors"][0]["type"] == "assumptions_required"


def test_empty_collection_does_not_become_a_cascade_without_invalid_children():
    data = sample(1)
    data["surfaces"][0]["input_sources"] = []
    with pytest.raises(ValidationError) as err:
        SurfaceBatchResult.model_validate(data)
    issues, summary, _ = diagnostics(err.value, SurfaceBatchResult)
    assert issues[0] == {"path": "surfaces.0.input_sources", "type": "too_short"}
    assert summary["primary"] == 1


def test_private_trace_rotation_preserves_diagnostic_event(repository):
    from types import SimpleNamespace
    from app.security_agent.observability.events import EventBuffer
    from phase1_fixtures import start_phase1

    identifier, model = start_phase1(repository)
    with repository[0].begin() as session:
        work = session.scalar(select(WorkItem).where(WorkItem.operation_id == identifier))
        state = SimpleNamespace(trace_bytes=0, trace_truncated=False, operation_id=identifier,
                                session_id=work.session_id, identity=model.identity, phase=1,
                                request=SimpleNamespace(policy=SimpleNamespace(trace_byte_limit=80, trace_enabled=True)))
        buffer = EventBuffer(state, model)
        buffer.observe("model_response", {"body": "OLD_PRIVATE" * 5})
        buffer.observe("output_validation_failed", {"primary": 1, "related": 1})
        buffer.observe("model_response", {"body": "NEW_PRIVATE" * 5})
        buffer.rotate(session)
        buffer.flush(session)
        session.flush()
        rows = session.scalars(select(Event).where(Event.operation_id == identifier)).all()
        assert buffer.truncated and all("OLD_PRIVATE" not in str(e.payload) for e in rows)
        assert any(e.kind == "output_validation_failed" and not e.private for e in rows)
