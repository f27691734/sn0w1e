import json
from uuid import uuid4

import pytest
from sqlalchemy import event, select

from app.context.service import SourceReader
from app.models import Finding, ScanJob
from app.security_agent.core.errors import AgentError
from app.security_agent.core.operation import claim, control, read
from app.security_agent.core.orchestrator import execute, step
from app.security_agent.core.state import OperationRequest
from app.security_agent.models import Event, Operation, WorkItem
from helpers import drain, start, wire_model


@pytest.mark.parametrize("protocol", ["native", "json_actions"])
def test_real_http_protocol_multiround_and_checkpoint_recreation(repository, protocol):
    model, requests = wire_model(protocol=protocol)
    identifier, _ = start(repository, model, trace_enabled=True)
    first = step(repository[0], identifier, repository[1], model)
    assert first.status == "running" and len(requests) == 1
    with repository[0]() as session:
        checkpoint = session.scalar(select(WorkItem)).checkpoint
        assert checkpoint["records"] and checkpoint["scope"].startswith(identifier)
        assert session.scalar(select(ScanJob)) is None
    # Recreate transport and executor as a new worker process would do.
    restored, later = wire_model(protocol=protocol)
    state = drain(repository, identifier, restored)
    assert state.status == "awaiting_artifact_validation", state.error_code
    assert state.model_attempts == 3 and len(later) == 2
    assert any(item["role"] == "tool" for item in later[0]["messages"])
    assert not state.identity.simulation
    with repository[0]() as session:
        assert session.scalar(select(Finding)) is None and session.scalar(select(ScanJob)) is None
        events = session.scalars(select(Event).where(Event.operation_id == identifier)).all()
        assert any(row.kind == "model_response" and row.private for row in events)
        assert all(row.payload.get("stage_completed") is not True for row in events)
    data = json.dumps(requests + later, ensure_ascii=False)
    assert "BUSINESS_BODY_CANARY" not in data and "JAVA_BODY_CANARY" not in data
    assert "Phase 2 — Threat Surface Analysis" not in data and "Phase 3 — Vulnerability Identification" not in data


def test_mock_is_explicit_and_stops_at_unimplemented_gate(repository):
    identifier, model = start(repository)
    state = drain(repository, identifier, model)
    assert state.status == "awaiting_artifact_validation" and state.identity.simulation
    with repository[0]() as session:
        assert all(row.simulation for row in session.scalars(select(Event)))
        assert not session.scalar(select(Event).where(Event.private.is_(True)))


def test_recon_metadata_never_opens_source_members_or_call_indexes(repository, monkeypatch):
    from zipfile import ZipFile
    def forbidden(*args, **kwargs):
        pytest.fail("Core metadata accessed function bodies")
    monkeypatch.setattr(SourceReader, "read", forbidden)
    monkeypatch.setattr(ZipFile, "open", forbidden)
    def guard(connection, cursor, sql, *args):
        assert not any(name in sql.lower() for name in ("code_symbols", "code_relations", "data_flows"))
    event.listen(repository[0].kw["bind"], "before_cursor_execute", guard)
    identifier, model = start(repository)
    assert drain(repository, identifier, model).status == "awaiting_artifact_validation"


@pytest.mark.parametrize("attack", ["wrong_operation", "wrong_session", "wrong_phase", "wrong_simulation", "human_status", "invented_evidence", "traversal", "plain_text"])
def test_forged_completion_cannot_pass_core_submission_schema(repository, attack):
    def mutate(message, initial, results):
        if len(results) < 2:
            return message
        output = json.loads(message["content"])
        if attack == "wrong_operation": output["operation_id"] = str(uuid4())
        elif attack == "wrong_session": output["session_id"] = str(uuid4())
        elif attack == "wrong_phase": output["phase"] = 2
        elif attack == "wrong_simulation": output["simulation"] = True
        elif attack == "human_status": output["status"] = "confirmed"
        elif attack == "invented_evidence": output["evidence_ids"] = [str(uuid4())]
        elif attack == "traversal": output["artifact_paths"] = ["stages/phase-1/../../upstream.md"]
        message["content"] = "审计完成" if attack == "plain_text" else json.dumps(output)
        return message
    model, _ = wire_model(mutate)
    identifier, _ = start(repository, model)
    state = drain(repository, identifier, model)
    assert state.status == "failed" and state.error_code == "stage_submission_invalid"


@pytest.mark.parametrize("policy,error", [({"max_model_attempts": 1}, "model_attempt_budget_exhausted"),
    ({"max_iterations": 2}, "iteration_budget_exhausted"), ({"max_tool_calls": 1}, "tool_call_budget_exhausted"),
    ({"context_bytes": 8000}, "model_context_budget_exhausted")])
def test_budgets_leave_explicit_failure(repository, policy, error):
    model, _ = wire_model()
    identifier, _ = start(repository, model, **policy)
    state = drain(repository, identifier, model)
    assert state.status == "failed" and state.error_code == error


def test_pause_resume_keeps_same_session_and_checkpoint(repository):
    identifier, model = start(repository)
    first = step(repository[0], identifier, repository[1], model)
    with repository[0].begin() as session:
        control(session, identifier, "pause")
    paused = step(repository[0], identifier, repository[1], model)
    assert paused.status == "paused" and paused.model_attempts == first.model_attempts
    with repository[0].begin() as session:
        control(session, identifier, "resume")
    state = drain(repository, identifier, model)
    assert state.status == "awaiting_artifact_validation" and state.session_id == first.session_id


def test_cancellation_fences_out_inflight_result(repository):
    identifier, model = start(repository)
    with repository[0].begin() as session:
        lease = claim(session, identifier)
    with repository[0].begin() as session:
        control(session, identifier, "cancel")
    execute(repository[0], lease, repository[1], model)
    with repository[0]() as session:
        row = session.get(Operation, identifier)
        assert row.status == "cancelled" and not session.scalar(select(WorkItem)).checkpoint
        assert read(row).model_attempts == 0


@pytest.mark.parametrize("statuses,expected", [([503], "awaiting_artifact_validation"), ([401], "failed"), ([200], "awaiting_artifact_validation")])
def test_finite_transient_retry_reserves_each_actual_http_attempt(repository, statuses, expected):
    model, requests = wire_model(status_sequence=statuses)
    identifier, _ = start(repository, model)
    state = drain(repository, identifier, model)
    assert state.status == expected
    assert state.model_attempts == len(requests)
    if statuses == [503]: assert len(requests) == 4
    if statuses == [401]: assert len(requests) == 1


def test_raw_trace_budget_is_bounded_and_credentials_are_redacted(repository):
    model, _ = wire_model()
    identifier, _ = start(repository, model, trace_enabled=True, trace_byte_limit=20)
    state = drain(repository, identifier, model)
    assert state.trace_truncated and state.trace_bytes == 0
    with repository[0]() as session:
        assert session.scalar(select(Event).where(Event.private.is_(True))) is None
    credential = model.credential
    nested = {"text": json.dumps({"content": json.dumps({"credential": credential}, ensure_ascii=False)}, ensure_ascii=False)}
    clean = model.sanitized(nested)
    assert json.loads(json.loads(clean["text"])["content"])["credential"] == "[REDACTED]"


def test_snapshot_mutation_stops_before_model_call(repository):
    identifier, model = start(repository)
    repository[1].path(repository[2].storage_key).write_bytes(b"changed archive")
    state = drain(repository, identifier, model)
    assert state.error_code == "snapshot_verification_failed" and state.model_attempts == 0


def test_request_cannot_select_future_stage_or_static_candidate(repository):
    for extra in ({"phase": 4}, {"candidate_id": str(uuid4())}, {"status": "confirmed"}):
        with pytest.raises(ValueError):
            OperationRequest(snapshot_id=repository[2].id, **extra)


def test_repeated_calls_are_detected_and_denied_results_return_to_model(repository):
    from app.llm.adapter import ModelMessage,ToolCall,FunctionCall
    from app.security_agent.gateways.model_gateway import configured_model
    from app.security_agent.core.config import ExecutionPolicy
    seen=[]
    class Repeat:
        def complete(self,messages,tools):
            seen.extend(json.loads(item['content']) for item in messages if item['role']=='tool')
            return ModelMessage(tool_calls=[ToolCall(id='repeat-'+uuid4().hex,function=FunctionCall(name='shell',arguments='{}'))])
    model=configured_model('simulation',ExecutionPolicy());model.adapter=Repeat()
    identifier,_=start(repository,model,max_repeated_calls=1)
    state=drain(repository,identifier,model)
    assert state.error_code=='repeated_tool_budget_exhausted'
    assert seen and seen[0]['status']=='denied' and seen[0]['error_code']=='tool_not_authorized'


def test_truncated_tool_results_do_not_disclose_evidence():
    from app.security_agent.core.context_manager import bounded_result
    from app.security_agent.core.config import ExecutionPolicy
    from app.security_agent.schemas.common import ToolResult
    result=ToolResult(tool_id='large',call_id='a',status='complete',data={'body':'x'*1000},evidence_ids=[uuid4()])
    wire,delivered=bounded_result(result,[],[],ExecutionPolicy(tool_result_bytes=512))
    assert delivered.status=='truncated' and not delivered.evidence_ids
    assert 'body' not in json.loads(wire['content'])['data']


def test_frozen_model_and_checkpoint_scope_cannot_silently_change(repository):
    identifier,model=start(repository)
    step(repository[0],identifier,repository[1],model)
    with repository[0].begin() as session:
        row=session.scalar(select(WorkItem));row.checkpoint={**row.checkpoint,'scope':'foreign-session'}
    state=drain(repository,identifier,model)
    assert state.error_code=='checkpoint_scope_invalid'
    other,_=start(repository)
    model.identity=model.identity.model_copy(update={'configuration_hash':'b'*64})
    state=drain(repository,other,model)
    assert state.error_code=='frozen_configuration_changed' and state.model_attempts==0


def test_one_operation_failure_does_not_stop_another(repository):
    bad,bad_model=start(repository,max_model_attempts=1)
    good,good_model=start(repository)
    assert drain(repository,bad,bad_model).status=='failed'
    assert drain(repository,good,good_model).status=='awaiting_artifact_validation'


def test_duplicate_worker_delivery_does_not_requeue_active_session(repository,monkeypatch):
    from app.security_agent import worker
    identifier,_=start(repository)
    with repository[0].begin() as session:assert claim(session,identifier)
    sent=[]
    monkeypatch.setenv('AUDIT_SECURITY_AGENT_ENABLED','true')
    monkeypatch.setattr(worker,'SessionLocal',repository[0])
    monkeypatch.setattr(worker,'get_storage',lambda:repository[1])
    monkeypatch.setattr(worker,'enqueue',lambda value:sent.append(value))
    worker.core_step(identifier)
    assert sent==[]


def test_worker_configuration_change_fails_durably_instead_of_looping(repository,monkeypatch):
    from app.security_agent import worker
    from app.security_agent.core.errors import AgentError
    identifier,_=start(repository)
    monkeypatch.setenv('AUDIT_SECURITY_AGENT_ENABLED','true')
    monkeypatch.setattr(worker,'SessionLocal',repository[0])
    def unavailable(*args):raise AgentError('model_not_configured')
    monkeypatch.setattr(worker,'configured_model',unavailable)
    worker.core_step(identifier)
    with repository[0]() as session:
        assert read(session.get(Operation,identifier)).error_code=='model_not_configured'
        assert session.scalar(select(WorkItem)).status=='failed'
