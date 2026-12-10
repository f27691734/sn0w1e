from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from app.agent_v2.audit.service import TaskProcessor, run_one
from app.agent_v2.audit.tools import AuditTools, definitions
from app.agent_v2.models import AuditRun, AuditTask, ReflectionRecord, CoverageFile, AuditTrace
from app.agent_v2.service import read_state
from app.agent_v2.evidence import EvidenceStore
from app.agent_v2.gateways.context import ContextGateway
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from audit_fixtures import MULTIPATH, protocol_gateway
from r3_fixtures import real_gateway
from test_project_audit import start, drain
from test_audit_runtime import at_investigations


def test_nested_wire_redaction_handles_json_escaped_credentials():
    import json
    from app.agent_v2.gateways.redaction import redact
    credential = 'key-"quoted"-\\-中文'
    raw = {"body": json.dumps({"choices": [{"message": {"content": json.dumps({"rationale": credential})}}]})}
    clean = redact(raw, credential)
    decoded = json.loads(json.loads(clean["body"])["choices"][0]["message"]["content"])
    assert decoded["rationale"] == "[REDACTED]"


def test_only_registered_read_tools_and_foreign_anchors_are_rejected(repository):
    identifier, model, _ = at_investigations(repository)
    factory, storage, *_ = repository
    events = []
    with factory.begin() as session:
        state = read_state(session.get(AuditRun, identifier))
        repository_gateway = LocalRepositoryGateway(session, storage)
        context = ContextGateway(session, repository_gateway, state.snapshot_id, state.run_id, EvidenceStore(session, repository_gateway))
        tools = AuditTools(context, lambda kind, detail: events.append((kind, detail)))
        assert tools.call("shell", '{"command":"echo forbidden"}')["error"] == "tool_not_allowed"
        assert tools.call("read_symbol", '{"symbol_id":"' + str(uuid4()) + '"}')["error"] == "context_symbol_outside_snapshot"
        assert tools.call("read_window", '{"file_id":"' + str(uuid4()) + '","start_byte":0,"end_byte":10}')["error"] == "source_outside_snapshot"
        assert all(tool["function"]["name"] not in {"shell", "http", "exploit", "verify", "write_file"} for tool in definitions())
        assert sum(kind == "gateway_requested" for kind, _ in events) == sum(kind == "gateway_failed" for kind, _ in events) == 3


@pytest.mark.parametrize("options,error", [({"max_rounds": 2}, "audit_round_budget_exhausted"),
    ({"max_tools": 1}, "audit_tool_budget_exhausted"), ({"context_byte_budget": 8000}, "audit_context_budget_exceeded")])
def test_budgets_are_explicit_gaps_and_cannot_claim_deep_audit_success(repository, tmp_path, options, error):
    model, observed = protocol_gateway(explore=True)
    baseline, _ = real_gateway()
    identifier, _ = start(repository, MULTIPATH, model=model, **options)
    state = drain(repository, identifier, model, tmp_path, baseline)
    assert state.status == "incomplete" and state.result.coverage_complete
    with repository[0]() as session:
        assert session.scalar(select(AuditTask).where(AuditTask.run_id == identifier, AuditTask.error_code == error))
    if options.get("context_byte_budget") == 8000:
        assert observed == []  # Rejected locally before HTTP; reservation still recorded.


def test_baseline_budget_leaves_persisted_file_gaps(repository, tmp_path):
    identifier, model = start(repository, {"a.py": "value=1\n", "b.py": "value=2\n"}, baseline_max_calls=1)
    state = drain(repository, identifier, model, tmp_path)
    assert state.status == "incomplete" and not state.result.coverage_complete
    with repository[0]() as session:
        gaps = session.scalars(select(CoverageFile).where(CoverageFile.run_id == str(state.baseline_run_id), CoverageFile.status.in_(["pending", "partial"]))).all()
        assert gaps and all(row.reason in {"audit_baseline_budget_exhausted", "model_call_budget_exhausted"} for row in gaps)


def test_trace_limit_is_explicit_and_reflection_can_be_explicitly_disabled(repository, tmp_path, monkeypatch):
    from app.agent_v2.audit import trace
    monkeypatch.setattr(trace, "MAX_TRACE_BYTES", 100)
    identifier, model = start(repository, {"a.py": "value=1\n"}, trace_enabled=True, reflection_enabled=False)
    state = drain(repository, identifier, model, tmp_path)
    assert state.status == "completed" and state.trace_truncated and state.trace_bytes == 0
    with repository[0]() as session:
        assert not session.scalar(select(AuditTrace).where(AuditTrace.run_id == identifier))
        assert not session.scalar(select(ReflectionRecord).where(ReflectionRecord.run_id == identifier))
