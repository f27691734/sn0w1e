import json
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select

from app.agent_v2.baseline.contracts import CheckId, UnitOutput
from app.agent_v2.models import AuditUnit, CoverageFile, EventRecord
from app.agent_v2.service import read_state
from r3_fixtures import prepare_baseline, real_gateway, create, batch


@pytest.mark.parametrize("mode", ["missing_check", "duplicate_check", "evidence", "run", "unit", "simulation", "path", "tool", "http"])
def test_invalid_results_fail_one_unit_without_affecting_other_files(repository, mode):
    _, _, threat = prepare_baseline(repository, {"a.py": "value=1\n", "b.py": "value=2\n"})
    def handler(stage, request):
        output = UnitOutput(run_id=stage.run_id, unit_id=stage.unit_id, simulation=False, checks=[{
            "check_id": check, "assessment": "needs_context", "rationale": "check", "evidence_id": stage.evidence_id} for check in CheckId]).model_dump(mode="json")
        if stage.source.file_path == "a.py":
            if mode == "missing_check": output["checks"].pop()
            if mode == "duplicate_check": output["checks"][-1] = output["checks"][0]
            if mode == "evidence": output["checks"][0]["evidence_id"] = str(uuid4())
            if mode == "run": output["run_id"] = str(uuid4())
            if mode == "unit": output["unit_id"] = str(uuid4())
            if mode == "simulation": output["simulation"] = True
            if mode == "path": output["file_path"] = "fabricated.py"
            if mode == "http": return httpx.Response(500, text="must-not-save-test-only-r3-key")
            if mode == "tool":
                return httpx.Response(200, json={"choices": [{"finish_reason": "tool_calls", "message": {"tool_calls": [{
                    "id": "shell", "type": "function", "function": {"name": "shell", "arguments": "{}"}}]}}]})
        return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(output)}}]})
    gateway, calls = real_gateway(handler)
    identifier = create(repository, threat, gateway)
    state = read_state(batch(repository, identifier, gateway))
    assert state.status == "incomplete" and state.result.payload.metrics.reviewed_files == 1
    assert state.result.payload.metrics.failed_files == 1
    factory, *_ = repository
    with factory() as session:
        files = session.scalars(select(CoverageFile).where(CoverageFile.run_id == identifier)).all()
        assert {file.path: file.status for file in files} == {"a.py": "failed", "b.py": "reviewed"}
        assert all(file.deep_required for file in files if file.path == "b.py")
        persisted = json.dumps([row.payload for row in session.scalars(select(EventRecord).where(EventRecord.run_id == identifier))])
        assert "test-only-r3-key" not in persisted


def test_small_context_budget_records_failure_and_no_false_completion(repository):
    _, _, threat = prepare_baseline(repository, {"long.py": "value='" + "x" * 6000 + "'\n"})
    gateway, calls = real_gateway()
    identifier = create(repository, threat, gateway, chunk_bytes=8000, context_byte_budget=4096)
    state = read_state(batch(repository, identifier, gateway))
    assert state.status == "incomplete" and not calls
    factory, *_ = repository
    with factory() as session:
        file = session.scalar(select(CoverageFile).where(CoverageFile.run_id == identifier))
        unit = session.scalar(select(AuditUnit).where(AuditUnit.coverage_id == file.id))
        assert unit.reason == "baseline_context_budget_exceeded"


def test_empty_source_is_program_verified_and_not_a_model_call(repository):
    _, _, threat = prepare_baseline(repository, {"empty.py": ""})
    gateway, calls = real_gateway()
    state = read_state(batch(repository, create(repository, threat, gateway), gateway))
    assert state.status == "completed" and state.result.payload.metrics.empty_files == 1
    assert state.result.payload.metrics.baseline_complete and state.model_calls == 0 and not calls


def test_provider_credential_echo_is_redacted_from_persisted_review(repository):
    _, _, threat = prepare_baseline(repository, {"a.py": "value=1\n"})
    def handler(stage, request):
        output = UnitOutput(run_id=stage.run_id, unit_id=stage.unit_id, simulation=False, checks=[{
            "check_id": check, "assessment": "needs_context", "rationale": "test-only-r3-key", "evidence_id": stage.evidence_id} for check in CheckId])
        return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": output.model_dump_json()}}]})
    gateway, _ = real_gateway(handler)
    identifier = create(repository, threat, gateway)
    batch(repository, identifier, gateway)
    factory, *_ = repository
    with factory() as session:
        file = session.scalar(select(CoverageFile).where(CoverageFile.run_id == identifier))
        unit = session.scalar(select(AuditUnit).where(AuditUnit.coverage_id == file.id))
        assert "test-only-r3-key" not in json.dumps(unit.result)
        assert unit.result["checks"][0]["rationale"] == "[REDACTED]"
