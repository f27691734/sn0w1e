import json
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.security_agent.models import Event
from app.security_agent.schemas.common import StageSubmission
from app.security_agent.schemas.submission_envelope import status_submission
from helpers import drain
from phase1_fixtures import start_phase1, wire_phase1


def test_status_before_submission_reaches_document_validation(repository):
    def prefix(result, initial, messages):
        if initial.get("task") or result.tool_calls:
            return result
        return result.model_copy(update={"content": "所有必需产物已就绪：project-profile.md 等。\n\n" + result.content})

    model, _ = wire_phase1(mutator=prefix)
    identifier, _ = start_phase1(repository, model)
    state = drain(repository, identifier, model, count=500)
    assert state.status == "phase_1_completed", state.error_code
    with repository[0]() as session:
        kinds = session.scalars(select(Event.kind).where(Event.operation_id == identifier)).all()
        assert kinds.count("stage_submission_normalized") == 1
        assert "artifact_manifest_validated" in kinds


@pytest.mark.parametrize("change", [
    "session_id", "operation_id", "phase", "simulation", "path", "extra", "duplicate",
    "two_objects", "trailing_text", "truncated", "code_fence", "nested", "same_line",
])
def test_status_does_not_hide_invalid_or_ambiguous_submission(change):
    expected = StageSubmission(operation_id=uuid4(), session_id=uuid4(), phase=1,
                               simulation=False, artifact_paths=["stages/phase-1/a.md"])
    data = expected.model_dump(mode="json")
    prefix = "已就绪\r\n\r\n"
    assert status_submission(prefix + json.dumps(data), expected)
    if change in {"session_id", "operation_id"}:
        data[change] = str(uuid4())
    elif change == "phase":
        data["phase"] = True
    elif change == "simulation":
        data["simulation"] = 0
    elif change == "path":
        data["artifact_paths"] = ["stages/phase-1/b.md"]
    elif change == "extra":
        data["status"] = "approved"
    raw = json.dumps(data)
    candidates = {
        "duplicate": prefix + '{"phase":2,' + raw[1:],
        "two_objects": prefix + raw + raw,
        "trailing_text": prefix + raw + " done",
        "truncated": prefix + raw[:-1],
        "code_fence": prefix + "```json\n" + raw + "\n```",
        "nested": prefix + '{"submission":' + raw + '}',
        "same_line": "已就绪 " + raw,
    }
    assert status_submission(candidates.get(change, prefix + raw), expected) is None
