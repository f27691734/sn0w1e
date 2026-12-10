from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.agent_v2.contracts import (EventDetail, PublicationRequest, R0Input, R0Result,
                                    RunStatus, SourceRange, Stage)
from app.agent_v2.errors import V2Error
from app.agent_v2.state import AuditState, evolve, transition


def initial():
    return AuditState(run_id=uuid4(), trace_id=uuid4(), request=R0Input(snapshot_id=uuid4()),
                      snapshot_sha256="a" * 64)


def test_state_lifecycle_is_validated_and_terminal_states_cannot_restart():
    state = initial()
    with pytest.raises(ValidationError):
        state.status = RunStatus.running
    with pytest.raises(V2Error):
        transition(state, RunStatus.completed)
    running = transition(state, RunStatus.running)
    assert running.revision == 1 and state.status == RunStatus.queued
    with pytest.raises(ValidationError):
        transition(running, RunStatus.completed)
    failed = transition(running, RunStatus.failed, error_code="model_output_invalid")
    with pytest.raises(V2Error):
        transition(failed, RunStatus.running)
    with pytest.raises(ValidationError):
        evolve(running, model_calls=99)
    with pytest.raises(ValidationError):
        evolve(running, stage=Stage.recon)


@pytest.mark.parametrize("changes", [
    {"execution_mode": "real"}, {"max_candidates": 1}, {"findings": []}, {"schema_version": "9"},
])
def test_r0_input_does_not_accept_real_execution_or_v1_fields(changes):
    with pytest.raises(ValidationError):
        R0Input.model_validate({"snapshot_id": str(uuid4()), **changes})


@pytest.mark.parametrize("changes", [
    {"simulation": False}, {"analysis_performed": True}, {"summary": "  "},
    {"findings": []}, {"file_path": "invented.py"}, {"line": 123},
    {"status": "false_positive"},
])
def test_outputs_cannot_hide_mock_mode_or_supply_evidence_locations(changes):
    with pytest.raises(ValidationError):
        R0Result.model_validate({"summary": "模拟", **changes})


def test_only_program_bound_source_selection_is_accepted():
    for changes in ({"line": 0}, {"end_line": 34}, {"file_path": "invented.py"}, {"excerpt": "fake"}):
        with pytest.raises(ValidationError):
            SourceRange.model_validate({"file_id": str(uuid4()), "line": 1, "end_line": 1, **changes})


def test_event_and_publication_contracts_have_no_arbitrary_payload_or_review_action():
    with pytest.raises(ValidationError):
        EventDetail.model_validate({"password": "secret"})
    with pytest.raises(ValidationError):
        PublicationRequest.model_validate({"run_id": str(uuid4()), "claim_id": str(uuid4()),
            "evidence_ids": [str(uuid4())], "status": "false_positive"})
