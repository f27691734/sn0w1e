import json
from sqlalchemy import select
from app.security_agent.artifacts.store import ArtifactStore
from app.security_agent.core.orchestrator import step
from app.security_agent.models import ArtifactRecord, WorkItem, ManifestRecord
from app.security_agent.phase2.transition import begin_phase_two
from app.security_agent.phase2.workspace import ThreatWorkspace
from app.security_agent.artifacts.workspace import ArtifactWorkspace
from app.security_agent.core.skill_loader import SkillLoader
from phase1_fixtures import project, start_phase1
from helpers import drain


def start_phase2(repository):
    identifier, model = start_phase1(repository)
    result = drain(repository, identifier, model, count=256)
    assert result.status == "phase_1_completed", result.error_code
    with repository[0].begin() as session:
        begin_phase_two(session, identifier, ArtifactStore())
    return identifier, model


def test_phase2_independent_sessions_all_interfaces_five_documents(repository):
    repository = project(
        repository,
        {
            "app.py": "from fastapi import FastAPI\napp=FastAPI()\n@app.get('/items')\ndef items():\n return 'PHASE2_BODY_CANARY'\n"
        },
    )
    identifier, model = start_phase2(repository)
    first = step(repository[0], identifier, repository[1], model)
    assert first.phase == 2 and first.status == "running"
    state = drain(repository, identifier, model, count=256)
    assert state.status == "phase_2_completed", state.model_dump()
    with repository[0]() as session:
        works = session.scalars(
            select(WorkItem)
            .where(WorkItem.operation_id == identifier)
            .order_by(WorkItem.phase)
        ).all()
        assert len(works) == 2 and works[0].session_id != works[1].session_id
        assert works[0].recon_state["phase_completed"]
        value = works[1].threat_state
        assert (
            value["phase_completed"] and value["context_version"] and value["model_ref"]
        )
        assert value["tasks"] and all(t["status"] == "complete" for t in value["tasks"])
        rows = session.scalars(
            select(ArtifactRecord).where(
                ArtifactRecord.operation_id == identifier, ArtifactRecord.phase == 2
            )
        ).all()
        assert len(rows) == 5 and all(row.status == "validated" for row in rows)
        assert all(
            any(ref.startswith("evidence:") for ref in row.reference_ids)
            for row in rows
        )
        assert all(
            any(ref.startswith("artifact:") for ref in row.reference_ids)
            for row in rows
        )
        assert (
            len(
                session.scalars(
                    select(ManifestRecord).where(
                        ManifestRecord.operation_id == identifier
                    )
                ).all()
            )
            == 2
        )
        threat = ThreatWorkspace(
            ArtifactWorkspace(session, ArtifactStore(), state, works[1], SkillLoader()),
            SkillLoader(),
        )
        published = threat.published_model()
        assert (
            published.interface_count
            == len(threat.inputs().interfaces)
            == len(published.surfaces)
        )
        assert published.simulation and not published.vulnerability_confirmed
        assert all(not row.vulnerability_confirmed for row in published.surfaces)
        assert "PHASE2_BODY_CANARY" not in json.dumps(
            threat.inputs().model_dump(mode="json")
        )


import pytest
from app.security_agent.core.operation import create, control
from app.security_agent.core.state import OperationRequest
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from app.security_agent.core.errors import AgentError
from app.security_agent.models import Operation
from phase2_fixtures import wire_phase2
from test_phase1_metadata import SAMPLES


@pytest.mark.parametrize("protocol", ["native", "json_actions"])
def test_real_transport_pipeline_multilanguage_no_candidate_or_body_access(
    repository, protocol
):
    repository = project(repository, {path: text for _, path, text, _ in SAMPLES})
    model, calls = wire_phase2(protocol)
    request = OperationRequest(
        snapshot_id=repository[2].id,
        execution_mode="model",
        execution_kind="threat_surface",
        policy={"trace_enabled": True},
    )
    with repository[0].begin() as session:
        row = create(session, RepositoryGateway(session, repository[1]), model, request)
    state = drain(repository, row.id, model, count=512)
    assert state.status == "phase_2_completed", state.model_dump()
    first = next(payload for initial, payload in calls if initial["phase"] == 2)
    assert all(
        "ORDINARY_BODY_CANARY" not in json.dumps(payload) for _, payload in calls
    )
    assert (
        len({initial["session_id"] for initial, _ in calls if initial["phase"] == 2})
        >= 2
    )
    names = {tool["function"]["name"] for tool in first.get("tools", [])}
    if protocol == "json_actions":
        assert "已授权工具" in first["messages"][0]["content"]
    else:
        assert {
            "get_project_profile",
            "get_component_map",
            "get_interface_inventory",
            "identify_attacker_candidates",
            "identify_trust_boundaries",
            "identify_untrusted_inputs",
            "map_sensitive_operations",
            "get_security_control_metadata",
        } <= names
        assert (
            not {
                "read_function_body",
                "get_callers",
                "get_callees",
                "run_shell",
                "get_dataflow",
            }
            & names
        )
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(WorkItem.operation_id == row.id, WorkItem.phase == 2)
        )
        threat = ThreatWorkspace(
            ArtifactWorkspace(session, ArtifactStore(), state, work, SkillLoader()),
            SkillLoader(),
        )
        assert {item["language"] for item in threat.inputs().files} == {
            "Python",
            "Java",
            "C",
            "C++",
            "Go",
        }
        assert len(threat.published_model().surfaces) == len(threat.inputs().interfaces)
        assert not threat.published_model().simulation
        assert set(threat.state.main_evidence_ids) >= set(
            threat.published_model().evidence_ids
        )
        assert work.artifact_state["upstream_manifest_ids"]
        assert len(work.artifact_state["disclosed_upstream"]) == 5


def test_no_interfaces_is_explicit_unknown_not_a_fabricated_web_project(repository):
    repository = project(repository, {"README.md": "Metadata only"})
    identifier, model = start_phase2(repository)
    state = drain(repository, identifier, model, count=256)
    assert state.status == "phase_2_completed", state.error_code
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 2
            )
        )
        threat = ThreatWorkspace(
            ArtifactWorkspace(session, ArtifactStore(), state, work, SkillLoader()),
            SkillLoader(),
        )
        published = threat.published_model()
        assert (
            published.interface_count == 0
            and not published.surfaces
            and not published.scenarios
        )
        assert published.unknowns and not published.context.attackers


def test_pause_resume_preserves_main_context_child_checkpoint_and_evidence(repository):
    repository = project(
        repository,
        {
            "app.py": "from fastapi import FastAPI\napp=FastAPI()\n@app.get('/items')\ndef items():\n return 'BODY'\n"
        },
    )
    identifier, model = start_phase2(repository)
    for _ in range(100):
        step(repository[0], identifier, repository[1], model)
        with repository[0]() as session:
            work = session.scalar(
                select(WorkItem).where(
                    WorkItem.operation_id == identifier, WorkItem.phase == 2
                )
            )
            before = work.threat_state
        if before.get("task_checkpoint"):
            break
    else:
        raise AssertionError("Child checkpoint not reached")
    with repository[0].begin() as session:
        control(session, identifier, "pause")
    assert step(repository[0], identifier, repository[1], model).status == "paused"
    with repository[0].begin() as session:
        control(session, identifier, "resume")
    from app.security_agent.gateways.model_gateway import configured_model

    state = drain(
        repository,
        identifier,
        configured_model("simulation", model_policy(repository, identifier)),
        count=256,
    )
    assert state.status == "phase_2_completed", state.error_code
    with repository[0]() as session:
        after = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 2
            )
        ).threat_state
        assert (
            before["context_version"] == after["context_version"]
            and before["input_ref"] == after["input_ref"]
        )
        assert before["tasks"][0]["session_id"] == after["tasks"][0]["session_id"]


def model_policy(repository, identifier):
    from app.security_agent.core.operation import read

    with repository[0]() as session:
        return read(session.get(Operation, identifier)).request.policy


def test_transition_is_idempotent_and_cancellation_has_no_new_stage(repository):
    identifier, model = start_phase2(repository)
    with repository[0].begin() as session:
        first = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 2
            )
        )
        begin_phase_two(session, identifier, ArtifactStore())
        assert (
            session.scalar(
                select(WorkItem).where(
                    WorkItem.operation_id == identifier, WorkItem.phase == 2
                )
            ).id
            == first.id
        )
        control(session, identifier, "cancel")
    with repository[0].begin() as session:
        with pytest.raises(AgentError, match="requires_completed"):
            begin_phase_two(session, identifier, ArtifactStore())
    assert step(repository[0], identifier, repository[1], model).status == "cancelled"
