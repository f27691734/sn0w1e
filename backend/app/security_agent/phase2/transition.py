"""One-way, idempotent admission to a fresh Phase 2 main session."""

from uuid import uuid4
from sqlalchemy import select

from ..artifacts.contract_loader import contract
from ..artifacts.contracts import ArtifactExecution
from ..core.errors import AgentError
from ..core.operation import read, save
from ..core.skill_loader import SkillLoader
from ..core.state import OperationStatus, evolve
from ..gateways.threat_gateway import ThreatGateway
from ..models import Operation, WorkItem
from ..observability.events import event
from ..schemas.common import Phase


def begin_phase_two(session, identifier, store, loader=None):
    loader = loader or SkillLoader()
    row = session.scalar(
        select(Operation).where(Operation.id == str(identifier)).with_for_update()
    )
    if row is None:
        raise AgentError("operation_not_found")
    state = read(row)
    if int(state.phase) == 2 and state.status != "cancelled":
        return row
    if state.status != "phase_1_completed" or state.request.execution_kind not in {
        "information_collection",
        "threat_surface",
        "full_audit",
    }:
        raise AgentError("phase2_requires_completed_phase1")
    inputs = ThreatGateway(session, store, state, loader).collect()
    _, digest = contract(loader, 2)
    changed = evolve(
        state,
        phase=Phase.threat_surface,
        session_id=uuid4(),
        status=OperationStatus.running,
        skill_hash=loader.fingerprint(2),
        artifact_contract_hash=digest,
        artifact_manifest_id=None,
        error_code=None,
    )
    work = WorkItem(
        id=str(uuid4()),
        operation_id=row.id,
        phase=2,
        session_id=str(changed.session_id),
        status="pending",
        checkpoint={},
        artifact_state=ArtifactExecution(
            attempt_id=uuid4(),
            contract_hash=digest,
            upstream_manifest_ids=(inputs.upstream_manifest_id,),
        ).model_dump(mode="json"),
    )
    session.add(work)
    save(row, changed)
    event(
        session,
        changed,
        "phase2_started",
        {
            "upstream_manifest_id": str(inputs.upstream_manifest_id),
            "fresh_main_session": True,
            "function_body_access": False,
            "static_candidates_required": False,
        },
    )
    session.flush()
    return row


def advance_pipeline(factory, identifier, store, loader=None):
    with factory.begin() as session:
        row = session.get(Operation, str(identifier))
        if (
            row
            and row.status == "phase_1_completed"
            and read(row).request.execution_kind in {"threat_surface", "full_audit"}
        ):
            begin_phase_two(session, identifier, store, loader)

        if row and row.status=="phase_2_completed" and read(row).request.execution_kind=="full_audit":
            from ..phase3.transition import begin_phase_three
            begin_phase_three(session,identifier,store,loader)
