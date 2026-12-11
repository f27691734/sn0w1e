"""Fresh Phase 3 admission after both upstream stages have passed their gates."""

from uuid import uuid4
from sqlalchemy import select
from ..artifacts.contract_loader import contract
from ..artifacts.contracts import ArtifactExecution
from ..core.errors import AgentError
from ..core.operation import read, save
from ..core.skill_loader import SkillLoader
from ..core.state import OperationStatus, evolve
from ..gateways.code_gateway import handoff
from ..models import Operation, WorkItem
from ..observability.events import event


def begin_phase_three(session, identifier, store, loader=None):
    loader = loader or SkillLoader()
    row = session.scalar(
        select(Operation).where(Operation.id == str(identifier)).with_for_update()
    )
    if row is None:
        raise AgentError("operation_not_found")
    state = read(row)
    if int(state.phase) == 3 and state.status != "cancelled":
        return row
    if state.status != "phase_2_completed":
        raise AgentError("phase3_requires_completed_phase2")
    frozen, model, manifests = handoff(session, store, state, loader)
    _, checksum = contract(loader, 3)
    changed = evolve(
        state,
        phase=3,
        session_id=uuid4(),
        status=OperationStatus.running,
        skill_hash=loader.fingerprint(3),
        artifact_contract_hash=checksum,
        artifact_manifest_id=None,
        error_code=None,
    )
    session.add(
        WorkItem(
            id=str(uuid4()),
            operation_id=row.id,
            phase=3,
            session_id=str(changed.session_id),
            status="pending",
            checkpoint={},
            artifact_state=ArtifactExecution(
                attempt_id=uuid4(),
                contract_hash=checksum,
                upstream_manifest_ids=manifests,
            ).model_dump(mode="json"),
        )
    )
    save(row, changed)
    event(
        session,
        changed,
        "phase3_started",
        {
            "upstream_manifest_ids": list(map(str, manifests)),
            "threat_model_version": str(model.version_id),
            "fresh_main_session": True,
            "static_candidates_required": False,
        },
    )
    session.flush()
    return row
