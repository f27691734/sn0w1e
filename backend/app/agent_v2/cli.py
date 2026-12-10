"""Run independent R0–R3 stages locally; no automatic dispatch."""
import argparse
from uuid import UUID

from app.db import SessionLocal
from app.storage import get_storage

from .config import require_enabled
from .gateways.model import ModelGateway
from .gateways.repository import LocalRepositoryGateway
from .service import read_state, simulate_run
from .models import AuditRun
from .recon.contracts import ReconState
from .recon.service import run_recon_batch
from .gateways.metadata import MetadataGateway
from .gateways.git_metadata import GitMetadataGateway
from .gateways.security_index import SecurityIndexGateway
from .threat_model.contracts import ThreatModelState
from .threat_model.service import run_threat_model
from .baseline.contracts import BaselineState
from .baseline.service import run_baseline_batch
from .gateways.baseline_model import baseline_model
from .audit.contracts import ProjectAuditState
from .audit.service import TaskProcessor, run_one
from .gateways.audit_model import audit_model


def main():
    parser = argparse.ArgumentParser(description="V2 local R0–R3 stages and baseline checklist; no deep investigation")
    parser.add_argument("run_id", type=UUID)
    parser.add_argument("--git-batch-size", type=int, default=100)
    parser.add_argument("--batch-units", type=int, default=20)
    parser.add_argument("--drain", action="store_true", help="Run a V2 project audit until terminal/paused or max-steps")
    parser.add_argument("--max-steps", type=int, default=10000)
    arguments = parser.parse_args()
    require_enabled()
    if not 1 <= arguments.max_steps <= 100000:
        parser.error("max-steps must be 1–100000")
    with SessionLocal() as session:
        existing = session.get(AuditRun, str(arguments.run_id))
        if existing is None:
            parser.error("V2 run not found")
        state = read_state(existing)
    if isinstance(state, ProjectAuditState):
        processor = TaskProcessor(get_storage(), audit_model(state.request.execution_mode))
        for _ in range(arguments.max_steps if arguments.drain else 1):
            if state.status not in {"queued", "running"}:
                break
            state = run_one(SessionLocal, state.run_id, processor)
        print(state.model_dump_json(indent=2))
        return 0 if state.status == "completed" else 2 if state.status in {"incomplete", "paused", "running", "queued"} else 1
    with SessionLocal.begin() as session:
        existing = session.get(AuditRun, str(arguments.run_id))
        if existing is None:
            parser.error("V2 run not found")
        if isinstance(read_state(existing), BaselineState):
            state = read_state(existing)
            row = run_baseline_batch(session, arguments.run_id, LocalRepositoryGateway(session, get_storage()),
                baseline_model(state.request.execution_mode), arguments.batch_units)
        elif isinstance(read_state(existing), ThreatModelState):
            row = run_threat_model(session, arguments.run_id, LocalRepositoryGateway(session, get_storage()), SecurityIndexGateway(session))
        elif isinstance(read_state(existing), ReconState):
            row = run_recon_batch(session, arguments.run_id, MetadataGateway(session, get_storage()),
                                  GitMetadataGateway, arguments.git_batch_size)
        else:
            row = simulate_run(session, arguments.run_id, LocalRepositoryGateway(session, get_storage()), ModelGateway())
        state = read_state(row)
    print(state.model_dump_json(indent=2))
    return 0 if state.status in {"completed", "paused"} else 2 if state.status == "incomplete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
