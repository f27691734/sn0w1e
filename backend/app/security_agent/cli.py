"""Explicit development runner; executes the selected scope, stops after Phase 3."""
import argparse
import json
from uuid import UUID

from app.db import SessionLocal
from app.storage import get_storage

from .core.operation import read
from .core.orchestrator import step
from .gateways.model_gateway import configured_model
from .models import Operation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation_id", type=UUID)
    parser.add_argument("--max-steps", type=int, default=20000)
    args = parser.parse_args()
    with SessionLocal() as session:
        row = session.get(Operation, str(args.operation_id))
        if row is None:
            parser.error("Operation not found")
        state = read(row)
    model = configured_model(state.request.execution_mode, state.request.policy)
    for _ in range(min(max(args.max_steps, 1), 20000)):
        state = step(SessionLocal, args.operation_id, get_storage(), model)
        if state.status not in {"queued", "running"}:
            break
    print(json.dumps(state.model_dump(mode="json"), ensure_ascii=False))
    return 0 if state.status in {"phase_3_completed", "phase_3_completed_with_gaps", "phase_2_completed", "phase_1_completed", "artifacts_validated", "awaiting_artifact_validation"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
