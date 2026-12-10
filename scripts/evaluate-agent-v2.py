#!/usr/bin/env python3
"""Read execution/coverage quality and existing human labels; never call an LLM."""
import argparse
from pathlib import Path
import sys
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.db import SessionLocal
from app.agent_v2.models import AuditRun
from app.agent_v2.service import read_state
from app.agent_v2.audit.contracts import ProjectAuditState
from app.agent_v2.audit.quality import evaluate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id", type=UUID)
    options = parser.parse_args()
    with SessionLocal() as session:
        row = session.get(AuditRun, str(options.run_id))
        if row is None or not isinstance(read_state(row), ProjectAuditState):
            parser.error("V2 project audit not found")
        print(evaluate(session, read_state(row)).model_dump_json(indent=2))


if __name__ == "__main__":
    main()
