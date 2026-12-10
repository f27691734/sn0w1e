import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID

from app.agent_v2.gateways.metadata import MetadataGateway
from app.agent_v2.recon.contracts import ReconInput
from app.agent_v2.recon.service import create_recon_run


def test_real_recon_cli_runs_with_v1_blocked_and_source_reader_forbidden(repository):
    factory, storage, snapshot, _, _, database = repository
    with factory.begin() as session:
        run = create_recon_run(session, MetadataGateway(session, storage), ReconInput(snapshot_id=UUID(snapshot.id)))
        identifier = run.id
    program = """
import importlib.abc, sys
class BlockV1(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'app.agent' or fullname.startswith('app.agent.'):
            raise AssertionError('V1 dependency: ' + fullname)
sys.meta_path.insert(0, BlockV1())
from app.context.service import SourceReader
def forbidden(*args):
    raise AssertionError('Recon read business source')
SourceReader.read = forbidden
from app.agent_v2.cli import main
sys.argv = ['recon', sys.argv[1]]
raise SystemExit(main())
"""
    result = subprocess.run([sys.executable, "-c", program, identifier],
        cwd=Path(__file__).resolve().parents[2], env={**os.environ,
        "AUDIT_DATABASE_URL": f"sqlite:///{database}", "AUDIT_STORAGE_ROOT": str(storage.root),
        "AUDIT_AGENT_V2_ENABLED": "true"}, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    state = json.loads(result.stdout)
    assert state["status"] == "completed" and state["stage"] == "recon"
    assert not state["result"]["simulation"] and not state["result"]["payload"]["security_audit_performed"]
