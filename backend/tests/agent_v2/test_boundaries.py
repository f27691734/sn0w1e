import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID

from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.service import create_run
from app.agent_v2.contracts import R0Input, SourceRange


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT.parent / "scripts" / "check-agent-v2-boundaries.py"
spec = importlib.util.spec_from_file_location("boundary_check", SCRIPT)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def test_independent_architecture():
    assert checker.check(ROOT / "app") == []


def test_boundary_check_rejects_relative_alias_dynamic_and_reverse_imports(tmp_path):
    app = tmp_path / "app"
    (app / "agent_v2").mkdir(parents=True)
    (app / "agent").mkdir()
    (app / "agent_v2" / "bad.py").write_text(
        "from ..agent.graph import Investigation as X\nfrom app import agent\n"
        "from app.models import FindingReview\n__import__('app.agent')\n")
    (app / "agent" / "bad.py").write_text("from ..agent_v2.state import AuditState\n")
    errors = checker.check(app)
    assert any("V1/V2" in error and "agent_v2/bad.py" in error for error in errors)
    assert any("human review" in error for error in errors)
    assert any("dynamic import" in error for error in errors)
    assert any("V1/V2" in error and "agent/bad.py" in error for error in errors)


def test_v2_cli_runs_when_all_v1_internal_imports_are_blocked(repository):
    factory, storage, snapshot, file, _, database = repository
    with factory.begin() as session:
        row = create_run(session, LocalRepositoryGateway(session, storage), R0Input(snapshot_id=UUID(snapshot.id),
            evidence_requests=(SourceRange(file_id=UUID(file.id), line=1, end_line=1),)))
        identifier = row.id
    program = """
import importlib.abc, sys
class BlockV1(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'app.agent' or fullname.startswith('app.agent.'):
            raise AssertionError('V2 imported V1: ' + fullname)
sys.meta_path.insert(0, BlockV1())
from app.agent_v2.cli import main
sys.argv = ['r0-simulate', sys.argv[1]]
raise SystemExit(main())
"""
    result = subprocess.run([sys.executable, "-c", program, identifier], cwd=ROOT,
        env={**os.environ, "AUDIT_DATABASE_URL": f"sqlite:///{database}", "AUDIT_STORAGE_ROOT": str(storage.root),
             "AUDIT_AGENT_V2_ENABLED": "true"}, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr + result.stdout
    state = json.loads(result.stdout)
    assert state["status"] == "completed" and state["result"]["simulation"]
