from dataclasses import replace
import json
from pathlib import Path
import shutil
import time
from uuid import uuid4

import pytest

from app.security_agent.core.errors import AgentError
from app.security_agent.core.skill_loader import SkillLoader
from app.security_agent.core.state import OperationState
from app.security_agent.gateways.model_gateway import clean
from app.security_agent.schemas.common import Contract, Phase, ToolResult
from app.security_agent.tools.registry import ToolRegistry, ToolSpec
from app.security_agent.tools.repository_tools import core_tools
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from helpers import start


@pytest.mark.parametrize("phase", list(Phase))
def test_skill_loader_only_authorizes_current_phase_resources(phase):
    loader = SkillLoader()
    text = loader.initial(phase)
    assert f"# Phase {int(phase)} —" in text
    for other in set(Phase) - {phase}:
        assert f"# Phase {int(other)} —" not in text
        with pytest.raises(AgentError, match="not_authorized"):
            loader.resource(phase, loader.catalog(other).stage)
    for path in loader.catalog(phase).resources:
        assert loader.resource(phase, path).strip()
    assert not any("phase-4" in str(path) or "phase-5" in str(path) or "phase-6" in str(path) for path in loader.root.rglob("*") if path.is_file())


@pytest.mark.parametrize("path", ["../SKILL.md", "/etc/passwd", "stages/phase-2-threat-surface.md", "roles/identification/injection-auditor.md", "../../agent_v2/audit/skills.py"])
def test_resource_path_and_cross_stage_roles_denied(path):
    with pytest.raises(AgentError):
        SkillLoader().resource(1, path)


def test_skill_symlink_and_manifest_corruption_denied(tmp_path):
    root = tmp_path / "package"
    shutil.copytree(SkillLoader().package_root / "skills", root / "skills")
    (root / "agents").mkdir()
    shutil.copy(SkillLoader().package_root / "agents/security-auditor.md", root / "agents/security-auditor.md")
    loader = SkillLoader(root)
    path = loader.root / "capabilities/file-inventory.md"
    path.unlink(); path.symlink_to("/etc/passwd")
    with pytest.raises(AgentError, match="symlink"):
        loader.resource(1, "capabilities/file-inventory.md")


def test_registry_permissions_schemas_statuses_and_stable_file_ids(repository):
    identifier, _ = start(repository)
    from app.security_agent.models import Operation
    with repository[0]() as session:
        state = OperationState.model_validate(session.get(Operation, identifier).state)
        tools = core_tools(RepositoryGateway(session, repository[1]), state, SkillLoader())
        first = tools.execute(identifier, 1, "first", "list_repository_files", '{"limit":1}')
        assert first.status == "paginated" and first.next_cursor == "1" and first.data["total"] == 3
        second = tools.execute(identifier, 1, "second", "list_repository_files", '{"limit":1,"cursor":1}')
        assert first.data["items"][0]["file_id"] != second.data["items"][0]["file_id"]
        repeat = tools.execute(identifier, 1, "again", "list_repository_files", '{"limit":1}')
        assert repeat.data == first.data
        assert tools.execute(identifier, 2, "wrong", "list_repository_files", '{}').status == "denied"
        for name in ("shell", "read_file", "get_callers", "get_dataflow", "create_finding_candidate", "modify_human_status"):
            assert tools.execute(identifier, 1, name, name, '{}').error_code == "tool_not_authorized"
        assert tools.execute(identifier, 1, "bad", "list_repository_files", '{"limit":0}').error_code == "tool_input_invalid"
        assert tools.execute(identifier, 1, "bad", "list_repository_files", '{"path":"/etc/passwd"}').status == "denied"
        assert tools.execute(identifier, 1, "foreign", "get_file_metadata", json.dumps({"file_id":str(uuid4())})).error_code == "file_outside_snapshot"
        catalog = tools.catalog(1)
        assert all(item["input_schema"] and item["output_schema"] and item["timeout_seconds"] and item["evidence_policy"] for item in catalog)


class Empty(Contract):
    pass


def test_registry_tool_failure_timeout_and_output_validation():
    registry = ToolRegistry()
    def failure(args, context):
        raise RuntimeError("secret exception")
    base = ToolSpec("fails", "fixture", Empty, Empty, frozenset({Phase.information_collection}), "read", .01, "no_evidence", failure)
    registry.register(base)
    assert registry.execute(str(uuid4()), 1, "1", "fails", '{}').error_code == "tool_execution_failed"
    def slow(args, context):
        time.sleep(.02)
        context.check_deadline()
    registry.register(replace(base, id="slow", handler=slow))
    assert registry.execute(str(uuid4()), 1, "2", "slow", '{}').error_code == "tool_timeout"
    registry.register(replace(base, id="invalid", handler=lambda *args: {"status":"complete","data":{"unexpected":True}}))
    assert registry.execute(str(uuid4()), 1, "3", "invalid", '{}').status == "failed"
    with pytest.raises(AgentError):registry.register(base)
    with pytest.raises(ValueError):ToolResult(tool_id="x",call_id="x",status="paginated")
    with pytest.raises(ValueError):ToolResult(tool_id="x",call_id="x",status="failed",error_code="x",evidence_ids=[uuid4()])


@pytest.mark.parametrize("ascii_only", [True,False])
def test_nested_escaped_credentials_are_redacted(ascii_only):
    secret='key-"-\\-中文'
    value={"content":json.dumps({"body":json.dumps({"key":secret},ensure_ascii=ascii_only)},ensure_ascii=ascii_only)}
    scrubbed=clean(value,secret)
    assert json.loads(json.loads(scrubbed["content"])["body"])["key"]=="[REDACTED]"
