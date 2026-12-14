import json
from uuid import uuid4
from pydantic import ValidationError
import pytest
from sqlalchemy import select

from app.security_agent.artifacts.store import ArtifactStore
from app.security_agent.artifacts.workspace import ArtifactWorkspace
from app.security_agent.core.errors import AgentError
from app.security_agent.core.operation import read
from app.security_agent.core.orchestrator import step
from app.security_agent.core.skill_loader import SkillLoader
from app.security_agent.models import Operation, WorkItem
from app.security_agent.phase2.contracts import ThreatContext
from app.security_agent.phase2.workspace import ThreatWorkspace
from app.security_agent.phase2.tools import attach_threat_tools
from app.security_agent.tools.artifact_tools import attach_artifact_tools
from app.security_agent.tools.registry import ToolRegistry
from app.security_agent.core.context_manager import bounded_result
from app.security_agent.core.config import ExecutionPolicy
from phase1_fixtures import project
from test_phase2_pipeline import start_phase2


@pytest.fixture
def prepared(repository):
    repository = project(
        repository,
        {
            "app.py": "from fastapi import FastAPI\napp=FastAPI()\n@app.post('/data')\ndef data():\n return 'BODY_NOT_EXPOSED'\n"
        },
    )
    identifier, model = start_phase2(repository)
    step(repository[0], identifier, repository[1], model)
    with repository[0]() as session:
        state = read(session.get(Operation, identifier))
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 2
            )
        )
        threat = ThreatWorkspace(
            ArtifactWorkspace(session, ArtifactStore(), state, work, SkillLoader()),
            SkillLoader(),
        )
        registry = attach_threat_tools(
            attach_artifact_tools(ToolRegistry(), threat.artifacts), threat
        )
        for key in threat.artifacts.upstream:
            offset = 0
            while True:
                result = registry.execute(
                    identifier,
                    2,
                    str(uuid4()),
                    "read_upstream_artifact",
                    json.dumps({"artifact_id": key, "offset": offset}),
                )
                assert result.status in {"complete", "paginated"}, result
                registry.on_disclosed(result)
                if result.next_cursor is None:
                    break
                offset = int(result.next_cursor)
        result = registry.execute(
            identifier, 2, "interfaces", "get_interface_inventory", "{}"
        )
        assert result.status == "complete"
        registry.on_disclosed(result)
        yield repository, threat, registry


def context(threat):
    row = threat.inputs().interfaces[0]
    statement = {
        "text": "由接口声明推断外部输入需要进一步调查。",
        "basis": "inferred",
        "evidence_ids": [str(row.evidence_id)],
        "assumptions": ["部署和权限约束尚未核实。"],
    }
    return {
        "attackers": [
            {
                "key": "external",
                "description": statement,
                "identity": "外部调用者",
                "privilege_level": "unknown",
                "accessible_interface_ids": [str(row.interface_id)],
            }
        ],
        "boundaries": [
            {
                "key": "external-app",
                "description": statement,
                "source": "外部调用方",
                "target_component_id": str(row.component_id),
                "communication_type": "HTTP声明",
                "boundary_type": "network",
                "control_keys": ["auth"],
            }
        ],
        "sensitive_operations": [
            {
                "key": "data-write",
                "description": statement,
                "operation_type": "待调查的数据操作类别",
                "component_id": str(row.component_id),
                "affected_resource": "业务数据（推断）",
                "required_privilege": "unknown",
            }
        ],
        "controls": [
            {
                "key": "auth",
                "description": statement,
                "control_type": "权限约束待核实",
                "component_id": str(row.component_id),
                "declared_scope": "接口声明范围",
                "registration_metadata": [],
                "effectiveness_status": "unknown",
            }
        ],
        "unknowns": ["不证明控制有效、不证明敏感操作可达。"],
    }


def task_result(threat):
    task = threat.state.tasks[0]
    row = threat.inputs().interfaces[0]
    statement = context(threat)["attackers"][0]["description"]
    value = {
        "operation_id": str(threat.operation.operation_id),
        "session_id": str(task.session_id),
        "task_id": str(task.id),
        "context_version": str(threat.state.context_version),
        "simulation": True,
        "surfaces": [
            {
                "interface_id": str(row.interface_id),
                "component_id": str(row.component_id),
                "disposition": "uncertain",
                "assessment": statement,
                "attacker_keys": ["external"],
                "boundary_keys": ["external-app"],
                "sensitive_operation_keys": ["data-write"],
                "control_keys": ["auth"],
                "input_sources": [
                    {
                        "key": "request",
                        "input_type": "network",
                        "data_form": "HTTP请求",
                        "attacker_control": "unknown",
                        "trust_level": "unknown",
                        "assessment": statement,
                    }
                ],
                "risk_priority": "unknown",
            }
        ],
        "scenarios": [
            {
                "key": "untrusted-write",
                "description": statement,
                "attacker_key": "external",
                "entry_interface_id": str(row.interface_id),
                "controlled_input_key": "request",
                "boundary_key": "external-app",
                "target_component_id": str(row.component_id),
                "sensitive_operation_key": "data-write",
                "required_privilege": "unknown",
                "control_keys": ["auth"],
                "potential_impact": statement,
                "attack_preconditions": ["调用方可访问入口"],
                "assumptions": ["写操作和校验行为有待Phase 3调查"],
                "unknowns": ["实际操作、隔离和控制是否有效未知"],
            }
        ],
        "unknowns": ["仅声明级假设"],
    }

    base = value["surfaces"][0]
    value["surfaces"] = []
    for item in threat.inputs().interfaces:
        if item.interface_id not in task.interface_ids:
            continue
        surface = json.loads(json.dumps(base))
        surface["interface_id"] = str(item.interface_id)
        surface["component_id"] = str(item.component_id)
        surface["assessment"]["evidence_ids"] = [str(item.evidence_id)]
        surface["input_sources"][0]["assessment"]["evidence_ids"] = [
            str(item.evidence_id)
        ]
        value["surfaces"].append(surface)
    return value


def disclose_task(threat):
    task = threat.state.tasks[0]
    registry = attach_threat_tools(ToolRegistry(), threat, task)
    for name in ("get_interface_inventory", "get_threat_context"):
        offset = 0
        while True:
            result = registry.execute(
                threat.operation.operation_id,
                2,
                str(uuid4()),
                name,
                json.dumps({"cursor": offset, "limit": 2}),
            )
            assert result.status in {"complete", "paginated"}, result
            registry.on_disclosed(result)
            if not result.next_cursor:
                break
            offset = int(result.next_cursor)
    return task, registry


def test_complete_hypothesis_chain_is_structured_versioned_and_immutable(prepared):
    repository, threat, registry = prepared
    threat.accept_context(context(threat))
    frozen = threat.state.context_version
    with pytest.raises(AgentError, match="already_frozen"):
        threat.accept_context(context(threat))
    task, _ = disclose_task(threat)
    threat.accept_task(task, task_result(threat))
    with pytest.raises(AgentError, match="results_not_read"):
        threat.publish_model()
    cursor = 0
    while True:
        page = registry.execute(
            threat.operation.operation_id,
            2,
            str(uuid4()),
            "get_threat_task_results",
            json.dumps({"cursor": cursor, "limit": 1}),
        )
        registry.on_disclosed(page)
        if not page.next_cursor:
            break
        cursor = int(page.next_cursor)
    model = threat.publish_model()
    assert (
        model.context_version == frozen
        and len(model.scenarios) == 1
        and not model.vulnerability_confirmed
    )
    assert all(not control.effectiveness_verified for control in model.context.controls)
    assert all(
        operation.reachability == "not_investigated"
        for operation in model.context.sensitive_operations
    )
    assert all(
        scenario.status == "hypothesis" and scenario.assumptions
        for scenario in model.scenarios
    )
    assert (
        model.entity_ids
        and model == threat.publish_model()
        and model == threat.published_model()
    )


@pytest.mark.parametrize(
    "change,code",
    [
        ("fake_evidence", "not_disclosed"),
        ("fake_location", "location_unverified"),
        ("fake_path", "path_unverified"),
        ("foreign_component", "component_not_authorized"),
        ("registered_without_metadata", "registration_unverified"),
        ("confirmed_vulnerability", "conclusion_denied"),
        ("missing_upstream", "upstream_not_read"),
    ],
)
def test_model_cannot_forge_provenance_or_effective_control(prepared, change, code):
    _, threat, _ = prepared
    value = context(threat)
    statement = value["attackers"][0]["description"]
    if change == "fake_evidence":
        statement["evidence_ids"] = [str(uuid4())]
    if change == "fake_location":
        statement["text"] = "app.py:999 存在待调查声明。"
    if change == "fake_path":
        statement["text"] = "ghost.py 的声明待调查。"
    if change == "foreign_component":
        value["boundaries"][0]["target_component_id"] = str(uuid4())
    if change == "registered_without_metadata":
        value["controls"][0]["effectiveness_status"] = "registered"
    if change == "confirmed_vulnerability":
        statement["text"] = "已确认漏洞。"
    if change == "missing_upstream":
        threat.artifacts.update(disclosed_upstream=())
    with pytest.raises(AgentError, match=code) as caught:
        threat.accept_context(value)
    assert threat.state.context is None
    if change in {"fake_evidence", "fake_path", "fake_location"}:
        field = "evidence_ids.0" if change == "fake_evidence" else "text"
        assert caught.value.validation_errors[0]["path"] == "attackers.0.description." + field
        assert "ghost.py" not in str(caught.value.tool_guidance)


def test_schema_forbids_effective_or_vulnerability_claims_and_callchain_fields(
    prepared,
):
    _, threat, _ = prepared
    value = context(threat)
    value["controls"][0]["effectiveness_verified"] = True
    with pytest.raises(ValidationError):
        ThreatContext.model_validate(value)
    value = context(threat)
    value["call_chain"] = ["body()"]
    with pytest.raises(ValidationError):
        ThreatContext.model_validate(value)
    value = context(threat)
    value["vulnerability_confirmed"] = True
    with pytest.raises(ValidationError):
        ThreatContext.model_validate(value)


def test_partial_disclosure_and_skipping_interfaces_cannot_complete(prepared):
    _, threat, _ = prepared
    threat.accept_context(context(threat))
    task = threat.state.tasks[0]
    with pytest.raises(AgentError, match="inputs_not_read"):
        threat.accept_task(task, task_result(threat))
    task, registry = disclose_task(threat)
    value = task_result(threat)
    value["surfaces"][0]["interface_id"] = str(uuid4())
    with pytest.raises(AgentError, match="coverage_incomplete"):
        threat.accept_task(task, value)
    value = task_result(threat)
    value["scenarios"][0]["controlled_input_key"] = "invented"
    with pytest.raises(AgentError, match="chain_invalid"):
        threat.accept_task(task, value)
    assert (
        registry.execute(
            threat.operation.operation_id, 2, "body", "read_function_body", "{}"
        ).status
        == "denied"
    )
    assert (
        registry.execute(
            threat.operation.operation_id, 2, "main", "submit_threat_context", "{}"
        ).status
        == "denied"
    )


def test_truncated_results_do_not_grant_evidence_or_context_read_permission(prepared):
    _, threat, _ = prepared
    threat.accept_context(context(threat))
    task = threat.state.tasks[0]
    registry = attach_threat_tools(ToolRegistry(), threat, task)
    result = registry.execute(
        threat.operation.operation_id,
        2,
        "context",
        "get_threat_context",
        '{"limit":20}',
    )
    _, omitted = bounded_result(result, [], [], ExecutionPolicy(tool_result_bytes=512))
    assert omitted.status == "truncated"
    registry.on_disclosed(omitted)
    current = threat.state.tasks[0]
    assert not current.context_read and not current.delivered_evidence_ids


def test_snapshot_documents_and_metadata_evidence_detect_tampering(prepared):
    _, threat, _ = prepared
    record = threat.inputs().evidence[0]
    original = record.payload.copy()
    record.payload["modified"] = "tampered"
    with pytest.raises(AgentError, match="integrity"):
        threat.evidence.get(record.id)
    record.payload.clear()
    record.payload.update(original)
    ref = threat.state.input_ref
    path = threat.artifacts.store.safe(
        str(threat.operation.operation_id), "phase2-input", str(ref.id) + ".json"
    )
    path.write_text("{}")
    threat._inputs = None
    with pytest.raises(AgentError, match="integrity"):
        threat.inputs()


@pytest.mark.parametrize("missing", ["evidence", "artifact"])
def test_every_phase2_markdown_requires_evidence_and_upstream_links(prepared, missing):
    from app.security_agent.artifacts.contracts import ArtifactContractError
    from app.security_agent.schemas.common import StageSubmission

    _, threat, _ = prepared
    artifact = next(iter(threat.artifacts.upstream))
    evidence = threat.inputs().interfaces[0].evidence_id
    for requirement in threat.artifacts.contract.required_artifacts:
        links = (
            f"[声明元数据](evidence://{evidence})"
            if missing == "artifact"
            else f"[完整上游产物](artifact://{artifact})"
        )
        body = "".join(
            "## "
            + title
            + "\n\n当前仅记录元数据级威胁假设，控制有效性与代码行为尚未调查。 "
            + links
            + "\n\n"
            for title in requirement.required_sections
        )
        threat.artifacts.writer().write(requirement.path, body)
    submission = StageSubmission(
        operation_id=threat.operation.operation_id,
        session_id=threat.operation.session_id,
        phase=2,
        simulation=True,
        artifact_paths=[
            row.path for row in threat.artifacts.contract.required_artifacts
        ],
    )
    with pytest.raises(ArtifactContractError) as raised:
        threat.artifacts.validate_submission(submission)
    assert (
        len(
            [
                item
                for item in raised.value.errors
                if item["code"]
                == f"artifact_{'evidence' if missing == 'evidence' else 'upstream'}_reference_required"
            ]
        )
        == 5
    )


def test_threat_gateway_does_not_reparse_repository_or_use_context_engine(
    prepared, monkeypatch
):
    from app.security_agent.gateways.repository_gateway import RepositoryGateway
    from app.security_agent.gateways.threat_gateway import ThreatGateway

    _, threat, _ = prepared

    def denied(*args, **kwargs):
        raise AssertionError("Phase 2 may not rediscover source internals")

    monkeypatch.setattr(RepositoryGateway, "inventory", denied)
    frozen = ThreatGateway(
        threat.artifacts.session,
        threat.artifacts.store,
        threat.operation,
        SkillLoader(),
    ).collect()
    assert frozen.interfaces and frozen.profile
    from app.models import Finding, FindingReview, ScanJob

    assert threat.artifacts.session.scalar(select(Finding)) is None
    assert threat.artifacts.session.scalar(select(FindingReview)) is None
    assert threat.artifacts.session.scalar(select(ScanJob)) is None
