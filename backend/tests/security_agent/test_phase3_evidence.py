import json
from uuid import uuid4, UUID
import pytest
from pydantic import ValidationError
from sqlalchemy import select
from app.security_agent.core.orchestrator import step
from app.security_agent.core.operation import read
from app.security_agent.models import Operation, WorkItem
from app.security_agent.artifacts.store import ArtifactStore
from app.security_agent.artifacts.workspace import ArtifactWorkspace
from app.security_agent.core.skill_loader import SkillLoader
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from app.security_agent.phase3.workspace import AuditWorkspace
from app.security_agent.phase3.tools import attach_audit_tools
from app.security_agent.phase3.contracts import CandidateDraft, CvssMetrics
from app.security_agent.phase3.roles import ScopedLoader
from app.security_agent.tools.repository_tools import core_tools
from app.security_agent.core.context_manager import bounded_result
from app.security_agent.core.config import ExecutionPolicy
from app.security_agent.core.errors import AgentError
from app.security_agent.phase3.cvss import calculate
from phase1_fixtures import project
from phase3_fixtures import sample, draft_for
from test_phase3_pipeline import start_phase3


@pytest.fixture
def prepared(repository):
    repository = project(repository, sample("A"))
    identifier, model = start_phase3(repository)
    step(repository[0], identifier, repository[1], model)
    with repository[0]() as session:
        state = read(session.get(Operation, identifier))
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 3
            )
        )
        loader = SkillLoader()
        repo = RepositoryGateway(session, repository[1])
        art = ArtifactWorkspace(session, ArtifactStore(), state, work, loader)
        audit = AuditWorkspace(art, repo, loader)
        task = next(
            t
            for t in audit.state.tasks
            if t.kind == "baseline" and audit.asset(t.file_id).path == "service.py"
        )
        tools = attach_audit_tools(
            core_tools(repo, state, ScopedLoader(loader, task.role)), audit, task
        )
        yield repository, audit, task, tools


def execute(audit, tools, name, **args):
    result = tools.execute(
        audit.operation.operation_id, 3, str(uuid4()), name, json.dumps(args)
    )
    tools.on_disclosed(result)
    return result


def test_real_window_can_be_narrowed_and_verified_only_after_disclosure(prepared):
    _, audit, task, tools = prepared
    value = execute(audit, tools, "read_file_window", file_id=str(task.file_id))
    assert value.status == "complete" and "execute(" in value.data["content"]
    identifier = UUID(value.data["evidence_id"])
    current = next(t for t in audit.state.tasks if t.id == task.id)
    code = audit.evidence.get(identifier, current.delivered_evidence_ids)
    assert (
        code.location.path == "service.py"
        and code.location.file_sha256 == audit.asset(task.file_id).sha256
    )
    narrowed = execute(
        audit,
        tools,
        "register_evidence",
        evidence_id=str(identifier),
        start_line=2,
        end_line=2,
    )
    assert narrowed.status == "complete", narrowed
    row = narrowed.data["payload"]["record"]
    assert (
        row["location"]["start_line"] == 2
        and row["location"]["end_line"] == 2
        and row["excerpt"].lstrip().startswith("return")
    )
    assert execute(audit, tools, "verify_evidence", evidence_id=row["id"]).data[
        "payload"
    ]["verified"]
    assert (
        execute(
            audit,
            tools,
            "register_evidence",
            evidence_id=str(identifier),
            start_line=999,
            end_line=999,
        ).status
        == "failed"
    )
    assert (
        execute(audit, tools, "register_evidence", evidence_id=str(uuid4())).status
        == "failed"
    )
    assert (
        execute(audit, tools, "read_file_window", file_id=str(uuid4())).status
        == "failed"
    )


def test_truncation_does_not_count_code_bytes_or_evidence(prepared):
    _, audit, task, tools = prepared
    result = tools.execute(
        audit.operation.operation_id,
        3,
        "code",
        "read_file_window",
        json.dumps({"file_id": str(task.file_id)}),
    )
    _, clipped = bounded_result(result, [], [], ExecutionPolicy(tool_result_bytes=512))
    assert clipped.status == "truncated"
    tools.on_disclosed(clipped)
    current = next(t for t in audit.state.tasks if t.id == task.id)
    assert not current.delivered_evidence_ids and not current.delivered_windows
    observed = [gap for gap in audit.gaps() if gap.gap_type == "tool_issue"]
    assert len(observed) == 1 and observed[0].resolution_status == "observed"
    assert "read_file_window:truncated" in observed[0].reason
    assert observed[0].gap_id == next(
        gap.gap_id for gap in audit.gaps() if gap.gap_type == "tool_issue"
    )
    with pytest.raises(AgentError, match="not_disclosed"):
        audit.evidence.get(result.evidence_ids[0], current.delivered_evidence_ids)


def test_evidence_payload_and_snapshot_changes_are_rejected(prepared):
    repository, audit, task, tools = prepared
    result = execute(audit, tools, "read_file_window", file_id=str(task.file_id))
    record = audit.state.evidence[str(result.evidence_ids[0])]
    original = dict(record.payload)
    record.payload["invented_call"] = "ghost"
    with pytest.raises(AgentError, match="integrity"):
        audit.evidence.get(record.id, (record.id,))
    record.payload.clear()
    record.payload.update(original)
    repository[1].path(repository[2].storage_key).write_bytes(b"changed snapshot")
    audit.gateway._source_cache.clear()
    with pytest.raises(AgentError, match="integrity"):
        audit.evidence.get(record.id, (record.id,))


def test_selected_role_is_enforced_by_python_and_other_stages_cannot_read_code(
    prepared,
):
    _, audit, task, tools = prepared
    assert (
        execute(
            audit,
            tools,
            "load_skill_resource",
            path="roles/identification/" + task.role + ".md",
        ).status
        == "complete"
    )
    other = (
        "authorization-auditor"
        if task.role != "authorization-auditor"
        else "memory-safety-auditor"
    )
    assert (
        execute(
            audit,
            tools,
            "load_skill_resource",
            path="roles/identification/" + other + ".md",
        ).status
        == "failed"
    )
    assert (
        execute(
            audit,
            tools,
            "load_skill_resource",
            path="stages/phase-1-information-collection.md",
        ).status
        == "failed"
    )
    for phase in (1, 2):
        assert (
            tools.execute(
                audit.operation.operation_id,
                phase,
                "deny",
                "read_file_window",
                json.dumps({"file_id": str(task.file_id)}),
            ).status
            == "denied"
        )
    for tool in (
        "run_shell",
        "execute_python",
        "run_poc",
        "update_review",
        "publish_finding",
    ):
        assert execute(audit, tools, tool).status == "denied"


def test_callers_callees_argument_mapping_and_approximate_flow_use_real_relations(
    prepared,
):
    _, audit, _, tools = prepared
    symbol = next(
        r
        for r in audit.inputs().symbols
        if r["name"] == "fetch" and r["kind"] == "function"
    )
    up = execute(audit, tools, "get_callers", symbol_id=symbol["id"], limit=20)
    down = execute(audit, tools, "get_callees", symbol_id=symbol["id"], limit=20)
    assert any(
        r["relation"]["file_path"] == "controller.py"
        and r["relation"]["target_id"] == symbol["id"]
        for r in up.data["items"]
    )
    assert any(
        r["relation"]["security_role"] == "sink"
        and r["relation"]["argument_mapping"]["arguments"]
        for r in down.data["items"]
    )
    result = execute(audit, tools, "get_dataflow", symbol_id=symbol["id"], limit=20)
    assert result.status in {"complete", "paginated"}
    assert all(r["flow"]["precision"] == "approximate" for r in result.data["items"])
    ids = {r["id"] for r in audit.inputs().relations}
    assert all(set(r["flow"]["path"]) <= ids for r in result.data["items"])


def test_candidate_schema_forbids_model_positions_code_and_human_status(prepared):
    _, audit, task, tools = prepared
    result = execute(audit, tools, "read_file_window", file_id=str(task.file_id))
    draft = draft_for(str(result.evidence_ids[0]), [str(result.evidence_ids[0])])
    for field, value in [
        ("file_path", "ghost.py"),
        ("start_line", 999),
        ("code_excerpt", "invented"),
        ("status", "confirmed"),
        ("cvss_score", 10.0),
    ]:
        with pytest.raises(ValidationError):
            CandidateDraft.model_validate({**draft, field: value})
    denied = execute(audit, tools, "create_finding_candidate", **draft)
    assert (
        denied.status == "failed"
        and denied.error_code == "candidate_requires_deep_investigation"
    )
    assert not audit.candidates()


def test_task_submission_identity_is_program_bound_and_conflicting_scope_rejected(
    prepared,
):
    from app.security_agent.core.stage_executor import StageExecutor
    from app.security_agent.phase3.contracts import AuditResult

    _, audit, task, tools = prepared
    result = execute(audit, tools, "read_file_window", file_id=str(task.file_id))
    identifier = str(result.evidence_ids[0])
    scoped = audit.operation.model_copy(update={"session_id": task.session_id})
    executor = StageExecutor(
        scoped,
        None,
        tools,
        ScopedLoader(SkillLoader(), task.role),
        lambda: None,
        lambda *args: None,
        lambda: None,
        output_schema=AuditResult,
        task_context={"task_id": str(task.id)},
    )
    initial = executor.initial()
    schema = json.loads(initial.messages[-1]["content"])["submission_schema"]
    assert (
        not {"operation_id", "session_id", "task_id", "simulation", "phase"}
        & schema["properties"].keys()
    )
    control = draft_for(identifier, [identifier])["security_controls"][0]
    output = {
        "summary": "当前仅验证结构化提交绑定，未判断漏洞。",
        "outcome": "inconclusive",
        "parameter_validation": [control],
        "security_controls": [control],
        "evidence_ids": [identifier],
        "limitations": ["仅用于程序身份绑定测试。"],
    }
    value = executor.submit(
        {
            "session": initial.model_dump(mode="json"),
            "model_output": {"content": json.dumps(output)},
        }
    )
    assert value["session"]["structured_output"]["task_id"] == str(task.id)
    assert (
        value["session"]["structured_output"]["simulation"]
        == scoped.identity.simulation
    )
    for invalid in (
        {"operation_id": str(uuid4())},
        {"task_id": str(uuid4())},
        {"phase": 2},
        {"simulation": not scoped.identity.simulation},
    ):
        with pytest.raises(AgentError, match="audit_task_output_invalid"):
            executor.submit(
                {
                    "session": initial.model_dump(mode="json"),
                    "model_output": {"content": json.dumps({**output, **invalid})},
                }
            )


def test_call_path_must_start_at_its_claimed_program_entry(prepared):
    _, audit, task, _ = prepared
    symbol = next(
        row
        for row in audit.inputs().symbols
        if row["name"] == "fetch" and row["kind"] == "function"
    )
    task = audit.task_update(task, kind="sink", symbol_id=UUID(symbol["id"]))
    loader = ScopedLoader(SkillLoader(), task.role)
    tools = attach_audit_tools(
        core_tools(audit.repository, audit.operation, loader), audit, task
    )
    body = execute(audit, tools, "get_function_source", symbol_id=symbol["id"])
    body_id = body.data["evidence_id"]
    step = {
        "hypothesis": "检查真实调用路径与所声称入口的对应。",
        "needed_evidence": "需要调用者和危险操作的真实调用位置。",
        "interpretation": "已读取函数体，不应把不同入口拼接为同一条链。",
        "next_question": "继续读取关系并核对路径起点。",
        "evidence_ids": [body_id],
    }
    assert (
        execute(audit, tools, "record_investigation_step", **step).status == "complete"
    )
    up = execute(audit, tools, "get_callers", symbol_id=symbol["id"])
    down = execute(audit, tools, "get_callees", symbol_id=symbol["id"])
    caller = next(
        row
        for row in up.data["items"]
        if row["relation"]["file_path"] == "controller.py"
    )
    sink = next(
        row for row in down.data["items"] if row["relation"]["security_role"] == "sink"
    )
    assert (
        execute(audit, tools, "record_investigation_step", **step).status == "complete"
    )
    draft = draft_for(
        sink["evidence_id"],
        [body_id],
        entry_symbols=[caller["relation"]["source_id"]],
        paths=[[sink["evidence_id"]]],
    )
    bad = execute(audit, tools, "create_finding_candidate", **draft)
    assert (
        bad.status == "failed"
        and bad.error_code == "candidate_call_path_entry_mismatch"
    )
    draft["call_paths"] = [[caller["evidence_id"], sink["evidence_id"]]]
    assert (
        execute(audit, tools, "create_finding_candidate", **draft).status == "complete"
    )


@pytest.mark.parametrize(
    "vector,expected",
    [
        ("N,L,N,N,U,H,H,H", 9.8),
        ("N,L,L,N,C,H,H,H", 9.9),
        ("N,L,N,N,C,H,H,H", 10.0),
        ("N,L,N,N,U,H,N,N", 7.5),
        ("L,L,N,R,U,H,H,H", 7.8),
        ("P,L,N,N,U,H,H,H", 6.8),
        ("N,L,N,N,U,N,N,N", 0.0),
    ],
)
def test_cvss31_reference_vectors(vector, expected):
    fields = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    metrics = dict(zip(fields, vector.split(",")))
    rendered, score, severity = calculate(metrics)
    assert severity==('none' if expected==0 else 'low' if expected<4 else 'medium' if expected<7 else 'high' if expected<9 else 'critical')
    assert score == expected and rendered == "CVSS:3.1/" + "/".join(
        k + ":" + v for k, v in metrics.items()
    )
    with pytest.raises(ValidationError):
        CvssMetrics.model_validate({**metrics, "PR": "invented"})


def test_plan_may_defer_low_risk_deep_work_but_cannot_drop_baseline_or_high_risk(
    prepared,
):
    _, audit, _, _ = prepared

    audit.artifacts.update(
        disclosed_upstream=tuple(UUID(v) for v in audit.artifacts.upstream)
    )
    audit.update(
        planning_indexes=tuple(range(len(audit.inputs().seeds))),
        main_context_indexes=tuple(range(len(audit.context_records()))),
    )
    high = next(s for s in audit.inputs().seeds if s.priority >= 75)
    bad = {
        "operation_id": str(audit.operation.operation_id),
        "session_id": str(audit.operation.session_id),
        "simulation": True,
        "items": [
            {
                "seed_id": str(high.id),
                "depth": "baseline_only",
                "deferral_reason": "错误尝试跳过高风险调查。",
                "priority": 0,
                "role": high.role,
                "hypothesis": "仅测试风险门禁。",
            }
        ],
    }
    with pytest.raises(AgentError, match="high_risk"):
        audit.accept_plan(bad)
    items = []
    chosen = set()
    for seed in audit.inputs().seeds:
        deep = seed.priority >= 75 or seed.strategy not in chosen
        chosen.add(seed.strategy)
        items.append(
            {
                "seed_id": str(seed.id),
                "depth": "deep" if deep else "baseline_only",
                "deferral_reason": "低风险声明仍完成基础审阅，发现风险会升级。",
                "priority": seed.priority,
                "role": seed.role,
                "hypothesis": "根据实际入口和项目结构安排调查。",
            }
        )
    for start in range(0, len(items), 20):
        audit.accept_plan({**bad, "items": items[start : start + 20]})
    before = {t.id for t in audit.state.tasks if t.kind == "baseline"}
    audit.finalize_plan()
    assert {t.id for t in audit.state.tasks if t.kind == "baseline"} == before
    assert {t.kind for t in audit.state.tasks if t.kind != "baseline"} == {
        s.strategy for s in audit.inputs().seeds
    }
    assert all(
        audit.state.plans[str(s.id)].priority >= s.priority
        for s in audit.inputs().seeds
    )
