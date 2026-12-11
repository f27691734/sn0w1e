import json
from sqlalchemy import select
from app.security_agent.artifacts.store import ArtifactStore
from app.security_agent.core.orchestrator import step
from app.security_agent.models import WorkItem, ArtifactRecord
from app.security_agent.phase3.transition import begin_phase_three
from app.security_agent.phase3.workspace import AuditWorkspace
from app.security_agent.artifacts.workspace import ArtifactWorkspace
from app.security_agent.gateways.repository_gateway import RepositoryGateway
from app.security_agent.core.skill_loader import SkillLoader
from phase1_fixtures import project, start_phase1
from helpers import drain
from app.security_agent.phase2.transition import begin_phase_two


def start_phase3(repository, model=None, **policy):
    options = {
        "auxiliary_static": False,
        "max_model_attempts": 1024,
        "max_iterations": 64,
    }
    options.update(policy)
    identifier, model = start_phase1(repository, model, **options)
    assert drain(repository, identifier, model, count=512).status == "phase_1_completed"
    with repository[0].begin() as session:
        begin_phase_two(session, identifier, ArtifactStore())
    result = drain(repository, identifier, model, count=512)
    assert result.status == "phase_2_completed", result.model_dump()
    with repository[0].begin() as session:
        begin_phase_three(session, identifier, ArtifactStore())
    return identifier, model


def test_phase3_full_coverage_independent_loop_no_static_candidates(repository):
    repository = project(
        repository,
        {
            "app.py": "from service import load\ndef entry(value):\n return load(value)\n",
            "service.py": "def load(value):\n return value\n",
            "vendor/util.py": "# vendor code must also be reviewed\nVERSION=1\n",
        },
    )
    identifier, model = start_phase3(repository)
    result = drain(repository, identifier, model, count=1000)
    assert result.status == "phase_3_completed", result.model_dump()
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 3
            )
        )
        audit = AuditWorkspace(
            ArtifactWorkspace(session, ArtifactStore(), result, work, SkillLoader()),
            RepositoryGateway(session, repository[1]),
            SkillLoader(),
        )
        bundle = audit.bundle()
        assert len(bundle["coverage"]) == 3 and all(
            row["status"] == "reviewed" for row in bundle["coverage"]
        )
        assert all(row["reviewed_bytes"] == row["size"] for row in bundle["coverage"])
        assert audit.inputs().static_results["semgrep"]["status"] == "disabled"
        assert any(t.kind == "attack_surface" for t in audit.state.tasks) and any(
            t.kind == "business_logic" for t in audit.state.tasks
        )
        assert all(
            t.status == "complete" and t.result and t.role_loaded
            for t in audit.state.tasks
        )
        assert all(
            len(t.steps) >= 2 and t.model_attempts >= 3
            for t in audit.state.tasks
            if t.kind != "baseline"
        )
        assert (
            len(
                session.scalars(
                    select(ArtifactRecord).where(ArtifactRecord.phase == 3)
                ).all()
            )
            == 5
        )
        assert (
            not bundle["candidates"]
            and bundle["simulation"]
            and not bundle["human_review_modified"]
        )


import pytest
from phase3_fixtures import wire_phase3, sample, ae_oracle
from app.models import ScanJob, Finding, FindingReview


@pytest.mark.parametrize(
    "case,protocol",
    [
        ("A", "native"),
        ("B", "native"),
        ("C", "native"),
        ("D", "native"),
        ("E", "native"),
        ("A", "json_actions"),
    ],
)
def test_ae_protocol_oracle_builds_only_security_candidates_with_real_source_evidence(
    repository, case, protocol
):
    repository = project(repository, sample(case))
    model, calls = wire_phase3(protocol, ae_oracle(case))
    identifier, _ = start_phase3(repository, model, trace_enabled=True)
    result = drain(repository, identifier, model, count=1400)
    assert result.status == "phase_3_completed", result.model_dump()
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 3
            )
        )
        audit = AuditWorkspace(
            ArtifactWorkspace(session, ArtifactStore(), result, work, SkillLoader()),
            RepositoryGateway(session, repository[1]),
            SkillLoader(),
        )
        candidates = audit.candidates()
        assert bool(candidates) == (case in {"A", "C", "E"})
        for candidate in candidates:
            assert (
                candidate.location.path == "service.py"
                and "execute" in candidate.code_excerpt
            )
            assert (
                candidate.review_required
                and candidate.publication_status == "candidate"
            )
            assert (
                candidate.cvss_vector.startswith("CVSS:3.1/")
                and candidate.cvss_score is not None
            )
            task = next(t for t in audit.state.tasks if t.id == candidate.task_id)
            assert {"get_callers", "get_callees", "find_security_controls"} <= set(
                task.tool_ids
            )
            evidence = [
                audit.evidence.get(key, task.delivered_evidence_ids)
                for key in candidate.draft.evidence_ids
            ]
            assert any(row.location.path == "controller.py" for row in evidence)
            assert all(
                row.snapshot_id == result.snapshot_id
                and row.operation_id == result.operation_id
                for row in evidence
            )
        assert (
            session.scalar(select(ScanJob)) is None
            and session.scalar(select(Finding)) is None
            and session.scalar(select(FindingReview)) is None
        )
        assert all(
            r["reviewed_bytes"] == r["size"]
            for r in audit.coverage()
            if r["supported"] and r["in_scope"]
        )
    # The response oracle is test-only; production Mock never creates candidates.
    assert all(
        "SELECT name FROM items" not in json.dumps(payload)
        for initial, payload in calls
        if initial["phase"] in {1, 2}
    )
    assert any(
        "SELECT name FROM items" in json.dumps(payload)
        for initial, payload in calls
        if initial["phase"] == 3
    )


def test_five_languages_code_windows_and_role_sessions_preserve_phase_isolation(
    repository,
):
    from test_phase1_metadata import SAMPLES

    repository = project(repository, {path: text for _, path, text, _ in SAMPLES})
    model, calls = wire_phase3()
    identifier, _ = start_phase3(repository, model)
    result = drain(repository, identifier, model, count=1400)
    assert result.status == "phase_3_completed", result.model_dump()
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 3
            )
        )
        audit = AuditWorkspace(
            ArtifactWorkspace(session, ArtifactStore(), result, work, SkillLoader()),
            RepositoryGateway(session, repository[1]),
            SkillLoader(),
        )
        assert {a.language for a in audit.inputs().files} == {
            "Python",
            "Java",
            "C",
            "C++",
            "Go",
        }
        assert all(
            row["status"] == "reviewed" and row["reviewed_bytes"] == row["size"]
            for row in audit.coverage()
        )
        assert all(t.role_loaded for t in audit.state.tasks)
    assert all(
        "ORDINARY_BODY_CANARY" not in json.dumps(payload)
        for initial, payload in calls
        if initial["phase"] in {1, 2}
    )
    assert any(
        "ORDINARY_BODY_CANARY" in json.dumps(payload)
        for initial, payload in calls
        if initial["phase"] == 3
    )
    for initial, payload in calls:
        if initial["phase"] != 3 or not initial.get("task"):
            continue
        allowed = initial["allowed_resources"]
        selected = initial["task"]["role"]
        assert "roles/identification/" + selected + ".md" in allowed
        assert (
            len(
                [
                    r
                    for r in allowed
                    if r.startswith("roles/identification/")
                    and not r.endswith("README.md")
                ]
            )
            == 1
        )
        assert not any(r.startswith("roles/validation/") for r in allowed)


def test_real_semgrep_is_auxiliary_and_normalized_results_seed_rule_workflow(
    repository,
):
    repository = project(
        repository,
        {
            "main.py": "import subprocess\ndef execute(value):\n return subprocess.run(value, shell=True)\n"
        },
    )
    identifier, model = start_phase3(repository, auxiliary_static=True)
    first = step(repository[0], identifier, repository[1], model)
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 3
            )
        )
        audit = AuditWorkspace(
            ArtifactWorkspace(session, ArtifactStore(), first, work, SkillLoader()),
            RepositoryGateway(session, repository[1]),
            SkillLoader(),
        )
        results = audit.inputs().static_results
        assert results["semgrep"]["status"] in {"complete", "partial"}, results
        assert results["semgrep"]["executed"] and results["semgrep"]["findings"]
        assert any(s.strategy == "rule" for s in audit.inputs().seeds)
        assert results["codeql"]["status"] == "unsupported"
        for item in results["semgrep"]["findings"]:
            assert item["file_path"] == "main.py" and 1 <= item["line"] <= 3


def test_baseline_task_capacity_preserves_explicit_per_file_failures(
    repository, monkeypatch
):
    repository = project(repository, sample("A"))
    identifier, model = start_phase3(repository)
    monkeypatch.setattr("app.security_agent.phase3.workspace.BASELINE_TASK_LIMIT", 2)
    state = step(repository[0], identifier, repository[1], model)
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 3
            )
        )
        audit = AuditWorkspace(
            ArtifactWorkspace(session, ArtifactStore(), state, work, SkillLoader()),
            RepositoryGateway(session, repository[1]),
            SkillLoader(),
        )
        assert len(audit.coverage()) == 4
        assert sum(task.status == "pending" for task in audit.state.tasks) == 2
        failures = [task for task in audit.state.tasks if task.status == "failed"]
        assert len(failures) == 2 and all(
            task.error_code == "audit_baseline_task_capacity_limit" for task in failures
        )


def test_hundred_java_files_keep_full_baseline_coverage_and_bounded_main_context(
    repository,
):
    files = {
        f"src/example/Value{i}.java": f"package example;\npublic class Value{i} {{ public int value() {{ return {i}; }} }}\n"
        for i in range(100)
    }
    repository = project(repository, files)
    identifier, model = start_phase3(
        repository, max_model_attempts=4096, max_iterations=128, context_bytes=256000
    )
    result = drain(repository, identifier, model, count=4096)
    assert result.status == "phase_3_completed", result.model_dump()
    with repository[0]() as session:
        work = session.scalar(
            select(WorkItem).where(
                WorkItem.operation_id == identifier, WorkItem.phase == 3
            )
        )
        audit = AuditWorkspace(
            ArtifactWorkspace(session, ArtifactStore(), result, work, SkillLoader()),
            RepositoryGateway(session, repository[1]),
            SkillLoader(),
        )
        assert len(audit.coverage()) == 100
        assert all(
            row["status"] == "reviewed" and row["reviewed_bytes"] == row["size"]
            for row in audit.coverage()
        )
        assert (
            sum(
                t.kind == "baseline" and t.status == "complete"
                for t in audit.state.tasks
            )
            == 100
        )
        assert any(p.depth == "baseline_only" for p in audit.state.plans.values())
        assert audit.state.context_archives and result.model_attempts < 4096
