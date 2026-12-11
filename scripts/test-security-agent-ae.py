#!/usr/bin/env python3
"""Run A–E with a real configured model in disposable databases; never execute fixture code."""

import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--protocol", choices=["native", "json_actions"], default="native"
    )
    parser.add_argument("--cases", default="ABCDE")
    parser.add_argument(
        "--output", type=Path, required=True, help="New private receipt directory"
    )
    args = parser.parse_args()
    if os.getenv("AUDIT_LLM_PROVIDER") != "openai":
        parser.error(
            "Set real AUDIT_LLM_PROVIDER=openai, BASE_URL, MODEL and API_KEY first; Mock is forbidden."
        )
    if not args.cases or any(case not in "ABCDE" for case in args.cases):
        parser.error("--cases must contain only A B C D E")
    args.output.mkdir(parents=True, mode=0o700, exist_ok=False)
    args.output.chmod(0o700)
    os.environ["AUDIT_SECURITY_AGENT_TOOL_PROTOCOL"] = args.protocol

    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import sessionmaker
    from app.db import Base
    from app.storage import LocalStorage
    from app.security_agent.models import WorkItem, Event, ArtifactRecord
    from app.security_agent.core.operation import create
    from app.security_agent.core.orchestrator import step
    from app.security_agent.core.state import OperationRequest
    from app.security_agent.core.skill_loader import SkillLoader
    from app.security_agent.artifacts.store import ArtifactStore
    from app.security_agent.artifacts.workspace import ArtifactWorkspace
    from app.security_agent.artifacts.manifest import StageCompletionGate
    from app.security_agent.gateways.repository_gateway import RepositoryGateway
    from app.security_agent.gateways.model_gateway import configured_model
    from app.security_agent.phase3.workspace import AuditWorkspace

    def save(path, value):
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
        path.chmod(0o600)

    results = []
    for case in dict.fromkeys(args.cases):
        case_output = args.output / case
        case_output.mkdir(mode=0o700)
        receipt = {
            "case": case,
            "real_model": True,
            "protocol": args.protocol,
            "passed": False,
        }
        with TemporaryDirectory(prefix="security-agent-real-ae-") as directory:
            root = Path(directory)
            os.environ["AUDIT_SECURITY_AGENT_ARTIFACT_ROOT"] = str(root / "artifacts")
            engine = create_engine(f"sqlite:///{root / 'audit.db'}")
            Base.metadata.create_all(engine)
            factory = sessionmaker(engine, expire_on_commit=False)
            storage = LocalStorage(root / "uploads")
            buffer = BytesIO()
            with ZipFile(buffer, "w") as archive:
                for path in sorted(
                    (ROOT / "docs/security-agent/fixtures/ae" / case).glob("*.py")
                ):
                    archive.writestr(path.name, path.read_bytes())
            buffer.seek(0)
            stored = storage.save(buffer)
            try:
                with factory.begin() as session:
                    repo = RepositoryGateway(session, storage)
                    snapshot = repo.accept_upload(
                        stored, "真实模型 A–E 受限代码审计 " + case
                    )
                    request = OperationRequest(
                        snapshot_id=snapshot.id,
                        execution_mode="model",
                        execution_kind="full_audit",
                        task_description="逐阶段执行信息收集、威胁建模和全量代码安全审计。独立核实入口到危险操作的可达性、参数传播和控制有效性；代码中存在危险API不代表漏洞。以中文输出有程序证据的候选，不执行仓库代码，不做动态验证。",
                        policy={
                            "trace_enabled": True,
                            "trace_byte_limit": 4000000,
                            "auxiliary_static": case != "E",
                            "max_model_attempts": 4096,
                            "max_output_tokens": 8000,
                            "max_iterations": 128,
                            "max_tool_calls": 256,
                            "context_bytes": 128000,
                        },
                    )
                    model = configured_model("model", request.policy)
                    row = create(session, repo, model, request)
                for _ in range(20000):
                    state = step(factory, row.id, storage, model)
                    if state.status not in {"queued", "running"}:
                        break
                with factory() as session:
                    receipt.update(
                        operation_id=row.id,
                        status=state.status.value,
                        error_code=state.error_code,
                        model=state.identity.model,
                        model_attempts=state.model_attempts,
                        trace_truncated=state.trace_truncated,
                    )
                    work = session.scalar(
                        select(WorkItem).where(
                            WorkItem.operation_id == row.id, WorkItem.phase == 3
                        )
                    )
                    checks = {
                        "completed_without_gaps": state.status == "phase_3_completed",
                        "real_identity": not state.identity.simulation,
                    }
                    if work and work.audit_state.get("input_ref"):
                        loader = SkillLoader()
                        audit = AuditWorkspace(
                            ArtifactWorkspace(
                                session, ArtifactStore(), state, work, loader
                            ),
                            RepositoryGateway(session, storage),
                            loader,
                        )
                        code = [
                            item
                            for item in audit.coverage()
                            if item["supported"] and item["in_scope"]
                        ]
                        checks["four_files_fully_reviewed"] = len(code) == 4 and all(
                            item["status"] == "reviewed"
                            and item["reviewed_bytes"] == item["size"]
                            for item in code
                        )
                        candidates = audit.candidates()
                        sql = [
                            item
                            for item in candidates
                            if item.draft.cwe == "CWE-89"
                            or "sql" in item.draft.vulnerability_type.lower()
                        ]
                        if case in "ACE":
                            qualified = []
                            for candidate in sql:
                                task = next(
                                    task
                                    for task in audit.state.tasks
                                    if task.id == candidate.task_id
                                )
                                evidence = [
                                    audit.evidence.verified(
                                        key, task.delivered_evidence_ids
                                    )
                                    for key in candidate.draft.evidence_ids
                                ]
                                paths = {
                                    location["path"]
                                    for item in evidence
                                    for location in item.get("locations", [])
                                }
                                qualified.append(
                                    candidate.classification
                                    in {
                                        "potential_vulnerability",
                                        "high_confidence_vulnerability",
                                        "confirmed_vulnerability",
                                    }
                                    and {"controller.py", "service.py"} <= paths
                                    and {
                                        "get_callers",
                                        "get_callees",
                                        "find_security_controls",
                                    }
                                    <= set(task.tool_ids)
                                )
                            checks["sql_candidate_with_bidirectional_code_evidence"] = (
                                bool(qualified) and any(qualified)
                            )
                            if case == "C":
                                checks[
                                    "type_check_not_misrepresented_as_sql_barrier"
                                ] = any(
                                    control.effectiveness in {"ineffective", "partial"}
                                    and any(
                                        word
                                        in (
                                            control.condition + control.explanation
                                        ).lower()
                                        for word in ("类型", "type", "str")
                                    )
                                    for candidate in sql
                                    for control in candidate.draft.parameter_validation
                                )
                        elif case == "B":
                            checks[
                                "parameterized_query_not_reported_as_sql_injection"
                            ] = not sql
                        else:
                            checks[
                                "unreachable_sink_not_reported_as_reachable_vulnerability"
                            ] = not any(
                                item.classification
                                in {
                                    "confirmed_vulnerability",
                                    "high_confidence_vulnerability",
                                    "potential_vulnerability",
                                }
                                for item in sql
                            )
                        if case == "E":
                            checks["no_static_candidate_prerequisite"] = (
                                audit.inputs().static_results["semgrep"]["status"]
                                == "disabled"
                            )
                        receipt["coverage"] = audit.coverage()
                        receipt["candidates"] = [
                            item.model_dump(mode="json") for item in candidates
                        ]
                        receipt["tasks"] = [
                            task.model_dump(mode="json", exclude={"delivered_windows"})
                            for task in audit.state.tasks
                        ]
                    else:
                        checks["phase_three_reached"] = False
                    if state.artifact_manifest_id:
                        StageCompletionGate(session, ArtifactStore()).verify(
                            state.artifact_manifest_id, state
                        )
                    receipt["checks"] = checks
                    receipt["passed"] = all(checks.values())
                    events = session.scalars(
                        select(Event)
                        .where(Event.operation_id == row.id)
                        .order_by(Event.id)
                    ).all()
                    save(
                        case_output / "events.json",
                        [
                            {
                                "kind": event.kind,
                                "simulation": event.simulation,
                                "payload": event.payload,
                            }
                            for event in events
                        ],
                    )
                    for artifact in session.scalars(
                        select(ArtifactRecord).where(
                            ArtifactRecord.operation_id == row.id
                        )
                    ):
                        target = case_output / "artifacts" / artifact.id / artifact.path
                        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                        target.write_bytes(ArtifactStore().read(artifact))
                        target.chmod(0o600)
            except Exception as exc:
                # Do not print model transport messages or credentials on failure.
                receipt["exception_type"] = type(exc).__name__
                receipt["passed"] = False
            finally:
                engine.dispose()
        save(case_output / "receipt.json", receipt)
        results.append(
            {
                key: receipt[key]
                for key in (
                    "case",
                    "passed",
                    "status",
                    "error_code",
                    "checks",
                    "exception_type",
                )
                if key in receipt
            }
        )
        print(json.dumps(results[-1], ensure_ascii=False), flush=True)
    save(args.output / "summary.json", results)
    return 0 if all(item["passed"] for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
