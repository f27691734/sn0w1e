"""One fenced LangGraph turn; separate main and professional task sessions."""

import json
from ..artifacts.contracts import ArtifactContractError
from ..core.errors import AgentError, LeaseLost, ExecutionStopped
from ..core.stage_executor import StageExecutor
from ..tools.repository_tools import core_tools
from ..tools.artifact_tools import attach_artifact_tools
from .contracts import AuditResult
from .workspace import AuditWorkspace
from .roles import ScopedLoader
from .tools import attach_audit_tools


def turn(state, work, workspace, repository, model, loader, reserve, active, buffer):
    audit = AuditWorkspace(workspace, repository, loader, active)
    preparing = not audit.state.input_ref
    audit.prepare()
    checkpoint, outcome, error, manifest_id = work.checkpoint, "pending", None, None
    task = audit.active_task() if audit.state.plan_frozen else None
    if preparing:
        buffer.observe(
            "audit_input_prepared",
            {
                "assets": len(audit.inputs().files),
                "baseline_tasks": len(audit.state.tasks),
                "investigation_seeds": len(audit.inputs().seeds),
                "static_status": audit.inputs().static_results["semgrep"]["status"],
            },
        )
    elif task:
        task = audit.task_update(task, status="running")
        scoped = state.model_copy(update={"session_id": task.session_id})
        buffer.state = scoped
        scoped_loader = ScopedLoader(loader, task.role)
        tools = attach_audit_tools(
            core_tools(repository, scoped, scoped_loader), audit, task
        )

        def reserve_task():
            reserve()
            current = next(t for t in audit.state.tasks if t.id == task.id)
            audit.task_update(current, model_attempts=current.model_attempts + 1)

        context = task.model_dump(
            mode="json",
            include={
                "id",
                "kind",
                "file_id",
                "symbol_id",
                "start_byte",
                "end_byte",
                "role",
                "priority",
                "hypothesis",
                "depends_on",
            },
        )
        executor = StageExecutor(
            scoped,
            model,
            tools,
            scoped_loader,
            reserve_task,
            buffer.observe,
            active,
            output_schema=AuditResult,
            task_context={**context, "task_id": str(task.id)},
        )
        try:
            result, task_checkpoint = executor.step(audit.state.task_checkpoint)
            audit.update(task_checkpoint=task_checkpoint)
            if result.structured_output:
                audit.accept_task(task, result.structured_output)
                rows = audit.coverage()
                buffer.observe(
                    "audit_task_completed",
                    {
                        "task_id": str(task.id),
                        "kind": task.kind,
                        "completed": sum(
                            t.status == "complete" for t in audit.state.tasks
                        ),
                        "total": len(audit.state.tasks),
                        "files_reviewed": sum(
                            row["status"] == "reviewed" for row in rows
                        ),
                        "candidate_count": len(audit.candidates()),
                    },
                )
        except (LeaseLost, ExecutionStopped):
            raise
        except AgentError as exc:
            if exc.code in {
                "model_attempt_budget_exhausted",
                "session_time_budget_exhausted",
                "code_evidence_budget_exhausted",
            }:
                outcome, error = "paused", exc.code
            else:
                audit.task_update(
                    task,
                    status="failed",
                    error_code=exc.code,
                    retry_status="available",
                    unsupported_features=(exc.code,),
                    validation_errors=getattr(exc, "validation_errors", ()),
                )
                audit.update(task_checkpoint={})
                buffer.observe(
                    "audit_task_failed",
                    {
                        "task_id": str(task.id),
                        "kind": task.kind,
                        "error_code": exc.code,
                        "validation_errors": getattr(exc, "validation_errors", ()),
                        "other_tasks_continue": True,
                    },
                )
    elif (
        audit.state.plan_frozen
        and any(t.status == "failed" for t in audit.state.tasks)
        and not audit.state.allow_failed_tasks
    ):
        outcome, error = "paused", "audit_tasks_incomplete"
        buffer.observe(
            "audit_collection_blocked",
            {
                "error_code": error,
                "failed_tasks": sum(t.status == "failed" for t in audit.state.tasks),
            },
        )
    else:
        scoped_loader = ScopedLoader(loader)
        tools = attach_audit_tools(
            attach_artifact_tools(
                core_tools(repository, state, scoped_loader), workspace
            ),
            audit,
        )
        executor = StageExecutor(
            state,
            model,
            tools,
            scoped_loader,
            reserve,
            buffer.observe,
            active,
            workspace,
        )
        if audit.state.plan_frozen and not audit.state.resumed_main:
            notice = "AUDIT_SYNTHESIS_CHECKPOINT\n" + json.dumps(
                {
                    "operation_id": str(state.operation_id),
                    "session_id": str(state.session_id),
                    "upstream_manifests_fully_read": list(
                        map(str, workspace.execution.upstream_manifest_ids)
                    ),
                    "threat_model_version": audit.inputs().threat_model["version_id"],
                    "plan_frozen": True,
                    "planned_strategies": sorted(
                        {s.strategy for s in audit.inputs().seeds}
                    ),
                    "asset_count": len(audit.inputs().files),
                    "task_count": len(audit.state.tasks),
                    "instruction": "原主会话原文已归档；当前不再保留上游全文。会话身份、工具读取证明和累计预算保留。重新读取get_audit_overview/get_project_context以及所有get_audit_task_results，之后publish_audit_bundle并写五份规定产物。覆盖和候选清单使用程序工具。需要上游细节可再次读取授权产物，不重新调查已完成任务，不声称最终安全。",
                },
                ensure_ascii=False,
            )
            checkpoint, original = executor.synthesis_checkpoint(checkpoint, notice)
            archive = audit.documents.write(
                state.operation_id, "audit-context", original
            )
            audit.update(
                resumed_main=True,
                context_archives=(*audit.state.context_archives, archive),
            )
            buffer.observe(
                "audit_main_context_compacted",
                {
                    "archive_id": str(archive.id),
                    "same_session": True,
                    "budgets_reset": False,
                    "source_delivery_records_preserved": True,
                },
            )
        result, checkpoint = executor.step(checkpoint)
        if result.submission:
            try:
                audit.validate_completion()
                manifest = workspace.validate_submission(result.submission)
                gaps = (
                    audit.bundle()["has_coverage_gaps"]
                    or audit.bundle()["failed_tasks"] > 0
                )
                outcome, manifest_id = (
                    "phase_3_completed_with_gaps" if gaps else "phase_3_completed",
                    manifest.id,
                )
                audit.update(phase_completed=True)
                buffer.observe(
                    "phase3_completed",
                    {
                        "manifest_id": str(manifest.id),
                        "candidate_count": len(audit.candidates()),
                        "has_coverage_gaps": gaps,
                        "validation_scope": "static_code_investigation_candidates",
                        "human_review_modified": False,
                    },
                )
            except ArtifactContractError as exc:
                prompt = workspace.repair(exc)
                buffer.observe(
                    "artifact_contract_rejected",
                    {
                        "errors": exc.errors,
                        "repair_count": workspace.execution.repair_count,
                        "blocked": workspace.execution.blocked,
                    },
                )
                if workspace.execution.blocked:
                    outcome, error = "paused", "artifact_contract_failed"
                else:
                    checkpoint = executor.repair_checkpoint(checkpoint, prompt)
    return checkpoint, outcome, error, manifest_id, audit
