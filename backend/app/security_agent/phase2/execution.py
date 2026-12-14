"""One fenced Phase 2 turn. Main synthesis and child investigations never share messages."""

import json

from ..artifacts.contracts import ArtifactContractError
from ..core.errors import AgentError, LeaseLost, ExecutionStopped
from ..core.stage_executor import StageExecutor
from ..tools.artifact_tools import attach_artifact_tools
from .contracts import SurfaceBatchResult
from .tools import attach_threat_tools
from .workspace import ThreatWorkspace


def turn(state, work, workspace, tools, model, loader, reserve, active, buffer):
    threat = ThreatWorkspace(workspace, loader)
    preparing = not threat.state.input_ref
    threat.prepare()
    checkpoint, outcome, error, manifest_id = work.checkpoint, "pending", None, None
    task = threat.active_task() if threat.state.context else None
    if preparing:
        buffer.observe(
            "threat_input_prepared",
            {
                "interfaces": len(threat.inputs().interfaces),
                "tasks": len(threat.state.tasks),
                "function_body_access": False,
                "model_call_deferred": True,
            },
        )
    elif task:
        task = threat.task_update(task, status="running")
        scoped = state.model_copy(update={"session_id": task.session_id})
        buffer.state = scoped
        tools = attach_threat_tools(tools, threat, task)

        def reserve_task():
            reserve()
            current = next(row for row in threat.state.tasks if row.id == task.id)
            threat.task_update(current, model_attempts=current.model_attempts + 1)

        executor = StageExecutor(
            scoped,
            model,
            tools,
            loader,
            reserve_task,
            buffer.observe,
            active,
            output_schema=SurfaceBatchResult,
            task_context={
                "task_id": str(task.id),
                "context_version": str(threat.state.context_version),
                "interface_ids": list(map(str, task.interface_ids)),
            },
        )
        try:
            result, task_checkpoint = executor.step(threat.state.task_checkpoint)
            threat.update(task_checkpoint=task_checkpoint)
            if result.structured_output:
                threat.accept_task(task, result.structured_output)
                buffer.observe(
                    "threat_task_completed",
                    {
                        "task_id": str(task.id),
                        "interfaces": len(task.interface_ids),
                        "completed": sum(
                            row.status == "complete" for row in threat.state.tasks
                        ),
                        "total": len(threat.state.tasks),
                    },
                )
        except (LeaseLost, ExecutionStopped):
            raise
        except AgentError as exc:
            if "budget_exhausted" in exc.code:
                outcome, error = "paused", exc.code
            else:
                threat.task_update(task, status="failed", error_code=exc.code)
                threat.update(task_checkpoint={})
                buffer.observe(
                    "threat_task_failed",
                    {
                        "task_id": str(task.id),
                        "error_code": exc.code,
                        "validation_errors": getattr(exc, "validation_errors", ()),
                        "other_tasks_continue": True,
                    },
                )
    elif threat.state.context and any(
        row.status != "complete" for row in threat.state.tasks
    ):
        outcome, error = "paused", "threat_tasks_incomplete"
        buffer.observe("threat_analysis_blocked", {"error_code": error})
    else:
        tools = attach_artifact_tools(tools, workspace)
        tools = attach_threat_tools(tools, threat)
        executor = StageExecutor(
            state, model, tools, loader, reserve, buffer.observe, active, workspace
        )
        if threat.state.context and not threat.state.resumed_main:
            checkpoint, original = executor.synthesis_checkpoint(
                checkpoint,
                "THREAT_SYNTHESIS_CHECKPOINT\n"
                + json.dumps(
                    {
                        "context_version": str(threat.state.context_version),
                        "interfaces_assessed": len(threat.inputs().interfaces),
                        "instruction": "原主会话全文已归档。身份、累计预算、已读取产物和证据凭据保留；不宣称旧全文仍在上下文中。共享ThreatContext已冻结，禁止再次提交。重新获取必要画像/组件并分页读完get_threat_task_results；可按需重读授权上游；调用publish_threat_model，再写五份规定Markdown，禁止确认漏洞。",
                    },
                    ensure_ascii=False,
                ),
            )
            archive = threat.documents.write(
                state.operation_id, "threat-context", original
            )
            threat.update(
                resumed_main=True,
                context_archives=(*threat.state.context_archives, archive),
            )
            buffer.observe(
                "threat_main_context_compacted",
                {
                    "archive_id": str(archive.id),
                    "same_session": True,
                    "budgets_reset": False,
                },
            )
        result, checkpoint = executor.step(checkpoint)
        if result.submission:
            try:
                threat.validate_completion()
                manifest = workspace.validate_submission(result.submission)
                outcome, manifest_id = "phase_2_completed", manifest.id
                threat.update(phase_completed=True)
                buffer.observe(
                    "phase2_completed",
                    {
                        "manifest_id": str(manifest.id),
                        "model_version_id": str(threat.published_model().version_id),
                        "interfaces_assessed": len(threat.inputs().interfaces),
                        "vulnerability_audit_performed": False,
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
    # Caller commits these only after checking cancellation/generation/lease.
    return checkpoint, outcome, error, manifest_id, threat
