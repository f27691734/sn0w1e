"""Bounded same-session correction of invalid metadata references, not a bypass."""

import json

REPAIRABLE = frozenset(
    {
        "recon_source_not_disclosed",
        "recon_source_not_authorized",
        "recon_task_source_scope_invalid",
    }
)
SOURCE_TOOLS = frozenset(
    {
        "get_recon_task_metadata",
        "detect_language",
        "detect_framework",
        "read_dependency_manifest",
        "get_build_metadata",
        "get_deployment_metadata",
        "collect_interface_metadata",
        "collect_git_history",
        "collect_git_diff_metadata",
    }
)


def repair_submission(recon, task, executor, checkpoint, error, observe):
    current = next(item for item in recon.state.tasks if item.task_id == task.task_id)
    if error.code not in REPAIRABLE or current.repair_attempts >= 2:
        return None
    allowed = [
        str(identifier)
        for identifier in recon.artifacts.execution.disclosed_sources
        if (receipt := recon.artifacts.execution.receipts.get(str(identifier)))
        is not None
        and receipt.source_tool in SOURCE_TOOLS
        and receipt.data.get("task_id") == str(task.task_id)
        and receipt.snapshot_id == recon.operation.snapshot_id
    ]
    prompt = "RECON_REFERENCE_REPAIR\n" + json.dumps(
        {
            "error_code": error.code,
            "attempt": current.repair_attempts + 1,
            "task_id": str(task.task_id),
            "allowed_source_reference_ids": sorted(allowed),
            "instruction": "提交未通过来源校验，尚未接受任何调查结论。source_reference_ids 只能引用当前任务完整读取的工具返回来源ID，不能使用文件ID、符号ID或编造UUID。依据原工具消息逐项核对来源与事实；以下列表仅是可引用ID，不证明任意断言。必要时重新分页读取get_recon_task_metadata。没有证据的内容改为unknown并说明，不得把observed/inferred无来源内容当事实。修正后重新提交完整原Schema，保留当前Operation/Session/Task身份。最多两次修正，预算不重置，仍不合格则保留失败。",
        },
        ensure_ascii=False,
    )
    repaired = executor.repair_checkpoint(checkpoint, prompt)
    recon.task_update(
        current,
        repair_attempts=current.repair_attempts + 1,
        error_code=error.code,
        validation_errors=({"path": "source_reference_ids", "type": error.code},),
    )
    observe(
        "recon_task_reference_repair_requested",
        {
            "task_id": str(task.task_id),
            "error_code": error.code,
            "attempt": current.repair_attempts + 1,
            "limit": 2,
            "budgets_reset": False,
        },
    )
    return repaired
