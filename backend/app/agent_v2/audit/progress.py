"""Read-only operational view; never infer audit success from attempted work."""
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID

from pydantic import Field
from sqlalchemy import func, select

from ..baseline.contracts import BaselineState, CoverageMetrics
from ..baseline.coverage import metrics
from ..baseline.scheduler import next_unit
from ..contracts import Contract, ExecutionEvent
from ..models import AuditRun, AuditTask, AuditUnit, CoverageFile, EventRecord
from ..service import read_state


PHASES = (
    ("recon", "项目信息收集", "整理项目资产、技术栈和可用 Git 元数据。"),
    ("threat_model", "威胁建模", "识别攻击面、信任边界、安全控制和未知项。"),
    ("baseline", "全量基础审阅", "逐片段审阅范围内代码，高风险文件优先。"),
    ("plan", "调查规划", "根据攻击面、危险操作和业务逻辑安排调查。"),
    ("investigate", "主动漏洞调查", "追踪入口、危险操作和跨文件攻击路径。"),
    ("challenge", "独立挑战复核", "从独立上下文检查调查结论并尝试反例。"),
    ("reflection", "误报反思", "归并共享攻击前提和控制条件，提出人工复核建议。"),
    ("publish", "整理待审核发现", "发布满足程序证据要求的发现，等待人工裁决。"),
    ("report", "生成双报告", "生成漏洞报告与安全规范合规报告。"),
)
LABELS = {key: label for key, label, _ in PHASES}
ERRORS = {
    "baseline_model_failed": "模型请求、响应解析或结构校验失败，需对照已记录的模型响应定位",
    "baseline_output_scope_invalid": "模型返回的任务、片段、模拟标记或证据标识与请求不一致",
    "baseline_output_invalid": "模型返回空内容、不支持的工具调用或超限内容",
    "baseline_context_budget_exceeded": "基础审阅输入超过上下文预算",
    "baseline_coverage_incomplete": "基础审阅仍有失败、受阻或未处理片段",
    "audit_baseline_budget_exhausted": "基础审阅调用预算已用尽",
    "model_call_budget_exhausted": "基础审阅调用预算已用尽",
    "audit_model_budget_exhausted": "调查及复核调用预算已用尽",
    "audit_model_failed": "调查或复核的模型调用未成功",
    "audit_context_budget_exceeded": "调查或复核输入超过上下文预算",
    "source_verification_failed": "代码快照或文件完整性验证失败",
    "task_recovery_exhausted": "子任务恢复次数已用尽",
}


class Counts(Contract):
    total: int = Field(default=0, ge=0)
    pending: int = Field(default=0, ge=0)
    running: int = Field(default=0, ge=0)
    completed: int = Field(default=0, ge=0)
    failed: int = Field(default=0, ge=0)
    cancelled: int = Field(default=0, ge=0)


class PhaseProgress(Contract):
    key: str
    label: str
    description: str
    status: Literal["pending", "running", "paused", "completed", "warning", "failed", "cancelled", "skipped"]
    tasks: Counts


class Work(Contract):
    label: str
    path: str | None = None
    unit_ordinal: int | None = None


class IssueGroup(Contract):
    phase: str
    source: Literal["unit", "task"]
    error_code: str
    explanation: str
    count: int = Field(ge=1)
    file_count: int = Field(ge=0)
    sample_paths: tuple[str, ...] = ()


class CoverageProgress(Contract):
    initialized: bool
    simulation: bool
    metrics: CoverageMetrics


class AuditProgress(Contract):
    run_id: UUID
    status: str
    simulation: bool
    phase: str
    phase_label: str
    phase_number: int = Field(ge=1, le=9)
    phases: tuple[PhaseProgress, ...]
    headline: str
    elapsed_seconds: int = Field(ge=0)
    last_activity_at: datetime
    idle_seconds: int = Field(ge=0)
    active_work: tuple[Work, ...]
    next_work: Work | None
    baseline_calls: int = Field(ge=0)
    baseline_call_limit: int = Field(ge=1)
    investigation_calls: int = Field(ge=0)
    investigation_call_limit: int = Field(ge=1)
    coverage: CoverageProgress | None
    issues: tuple[IssueGroup, ...]
    error_code: str | None


def utc(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def child_runs(session, row):
    # Select the tiny child pointer, never a LangGraph transcript/checkpoint blob.
    pointers = session.scalars(select(AuditTask.checkpoint["child_run_id"].as_string()).where(AuditTask.run_id == row.id))
    ids = {key for key in pointers if key}
    state = read_state(row)
    if state.baseline_run_id:
        ids.add(str(state.baseline_run_id))
    return session.scalars(select(AuditRun).where(AuditRun.id.in_(ids), AuditRun.snapshot_id == row.snapshot_id)).all() if ids else []


def issue_groups(session, run_id, baseline_id):
    result = []
    if baseline_id:
        groups = session.execute(select(AuditUnit.reason, func.count(), func.count(func.distinct(AuditUnit.coverage_id)))
            .join(CoverageFile, AuditUnit.coverage_id == CoverageFile.id)
            .where(CoverageFile.run_id == baseline_id, AuditUnit.status == "failed").group_by(AuditUnit.reason))
        for reason, count, files in groups:
            code = reason or "baseline_review_failed"
            paths = session.scalars(select(CoverageFile.path).join(AuditUnit, AuditUnit.coverage_id == CoverageFile.id)
                .where(CoverageFile.run_id == baseline_id, AuditUnit.status == "failed", AuditUnit.reason == reason)
                .distinct().order_by(CoverageFile.path).limit(3)).all()
            result.append(IssueGroup(phase="baseline", source="unit", error_code=code,
                explanation=ERRORS.get(code, "基础审阅片段未完成，请查看诊断记录"), count=count, file_count=files, sample_paths=paths))
    groups = session.execute(select(AuditTask.kind, AuditTask.error_code, func.count()).where(
        AuditTask.run_id == run_id, AuditTask.status == "failed").group_by(AuditTask.kind, AuditTask.error_code))
    for kind, reason, count in groups:
        if reason == "baseline_coverage_incomplete" and result:
            continue  # The concrete unit errors are more useful than a duplicate wrapper.
        code = reason or "audit_task_failed"
        result.append(IssueGroup(phase=kind, source="task", error_code=code,
            explanation=ERRORS.get(code, "子任务未完成，请查看诊断记录"), count=count, file_count=0))
    return tuple(sorted(result, key=lambda item: (item.phase, -item.count, item.error_code)))


def progress(session, row, clock=lambda: datetime.now(timezone.utc)) -> AuditProgress:
    state = read_state(row)
    children = child_runs(session, row)
    baseline = next((child for child in children if child.state.get("stage") == "baseline"), None)
    baseline_state = read_state(baseline) if baseline else None
    coverage = CoverageProgress(initialized=baseline_state.initialized, simulation=baseline_state.identity.simulation,
        metrics=metrics(session, baseline_state)) if isinstance(baseline_state, BaselineState) else None
    grouped = {}
    for kind, status, count in session.execute(select(AuditTask.kind, AuditTask.status, func.count())
            .where(AuditTask.run_id == row.id).group_by(AuditTask.kind, AuditTask.status)):
        grouped.setdefault(kind, {})[status] = count
    current = next((i for i, item in enumerate(PHASES) if item[0] == state.phase), len(PHASES))
    phases = []
    for index, (key, label, description) in enumerate(PHASES):
        counts = grouped.get(key, {})
        tasks = Counts(total=sum(counts.values()), **counts)
        status = "pending"
        if key == "reflection" and not state.request.reflection_enabled:
            status = "skipped"
        elif index < current:
            gap = key == "baseline" and coverage and not coverage.simulation and not coverage.metrics.baseline_complete
            status = "warning" if tasks.failed or tasks.cancelled or gap else "completed"
        elif index == current:
            status = state.status.value if state.status in {"paused", "failed", "cancelled"} else "running" if state.status == "running" else "pending"
        phases.append(PhaseProgress(key=key, label=label, description=description, status=status, tasks=tasks))
    active = session.execute(select(AuditTask.kind, AuditTask.payload).where(AuditTask.run_id == row.id,
        AuditTask.status == "running").order_by(AuditTask.key).limit(8)).all()
    file_ids = [payload.get("file_id") for _, payload in active if payload.get("file_id")]
    paths = dict(session.execute(select(CoverageFile.code_file_id, CoverageFile.path).where(
        CoverageFile.run_id == baseline.id, CoverageFile.code_file_id.in_(file_ids))).all()) if baseline and file_ids else {}
    work = tuple(Work(label=LABELS.get(kind, kind), path=paths.get(payload.get("file_id"))) for kind, payload in active)
    upcoming = None
    if baseline_state and state.phase == "baseline" and state.status in {"queued", "running", "paused"}:
        pending = next_unit(session, baseline_state)
        if pending:
            unit, file = pending
            upcoming = Work(label="待完成片段", path=file.path, unit_ordinal=unit.ordinal)
    # Event timestamps are generated at execution time; DB insert timestamps can
    # be delayed until a model call commits. Include both for honest freshness.
    latest = session.scalar(select(func.max(EventRecord.created_at)).where(EventRecord.run_id.in_([row.id, *(child.id for child in children)])))
    last = max(utc(item) for item in [row.updated_at, *(child.updated_at for child in children), latest] if item)
    now = utc(clock())
    label = LABELS.get(state.phase, "审计结束")
    headline = next((description for key, _, description in PHASES if key == state.phase), "本次审计已结束，结果仍需人工审核。")
    if coverage and state.phase == "baseline":
        m = coverage.metrics
        handled = m.reviewed_units + m.simulated_units + m.failed_units
        headline = f"基础片段已处理 {handled}/{m.units}，其中失败 {m.failed_units}；完成基础审阅后进入主动调查。"
    elif state.phase in grouped:
        counts = grouped[state.phase]
        headline = f"{label}：任务完成 {counts.get('completed', 0)}/{sum(counts.values())}，失败 {counts.get('failed', 0)}。"
    if state.status == "queued":
        headline = "审计任务已创建，等待工作线程开始执行。"
    elif state.status == "paused":
        headline = "已暂停后续派发，在途步骤仍可完成并保存；继续后从已保存进度执行。 " + headline
    elif state.status == "cancelled":
        headline = "本次审计已取消，已保存结果保留；未完成部分不计为已审阅。"
    elif state.status == "failed":
        headline = "本次审计已停止，存在阶段执行失败；已保存结果保留。"
    elif state.status == "incomplete":
        headline = "审计流程已结束，但存在覆盖或子任务缺口，请先查看异常汇总。"
    end = utc(row.updated_at) if state.status in {"completed", "incomplete", "failed", "cancelled"} else now
    return AuditProgress(run_id=row.id, status=state.status.value, simulation=state.identity.simulation,
        phase=state.phase, phase_label=label, phase_number=min(current + 1, len(PHASES)), phases=phases, headline=headline,
        elapsed_seconds=max(0, int((end - utc(row.created_at)).total_seconds())), last_activity_at=last,
        idle_seconds=max(0, int((now - last).total_seconds())), active_work=work, next_work=upcoming,
        baseline_calls=state.baseline_calls_reserved, baseline_call_limit=state.request.baseline_max_calls,
        investigation_calls=state.model_calls, investigation_call_limit=state.request.investigation_max_calls,
        coverage=coverage, issues=issue_groups(session, row.id, baseline.id if baseline else None), error_code=state.error_code)


class Diagnostic(Contract):
    id: int
    occurred_at: datetime
    stage: str
    kind: str
    message: str
    error_code: str | None
    path: str | None = None
    unit_ordinal: int | None = None


class DiagnosticPage(Contract):
    entries: tuple[Diagnostic, ...]
    next_before: int | None


def diagnostics(session, row, before=None, limit=50):
    ids = [row.id, *(child.id for child in child_runs(session, row))]
    query = select(EventRecord).where(EventRecord.run_id.in_(ids))
    if before is not None:
        query = query.where(EventRecord.id < before)
    records = session.scalars(query.order_by(EventRecord.id.desc()).limit(limit + 1)).all()
    events = [(item.id, ExecutionEvent.model_validate(item.payload)) for item in records[:limit]]
    targets = [event.detail.target_id for _, event in events if event.detail.target_id]
    windows = {unit: (path, ordinal) for unit, path, ordinal in session.execute(
        select(AuditUnit.id, CoverageFile.path, AuditUnit.ordinal).join(CoverageFile, AuditUnit.coverage_id == CoverageFile.id)
        .where(CoverageFile.run_id.in_(ids), AuditUnit.id.in_(targets)))} if targets else {}
    verbs = {"gateway_requested": "开始调用", "gateway_returned": "调用返回", "gateway_failed": "调用未完成",
        "output_validated": "已保存进度", "state_transition": "状态变化", "run_created": "创建任务", "run_failed": "执行失败"}
    entries = []
    for identifier, event in events:
        detail = event.detail
        operation = {"baseline_review": "基础审阅", "checkpoint": "子任务进度", "model": "模型", "context": "代码上下文",
            "report": "报告", "coverage_plan": "代码覆盖规划", "orchestrator": "任务调度"}.get(detail.operation, detail.operation)
        message = f"{operation} · {verbs.get(event.kind.value, event.kind.value)}"
        if detail.current:
            message += f" · {detail.current.value}"
        if detail.error_code:
            message += " · " + ERRORS.get(detail.error_code, detail.error_code)
        path, ordinal = windows.get(detail.target_id, (None, None))
        entries.append(Diagnostic(id=identifier, occurred_at=event.occurred_at, stage=event.stage.value, kind=event.kind.value,
            message=message, error_code=detail.error_code, path=path, unit_ordinal=ordinal))
    return DiagnosticPage(entries=entries, next_before=records[limit - 1].id if len(records) > limit else None)
