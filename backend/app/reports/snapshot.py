from collections import Counter

from sqlalchemy import or_, select

from ..agent.schemas import AssessmentView, RunView
from ..context.service import list_flows
from ..models import (AgentAssessment, AgentRun, CodeFile, Finding, FindingEvidence, FindingReview,
                      Project, RepositorySnapshot, ScanJob, VerificationRun, utcnow)
from ..verification.schemas import VerificationView
from ..schemas import CodeFileView, FindingView, ReviewView
from ..scans import job_row
from .schemas import ReportRequest, ReportSnapshot
from .storage import ReportError

MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024
MAX_FINDINGS = 2000
MAX_FLOWS = 200
MAX_REVIEWS = 10000
MAX_ASSESSMENTS = 1000


def build_snapshot(session, report):
    job = session.get(ScanJob, report.job_id)
    repository = session.get(RepositorySnapshot, job.snapshot_id)
    project = session.get(Project, repository.project_id)
    options = ReportRequest.model_validate(report.options)
    query = select(Finding).where(Finding.job_id == job.id, Finding.status.in_(options.statuses), Finding.severity.in_(options.severities))
    if not options.include_ai:
        query = query.where(Finding.engine != "ai")
    rows = session.scalars(query.order_by(Finding.file_path, Finding.line, Finding.id).limit(MAX_FINDINGS + 1)).all()
    if len(rows) > MAX_FINDINGS:
        raise ReportError("报告发现超过 2000 条，请按审核状态或严重程度筛选。")
    identifiers = [item.id for item in rows]
    evidence = session.scalars(select(FindingEvidence).where(FindingEvidence.finding_id.in_(identifiers)).order_by(FindingEvidence.id)).all()
    reviews = session.scalars(select(FindingReview).where(FindingReview.finding_id.in_(identifiers)).order_by(
        FindingReview.created_at.desc(), FindingReview.id).limit(MAX_REVIEWS + 1)).all()
    warnings = list(job.warnings)
    if job.scanner == "mock":
        warnings.append("此扫描使用 Mock Scanner，发现用于演示流程。")
    if len(reviews) > MAX_REVIEWS:
        warnings.append("审核历史超过 10000 条，报告仅保留最新的 10000 条；当前审核状态完整保留。")
    findings = {}
    for item in rows:
        findings[item.id] = {**FindingView.model_validate(item).model_dump(mode="json"),
            "description": item.description, "recommendation": item.recommendation, "fingerprint": item.fingerprint,
            "evidence": [], "reviews": []}
    for item in evidence:
        findings[item.finding_id]["evidence"].append({"file_path": item.file_path, "line": item.line, "snippet": item.snippet})
    for item in reviews[:MAX_REVIEWS]:
        findings[item.finding_id]["reviews"].append(ReviewView.model_validate(item).model_dump(mode="json"))
    files = session.scalars(select(CodeFile).where(CodeFile.snapshot_id == job.snapshot_id).order_by(CodeFile.file_path)).all()
    flows = list_flows(session, job.snapshot_id, None, 0, MAX_FLOWS + 1)
    if len(flows) > MAX_FLOWS:
        warnings.append("报告最多展示 200 条 Source/Sink 候选，完整索引仍可在扫描详情查询。")
    runs, assessments = [], []
    if options.include_ai:
        runs = session.scalars(select(AgentRun).where(AgentRun.job_id == job.id).order_by(
            AgentRun.created_at.desc(), AgentRun.id).limit(101)).all()
        if len(runs) > 100:
            warnings.append("AI 历史超过 100 次，报告仅保留最新的 100 次。")
        runs = runs[:100]
        assessments = session.scalars(select(AgentAssessment).where(AgentAssessment.run_id.in_([item.id for item in runs]),
            or_(AgentAssessment.finding_id.is_(None), AgentAssessment.finding_id.in_(identifiers))).order_by(
            AgentAssessment.run_id, AgentAssessment.id).limit(MAX_ASSESSMENTS + 1)).all()
        if len(assessments) > MAX_ASSESSMENTS:
            warnings.append("AI 分析超过 1000 项，报告仅保留当前选择范围内前 1000 项。")
        assessments = [item for item in assessments[:MAX_ASSESSMENTS] if item.finding_id is None or item.finding_id in findings]
    run_data = {item.id: {**RunView.model_validate(item).model_dump(mode="json"), "assessments": []} for item in runs}
    for item in assessments:
        run_data[item.run_id]["assessments"].append(AssessmentView.model_validate(item).model_dump(mode="json"))
    verifications = session.scalars(select(VerificationRun).where(VerificationRun.finding_id.in_(identifiers)).order_by(
        VerificationRun.created_at.desc(), VerificationRun.id).limit(201)).all()
    if len(verifications) > 200:
        warnings.append("隔离验证记录超过 200 条，报告仅保留最新的 200 条。")
    verifications = verifications[:200]
    statuses = Counter(item.status.value for item in rows)
    reviewed = statuses["confirmed"] + statuses["false_positive"]
    calls = int(job.context_summary.get("calls", 0))
    complete = sum(item.evidence_complete for item in assessments)
    metrics = {
        "findings": len(rows), "statuses": dict(statuses),
        "severities": dict(Counter(item.severity.value for item in rows)),
        "engines": dict(Counter(item.engine for item in rows)),
        "reviewed": reviewed, "reviewed_false_positive_ratio": statuses["false_positive"] / reviewed if reviewed else None,
        "files": len(files), "parsed_files": sum(item.parse_status == "parsed" for item in files),
        "context_status": job.context_status, "context_summary": job.context_summary,
        "resolved_call_ratio": job.context_summary.get("resolved_calls", 0) / calls if calls else None,
        "ai_assessments": len(assessments), "ai_evidence_complete": complete,
        "ai_evidence_complete_ratio": complete / len(assessments) if assessments else None,
        "verifications": len(verifications),
        "instrumented_reproductions": sum(item.mode == "instrumented" and item.outcome == "reproduced" for item in verifications),
    }
    warnings.append("已审核误报占比仅反映本报告选择范围内的人工标签，不能视为全仓库误报率或漏洞检出率。")
    if flows:
        warnings.append("Source/Sink 路径为近似静态依赖，证据关联完整仍需人工核对运行条件与 Sanitizer。")
    document = ReportSnapshot(
        report_id=report.id, generated_at=utcnow().isoformat(), project={"id": project.id, "name": project.name},
        scan=job_row(job, project.name).model_dump(mode="json"),
        repository={"id": repository.id, "sha256": repository.sha256, "size_bytes": repository.size_bytes},
        selection=options.model_dump(mode="json"), metrics=metrics, warnings=list(dict.fromkeys(warnings)),
        findings=list(findings.values()), files=[CodeFileView.model_validate(item).model_dump(mode="json") for item in files],
        flows=[item.model_dump(mode="json") for item in flows[:MAX_FLOWS]], agent_runs=list(run_data.values()),
        verifications=[VerificationView.model_validate(item).model_dump(mode="json") for item in verifications],
    )
    encoded = document.model_dump_json(indent=2).encode("utf-8")
    if len(encoded) > MAX_SNAPSHOT_BYTES:
        raise ReportError("报告快照超过 32 MiB，请缩小报告筛选范围。")
    return document, encoded
