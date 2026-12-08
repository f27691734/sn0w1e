from datetime import timedelta, timezone
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..agent.service import expire_stale as expire_agent
from ..db import get_session
from ..models import AgentRun, Project, Report, RepositorySnapshot, ScanJob, VerificationRun, utcnow
from ..schemas import Envelope
from ..scans import log
from .schemas import ReportFormat, ReportRequest, ReportView
from .storage import MIMES, ReportError, ReportStorage, get_report_storage
from .worker import enqueue_report

router = APIRouter(prefix="/api/v1")
Db = Annotated[Session, Depends(get_session)]
Store = Annotated[ReportStorage, Depends(get_report_storage)]


def report_query():
    return select(Report, Project.name).join(ScanJob, Report.job_id == ScanJob.id).join(
        RepositorySnapshot, ScanJob.snapshot_id == RepositorySnapshot.id).join(Project, RepositorySnapshot.project_id == Project.id)


def view(item, project_name):
    attributes = {name: getattr(item, name) for name in ReportView.model_fields if name != "project_name"}
    return ReportView(**attributes, project_name=project_name)


def expire_reports(session, job_id=None):
    query = select(Report).where(Report.active_key.is_not(None))
    if job_id:
        query = query.where(Report.job_id == job_id)
    for report in session.scalars(query.with_for_update()):
        started = report.started_at or report.created_at
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
        if utcnow() - started > timedelta(minutes=5 if report.status == "running" else 60):
            report.status, report.active_key, report.finished_at = "failed", None, utcnow()
            report.error = "报告任务未在执行期限内完成，请检查 Worker 后重新生成。"
            log(session, report.job_id, "report_expired", f"报告 {report.id} 超过执行期限。")
    session.flush()


@router.post("/scans/{job_id}/reports", status_code=202)
def create(job_id: UUID, request: ReportRequest, session: Db) -> Envelope[ReportView]:
    job = session.scalar(select(ScanJob).where(ScanJob.id == str(job_id)).with_for_update(key_share=True))
    if job is None:
        raise HTTPException(404, "Scan not found.")
    if job.status != "completed":
        raise HTTPException(409, "Wait until the scan has completed before generating a report.")
    expire_agent(session, job.id)
    if session.scalar(select(AgentRun.id).where(AgentRun.active_key == job.id)):
        raise HTTPException(409, "Wait until the active AI audit has finished before generating a report.")
    from ..verification.service import expire as expire_verifications
    expire_verifications(session, job.id)
    if session.scalar(select(VerificationRun.id).where(VerificationRun.job_id == job.id, VerificationRun.active_environment_key.is_not(None))):
        raise HTTPException(409, "请等待当前隔离验证结束或释放执行槽后再生成报告。")
    expire_reports(session, job.id)
    if session.scalar(select(Report.id).where(Report.active_key == job.id)):
        raise HTTPException(409, "A report is already queued or running for this scan.")
    report = Report(job_id=job.id, active_key=job.id, options=request.model_dump(mode="json"))
    session.add(report)
    session.flush()
    log(session, job.id, "report_queued", f"报告 {report.id} 已入队，等待独立报告任务。")
    session.commit()
    try:
        enqueue_report(report.id)
    except Exception:
        report = session.scalar(select(Report).where(Report.id == report.id).with_for_update().execution_options(populate_existing=True))
        if report.status == "queued":
            report.status, report.active_key, report.finished_at = "failed", None, utcnow()
            report.error = "报告队列暂时不可用，请重新生成。"
            log(session, job.id, "report_dispatch_failed", f"报告 {report.id} 队列发布失败。")
            session.commit()
    row = session.execute(report_query().where(Report.id == report.id)).one()
    return Envelope(data=view(*row))


@router.get("/reports")
def listing(session: Db, job_id: UUID | None = None, status: Literal["queued", "running", "completed", "failed"] | None = None,
            limit: Annotated[int, Query(ge=1, le=100)] = 20, offset: Annotated[int, Query(ge=0)] = 0) -> Envelope[list[ReportView]]:
    expire_reports(session, str(job_id) if job_id else None)
    session.commit()
    query = report_query().order_by(Report.created_at.desc(), Report.id).offset(offset).limit(limit)
    if job_id:
        query = query.where(Report.job_id == str(job_id))
    if status:
        query = query.where(Report.status == status)
    return Envelope(data=[view(*row) for row in session.execute(query)])


def require_report(session, identifier):
    row = session.execute(report_query().where(Report.id == str(identifier))).one_or_none()
    if row is None:
        raise HTTPException(404, "Report not found.")
    expire_reports(session, row[0].job_id)
    session.commit()
    return row


@router.get("/reports/{report_id}")
def detail(report_id: UUID, session: Db) -> Envelope[ReportView]:
    return Envelope(data=view(*require_report(session, report_id)))


def artifact(session, storage, identifier, format):
    report, _ = require_report(session, identifier)
    if report.status != "completed":
        raise HTTPException(409, "Report is not completed.")
    try:
        return report, storage.verified(report, format)
    except (ReportError, OSError):
        raise HTTPException(409, "Report artifact is unavailable or failed integrity verification. Generate a new report.") from None


@router.get("/reports/{report_id}/download/{format}")
def download(report_id: UUID, format: ReportFormat, session: Db, storage: Store):
    report, path = artifact(session, storage, report_id, format)
    log(session, report.job_id, "report_downloaded", f"报告 {report.id} 导出 {format}。")
    session.commit()
    return FileResponse(path, media_type=MIMES[format], filename=f"audit-{report.id}.{format}", headers={
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@router.get("/reports/{report_id}/view")
def preview(report_id: UUID, session: Db, storage: Store):
    _, path = artifact(session, storage, report_id, "html")
    return FileResponse(path, media_type="text/html", headers={
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox",
    })
