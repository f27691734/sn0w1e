from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_session
from ..llm.config import settings
from ..models import AgentAssessment, AgentEvent, AgentRun, AgentTrace, Finding, Report, ScanJob
from ..schemas import Envelope
from .schemas import AgentEventView, AssessmentView, RunView, StartAudit, TraceDetail, TracePage, TraceSummary
from .service import expire_stale
from .worker import enqueue_audit

router = APIRouter(prefix="/api/v1")
Db = Annotated[Session, Depends(get_session)]
Limit = Annotated[int, Query(ge=1, le=100)]


@router.get("/agent/config")
def configuration() -> Envelope[dict]:
    try:
        config = settings()
        return Envelope(data={"provider": config.provider, "model": config.model or "mock-security-auditor",
                              "configured": True, "mock": config.provider == "mock"})
    except Exception:
        return Envelope(data={"configured": False, "mock": False, "provider": "unconfigured", "model": ""})


@router.post("/scans/{job_id}/agent-runs", status_code=202)
def start(job_id: UUID, request: StartAudit, session: Db) -> Envelope[RunView]:
    job = session.scalar(select(ScanJob).where(ScanJob.id == str(job_id)).with_for_update(key_share=True))
    if job is None:
        raise HTTPException(404, "Scan not found.")
    if job.status != "completed" or job.scanner != "static" or job.context_status not in {"indexed", "partial"}:
        raise HTTPException(409, "Complete a new static scan with a context index before starting AI audit.")
    if (request.mode == "standards" and not job.standards) or (request.mode == "discovery" and not job.discovery):
        raise HTTPException(422, "The selected analysis mode was disabled for this scan.")
    if not job.standards and not job.discovery:
        raise HTTPException(422, "No analysis mode is enabled.")
    from ..reports.api import expire_reports
    expire_reports(session, job.id)
    if session.scalar(select(Report.id).where(Report.active_key == job.id)):
        raise HTTPException(409, "Wait until the active report has completed before starting AI audit.")
    expire_stale(session, job.id)
    if session.scalar(select(AgentRun.id).where(AgentRun.active_key == job.id)):
        raise HTTPException(409, "An AI audit is already queued or running for this scan.")
    try:
        config = settings()
    except Exception:
        raise HTTPException(503, "Model configuration is invalid. Configure the deployment environment first.") from None
    run = AgentRun(job_id=job.id, active_key=job.id, provider=config.provider,
                   model=config.model or "mock-security-auditor", **request.model_dump())
    session.add(run)
    session.flush()
    session.add(AgentEvent(run_id=run.id, event="queued", message="AI 审计已入队，等待 Agent Worker。"))
    session.commit()
    try:
        enqueue_audit(run.id)
    except Exception:
        # Use this request's session to keep dispatch failure observable without exposing broker errors.
        run = session.scalar(select(AgentRun).where(AgentRun.id == run.id).with_for_update().execution_options(populate_existing=True))
        if run.status == "queued":
            from ..models import utcnow
            run.status, run.active_key, run.finished_at = "failed", None, utcnow()
            run.error = "Agent 队列暂时不可用，请重新启动审计。"
            session.add(AgentEvent(run_id=run.id, event="dispatch_failed", message=run.error))
            session.commit()
    return Envelope(data=RunView.model_validate(run))


@router.get("/scans/{job_id}/agent-runs")
def runs(job_id: UUID, session: Db, limit: Limit = 20) -> Envelope[list[RunView]]:
    if session.get(ScanJob, str(job_id)) is None:
        raise HTTPException(404, "Scan not found.")
    expire_stale(session, str(job_id))
    session.commit()
    rows = session.scalars(select(AgentRun).where(AgentRun.job_id == str(job_id)).order_by(AgentRun.created_at.desc()).limit(limit))
    return Envelope(data=[RunView.model_validate(row) for row in rows])


def require_run(session, run_id):
    run = session.get(AgentRun, str(run_id))
    if run is None:
        raise HTTPException(404, "AI audit not found.")
    expire_stale(session, run.job_id)
    session.commit()
    return run


@router.get("/agent-runs/{run_id}")
def detail(run_id: UUID, session: Db) -> Envelope[RunView]:
    return Envelope(data=RunView.model_validate(require_run(session, run_id)))


@router.get("/agent-runs/{run_id}/assessments")
def assessments(run_id: UUID, session: Db) -> Envelope[list[AssessmentView]]:
    require_run(session, run_id)
    return Envelope(data=[AssessmentView.model_validate(item) for item in session.scalars(
        select(AgentAssessment).where(AgentAssessment.run_id == str(run_id)).order_by(AgentAssessment.id))])


@router.get("/agent-runs/{run_id}/events")
def events(run_id: UUID, session: Db, after: Annotated[int, Query(ge=0)] = 0) -> Envelope[list[AgentEventView]]:
    require_run(session, run_id)
    return Envelope(data=[AgentEventView.model_validate(item) for item in session.scalars(select(AgentEvent).where(
        AgentEvent.run_id == str(run_id), AgentEvent.id > after).order_by(AgentEvent.id).limit(100))])


@router.get("/findings/{finding_id}/analyses")
def finding_analyses(finding_id: UUID, session: Db, limit: Limit = 20) -> Envelope[list[AssessmentView]]:
    if session.get(Finding, str(finding_id)) is None:
        raise HTTPException(404, "Finding not found.")
    return Envelope(data=[AssessmentView.model_validate(item) for item in session.scalars(
        select(AgentAssessment).join(AgentRun, AgentAssessment.run_id == AgentRun.id).where(
            AgentAssessment.finding_id == str(finding_id)).order_by(AgentRun.created_at.desc()).limit(limit))])


@router.get("/agent-runs/{run_id}/trace")
def trace_list(run_id: UUID, session: Db, response: Response, after: Annotated[int, Query(ge=0)] = 0,
               limit: Limit = 100) -> Envelope[TracePage]:
    run = require_run(session, run_id)
    response.headers["Cache-Control"] = "no-store"
    # Payloads are fetched only when a user expands an entry.
    columns = [getattr(AgentTrace, field) for field in TraceSummary.model_fields]
    rows = session.execute(select(*columns).where(AgentTrace.run_id == run.id, AgentTrace.id > after).order_by(AgentTrace.id).limit(limit))
    return Envelope(data=TracePage(enabled=run.trace_enabled, saved_bytes=run.trace_bytes,
        truncated=run.trace_truncated, entries=[TraceSummary.model_validate(row._mapping) for row in rows]))


@router.get("/agent-runs/{run_id}/trace/{entry_id}")
def trace_detail(run_id: UUID, entry_id: int, session: Db, response: Response) -> Envelope[TraceDetail]:
    require_run(session, run_id)
    response.headers["Cache-Control"] = "no-store"
    row = session.scalar(select(AgentTrace).where(AgentTrace.id == entry_id, AgentTrace.run_id == str(run_id)))
    if row is None:
        raise HTTPException(404, "Trace entry not found in this audit.")
    return Envelope(data=TraceDetail.model_validate(row))
