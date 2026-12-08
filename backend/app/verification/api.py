from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db import get_session
from ..models import Finding, Report, RepositorySnapshot, ScanJob, VerificationEvent, VerificationRun, utcnow
from ..schemas import Envelope
from .config import VerificationError, environment, load_registry
from .evidence import require_eligible
from .schemas import CancelVerification, EventView, StartVerification, VerificationView
from .service import authorize, event, expire, operator_configured, release
from .worker import enqueue_verification

router = APIRouter(prefix="/api/v1")
Db = Annotated[Session, Depends(get_session)]


@router.get("/verification/environments")
def environments(session: Db, finding_id: UUID | None = None) -> Envelope[dict]:
    try:
        registry = load_registry()
    except VerificationError as exc:
        return Envelope(data={"enabled": False, "reason": str(exc), "environments": []})
    if not registry.enabled or not operator_configured():
        return Envelope(data={"enabled": False, "reason": "隔离验证默认关闭，需管理员登记环境并配置提交令牌。", "environments": []})
    snapshot, finding = None, None
    if finding_id:
        finding = session.get(Finding, str(finding_id))
        if finding is None:
            raise HTTPException(404, "Finding not found.")
        job = session.get(ScanJob, finding.job_id)
        snapshot = session.get(RepositorySnapshot, job.snapshot_id)
    values = []
    for value in registry.environments:
        try:
            value.require_current()
        except VerificationError:
            continue
        if snapshot and snapshot.sha256 != value.repository_sha256:
            continue
        cases = [case for case in value.cases if finding is None or finding.finding_type in case.finding_types]
        if not cases:
            continue
        values.append({"id": value.id, "name": value.name, "mode": value.mode,
            "repository_sha256": value.repository_sha256, "authorization_reference": value.authorization_reference,
            "authorized_until": value.authorized_until.isoformat(),
            "cases": [{"id": case.id, "name": case.name} for case in cases]})
    return Envelope(data={"enabled": True, "reason": "" if values else "当前快照没有匹配且未过期的授权环境。", "environments": values})


@router.post("/findings/{finding_id}/verifications", status_code=202)
def start(finding_id: UUID, request: StartVerification, session: Db) -> Envelope[VerificationView]:
    authorize(request.authorization_token)
    finding = session.get(Finding, str(finding_id))
    if finding is None:
        raise HTTPException(404, "Finding not found.")
    job = session.scalar(select(ScanJob).where(ScanJob.id == finding.job_id).with_for_update(key_share=True))
    finding = session.scalar(select(Finding).where(Finding.id == str(finding_id)).with_for_update(key_share=True).execution_options(populate_existing=True))
    try:
        _, review = require_eligible(session, finding)
        approved = environment(load_registry(), request.environment_id)
        repository = session.get(RepositorySnapshot, job.snapshot_id)
        if approved.repository_sha256 != repository.sha256 or request.authorization_reference != approved.authorization_reference:
            raise VerificationError("仓库快照或授权编号与登记不匹配。")
        case = next((value for value in approved.cases if value.id == request.case_id and finding.finding_type in value.finding_types), None)
        if case is None:
            raise VerificationError("该发现不在所选预置用例的授权范围内。")
    except VerificationError as exc:
        raise HTTPException(409, str(exc)) from None
    from ..reports.api import expire_reports
    expire_reports(session, job.id)
    if session.scalar(select(Report.id).where(Report.active_key == job.id)):
        raise HTTPException(409, "请等待当前报告生成结束后再启动隔离验证。")
    expire(session)
    run = VerificationRun(finding_id=finding.id, job_id=job.id, review_id=review.id,
        active_finding_key=finding.id, active_environment_key=approved.id,
        environment_id=approved.id, environment_name=approved.name, case_id=case.id, mode=approved.mode,
        authorization_reference=approved.authorization_reference, authorization_note=request.authorization_note.strip(),
        repository_sha256=repository.sha256, configuration_sha256=approved.digest())
    try:
        session.add(run)
        session.flush()
        event(session, run, "queued", "已记录显式授权，等待专用隔离验证队列。")
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409, "该发现或隔离环境已有活动验证，请等待执行槽释放。") from None
    try:
        enqueue_verification(run.id)
    except Exception:
        run = session.scalar(select(VerificationRun).where(VerificationRun.id == run.id).with_for_update().execution_options(populate_existing=True))
        if run.status == "queued":
            run.status, run.error, run.finished_at = "failed", "隔离验证队列暂时不可用。", utcnow()
            release(run)
            event(session, run, "failed", run.error)
            session.commit()
    return Envelope(data=VerificationView.model_validate(run))


@router.get("/findings/{finding_id}/verifications")
def listing(finding_id: UUID, session: Db, limit: Annotated[int, Query(ge=1, le=100)] = 20,
            offset: Annotated[int, Query(ge=0)] = 0) -> Envelope[list[VerificationView]]:
    finding = session.get(Finding, str(finding_id))
    if finding is None:
        raise HTTPException(404, "Finding not found.")
    expire(session, finding.job_id)
    session.commit()
    rows = session.scalars(select(VerificationRun).where(VerificationRun.finding_id == finding.id).order_by(
        VerificationRun.created_at.desc(), VerificationRun.id).offset(offset).limit(limit))
    return Envelope(data=[VerificationView.model_validate(row) for row in rows])


def require_run(session, identifier, lock=False):
    query = select(VerificationRun).where(VerificationRun.id == str(identifier))
    run = session.scalar(query.with_for_update() if lock else query)
    if run is None:
        raise HTTPException(404, "Verification not found.")
    return run


@router.get("/verifications/{run_id}")
def detail(run_id: UUID, session: Db) -> Envelope[VerificationView]:
    run = require_run(session, run_id)
    expire(session, run.job_id)
    session.commit()
    return Envelope(data=VerificationView.model_validate(run))


@router.get("/verifications/{run_id}/events")
def events(run_id: UUID, session: Db, after: Annotated[int, Query(ge=0)] = 0) -> Envelope[list[EventView]]:
    require_run(session, run_id)
    rows = session.scalars(select(VerificationEvent).where(VerificationEvent.run_id == str(run_id), VerificationEvent.id > after).order_by(VerificationEvent.id).limit(100))
    return Envelope(data=[EventView.model_validate(item) for item in rows])


@router.post("/verifications/{run_id}/cancel")
def cancel(run_id: UUID, request: CancelVerification, session: Db) -> Envelope[VerificationView]:
    authorize(request.authorization_token)
    run = require_run(session, run_id, lock=True)
    if run.status == "cancelled":
        return Envelope(data=VerificationView.model_validate(run))
    if run.status not in {"queued", "running"}:
        raise HTTPException(409, "当前验证已结束。")
    if run.status == "queued":
        release(run)
    run.status, run.finished_at = "cancelled", utcnow()
    run.summary = "已取消。已发出的 Harness 请求不能撤回，返回结果将被忽略。"
    event(session, run, "cancelled", run.summary)
    session.commit()
    return Envelope(data=VerificationView.model_validate(run))
