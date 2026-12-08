from datetime import timedelta, timezone
import hmac
import os

from fastapi import HTTPException
from sqlalchemy import select

from ..models import VerificationEvent, VerificationRun, utcnow
from ..scans import log


def operator_configured():
    return 32 <= len(os.getenv("AUDIT_VERIFICATION_OPERATOR_TOKEN", "")) <= 256


def authorize(token):
    expected = os.getenv("AUDIT_VERIFICATION_OPERATOR_TOKEN", "")
    if not operator_configured():
        raise HTTPException(503, "管理员尚未配置隔离验证提交令牌。")
    if not hmac.compare_digest(expected.encode(), token.get_secret_value().encode()):
        raise HTTPException(403, "隔离验证提交令牌无效。")


def event(session, run, kind, message):
    session.add(VerificationEvent(run_id=run.id, event=kind, message=message))
    log(session, run.job_id, "verification_" + kind, f"验证 {run.id}：{message}")


def emit(factory, run_id, kind, message):
    with factory.begin() as session:
        run = session.get(VerificationRun, run_id)
        event(session, run, kind, message)


def release(run):
    run.active_finding_key, run.active_environment_key = None, None


def fail_run(factory, run_id, message):
    with factory.begin() as session:
        run = session.scalar(select(VerificationRun).where(VerificationRun.id == run_id).with_for_update())
        if run and run.status in {"queued", "running"}:
            run.status, run.error, run.finished_at = "failed", message, utcnow()
            release(run)
            event(session, run, "failed", message)
        elif run and run.status == "cancelled" and run.lease_active:
            release(run)
            event(session, run, "released", "已取消任务的执行槽已释放。")


def expire(session, job_id=None):
    query = select(VerificationRun).where(VerificationRun.active_environment_key.is_not(None))
    if job_id:
        query = query.where(VerificationRun.job_id == job_id)
    for run in session.scalars(query.order_by(VerificationRun.id).with_for_update(skip_locked=True)):
        started = run.started_at or run.created_at
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
        if utcnow() - started > timedelta(minutes=60 if run.status == "queued" else 5):
            release(run)
            if run.status != "cancelled":
                run.status, run.error, run.finished_at = "failed", "验证任务超过执行期限，请检查专用 Worker 后重试。", utcnow()
            event(session, run, "expired", "遗留任务执行槽已过期并释放。")
    session.flush()
