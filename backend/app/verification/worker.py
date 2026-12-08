import hashlib

from billiard.exceptions import SoftTimeLimitExceeded
from celery import Task
from sqlalchemy import select

from ..db import SessionLocal
from ..models import Finding, ScanJob, VerificationRun, utcnow
from ..storage import get_storage
from ..worker import celery
from .adapter import SignedHarnessAdapter
from .config import VerificationError, canonical, environment, load_registry
from .evidence import interpret, prepare, require_eligible
from .service import emit, event, fail_run, release


def checked_environment(run):
    approved = environment(load_registry(), run.environment_id)
    if approved.digest() != run.configuration_sha256:
        raise VerificationError("隔离环境登记已变化，请重新授权创建验证任务。")
    case = next((case for case in approved.cases if case.id == run.case_id), None)
    if case is None:
        raise VerificationError("验证用例不在当前授权范围。")
    return approved, case


def current_run(session, identifier):
    existing = session.get(VerificationRun, identifier)
    session.scalar(select(ScanJob).where(ScanJob.id == existing.job_id).with_for_update(key_share=True))
    finding = session.scalar(select(Finding).where(Finding.id == existing.finding_id).with_for_update(key_share=True))
    run = session.scalar(select(VerificationRun).where(VerificationRun.id == identifier).with_for_update().execution_options(populate_existing=True))
    return run, finding


def run_verification(run_id, storage=None, session_factory=SessionLocal, adapter=None):
    with session_factory.begin() as session:
        run = session.scalar(select(VerificationRun).where(VerificationRun.id == run_id).with_for_update())
        if run is None or run.status != "queued":
            return
        run.status, run.started_at = "running", utcnow()
        event(session, run, "started", "专用 Verification Worker 开始授权与证据检查。")
    try:
        approved, case = checked_environment(run)
        with session_factory() as session:
            finding = session.get(Finding, run.finding_id)
            if finding.finding_type not in case.finding_types:
                raise VerificationError("验证用例与发现类型不匹配。")
            payload, bindings, pairs = prepare(session, run, approved, case, storage or get_storage())
        request_hash = hashlib.sha256(canonical(payload)).hexdigest()
        with session_factory.begin() as session:
            current, finding = current_run(session, run_id)
            if current.status != "running":
                release(current)
                return
            require_eligible(session, finding, current.review_id)
            checked_environment(current)
            current.request_sha256 = request_hash
            event(session, current, "requested", "向已登记的私有 IPv4 Harness 请求固定用例，无自定义命令或漏洞利用载荷。")
        receipt, raw = (adapter or SignedHarnessAdapter()).verify(approved, payload)
        outcome, summary, evidence = interpret(receipt, bindings, pairs, case.required_roles)
        with session_factory.begin() as session:
            current, finding = current_run(session, run_id)
            if current.status != "running":
                release(current)
                event(session, current, "ignored", "任务已取消，忽略迟到的 Harness 结果并释放执行槽。")
                return
            require_eligible(session, finding, current.review_id)
            checked_environment(current)
            current.outcome, current.summary, current.evidence = outcome, summary, evidence
            current.response_sha256 = hashlib.sha256(raw).hexdigest()
            current.status, current.finished_at = "completed", utcnow()
            release(current)
            event(session, current, "completed", "隔离用例执行与签名证据检查完成，人工审核状态保持独立。")
    except (VerificationError, SoftTimeLimitExceeded) as exc:
        fail_run(session_factory, run_id, str(exc) if isinstance(exc, VerificationError) else "隔离验证超过任务时限。")
    except Exception:
        fail_run(session_factory, run_id, "隔离验证失败，请检查授权、仓库证据和 Harness 配置。")


class VerificationTask(Task):
    def on_failure(self, exc, task_id, args, kwargs, einfo):
        if args:
            fail_run(SessionLocal, args[0], "Verification Worker 执行中断或达到硬超时。")


@celery.task(name="audit.verify", base=VerificationTask, soft_time_limit=60, time_limit=75, acks_late=False)
def verification_task(run_id):
    run_verification(run_id)


def enqueue_verification(run_id):
    verification_task.apply_async(args=(run_id,), task_id=run_id, queue="verification")
