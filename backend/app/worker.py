import logging
import os
import zlib

from billiard.exceptions import SoftTimeLimitExceeded
from celery import Celery
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from .db import SessionLocal
from .models import Finding, FindingEvidence, JobStatus, RepositorySnapshot, ScanJob, utcnow
from .scanner import ArchiveError, MockScanner
from .scans import fail, log
from .storage import LocalStorage, get_storage

logger = logging.getLogger(__name__)
celery = Celery("audit", broker=os.getenv("CELERY_BROKER_URL", "redis://127.0.0.1:6379/0"))
celery.conf.update(
    accept_content=["json"],
    task_serializer="json",
    task_ignore_result=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    task_routes={"audit.scan": {"queue": "scanner"}},
    broker_connection_timeout=3,
    broker_transport_options={"socket_connect_timeout": 3, "socket_timeout": 3},
    task_publish_retry=False,
    worker_prefetch_multiplier=1,
)
TERMINAL = {JobStatus.completed, JobStatus.failed}


def enqueue_scan(job_id: str) -> None:
    scan_task.apply_async(args=(job_id,), task_id=job_id)


def locked_job(session, job_id: str) -> ScanJob | None:
    return session.scalar(select(ScanJob).where(ScanJob.id == job_id).with_for_update())


def run_scan(job_id: str, storage: LocalStorage, session_factory=SessionLocal) -> None:
    with session_factory.begin() as session:
        job = locked_job(session, job_id)
        if job is None or job.status in TERMINAL:
            return
        if job.status == JobStatus.queued:
            job.status = JobStatus.running
            job.progress = 25
            log(session, job_id, "started", "Mock Scanner 开始读取 ZIP。")

    try:
        with session_factory.begin() as session:
            job = locked_job(session, job_id)
            if job is None or job.status in TERMINAL:
                return
            snapshot = session.get(RepositorySnapshot, job.snapshot_id)
            result = MockScanner().scan(
                storage.path(snapshot.storage_key), standards=job.standards, discovery=job.discovery,
            )
            evidence = []
            for candidate in result.candidates:
                finding = Finding(
                    job_id=job_id, finding_type=candidate.finding_type, severity=candidate.severity,
                    confidence=1.0, title=candidate.title, file_path=candidate.path, line=candidate.line,
                    description="此发现由显式 Mock 标记生成，供验证审核流程。",
                    recommendation="通过实际规则扫描和人工检查评估相关代码。",
                )
                session.add(finding)
                evidence.append((finding, candidate))
            session.flush()
            session.add_all([
                FindingEvidence(
                    finding_id=finding.id, file_path=candidate.path, line=candidate.line, snippet=candidate.snippet,
                )
                for finding, candidate in evidence
            ])
            job.languages = result.languages
            job.progress = 100
            job.status = JobStatus.completed
            job.finished_at = utcnow()
            if result.skipped_sources:
                log(session, job_id, "source_limit", f"已跳过 {result.skipped_sources} 个超过 2 MiB 的源文件。")
            if result.truncated:
                log(session, job_id, "finding_limit", "达到 1000 条发现的上限。")
            log(session, job_id, "completed", f"Mock 扫描完成，产生 {len(evidence)} 条演示发现。")
    except (ArchiveError, OSError, zlib.error, SoftTimeLimitExceeded) as exc:
        message = str(exc) if isinstance(exc, ArchiveError) else "无法读取 ZIP，或扫描超过时间限制。"
        record_failure(job_id, message, session_factory)


def record_failure(job_id: str, message: str, session_factory=SessionLocal) -> None:
    with session_factory.begin() as session:
        job = locked_job(session, job_id)
        if job is not None and job.status not in TERMINAL:
            fail(job, message)
            log(session, job_id, "failed", message)


@celery.task(name="audit.scan", bind=True, soft_time_limit=75, time_limit=90, max_retries=3)
def scan_task(self, job_id: str) -> None:
    try:
        run_scan(job_id, get_storage())
    except OperationalError as exc:
        if self.request.retries < self.max_retries:
            raise self.retry(exc=exc, countdown=5)
        record_failure(job_id, "数据库连接失败，扫描无法完成。")
        raise
    except Exception:
        logger.exception("Scan failed: %s", job_id)
        record_failure(job_id, "扫描执行失败。")
        raise
