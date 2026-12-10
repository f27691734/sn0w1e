from dataclasses import asdict
import logging
import os
import zlib

from billiard.exceptions import SoftTimeLimitExceeded
from celery import Celery
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from .analysis.engine import StaticScanner
from .analysis.rules import rule_records
from .analysis.semgrep import ScannerError
from .context.persistence import save_context
from .db import SessionLocal
from .models import CodeFile, Finding, FindingEvidence, JobStatus, RepositorySnapshot, ScanJob, ScannerKind, SecurityRule, utcnow
from .scanner import ArchiveError, MockScanner
from .scans import fail, log
from .storage import LocalStorage, get_storage

logger = logging.getLogger(__name__)
celery = Celery("audit", broker=os.getenv("CELERY_BROKER_URL", "redis://127.0.0.1:6379/0"))
celery.conf.update(
    imports=("app.agent.worker", "app.reports.worker", "app.verification.worker", "app.agent_v2.worker"),
    beat_schedule={"v2-recover-audits": {"task": "audit.v2.sweep", "schedule": 30.0, "options": {"queue": "agent"}}},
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


def save_static_result(session, job: ScanJob, result) -> int:
    records = rule_records()
    # Rule definitions are seeded by migrations, keeping concurrent jobs read-only.
    expected = {item["id"] for item in records}
    available = {
        item.id: item for item in session.scalars(select(SecurityRule).where(SecurityRule.id.in_(expected)))
    }
    if set(available) != expected or any(
        getattr(available[record["id"]], key) != value
        for record in records for key, value in record.items()
    ):
        raise ScannerError("安全规则目录未迁移到当前版本，请运行数据库升级。")
    files = [CodeFile(snapshot_id=job.snapshot_id, **asdict(item)) for item in result.files]
    session.add_all(files)
    session.flush()
    if result.context is not None:
        save_context(session, job, files, result.context)
        log(session, job.id, "context_indexed",
            f"已建立 {len(result.context.symbols)} 个符号、{len(result.context.relations)} 条关系和 {len(result.context.flows)} 条数据流候选。")
    evidence = []
    for candidate in result.findings:
        attributes = candidate.model_dump(exclude={"snippet"})
        finding = Finding(job_id=job.id, **attributes)
        session.add(finding)
        evidence.append((finding, candidate.snippet))
    session.flush()
    session.add_all([
        FindingEvidence(finding_id=finding.id, file_path=finding.file_path, line=finding.line, snippet=snippet)
        for finding, snippet in evidence
    ])
    job.technologies = result.technologies
    job.warnings = result.warnings
    log(session, job.id, "indexed", f"已索引 {len(result.files)} 个文件，Tree-sitter 完成语言语法解析。")
    if result.semgrep_executed:
        log(session, job.id, "tool_completed", f"Semgrep 执行完成，耗时 {result.semgrep_seconds} 秒。")
    else:
        log(session, job.id, "tool_skipped", "当前扫描选项或文件类型没有可执行的 Semgrep 规则。")
    for warning in result.warnings:
        log(session, job.id, "coverage_warning", warning)
    return len(evidence)


def save_mock_result(session, job: ScanJob, result) -> int:
    job.context_status = "unavailable"
    job.context_summary = {}
    evidence = []
    for candidate in result.candidates:
        finding = Finding(
            job_id=job.id, finding_type=candidate.finding_type, severity=candidate.severity,
            confidence=1.0, title=candidate.title, file_path=candidate.path, line=candidate.line,
            end_line=candidate.line,
            analysis_kind="standards" if candidate.finding_type == "mock_standard" else "discovery",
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
    if result.skipped_sources:
        log(session, job.id, "source_limit", f"已跳过 {result.skipped_sources} 个超过 2 MiB 的源文件。")
    if result.truncated:
        log(session, job.id, "finding_limit", "达到 1000 条发现的上限。")
    return len(evidence)


def run_scan(job_id: str, storage: LocalStorage, session_factory=SessionLocal) -> None:
    with session_factory.begin() as session:
        job = locked_job(session, job_id)
        if job is None or job.status in TERMINAL:
            return
        if job.status == JobStatus.queued:
            job.status = JobStatus.running
            job.progress = 25
            name = "静态扫描" if job.scanner == ScannerKind.static else "Mock Scanner"
            log(session, job_id, "started", f"{name}开始读取 ZIP。")
        if job.scanner == ScannerKind.static:
            log(session, job_id, "tool_requested", "请求 Tree-sitter 索引与 Semgrep 本地规则扫描。")

    try:
        with session_factory.begin() as session:
            job = locked_job(session, job_id)
            if job is None or job.status in TERMINAL:
                return
            snapshot = session.get(RepositorySnapshot, job.snapshot_id)
            scanner = StaticScanner() if job.scanner == ScannerKind.static else MockScanner()
            result = scanner.scan(storage.path(snapshot.storage_key), standards=job.standards, discovery=job.discovery)
            if job.scanner == ScannerKind.static:
                count = save_static_result(session, job, result)
                message = f"静态扫描完成，产生 {count} 条待审核发现。"
            else:
                count = save_mock_result(session, job, result)
                message = f"Mock 扫描完成，产生 {count} 条演示发现。"
            job.languages = result.languages
            job.progress = 100
            job.status = JobStatus.completed
            job.finished_at = utcnow()
            log(session, job_id, "completed", message)
    except (ArchiveError, ScannerError, OSError, zlib.error, SoftTimeLimitExceeded) as exc:
        message = str(exc) if isinstance(exc, (ArchiveError, ScannerError)) else "无法读取 ZIP，或扫描超过时间限制。"
        record_failure(job_id, message, session_factory)


def record_failure(job_id: str, message: str, session_factory=SessionLocal) -> None:
    with session_factory.begin() as session:
        job = locked_job(session, job_id)
        if job is not None and job.status not in TERMINAL:
            fail(job, message)
            if job.scanner == ScannerKind.static:
                job.context_status = "failed"
            log(session, job_id, "failed", message)


@celery.task(name="audit.scan", bind=True, soft_time_limit=180, time_limit=210, max_retries=3)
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
