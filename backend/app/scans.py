import logging
from collections.abc import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AuditLog, JobStatus, Project, RepositorySnapshot, ScanJob, utcnow
from .schemas import JobRow, JobView, ScanRequest
from .storage import LocalStorage, StoredZip

logger = logging.getLogger(__name__)


def log(session: Session, job_id: str, event: str, message: str) -> None:
    session.add(AuditLog(job_id=job_id, event=event, message=message))


def get_job_rows():
    return (
        select(ScanJob, Project.name)
        .join(RepositorySnapshot, ScanJob.snapshot_id == RepositorySnapshot.id)
        .join(Project, RepositorySnapshot.project_id == Project.id)
    )


def job_row(job: ScanJob, project_name: str) -> JobRow:
    return JobRow(**JobView.model_validate(job).model_dump(), project_name=project_name)


def create_scan(
    session: Session, storage: LocalStorage, archive: StoredZip, request: ScanRequest,
    enqueue: Callable[[str], None],
) -> JobRow:
    try:
        project = Project(name=request.project_name)
        session.add(project)
        session.flush()
        snapshot = RepositorySnapshot(
            project_id=project.id, storage_key=archive.key, sha256=archive.sha256, size_bytes=archive.size,
        )
        session.add(snapshot)
        session.flush()
        job = ScanJob(snapshot_id=snapshot.id, standards=request.standards, discovery=request.discovery, scanner=request.scanner, context_status="pending" if request.scanner == "static" else "unavailable")
        session.add(job)
        session.flush()
        log(session, job.id, "queued", "已接收 ZIP，等待扫描。")
        session.commit()
    except Exception:
        session.rollback()
        storage.delete(archive.key)
        raise

    try:
        enqueue(job.id)
    except Exception:
        logger.exception("Could not dispatch scan %s", job.id)
        job = session.execute(
            select(ScanJob).where(ScanJob.id == job.id).with_for_update().execution_options(populate_existing=True)
        ).scalar_one()
        if job.status == JobStatus.queued:
            fail(job, "扫描队列暂时不可用。请重新提交。")
            log(session, job.id, "dispatch_failed", job.error)
        session.commit()
    return job_row(job, project.name)


def fail(job: ScanJob, message: str) -> None:
    job.status = JobStatus.failed
    job.finished_at = utcnow()
    job.error = message
