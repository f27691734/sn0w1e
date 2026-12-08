import json

from billiard.exceptions import SoftTimeLimitExceeded
from celery import Task
from sqlalchemy import select

from ..db import SessionLocal
from ..models import Report, utcnow
from ..scans import log
from ..worker import celery
from .render import render_html, render_pdf
from .sarif import render_sarif
from .snapshot import build_snapshot
from .storage import ReportError, get_report_storage


def fail_report(session_factory, report_id, message):
    with session_factory.begin() as session:
        report = session.scalar(select(Report).where(Report.id == report_id).with_for_update())
        if report and report.status in {"queued", "running"}:
            report.status, report.active_key, report.finished_at, report.error = "failed", None, utcnow(), message
            log(session, report.job_id, "report_failed", f"报告 {report.id} 生成失败。{message}")


def run_report(report_id, storage=None, session_factory=SessionLocal):
    storage = storage or get_report_storage()
    with session_factory.begin() as session:
        report = session.scalar(select(Report).where(Report.id == report_id).with_for_update())
        if report is None or report.status != "queued":
            return
        report.status, report.started_at = "running", utcnow()
        log(session, report.job_id, "report_started", f"报告 {report.id} 开始生成数据快照。")
    committed_key = None
    try:
        with session_factory() as session:
            if session.bind.dialect.name == "postgresql":
                session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
            source = session.get(Report, report_id)
            document, encoded = build_snapshot(session, source)
        with session_factory.begin() as session:
            log(session, report.job_id, "report_render_requested", f"报告 {report.id} 请求本地 HTML、PDF、JSON 和 SARIF 渲染。")
        with storage.stage(report_id) as (key, directory):
            (directory / "report.json").write_bytes(encoded)
            (directory / "report.html").write_text(render_html(document), encoding="utf-8")
            (directory / "report.sarif").write_text(json.dumps(render_sarif(document), ensure_ascii=False, indent=2), encoding="utf-8")
            render_pdf(document, directory / "report.pdf")
            artifacts = storage.commit(key, directory)
            committed_key = key
            with session_factory.begin() as session:
                target = session.scalar(select(Report).where(Report.id == report_id).with_for_update())
                if target.status != "running":
                    raise ReportError("Report execution no longer active.")
                target.artifacts, target.storage_key = artifacts, key
                target.metrics, target.warnings = document.metrics, document.warnings
                target.snapshot_sha256 = artifacts["json"]["sha256"]
                target.status, target.active_key, target.finished_at = "completed", None, utcnow()
                log(session, target.job_id, "report_render_completed", f"报告 {target.id} 四种格式渲染完成并通过大小与摘要检查。")
            committed_key = None
    except (ReportError, SoftTimeLimitExceeded) as exc:
        fail_report(session_factory, report_id, str(exc) if isinstance(exc, ReportError) else "报告生成超过执行时限，请缩小筛选范围。")
    except Exception:
        fail_report(session_factory, report_id, "报告生成失败，请检查报告存储权限、PDF 字体及数据完整性。")
    finally:
        if committed_key:
            storage.remove(committed_key)


class ReportTask(Task):
    def on_failure(self, exc, task_id, args, kwargs, einfo):
        if args:
            fail_report(SessionLocal, args[0], "报告 Worker 执行中断或达到硬超时，请重新生成。")


@celery.task(name="audit.report", base=ReportTask, soft_time_limit=150, time_limit=180, acks_late=False)
def report_task(report_id):
    run_report(report_id)


def enqueue_report(report_id):
    report_task.apply_async(args=(report_id,), task_id=report_id, queue="reports")
