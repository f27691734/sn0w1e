import asyncio
import json
import logging
import os
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Receive, Scope, Send

from .access import Actor, authorize
from .agent_console import router as agent_console_router
from .code_review.api import router as code_review_router
from .context.api import router as context_router
from .security_agent.api import router as security_agent_router
from .reports.api import router as reports_router
from .dashboard import dashboard
from .db import SessionLocal, get_session
from .findings import finding_detail, review_finding
from .models import AuditLog, CodeFile, Finding, JobStatus, ReviewStatus, ScanJob, ScannerKind, SecurityRule, Severity
from .scans import create_scan, get_job_rows, job_row
from .schemas import (
    DashboardView, Envelope, EventView, FindingDetail, FindingView, JobRow,
    CodeFileView, SecurityRuleView, ReviewRequest, ReviewView, ScanRequest,
)
from .storage import MAX_REQUEST_BYTES, MAX_UPLOAD_BYTES, LocalStorage, UploadError, get_storage
from .worker import enqueue_scan

logger = logging.getLogger(__name__)
API = "/api/v1"
Db = Annotated[Session, Depends(get_session)]
Storage = Annotated[LocalStorage, Depends(get_storage)]
PageSize = Annotated[int, Query(ge=1, le=100)]
PageOffset = Annotated[int, Query(ge=0)]


def error_response(status: int, message: str, headers=None):
    return JSONResponse({"error": {"status": status, "message": message}}, status, headers=headers)


class RequestGuardMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http" or scope["method"] != "POST":
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        origin = request.headers.get("origin")
        if origin is not None:
            try:
                parsed = urlsplit(origin)
                same_origin = parsed.scheme in {"http", "https"} and parsed.netloc == request.headers.get("host")
            except ValueError:
                same_origin = False
            if not same_origin:
                await error_response(403, "Cross-origin submission is not allowed.")(scope, receive, send)
                return
        path = scope["path"].rstrip("/")
        if os.getenv("AUDIT_LEGACY_EXECUTION", "false").lower() != "true" and (
            path == f"{API}/scans" or
            path.startswith(f"{API}/security-agent/") and not path.endswith("/reviews")
        ):
            await error_response(410, "请从新建任务进入 CodeAgent 审阅。")(scope, receive, send)
            return
        upload_path = path in {f"{API}/scans", f"{API}/security-agent/uploads", f"{API}/code-review/uploads"}
        if not upload_path and not path.startswith(f"{API}/code-review/"):
            await self.app(scope, receive, send)
            return
        request_limit = MAX_REQUEST_BYTES if upload_path else 160 * 1024
        size_error = "ZIP exceeds the upload limit." if upload_path else "Request exceeds the review input limit."
        content_length = request.headers.get("content-length")
        if content_length is not None:
            if not content_length.isascii() or not content_length.isdecimal() or len(content_length) > 16:
                await error_response(400, "Invalid Content-Length.")(scope, receive, send)
                return
            if int(content_length) > request_limit:
                await error_response(413, size_error)(scope, receive, send)
                return
        received = 0

        async def bounded_receive():
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > request_limit:
                raise HTTPException(413, size_error)
            return message

        await self.app(scope, bounded_receive, send)


app = FastAPI(dependencies=[Depends(authorize)], title="AI Security Audit Platform", version="0.6.1", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(RequestGuardMiddleware)
app.include_router(code_review_router)
app.include_router(context_router)
app.include_router(security_agent_router)
app.include_router(agent_console_router)
app.include_router(reports_router)


@app.exception_handler(StarletteHTTPException)
def http_error(request: Request, exc: StarletteHTTPException):
    return error_response(exc.status_code, str(exc.detail), exc.headers)


@app.exception_handler(RequestValidationError)
def validation_error(request: Request, exc: RequestValidationError):
    return error_response(422, "Invalid request parameters.")


@app.exception_handler(Exception)
def internal_error(request: Request, exc: Exception):
    logger.exception("Unexpected API error on %s", request.url.path)
    return error_response(500, "Internal server error.")


@app.get(f"{API}/access")
def access(actor: Actor) -> Envelope[dict]:
    return Envelope(data={"enabled": actor is not None, "name": actor.name if actor else None,
        "role": actor.role if actor else "local", "trace": actor.trace if actor else True,
        "review": bool(actor and actor.review)})


@app.get(f"{API}/health")
def health(session: Db) -> Envelope[dict[str, str]]:
    session.execute(select(1))
    return Envelope(data={"status": "ok"})


@app.post(f"{API}/scans", status_code=202)
def submit_scan(
    session: Db, storage: Storage,
    archive: Annotated[UploadFile, File()],
    project_name: Annotated[str, Form(max_length=120)],
    standards: Annotated[bool, Form()] = True,
    discovery: Annotated[bool, Form()] = True,
    scanner: Annotated[ScannerKind, Form()] = ScannerKind.static,
) -> Envelope[JobRow]:
    if not archive.filename or not archive.filename.lower().endswith(".zip"):
        raise HTTPException(422, "A .zip file is required.")
    if not project_name.strip() or any(ord(char) < 32 for char in project_name):
        raise HTTPException(422, "A valid project name is required.")
    request = ScanRequest(project_name=project_name, standards=standards, discovery=discovery, scanner=scanner)
    if archive.size is not None and archive.size > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "ZIP exceeds 32 MiB.")
    try:
        stored = storage.save(archive.file)
    except UploadError as exc:
        raise HTTPException(422, str(exc)) from exc
    return Envelope(data=create_scan(session, storage, stored, request, enqueue_scan))


@app.get(f"{API}/scans")
def list_scans(
    session: Db, limit: PageSize = 50, offset: PageOffset = 0,
    status: JobStatus | None = None,
) -> Envelope[list[JobRow]]:
    query = get_job_rows().order_by(ScanJob.created_at.desc(), ScanJob.id).offset(offset).limit(limit)
    if status is not None:
        query = query.where(ScanJob.status == status)
    return Envelope(data=[job_row(job, name) for job, name in session.execute(query)])


@app.get(f"{API}/scans/{{job_id}}")
def get_scan(job_id: UUID, session: Db) -> Envelope[JobRow]:
    result = session.execute(get_job_rows().where(ScanJob.id == str(job_id))).one_or_none()
    if result is None:
        raise HTTPException(404, "Scan not found.")
    return Envelope(data=job_row(*result))


def event_batch(session: Session, job_id: str, after: int):
    return session.scalars(
        select(AuditLog).where(AuditLog.job_id == job_id, AuditLog.id > after).order_by(AuditLog.id).limit(100)
    ).all()


@app.get(f"{API}/scans/{{job_id}}/events")
def events(job_id: UUID, session: Db, after: Annotated[int, Query(ge=0)] = 0) -> Envelope[list[EventView]]:
    key = str(job_id)
    if session.get(ScanJob, key) is None:
        raise HTTPException(404, "Scan not found.")
    return Envelope(data=[EventView.model_validate(item) for item in event_batch(session, key, after)])


@app.get(f"{API}/scans/{{job_id}}/stream")
def stream(job_id: UUID, request: Request):
    key = str(job_id)
    with SessionLocal() as session:
        if session.get(ScanJob, key) is None:
            raise HTTPException(404, "Scan not found.")
    resume = request.headers.get("last-event-id", "")
    cursor = int(resume) if resume.isascii() and resume.isdecimal() and len(resume) <= 10 else 0

    def read_events(after: int):
        with SessionLocal() as session:
            job = session.get(ScanJob, key)
            batch = [EventView.model_validate(item) for item in event_batch(session, key, after)]
            return batch, job.status if job else JobStatus.failed

    async def generate():
        nonlocal cursor
        for _ in range(30):
            batch, status = await run_in_threadpool(read_events, cursor)
            for event in batch:
                cursor = event.id
                yield f"id: {cursor}\nevent: scan-event\ndata: {event.model_dump_json()}\n\n"
            if len(batch) == 100:
                continue
            if status in {JobStatus.completed, JobStatus.failed}:
                yield f"event: scan-end\ndata: {json.dumps({'status': status})}\n\n"
                return
            yield ": heartbeat\n\n"
            await asyncio.sleep(1)

    return StreamingResponse(
        generate(), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get(f"{API}/findings")
def list_findings(
    session: Db, limit: PageSize = 50, offset: PageOffset = 0,
    job_id: UUID | None = None, severity: Severity | None = None, status: ReviewStatus | None = None,
    finding_type: Annotated[str | None, Query(max_length=64)] = None,
    engine: Annotated[str | None, Query(pattern="^(mock|semgrep|ai)$")] = None,
    analysis_kind: Annotated[str | None, Query(pattern="^(standards|discovery)$")] = None,
    q: Annotated[str | None, Query(max_length=120)] = None,
) -> Envelope[list[FindingView]]:
    query = select(Finding).order_by(Finding.created_at.desc(), Finding.id).offset(offset).limit(limit)
    for column, value in (
        (Finding.job_id, str(job_id) if job_id else None),
        (Finding.severity, severity), (Finding.status, status), (Finding.finding_type, finding_type),
        (Finding.engine, engine), (Finding.analysis_kind, analysis_kind),
    ):
        if value is not None:
            query = query.where(column == value)
    if q and "\x00" in q:
        raise HTTPException(422, "Invalid search query.")
    if q:
        query = query.where(Finding.title.icontains(q, autoescape=True) | Finding.file_path.icontains(q, autoescape=True))
    return Envelope(data=[FindingView.model_validate(finding) for finding in session.scalars(query)])


@app.get(f"{API}/findings/{{finding_id}}")
def get_finding(finding_id: UUID, session: Db) -> Envelope[FindingDetail]:
    finding = session.get(Finding, str(finding_id))
    if finding is None:
        raise HTTPException(404, "Finding not found.")
    return Envelope(data=finding_detail(session, finding))


@app.post(f"{API}/findings/{{finding_id}}/reviews", status_code=201)
def submit_review(finding_id: UUID, request: ReviewRequest, session: Db) -> Envelope[ReviewView]:
    finding = session.scalar(select(Finding).where(Finding.id == str(finding_id)).with_for_update())
    if finding is None:
        raise HTTPException(404, "Finding not found.")
    return Envelope(data=ReviewView.model_validate(review_finding(session, finding, request)))


@app.get(f"{API}/dashboard")
def get_dashboard(session: Db) -> Envelope[DashboardView]:
    return Envelope(data=dashboard(session))


@app.get(f"{API}/scans/{{job_id}}/files")
def list_code_files(
    job_id: UUID, session: Db, limit: PageSize = 50, offset: PageOffset = 0,
    language: Literal["Python", "Java", "C", "C++", "Go"] | None = None,
    parse_status: Literal["parsed", "syntax_error", "timeout", "unsupported", "excluded", "too_large", "binary"] | None = None,
) -> Envelope[list[CodeFileView]]:
    job = session.get(ScanJob, str(job_id))
    if job is None:
        raise HTTPException(404, "Scan not found.")
    query = select(CodeFile).where(CodeFile.snapshot_id == job.snapshot_id).order_by(CodeFile.file_path)
    if language is not None:
        query = query.where(CodeFile.language == language)
    if parse_status is not None:
        query = query.where(CodeFile.parse_status == parse_status)
    return Envelope(data=[
        CodeFileView.model_validate(item) for item in session.scalars(query.offset(offset).limit(limit))
    ])


@app.get(f"{API}/rules")
def list_rules(session: Db) -> Envelope[list[SecurityRuleView]]:
    return Envelope(data=[
        SecurityRuleView.model_validate(item) for item in session.scalars(select(SecurityRule).order_by(SecurityRule.id))
    ])
