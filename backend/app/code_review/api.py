from typing import Annotated
from uuid import UUID, uuid4
from zipfile import BadZipFile

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..access import Actor
from ..db import get_session
from ..storage import MAX_UPLOAD_BYTES, LocalStorage, UploadError, get_storage
from .archive import ReviewError, inspect, spans, verified_open
from .contracts import ReviewInput, Scope
from .gateway import CodeAgent, clause, rules
from .models import Decision, ReviewJob
from .workflow import STAGES, disposition, now

router = APIRouter(prefix="/api/v1/code-review")
Db = Annotated[Session, Depends(get_session)]
Storage = Annotated[LocalStorage, Depends(get_storage)]
TERMINAL = {"completed", "partial"}


def owner(actor):
    return actor.name if actor else "@local"


def allowed(query, actor):
    return query if actor and actor.role == "admin" else query.where(ReviewJob.owner == owner(actor))


def operator(actor):
    if actor is not None and actor.role == "reader":
        raise HTTPException(403, "需要任务操作权限。")


def read_job(db, job_id, actor, lock=False):
    query = allowed(select(ReviewJob).where(ReviewJob.id == str(job_id)), actor)
    job = db.scalar(query.with_for_update() if lock else query)
    if job is None:
        raise HTTPException(404, "任务不存在。")
    return job


def summary(job):
    return {k: getattr(job, k) for k in ("id", "project", "status", "stage", "simulation",
                                         "created", "updated", "error")}


@router.get("/rules")
def list_rules():
    return {"data": [{"id": k, "description": v[0]} for k, v in rules().items()]}


@router.get("/jobs")
def jobs(db: Db, actor: Actor, offset: Annotated[int, Query(ge=0)] = 0):
    query = allowed(select(ReviewJob), actor).order_by(ReviewJob.created.desc(), ReviewJob.id)
    return {"data": [summary(j) for j in db.scalars(query.offset(offset).limit(50))]}


@router.post("/uploads", status_code=202)
def upload(db: Db, storage: Storage, actor: Actor, archive: Annotated[UploadFile, File()],
           project: Annotated[str, Form(min_length=1, max_length=120)],
           simulation: Annotated[bool, Form()] = False):
    operator(actor)
    project = project.strip()
    if not project or any(ord(c) < 32 for c in project) or not (archive.filename or "").lower().endswith(".zip"):
        raise HTTPException(422, "需要项目名和 ZIP 文件。")
    if archive.size is not None and archive.size > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "ZIP 超过 32 MiB。")
    if not simulation and not CodeAgent().configured:
        raise HTTPException(503, "CodeAgent 尚未配置。")
    try:
        stored = storage.save(archive.file)
    except UploadError as exc:
        raise HTTPException(422, str(exc)) from exc
    try:
        job = ReviewJob(id=str(uuid4()), owner=owner(actor), project=project, archive_key=stored.key,
                        archive_hash=stored.sha256, status="queued", stage="profile", simulation=simulation,
                        created=now(), updated=now(), checkpoint={"documents": {}, "items": {}, "receipts": 0})
        db.add(job)
        db.commit()
    except Exception:
        storage.delete(stored.key)
        raise
    return {"data": summary(job)}


@router.get("/jobs/{job_id}")
def detail(job_id: UUID, db: Db, actor: Actor):
    job = read_job(db, job_id, actor)
    reviews = db.scalars(select(Decision).where(Decision.job_id == job.id).order_by(Decision.id)).all()
    history = {}
    for row in reviews:
        history.setdefault(row.control_id, []).append({
            key: getattr(row, key) for key in ("reviewer", "verdict", "note", "created")
        })
    manifest = job.manifest or {}
    items = job.checkpoint["items"]
    rows = []
    for control in manifest.get("controls", []):
        item = items.get(control["id"], {})
        rows.append({**control, **item, "disposition": disposition(item),
                     "history": history.get(control["id"], [])})
    return {"data": {**summary(job), "stages": STAGES, "inventory": job.checkpoint.get("inventory"),
                     "documents": job.checkpoint["documents"], "archive_sha256": job.archive_hash,
                     "versions": job.checkpoint.get("versions"), "receipts": job.checkpoint["receipts"],
                     "controls": rows}}


@router.post("/jobs/{job_id}/scope", status_code=202)
def submit_scope(job_id: UUID, scope: Scope, db: Db, actor: Actor, storage: Storage):
    operator(actor)
    job = read_job(db, job_id, actor)
    if job.status != "awaiting_scope":
        raise HTTPException(409, "任务尚未等待提交范围。")
    try:
        with verified_open(storage, job.archive_key, job.archive_hash) as archive:
            entries = inspect(archive)
            for control in scope.controls:
                clause(control.rule)
                spans(archive, entries, control)
    except (ReviewError, BadZipFile, OSError) as exc:
        code = str(exc) if isinstance(exc, ReviewError) else "archive_unavailable"
        raise HTTPException(422, code) from None
    # After reading data re-check the status under the lock.
    db.expire(job)
    job = read_job(db, job_id, actor, True)
    if job.status != "awaiting_scope":
        raise HTTPException(409, "任务范围已变化，请刷新。")
    job.manifest = scope.model_dump()
    job.status = "queued"
    job.updated = now()
    db.commit()
    return {"data": summary(job)}


@router.post("/jobs/{job_id}/cancel")
def cancel(job_id: UUID, db: Db, actor: Actor):
    operator(actor)
    job = read_job(db, job_id, actor, True)
    if job.status not in {"queued", "running", "awaiting_scope"}:
        raise HTTPException(409, "当前状态不能取消。")
    job.status, job.claim, job.lease_until, job.updated = "cancelled", None, 0, now()
    db.commit()
    return {"data": summary(job)}


@router.post("/jobs/{job_id}/resume", status_code=202)
def resume(job_id: UUID, db: Db, actor: Actor):
    operator(actor)
    job = read_job(db, job_id, actor, True)
    if job.status not in {"failed", "interrupted", "cancelled"}:
        raise HTTPException(409, "当前状态不能恢复。")
    job.status, job.error, job.updated = ("awaiting_scope" if job.stage == "boundaries" and
                                         job.manifest is None else "queued"), None, now()
    db.commit()
    return {"data": summary(job)}


@router.post("/jobs/{job_id}/controls/{control_id}/reviews", status_code=201)
def decide(job_id: UUID, control_id: str, data: ReviewInput, db: Db, actor: Actor):
    if actor is not None and not actor.review:
        raise HTTPException(403, "需要审核权限。")
    job = read_job(db, job_id, actor, True)
    outcome = job.checkpoint["items"].get(control_id, {})
    if job.status not in TERMINAL or job.simulation or disposition(outcome) not in {"uncertain", "deviation"}:
        raise HTTPException(409, "该项目前不支持人工确认。")
    decision = Decision(job_id=job.id, control_id=control_id, reviewer=owner(actor), created=now(),
                        **data.model_dump())
    db.add(decision)
    db.commit()
    return {"data": {"id": decision.id, "verdict": decision.verdict}}
