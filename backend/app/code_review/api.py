import json
from typing import Annotated, Literal
from uuid import UUID, uuid4
from zipfile import BadZipFile

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from ..access import Actor
from ..db import get_session
from ..storage import MAX_UPLOAD_BYTES, LocalStorage, UploadError, get_storage
from .archive import ReviewError, inspect, spans, verified_open
from .contracts import ReviewInput, Scope
from .gateway import CodeAgent, clause, rules
from .models import Decision, ProjectFile, ProjectFinding, ProjectModule, ProjectUnit, ReviewJob
from .project import FILE_GROUPS, PROJECT_STAGES, file_counts, source_lines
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
    return {**{k: getattr(job, k) for k in ("id", "project", "status", "stage", "simulation",
                                             "created", "updated", "error")},
            "mode": job.checkpoint.get("mode", "targeted")}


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
           simulation: Annotated[bool, Form()] = False,
           mode: Annotated[Literal["project", "targeted"], Form()] = "project",
           disclosures_authorized: Annotated[bool, Form()] = False,
           architecture: Annotated[str, Form(max_length=480)] = ""):
    operator(actor)
    if mode == "project" and not (simulation or disclosures_authorized):
        raise HTTPException(422, "请确认已授权向企业模型提供此次审阅所需的源码。")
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
                        created=now(), updated=now(), checkpoint={"documents": {}, "items": {}, "receipts": 0,
                        "mode": mode, "architecture": architecture.strip() or None,
                        "disclosures_authorized": disclosures_authorized})
        db.add(job)
        db.commit()
    except Exception:
        storage.delete(stored.key)
        raise
    return {"data": summary(job)}


def job_documents(job):
    project = job.checkpoint.get("mode") == "project"
    return {**summary(job), "stages": PROJECT_STAGES if project else STAGES,
            "inventory": job.checkpoint.get("inventory"), "documents": job.checkpoint["documents"],
            "archive_sha256": job.archive_hash, "versions": job.checkpoint.get("versions"),
            "receipts": job.checkpoint["receipts"]}


def decisions(db, job, keys=None):
    if keys == []:
        return {}
    query = select(Decision).where(Decision.job_id == job.id).order_by(Decision.id)
    if keys is not None:
        query = query.where(Decision.control_id.in_(keys))
    history = {}
    for row in db.scalars(query):
        item = {key: getattr(row, key) for key in ("reviewer", "verdict", "note", "created")}
        if row.rating is not None:
            item["rating"] = row.rating
        history.setdefault(row.control_id, []).append(item)
    return history


def finding_row(row, history):
    return {**row.result, "id": row.id, "unit_id": row.unit_id, "disposition": row.disposition,
            "history": history.get(row.id, [])}


def file_row(item):
    return {k: getattr(item, k) for k in (
        "id", "module_id", "path", "size", "language", "status", "reason", "sha256", "lines"
    )}


@router.get("/jobs/{job_id}")
def detail(job_id: UUID, db: Db, actor: Actor):
    job = read_job(db, job_id, actor)
    result = job_documents(job)
    if result["mode"] == "project":
        return {"data": {**result, "coverage": file_counts(db, job.id), "controls": [],
                         "compliance": job.checkpoint["documents"].get("compliance", {}).get("policies")}}
    history = decisions(db, job)
    manifest = job.manifest or {}
    items = job.checkpoint["items"]
    rows = []
    for control in manifest.get("controls", []):
        item = items.get(control["id"], {})
        rows.append({**control, **item, "disposition": disposition(item),
                     "history": history.get(control["id"], [])})
    return {"data": {**result, "controls": rows}}


@router.get("/jobs/{job_id}/findings")
def findings(job_id: UUID, db: Db, actor: Actor, offset: Annotated[int, Query(ge=0)] = 0):
    job = read_job(db, job_id, actor)
    query = select(ProjectFinding).where(ProjectFinding.job_id == job.id).order_by(
        ProjectFinding.disposition, ProjectFinding.id
    ).offset(offset).limit(51)
    rows = db.scalars(query).all()
    history = decisions(db, job, [row.id for row in rows[:50]])
    return {"data": {"items": [finding_row(row, history) for row in rows[:50]],
                     "has_more": len(rows) > 50}}


@router.get("/jobs/{job_id}/findings/{finding_id}/evidence")
def read_evidence(job_id: UUID, finding_id: UUID, db: Db, actor: Actor, storage: Storage):
    job = read_job(db, job_id, actor)
    row = db.scalar(select(ProjectFinding).where(ProjectFinding.id == str(finding_id),
                                                 ProjectFinding.job_id == job.id))
    if row is None:
        raise HTTPException(404, "未找到审阅结论。")
    results, files = {}, {}
    for ref, citation in row.result["evidence"].items():
        path = citation["path"]
        if path not in files:
            source = db.scalar(select(ProjectFile).where(ProjectFile.job_id == job.id, ProjectFile.path == path))
            if source is None:
                raise HTTPException(409, "找不到快照中的证据文件。")
            try:
                files[path] = source_lines(storage, job, source)
            except (ReviewError, OSError, BadZipFile):
                raise HTTPException(409, "证据文件无法校验。") from None
        lines, digest = files[path]
        line = citation["line"]
        if digest != citation["sha256"] or not 0 < line <= len(lines):
            raise HTTPException(409, "快照证据与记录不一致。")
        results[ref] = lines[line - 1][:1500]
    return {"data": results}


@router.get("/jobs/{job_id}/modules")
def modules(job_id: UUID, db: Db, actor: Actor, offset: Annotated[int, Query(ge=0)] = 0):
    job = read_job(db, job_id, actor)
    query = select(ProjectModule).where(ProjectModule.job_id == job.id).order_by(
        ProjectModule.label, ProjectModule.id
    ).offset(offset).limit(51)
    rows = db.scalars(query).all()
    return {"data": {"items": [{"id": m.id, "label": m.label, "profile": m.profile, "plan": m.plan}
                              for m in rows[:50]], "has_more": len(rows) > 50}}


@router.get("/jobs/{job_id}/coverage")
def coverage(job_id: UUID, db: Db, actor: Actor,
             offset: Annotated[int, Query(ge=0)] = 0, status: str | None = None):
    job = read_job(db, job_id, actor)
    query = select(ProjectFile).where(ProjectFile.job_id == job.id)
    if status:
        if status not in FILE_GROUPS:
            raise HTTPException(422, "未知覆盖状态。")
        query = query.where(ProjectFile.status == status)
    rows = db.scalars(query.order_by(ProjectFile.path).offset(offset).limit(51)).all()
    return {"data": {"items": [file_row(row) for row in rows[:50]], "has_more": len(rows) > 50}}


@router.get("/jobs/{job_id}/report")
def export_report(job_id: UUID, db: Db, actor: Actor):
    job = read_job(db, job_id, actor)
    if job.status not in TERMINAL or job.checkpoint.get("mode") != "project":
        raise HTTPException(409, "项目报告尚未完成。")
    factory = sessionmaker(bind=db.get_bind())
    key = job.id

    def stream():
        def dump(value):
            return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

        def records(name, iterable):
            yield "," + dump(name) + ":["
            for index, item in enumerate(iterable):
                yield ("," if index else "") + dump(item)
            yield "]"

        with factory() as report_db:
            row = report_db.get(ReviewJob, key)
            info = job_documents(row)
            info["coverage"] = file_counts(report_db, key)
            yield dump(info)[:-1]
            modules = report_db.scalars(select(ProjectModule).where(ProjectModule.job_id == key)
                                         .order_by(ProjectModule.label).execution_options(yield_per=100))
            yield from records("modules", ({"id": m.id, "label": m.label, "profile": m.profile,
                                             "plan": m.plan} for m in modules))
            files = report_db.scalars(select(ProjectFile).where(ProjectFile.job_id == key)
                                       .order_by(ProjectFile.path).execution_options(yield_per=100))
            yield from records("files", (file_row(f) for f in files))
            units = report_db.scalars(select(ProjectUnit).where(ProjectUnit.job_id == key)
                                      .order_by(ProjectUnit.file_id, ProjectUnit.start)
                                      .execution_options(yield_per=100))
            yield from records("work_items", ({k: getattr(u, k) for k in (
                "id", "file_id", "start", "end", "status", "reason", "assessment", "challenge"
            )} for u in units))
            history = decisions(report_db, row)
            reports = report_db.scalars(select(ProjectFinding).where(ProjectFinding.job_id == key)
                                         .order_by(ProjectFinding.id).execution_options(yield_per=100))
            yield from records("findings", (finding_row(f, history) for f in reports))
            yield "}"

    return StreamingResponse(stream(), media_type="application/json", headers={
        "Content-Disposition": f'attachment; filename="code-review-{key}.json"',
        "Cache-Control": "no-store",
    })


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
                                         job.manifest is None and job.checkpoint.get("mode") != "project" else "queued"), None, now()
    db.commit()
    return {"data": summary(job)}


@router.post("/jobs/{job_id}/controls/{control_id}/reviews", status_code=201)
def decide(job_id: UUID, control_id: str, data: ReviewInput, db: Db, actor: Actor):
    if actor is not None and not actor.review:
        raise HTTPException(403, "需要审核权限。")
    job = read_job(db, job_id, actor, True)
    if job.checkpoint.get("mode") == "project":
        outcome = db.scalar(select(ProjectFinding.disposition).where(
            ProjectFinding.id == control_id, ProjectFinding.job_id == job.id))
    else:
        outcome = disposition(job.checkpoint["items"].get(control_id, {}))
    if job.status not in TERMINAL or job.simulation or outcome not in {"uncertain", "deviation"}:
        raise HTTPException(409, "该项目前不支持人工确认。")
    decision = Decision(job_id=job.id, control_id=control_id, reviewer=owner(actor), created=now(),
                        verdict=data.verdict, note=data.note, rating=data.rating())
    db.add(decision)
    db.commit()
    return {"data": {"id": decision.id, "verdict": decision.verdict}}
