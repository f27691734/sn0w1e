import json
import os
from copy import deepcopy
from typing import Annotated, Literal
from uuid import UUID, uuid4
from zipfile import BadZipFile

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import StreamingResponse
from sqlalchemy import select, func
from sqlalchemy.orm import Session, sessionmaker

from ..access import Actor
from ..db import get_session
from ..storage import MAX_UPLOAD_BYTES, LocalStorage, UploadError, get_storage
from .archive import ReviewError, inspect, spans, verified_open
from .contracts import ReviewInput, Scope
from . import prompting, reporting
from .second_opinion import evidence_lines
from .gateway import CodeAgent, clause, rules, versions
from .telemetry import public_call, usage
from .models import Decision, ReviewCall, ProjectFile, ProjectFinding, ProjectModule, ProjectUnit, ReviewJob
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
def jobs(db: Db, actor: Actor, offset: Annotated[int, Query(ge=0)] = 0,
         q: Annotated[str, Query(max_length=160)] = "", terminal: bool = False):
    query = allowed(select(ReviewJob), actor).order_by(ReviewJob.created.desc(), ReviewJob.id)
    if terminal:
        query = query.where(ReviewJob.status.in_(TERMINAL))
    if q.strip():
        query = query.where(ReviewJob.project.icontains(q.strip(), autoescape=True))
    return {"data": [summary(j) for j in db.scalars(query.offset(offset).limit(50))]}


@router.post("/uploads", status_code=202)
def upload(db: Db, storage: Storage, actor: Actor, archive: Annotated[UploadFile, File()],
           project: Annotated[str, Form(min_length=1, max_length=120)],
           simulation: Annotated[bool, Form()] = False,
           mode: Annotated[Literal["project", "targeted"], Form()] = "project",
           disclosures_authorized: Annotated[bool, Form()] = False,
           encoding: Annotated[Literal["auto", "utf-8", "gb18030", "cp437"], Form()] = "auto",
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
    edition = os.getenv("REVIEW_PROMPTS", prompting.EDITION) if mode == "project" else prompting.LEGACY
    if edition not in {prompting.EDITION, prompting.PREVIOUS, prompting.LEGACY}:
        raise HTTPException(503, "未识别的提示词版本，请管理员核对 REVIEW_PROMPTS。")
    try:
        pinned = versions(True, edition) if edition == prompting.EDITION else None
        stored = storage.save(archive.file)
    except ReviewError as exc:
        raise HTTPException(503, "知识资源不可用，请检查服务端规范与技能文件。") from exc
    except UploadError as exc:
        raise HTTPException(422, str(exc)) from exc
    try:
        job = ReviewJob(id=str(uuid4()), owner=owner(actor), project=project, archive_key=stored.key,
                        archive_hash=stored.sha256, status="queued", stage="profile", simulation=simulation,
                        created=now(), updated=now(), checkpoint={"documents": {}, "items": {}, "receipts": 0,
                        "edition": edition, **({"versions": pinned} if pinned else {}),
                        "encoding": encoding, "mode": mode, "architecture": architecture.strip() or None,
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
            "knowledge": job.checkpoint.get("knowledge"),
            "edition": job.checkpoint.get("edition", prompting.LEGACY),
            "encoding": job.checkpoint.get("encoding", "cp437"),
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
        for key in ("feedback", "review_seconds", "nature"):
            if getattr(row, key) is not None:
                item[key] = getattr(row, key)
        if row.rating is not None:
            item["rating"] = row.rating
        history.setdefault(row.control_id, []).append(item)
    return history


def file_row(item):
    return {k: getattr(item, k) for k in (
        "id", "module_id", "path", "size", "language", "status", "reason", "sha256", "lines"
    )}


@router.get("/jobs/{job_id}")
def detail(job_id: UUID, db: Db, actor: Actor):
    job = read_job(db, job_id, actor)
    result = job_documents(job)
    if result["mode"] == "project":
        coverage = file_counts(db, job.id)
        return {"data": {**result, "coverage": coverage, "controls": [],
                         "progress": reporting.progress(db, job, coverage),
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
def findings(job_id: UUID, db: Db, actor: Actor, offset: Annotated[int, Query(ge=0)] = 0,
             bucket: str = "", manual: str = "", nature: str = "", q: Annotated[str, Query(max_length=160)] = "",
             delivery: Literal["", "product", "build", "test", "unknown"] = "",
             group: UUID | None = None, order: Literal["default", "confidence", "low_confidence"] = "default"):
    job = read_job(db, job_id, actor)
    sample = None
    if group:
        sample = db.scalar(select(ProjectFinding.result).where(ProjectFinding.job_id == job.id,
                                                               ProjectFinding.id == str(group)))
        if not sample:
            raise HTTPException(404, "记录不存在。")
    query = reporting.query(job.id, bucket, manual, nature, q.strip(), sample, order, delivery)
    rows = db.execute(query.offset(offset).limit(51)).all()
    history = decisions(db, job, [row.id for row, _ in rows[:50]])
    return {"data": {"items": [reporting.view(row, history, state) for row, state in rows[:50]],
                     "matched": db.scalar(select(func.count()).select_from(query.order_by(None).subquery())),
                     "distribution": reporting.distribution(db, job.id), "has_more": len(rows) > 50}}


@router.get("/jobs/{job_id}/runtime")
def runtime(job_id: UUID, db: Db, actor: Actor, offset: Annotated[int, Query(ge=0)] = 0,
            errors: bool = False, stage: str = ""):
    job = read_job(db, job_id, actor)
    stmt = select(ReviewCall).where(ReviewCall.job_id == job.id)
    if errors:
        stmt = stmt.where(ReviewCall.error.is_not(None))
    if stage:
        stmt = stmt.where(ReviewCall.stage == stage)
    rows = db.scalars(stmt.order_by(ReviewCall.started.desc(), ReviewCall.metrics["sequence"].as_integer().desc()).offset(offset).limit(51)).all()
    return {"data": {**usage(db, job.id), "items": [public_call(row) for row in rows[:50]],
                     "has_more": len(rows) > 50}}


@router.get("/jobs/{job_id}/gaps")
def gaps(job_id: UUID, db: Db, actor: Actor, offset: Annotated[int, Query(ge=0)] = 0):
    job = read_job(db, job_id, actor)
    query = (select(ProjectUnit, ProjectFile.path).join(ProjectFile, ProjectUnit.file_id == ProjectFile.id)
             .where(ProjectUnit.job_id == job.id, ProjectUnit.status.in_(("blocked", "needs_info")))
             .order_by(ProjectUnit.status, ProjectFile.path, ProjectUnit.start).offset(offset).limit(51))
    rows = db.execute(query).all()
    return {"data": {"items": [{"id": u.id, "path": path, "start": u.start, "end": u.end, "reason": u.reason,
                      "step": "challenge" if u.assessment and u.status == "blocked" else "assess", "retryable": reporting.recoverable(u),
                      "limitation": (u.assessment or {}).get("limitation"), "incomplete": bool((u.assessment or {}).get("incomplete"))} for u, path in rows[:50]],
                      "has_more": len(rows) > 50}}


@router.post("/jobs/{job_id}/retry", status_code=202)
def retry(job_id: UUID, db: Db, actor: Actor, storage: Storage, unit_id: UUID | None = None):
    operator(actor)
    job = read_job(db, job_id, actor, True)
    state = deepcopy(job.checkpoint)
    if job.status != "partial" or job.simulation or state.get("mode") != "project":
        raise HTTPException(409, "只能恢复部分完成的真实项目。")
    if state.get("versions") != versions(True, state.get("edition", prompting.LEGACY)):
        raise HTTPException(409, "提示词或条款版本变化，请使用匹配的应用版本。")
    try:
        with verified_open(storage, job.archive_key, job.archive_hash):
            pass
    except (BadZipFile, OSError, ReviewError) as exc:
        raise HTTPException(409, "原始归档不一致或不可读取。") from exc
    stmt = select(ProjectUnit).where(ProjectUnit.job_id == job.id, ProjectUnit.status == "blocked")
    if unit_id:
        stmt = stmt.where(ProjectUnit.id == str(unit_id))
    files, changed = set(), False
    stage = "challenge"
    for unit in db.scalars(stmt.with_for_update()):
        if not reporting.recoverable(unit):
            continue
        if unit.assessment:
            retried = False
            for issue in db.scalars(select(ProjectFinding).where(ProjectFinding.job_id == job.id,
                                                                  ProjectFinding.unit_id == unit.id)):
                reason = issue.result.get("review_error")
                if not issue.result.get("challenge") and reporting.retryable_reason(reason):
                    issue.result = dict(issue.result, previous_error=reason, review_error=None)
                    retried = True
            if not retried:
                continue
            unit.status = "assessed"
            if unit.challenge:
                unit.challenge = dict(unit.challenge, errors={k: v for k, v in unit.challenge["errors"].items()
                                                             if not reporting.retryable_reason(v)})
        else:
            files.add(unit.file_id)
            unit.status = "queued"
            stage = "assess"
        changed, unit.reason = True, None
    if not changed:
        raise HTTPException(409, "没有可恢复的技术中断。待补证项需要人工核对。")
    for file in db.scalars(select(ProjectFile).where(ProjectFile.job_id == job.id, ProjectFile.id.in_(files))):
        file.status, file.reason = "ready", None
    docs = state["documents"]
    for doc in ("reflection", "report", "compliance"):
        docs.pop(doc, None)
    if "limitations" in docs:
        gaps = [g for g in docs["limitations"]["gaps"] if not g.startswith("reflection:")]
        if gaps:
            docs["limitations"]["gaps"] = gaps
        else:
            docs.pop("limitations")
    state.update(recovering=True, stage_entered=now())
    job.checkpoint, job.stage, job.status, job.updated, job.error = state, stage, "queued", now(), None
    db.commit()
    return {"data": summary(job)}


@router.get("/jobs/{job_id}/findings/{finding_id}/evidence")
def read_evidence(job_id: UUID, finding_id: UUID, db: Db, actor: Actor, storage: Storage):
    job = read_job(db, job_id, actor)
    row = db.scalar(select(ProjectFinding).where(ProjectFinding.id == str(finding_id),
                                                 ProjectFinding.job_id == job.id))
    if row is None:
        raise HTTPException(404, "未找到审阅结论。")
    try:
        lines = evidence_lines(db, job, row.result["evidence"], lambda source: source_lines(storage, job, source), {})
    except (ReviewError, OSError, BadZipFile) as exc:
        raise HTTPException(409, "快照证据与记录不一致。") from exc
    return {"data": {ref: text[:1500] for ref, text in lines.items()}}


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
            if report_db.get_bind().dialect.name == "postgresql":
                report_db.connection(execution_options={"isolation_level": "REPEATABLE READ"})
            row = report_db.get(ReviewJob, key)
            info = job_documents(row)
            info["coverage"] = file_counts(report_db, key)
            info["progress"] = reporting.progress(report_db, row, info["coverage"])
            info["distribution"] = reporting.distribution(report_db, key)
            info["runtime"] = usage(report_db, key)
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
            reports = report_db.execute(reporting.query(key).execution_options(yield_per=100))
            yield from records("findings", (reporting.view(f, history, bucket) for f, bucket in reports))
            calls = report_db.scalars(select(ReviewCall).where(ReviewCall.job_id == key)
                                      .order_by(ReviewCall.started, ReviewCall.metrics["sequence"].as_integer()).execution_options(yield_per=100))
            yield from records("attempts", (public_call(c) for c in calls))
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
            entries = inspect(archive, job.checkpoint.get("encoding", "cp437"))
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
    for attempt in db.scalars(select(ReviewCall).where(ReviewCall.job_id == job.id, ReviewCall.status == "running")):
        attempt.status, attempt.error = "cancelled", "cancelled"
        attempt.elapsed_ms = max(0, now() - attempt.started) * 1000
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
                        verdict=data.verdict, note=data.note, rating=data.rating(), nature=data.nature,
                       feedback=data.feedback, review_seconds=data.review_seconds)
    db.add(decision)
    db.commit()
    return {"data": {"id": decision.id, "verdict": decision.verdict}}
