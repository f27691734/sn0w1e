"""Read models for operators. Only authenticated humans can append a decision."""
from collections import Counter, defaultdict
from typing import Annotated, Literal
from decimal import Decimal
import os
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session, load_only

from .access import Actor, allowed_operations
from .db import get_session
from .schemas import Envelope
from .security_agent.api import enabled, require
from .security_agent.core.errors import AgentError
from .security_agent.core.operation import read
from .security_agent.models import Event, Operation, WorkItem, ManifestRecord
from .security_agent.phase3.api import require as audit_for
from .storage import get_storage


def no_cache(response: Response):
    response.headers["Cache-Control"] = "no-store"


router = APIRouter(prefix="/api/v1/security-agent", dependencies=[Depends(enabled), Depends(no_cache)])
Db = Annotated[Session, Depends(get_session)]


@router.get("/statistics")
def statistics(actor: Actor, session: Db) -> Envelope[dict]:
    simulation = Operation.state["identity"]["simulation"].as_boolean()
    query = allowed_operations(select(Operation.status, simulation, func.count(Operation.id)), actor)
    rows = session.execute(query.group_by(Operation.status, simulation))
    counts = {"simulation": {}, "model": {}}
    for status, simulated, count in rows:
        counts["simulation" if simulated else "model"][status] = count
    return Envelope(data=counts)


class Rate(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    model: str = Field(min_length=1, max_length=200)
    currency: str = Field(pattern="^[A-Z]{3}$")
    input_per_million: Decimal = Field(ge=0, le=1000000, decimal_places=8)
    output_per_million: Decimal = Field(ge=0, le=1000000, decimal_places=8)
    cached_per_million: Decimal | None = Field(default=None, ge=0, le=1000000, decimal_places=8)


def estimate(model, counts):
    raw = os.getenv("AUDIT_MODEL_RATE", "").strip()
    if not raw or not counts.get("metered"):
        return None
    try:
        rate = Rate.model_validate_json(raw)
    except ValueError:
        return {"unavailable": "费率配置无效"}
    if rate.model != model:
        return {"unavailable": "当前费率不适用于此模型"}
    cached = 0
    cost = Decimal(0)
    if rate.cached_per_million is not None:
        if counts.get("cache_reports") != counts["metered"]:
            return {"unavailable": "缺少缓存用量"}
        cached = counts["cached_tokens"]
        cost = cached * rate.cached_per_million
    cost += (counts["prompt_tokens"] - cached) * rate.input_per_million
    cost += counts["completion_tokens"] * rate.output_per_million
    return {"amount": format(cost / 1000000, ".8f"), "currency":rate.currency}


def metrics(session, identifier):
    rows = session.scalars(select(Event).where(
        Event.operation_id == identifier, Event.private.is_(False),
        Event.kind.in_(["model_transport", "model_call_failed", "model_retry", "format_correction_scheduled",
                        "context_compacted", "tool_returned", "model_attempt_reserved",
                        "tool_repeated", "model_stream_progress", "context_measured"])
    ).order_by(Event.id).execution_options(yield_per=200))
    counters = Counter()
    phases = defaultdict(Counter)
    for row in rows:
        p = row.payload
        delta = Counter()
        if row.kind == "model_transport":
            delta["responses"] = 1
            delta["elapsed_ms"] = p["elapsed_ms"]
            usage = p["usage"]
            if "prompt_tokens" in usage and "completion_tokens" in usage:
                delta["metered"] = 1
                delta["prompt_tokens"] = usage["prompt_tokens"]
                delta["completion_tokens"] = usage["completion_tokens"]
            if "cached_tokens" in usage and delta["metered"]:
                delta["cache_reports"] = 1
                delta["cached_tokens"] = usage["cached_tokens"]
        elif row.kind == "model_attempt_reserved":
            delta["attempts"] = 1
        elif row.kind == "tool_returned":
            delta["tools"] = 1
            delta["truncated"] = int(p.get("status") == "truncated")
            delta["tool_failures"] = int(p.get("execution_status", p.get("status")) in ("denied", "failed"))
        elif row.kind == "context_compacted":
            delta["bytes_saved"] = p["bytes_saved"]
        elif row.kind == "model_stream_progress":
            if p.get("chunks") == 1:
                delta["first_chunk_ms"] = p["first_chunk_ms"]
                delta["stream_starts"] = 1
        elif row.kind == "context_measured":
            counters["peak_context_bytes"] = max(counters["peak_context_bytes"], p["total_bytes"])
        else:
            delta[row.kind] = 1
        counters.update(delta)
        phases[row.phase].update(delta)
    return {"totals": dict(counters), "phases": {str(i): dict(v) for i,v in phases.items()}}


@router.get("/operations/{operation_id}/metrics")
def operation_metrics(operation_id: UUID, session: Db) -> Envelope[dict]:
    row = require(session, operation_id)
    state = read(row)
    versions = session.execute(select(ManifestRecord.phase, ManifestRecord.content_hash)
        .where(ManifestRecord.operation_id == row.id).order_by(ManifestRecord.phase))
    measured = metrics(session, row.id)
    return Envelope(data={**measured,
        "estimate": None if state.identity.simulation else estimate(state.identity.model, measured["totals"]),
        "snapshot_sha256": state.snapshot_sha256, "simulation": state.identity.simulation,
        "model_attempts": state.model_attempts, "max_model_attempts": state.request.policy.max_model_attempts,
        "versions": [{"phase": p, "hash": h} for p,h in versions]})


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: Literal["confirmed", "false_positive", "pending"]
    note: str = Field(min_length=1, max_length=1500)
    revision: int = Field(ge=0, strict=True)


def reviews(session, identifier):
    result = defaultdict(list)
    for row in session.scalars(select(Event).where(
            Event.operation_id == identifier, Event.kind == "human_decision",
            Event.private.is_(False)).order_by(Event.id)):
        result[row.payload["candidate_id"]].append({**row.payload, "created_at": row.created_at})
    return result


@router.post("/operations/{operation_id}/candidates/{candidate_id}/reviews", status_code=201)
def decide(operation_id: UUID, candidate_id: UUID, body: Decision, actor: Actor, session: Db,
           storage=Depends(get_storage)) -> Envelope[dict]:
    if not actor or not actor.review:
        raise HTTPException(403, "请先配置具备人工审核权限的账号。")
    if not body.note.strip() or "\x00" in body.note:
        raise HTTPException(422, "请填写审核依据。")
    row = session.scalar(select(Operation).where(Operation.id == str(operation_id)).with_for_update())
    if not row:
        raise HTTPException(404, "Operation not found.")
    if row.status not in {"phase_3_completed", "phase_3_completed_with_gaps"} or read(row).identity.simulation:
        raise HTTPException(409, "只有已收口的真实模型任务允许人工裁决。")
    try:
        _, audit = audit_for(session, operation_id, storage)
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    record = next((c for c in audit.candidates() if c.id == candidate_id), None)
    if record is None or record.simulation or record.operation_id != operation_id:
        raise HTTPException(404, "Candidate not found.")
    history = reviews(session, row.id)[str(candidate_id)]
    if len(history) != body.revision:
        raise HTTPException(409, "审核记录已变化，请刷新后重新确认。")
    item = {"candidate_id": str(candidate_id), "revision": len(history)+1,
            "verdict": body.verdict, "note": body.note.strip(), "operator": actor.name,
            "snapshot_id": row.snapshot_id}
    session.add(Event(operation_id=row.id, session_id=str(read(row).session_id), phase=3,
        kind="human_decision", private=False, simulation=False, payload=item))
    session.commit()
    return Envelope(data=item)


def candidate_view(record, history):
    return {"id": str(record.id), "title": record.draft.title, "summary": record.draft.summary,
            "severity": record.severity, "confidence": record.draft.confidence,
            "classification": record.classification, "type": record.draft.vulnerability_type,
            "location": record.location.model_dump(mode="json"),
            "cvss_score": record.cvss_score, "cvss_vector": record.cvss_vector,
            "review": history[-1]["verdict"] if history else "pending",
            "revision": len(history), "history": history}


@router.get("/operations/{operation_id}/report")
def report(operation_id: UUID, actor: Actor, session: Db, storage=Depends(get_storage),
           q: Annotated[str, Query(max_length=120)]="",
           verdict: Literal["confirmed", "pending", "false_positive"] | None=None,
           severity: Literal["critical","high","medium","low","none"] | None=None,
           cursor: Annotated[int, Query(ge=0)]=0,
           limit: Annotated[int, Query(ge=1, le=100)]=20) -> Envelope[dict]:
    row = require(session, operation_id)
    state = read(row)
    finished = row.status in {"phase_3_completed", "phase_3_completed_with_gaps"}
    data = {"operation_id": row.id, "snapshot_id": row.snapshot_id, "phase": int(state.phase),
            "status": row.status, "simulation": state.identity.simulation, "error_code": state.error_code,
            "finished": finished, "can_review": bool(actor and actor.review and finished and not state.identity.simulation),
            "review_counts": {}, "checks": {}, "items": [], "total": 0, "next_cursor": None,
            "tasks": [], "warnings": []}
    if state.identity.simulation:
        data["warnings"].append("模拟结果，仅用于流程验证。")
    if not finished:
        data["warnings"].append("阶段未全部完成，以下为已保存的进度快照。")
    if row.status == "phase_3_completed_with_gaps":
        data["warnings"].append("任务存在覆盖缺口。")
    work = None
    for work in session.scalars(select(WorkItem).options(load_only(WorkItem.phase, WorkItem.status, WorkItem.recon_state,
            WorkItem.threat_state, WorkItem.audit_state)).where(WorkItem.operation_id == row.id).order_by(WorkItem.phase)):
        payload = (work.recon_state, work.threat_state, work.audit_state)[work.phase-1]
        tasks = payload.get("tasks", [])
        data["tasks"].append({"phase": work.phase, "total": len(tasks),
            "complete": sum(t["status"]=="complete" for t in tasks),
            "failed": sum(t["status"]=="failed" for t in tasks), "status": work.status})
    if int(state.phase) != 3 or work is None or work.phase != 3 or not work.audit_state:
        return Envelope(data=data)
    try:
        _, audit = audit_for(session, operation_id, storage)
    except AgentError as exc:
        data["warnings"].append(exc.code)
        data["can_review"] = False
        return Envelope(data=data)
    checks = defaultdict(Counter)
    for task in audit.state.tasks:
        if task.status == "complete" and task.result and task.kind == "baseline":
            for check in task.result.checks:
                checks[check.category][check.status] += 1
    data["checks"] = {key: dict(value) for key, value in checks.items()}
    decisions = reviews(session, row.id)
    items = [candidate_view(record, decisions[str(record.id)]) for record in audit.candidates()]
    data["review_counts"] = dict(Counter(item["review"] for item in items))
    filtered = [r for r in items if (not verdict or r["review"] == verdict)
                and (not severity or r["severity"] == severity)
                and (not q or q.casefold() in " ".join((r["title"], r["summary"],
                    r["location"]["path"], r["type"])).casefold())]
    filtered.sort(key=lambda r: (["critical","high","medium","low","none"].index(r["severity"])
                  if r["severity"] in ("critical","high","medium","low","none") else 5, r["id"]))
    data.update(items=filtered[cursor:cursor+limit], total=len(filtered),
                next_cursor=cursor+limit if cursor+limit<len(filtered) else None)
    return Envelope(data=data)
