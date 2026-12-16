"""Run one checkpointed unit at a time, without holding a DB lock during the model call."""

import logging
import time
from copy import deepcopy
from uuid import uuid4
from zipfile import BadZipFile

from sqlalchemy import select, update

from ..db import SessionLocal
from ..storage import get_storage
from .archive import ReviewError, inspect, metadata, spans, verified_open
from .contracts import Scope
from .gateway import LEASE_SECONDS, CodeAgent, clause, versions
from .models import ReviewCall, ReviewJob
from .project import run_project_unit

logger = logging.getLogger(__name__)
STAGES = ("profile", "boundaries", "plan", "assess", "challenge", "reflection", "report")
MOCK = {
    "profile": {"summary": "模拟项目画像", "unknowns": ["模拟运行未调用模型"]},
    "boundaries": {"boundaries": [], "assumptions": [], "unknowns": ["模拟未建立设计判断"]},
    "plan": {"notes": [], "gaps": []},
}


def now():
    return int(time.time())


def claim_unit(factory):
    with factory.begin() as db:
        # No automatic replay after a process crash. Other jobs remain runnable.
        expired = select(ReviewJob.id).where(ReviewJob.status == "running", ReviewJob.lease_until <= now())
        db.execute(update(ReviewCall).where(ReviewCall.job_id.in_(expired), ReviewCall.status == "running")
                   .values(status="interrupted", error="receipt_lost"))
        db.execute(update(ReviewJob).where(ReviewJob.status == "running", ReviewJob.lease_until <= now())
                   .values(status="interrupted", claim=None, lease_until=0, updated=now(), error="receipt_lost"))
        job = db.scalar(select(ReviewJob).where(ReviewJob.status == "queued")
                        .order_by(ReviewJob.updated, ReviewJob.created, ReviewJob.id).limit(1)
                        .with_for_update(skip_locked=True))
        if job is None:
            return None
        job.claim = str(uuid4())
        job.lease_until = now() + LEASE_SECONDS
        job.updated = now()
        job.status = "running"
        db.flush()
        db.expunge(job)
        return job


def args_for(job, scope, state):
    if job.stage == "boundaries":
        return {"architecture": scope.architecture, "inventory": state["inventory"]}
    if job.stage == "plan":
        return {"profile": state["documents"]["profile"], "boundaries": state["documents"]["boundaries"],
                "controls": [{"id": c.id, "rule": c.rule, "title": c.title, "requirement": c.requirement}
                             for c in scope.controls]}
    raise ReviewError("invalid_stage")


def disposition(item):
    a, c = item.get("assessment"), item.get("challenge")
    if item.get("simulation"):
        return "simulated"
    if not a:
        return "unavailable"
    if a["verdict"] == "conforms":
        return "conforms"
    return "deviation" if c and c["verdict"] == "supported" else "uncertain"


def work_unit(job, storage, gateway):
    state = deepcopy(job.checkpoint)
    stage = job.stage
    next_stage = STAGES[min(STAGES.index(stage) + 1, len(STAGES) - 1)]
    receipt_count = 0
    current_versions = versions()
    if state.get("versions", current_versions) != current_versions:
        raise ReviewError("workflow_version_changed")
    state["versions"] = current_versions
    scope = Scope.model_validate(job.manifest) if job.manifest else None

    def call(name, data, refs=None):
        nonlocal receipt_count
        if job.simulation:
            return MOCK[name]
        if hasattr(gateway, "unit"):
            gateway.unit = control.id if stage in {"assess", "challenge"} else None
        value, receipt_count = gateway.stage(name, data, refs)
        return value

    if stage == "profile":
        with verified_open(storage, job.archive_key, job.archive_hash) as archive:
            state["inventory"] = metadata(inspect(archive, state.get("encoding", "cp437")))
        state["documents"][stage] = call(stage, state["inventory"])
        state["receipts"] += receipt_count
        return state, next_stage, "queued" if scope else "awaiting_scope"
    if stage == "reflection":
        count = sum(bool(v.get("challenge")) for v in state["items"].values())
        state["documents"][stage] = {"themes": [f"已收到 {count} 条问题复核意见。"], "gaps": []}
    elif stage in {"boundaries", "plan"}:
        state["documents"][stage] = call(stage, args_for(job, scope, state))
    elif stage in {"assess", "challenge"}:
        for control in scope.controls:
            item = state["items"].setdefault(control.id, {})
            if stage in item or stage + "_error" in item:
                continue
            if stage == "challenge" and "assessment" not in item and not item.get("simulation"):
                continue
            if stage == "challenge" and item.get("assessment", {}).get("verdict") == "conforms":
                continue
            key = "assessment" if stage == "assess" else "challenge"
            if key in item:
                continue
            next_stage = stage
            if job.simulation:
                item.update(simulation=True)
                item[stage + "_error"] = None  # Explicitly handled without a model decision.
                break
            try:
                with verified_open(storage, job.archive_key, job.archive_hash) as archive:
                    evidence = spans(archive, inspect(archive, state.get("encoding", "cp437")), control)
                data = {"requirement": control.requirement, "guidance": clause(control.rule),
                        "lines": {k: v["text"] for k, v in evidence.items()}}
                if stage == "challenge":
                    data["claim"] = {k: item["assessment"][k] for k in ("basis", "limitation")}
                    evidence = {k: evidence[k] for k in item["assessment"]["references"]}
                    data["lines"] = {k: v["text"] for k, v in evidence.items()}
                outcome = call(stage, data, set(evidence))
                item[key] = outcome
                item.setdefault("evidence", {}).update({
                    k: {field: value for field, value in evidence[k].items() if field != "text"}
                    for k in outcome["references"]
                })
            except ReviewError as exc:
                # Shared infrastructure faults pause the whole job. One bad control or
                # rejected answer is retained as a gap and does not block unrelated controls.
                reason = str(exc)
                if not (reason.startswith(("scope_", "contract_")) or reason in {"prompt_limit", "unknown_rule"}):
                    raise
                item[stage + "_error"] = reason
            break
    else:
        state["documents"]["report"] = {"summary": "已整理指定控制结果，等待人工审核"}
        return state, stage, ("partial" if any(
            reason for item in state["items"].values()
            for reason in (item.get("assess_error"), item.get("challenge_error"))
        ) else "completed")
    state["receipts"] += receipt_count
    return state, next_stage, "queued"


def run_once(factory=SessionLocal, storage=None, gateway=None):
    job = claim_unit(factory)
    if job is None:
        return False
    step = None
    storage = storage or get_storage()
    gateway = gateway or CodeAgent()
    if isinstance(gateway, CodeAgent):
        gateway.bind(factory, job)
    try:
        if job.checkpoint.get("mode") == "project":
            with factory() as db:
                step = run_project_unit(db, job, storage, gateway, deepcopy(job.checkpoint))
            state, stage, status = step.state, step.stage, step.status
        else:
            state, stage, status = work_unit(job, storage, gateway)
        if stage != job.stage or status in {"completed", "partial"}:
            times = state.setdefault("stage_times", {})
            entry = times.setdefault(job.stage, {})
            entry["entered"] = state.get("stage_entered", job.created)
            entry["completed"] = now()
            state["stage_entered"] = now()
        error = None
    except Exception as exc:
        state, stage, status = job.checkpoint, job.stage, "failed"
        error = str(exc) if isinstance(exc, ReviewError) else (
            "zip_invalid" if isinstance(exc, BadZipFile) else "execution_error")
        # Do not log model responses, archive paths or source.
        logger.warning("Review job %s failed at %s with %s", job.id, stage, type(exc).__name__)
    with factory.begin() as db:
        result = db.execute(update(ReviewJob).where(ReviewJob.id == job.id, ReviewJob.claim == job.claim,
                                                  ReviewJob.status == "running")
                            .values(checkpoint=state, stage=stage, status=status, error=error, claim=None,
                                    lease_until=0, updated=now()))
        if result.rowcount and not error and isinstance(gateway, CodeAgent) and gateway.committed:
            db.execute(update(ReviewCall).where(ReviewCall.job_id == job.id, ReviewCall.status == "valid",
                                               ReviewCall.id.in_(gateway.committed)).values(status="committed"))
        if result.rowcount and step is not None:
            step.apply(db)
    return True


def main():
    logging.basicConfig(level=logging.INFO)
    while True:
        try:
            if run_once():
                continue
        except Exception as exc:
            logger.error("Worker cannot poll or checkpoint (%s)", type(exc).__name__)
        time.sleep(2)


if __name__ == "__main__":
    main()
