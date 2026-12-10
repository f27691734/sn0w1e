"""Thin business API selector. Neither Agent's core imports the other.

Existing UI contracts remain projections; V2 uses its native stores/workflows.
No V1 Investigation, state or candidate selection is a V2 business dependency.
"""
import json
import os
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, select

from .agent import api as legacy
from .agent.schemas import StartAudit
from .db import get_session
from .schemas import Envelope
from .storage import get_storage
from .agent_v2.audit.api import create as create_v2
from .agent_v2.audit.contracts import AuditInput, ClaimOutput, ProjectAuditState
from .agent_v2.audit.api import trace as trace_v2, trace_detail as trace_detail_v2
from .agent_v2.config import require_enabled
from .agent_v2.contracts import ExecutionEvent, SourceEvidence
from .agent_v2.models import AuditRun, AuditClaim, AuditTask, AuditTrace, EvidenceRecord, EventRecord
from .agent_v2.service import read_state

router = APIRouter(prefix="/api/v1")
Limit = Annotated[int, Query(ge=1, le=100)]


def selected_engine():
    engine = os.getenv("AUDIT_AGENT_ENGINE", "v1").lower()
    if engine not in {"v1", "v2"}:
        raise HTTPException(503, "AUDIT_AGENT_ENGINE must be v1 or v2.")
    if engine == "v2":
        try:
            require_enabled()
        except Exception:
            raise HTTPException(503, "V2 is selected but disabled; explicitly enable it or select v1.") from None
    return engine


def project_run(session, run_id):
    row = session.get(AuditRun, str(run_id))
    return row if row is not None and row.state.get("stage") == "project_audit" else None


def run_view(session, row):
    state = read_state(row)
    # The list is polled often: count durable tool requests without loading
    # every task's full conversation/checkpoint graph.
    tools_used = session.scalar(select(func.count()).select_from(EventRecord).where(EventRecord.run_id == row.id,
        EventRecord.payload["kind"].as_string() == "gateway_requested",
        EventRecord.payload["detail"]["operation"].as_string() == "context"))
    translation_tasks = select(AuditTask.id).where(AuditTask.run_id == row.id, AuditTask.payload["action"].as_string() == "localize")
    report_calls = session.scalar(select(func.count()).select_from(EventRecord).where(EventRecord.run_id == row.id,
        EventRecord.payload["kind"].as_string() == "gateway_requested",
        EventRecord.payload["detail"]["operation"].as_string() == "report",
        EventRecord.payload["detail"]["target_id"].as_string().in_(translation_tasks)))
    result = state.result
    summary = f"V2 · {state.phase} · 项目级主动审计；候选上限不限制全量覆盖。"
    if result:
        summary += f" 调查结论 {result.claims} · 待人工审核发现 {result.published} · 基础覆盖完成 {result.coverage_complete}。"
    warnings = list(result.limitations) if result else []
    if state.identity.simulation:
        warnings.insert(0, "模拟结果：未执行真实安全推理，不计真实覆盖率。")
    return {"id": row.id, "job_id": str(state.request.job_id), "status": state.status.value, "mode": "both",
        "engine_version": "v2", "phase": state.phase, "provider": state.identity.provider, "model": state.identity.model,
        "max_candidates": 0, "context_budget": state.request.context_byte_budget,
        "model_calls": state.model_calls + state.baseline_calls_reserved + report_calls,
        "report_model_calls": report_calls, "tool_calls": tools_used,
        "trace_enabled": state.request.trace_enabled, "trace_bytes": state.trace_bytes, "trace_truncated": state.trace_truncated,
        "summary": summary, "warnings": warnings, "error": state.error_code, "created_at": row.created_at,
        "finished_at": row.updated_at if state.status in {"completed", "incomplete", "failed", "cancelled"} else None}


def assessment_view(session, row):
    claim = ClaimOutput.model_validate(row.claim)
    evidence = []
    for key in claim.evidence_ids:
        source = SourceEvidence.model_validate(session.get(EvidenceRecord, str(key)).source)
        evidence.append({"id": str(key), "file_path": source.file_path, "line": source.line, "sha256": source.file_sha256,
            "role": "program_verified_source", "snippet": source.excerpt})
    return {"id": row.id, "run_id": row.run_id, "candidate_id": row.id, "finding_id": row.finding_id,
        "verdict": "likely_vulnerable" if claim.verdict == "vulnerable" else claim.verdict,
        "original_verdict": claim.verdict,
        "severity": row.cvss["severity"] if row.cvss and row.cvss["severity"] != "none" else "low",
        "confidence": claim.confidence, "rationale": claim.rationale, "recommendation": claim.recommendation,
        "evidence": evidence, "evidence_complete": bool(evidence), "cvss": row.cvss, "engine_version": "v2"}


@router.get("/agent/config")
def configuration():
    data = legacy.configuration().data
    engine = selected_engine()
    return Envelope(data={**data, "engine_version": engine})


@router.post("/scans/{job_id}/agent-runs", status_code=202)
def start(job_id: UUID, request: StartAudit, session=Depends(get_session), storage=Depends(get_storage)):
    if selected_engine() == "v1":
        return legacy.start(job_id, request, session)
    if request.mode != "both":
        raise HTTPException(422, "V2 project audit uses full baseline plus active discovery; select both.")
    configured = legacy.configuration().data
    if not configured.get("configured"):
        raise HTTPException(503, "Model configuration is invalid.")
    # Keep coverage independent of the V1 max_candidates control.
    native = create_v2(AuditInput(job_id=job_id, execution_mode="simulation" if configured["mock"] else "model",
        context_byte_budget=max(8000, request.context_budget), trace_enabled=request.trace_enabled), session, storage)
    row = session.get(AuditRun, native.data["id"])
    return Envelope(data=run_view(session, row))


@router.get("/scans/{job_id}/agent-runs")
def runs(job_id: UUID, session=Depends(get_session), limit: Limit = 20):
    old = legacy.runs(job_id, session, limit).data
    query = select(AuditRun).where(AuditRun.state["stage"].as_string() == "project_audit",
        AuditRun.state["request"]["job_id"].as_string() == str(job_id)).order_by(AuditRun.created_at.desc()).limit(limit)
    combined = [item.model_dump(mode="json") for item in old] + [run_view(session, row) for row in session.scalars(query)]
    return Envelope(data=sorted(combined, key=lambda item: str(item["created_at"]), reverse=True)[:limit])


@router.get("/agent-runs/{run_id}")
def detail(run_id: UUID, session=Depends(get_session)):
    row = project_run(session, run_id)
    return Envelope(data=run_view(session, row)) if row else legacy.detail(run_id, session)


@router.get("/agent-runs/{run_id}/assessments")
def assessments(run_id: UUID, session=Depends(get_session)):
    if not project_run(session, run_id):
        return legacy.assessments(run_id, session)
    return Envelope(data=[assessment_view(session, row) for row in session.scalars(select(AuditClaim).where(AuditClaim.run_id == str(run_id)).order_by(AuditClaim.id))])


@router.get("/agent-runs/{run_id}/events")
def events(run_id: UUID, session=Depends(get_session), after: Annotated[int, Query(ge=0)] = 0):
    if not project_run(session, run_id):
        return legacy.events(run_id, session, after)
    rows = session.scalars(select(EventRecord).where(EventRecord.run_id == str(run_id), EventRecord.id > after).order_by(EventRecord.id).limit(100))
    result = []
    for row in rows:
        event = ExecutionEvent.model_validate(row.payload)
        result.append({"id": row.id, "event": event.kind.value, "created_at": event.occurred_at,
            "message": event.detail.operation + " · " + event.kind.value + (" · " + event.detail.error_code if event.detail.error_code else "")})
    return Envelope(data=result)


def trace_entry(row, detail=False):
    result = {"id": row.id, "kind": row.kind, "model_call": None, "tool_call_id": None, "tool_name": None,
        "payload_bytes": row.size_bytes, "truncated": False, "created_at": row.created_at}
    if detail:
        payload = row.payload
        result["payload"] = ((payload if "request" in payload else {"request": payload}) if row.kind == "model_request" else
            (payload if "body" in payload else {"message": payload}) if row.kind == "model_response" else
            {"raw_result": payload.get("result"), "delivered_message": {"content": json.dumps(payload.get("result"), ensure_ascii=False)}, "delivered_in_full": True})
    return result


@router.get("/agent-runs/{run_id}/trace")
def trace_list(run_id: UUID, response: Response, session=Depends(get_session), after: Annotated[int, Query(ge=0)] = 0, limit: Limit = 100):
    row = project_run(session, run_id)
    if not row:
        return legacy.trace_list(run_id, session, response, after, limit)
    state = read_state(row)
    response.headers["Cache-Control"] = "no-store"
    rows = session.scalars(select(AuditTrace).where(AuditTrace.run_id == str(run_id), AuditTrace.id > after).order_by(AuditTrace.id).limit(limit))
    return Envelope(data={"enabled": state.request.trace_enabled, "saved_bytes": state.trace_bytes, "truncated": state.trace_truncated,
        "entries": [trace_entry(row) for row in rows]})


@router.get("/agent-runs/{run_id}/trace/{entry_id}")
def trace_detail(run_id: UUID, entry_id: int, response: Response, session=Depends(get_session)):
    if not project_run(session, run_id):
        return legacy.trace_detail(run_id, entry_id, session, response)
    response.headers["Cache-Control"] = "no-store"
    row = session.get(AuditTrace, entry_id)
    if row is None or row.run_id != str(run_id):
        raise HTTPException(404, "Trace entry not found in this audit.")
    return Envelope(data=trace_entry(row, True))


@router.get("/findings/{finding_id}/analyses")
def finding_analyses(finding_id: UUID, session=Depends(get_session), limit: Limit = 20):
    old = legacy.finding_analyses(finding_id, session, limit).data
    new = [assessment_view(session, row) for row in session.scalars(select(AuditClaim).where(AuditClaim.finding_id == str(finding_id)).limit(limit))]
    return Envelope(data=[*[item.model_dump(mode="json") for item in old], *new][:limit])
