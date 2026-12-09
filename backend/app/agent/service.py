from datetime import timedelta, timezone
import hashlib

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..context.service import list_flows
from ..models import AgentAssessment, AgentEvent, AgentRun, CodeFile, CodeRelation, DataFlow, Finding, FindingEvidence, utcnow


def emit(session_factory, run_id, event, message):
    with session_factory.begin() as session:
        session.add(AgentEvent(run_id=run_id, event=event, message=message))


def fail_run(session_factory, run_id, message):
    with session_factory.begin() as session:
        run = session.scalar(select(AgentRun).where(AgentRun.id == run_id).with_for_update())
        if run and run.status in {"queued", "running"}:
            run.status, run.error, run.active_key = "failed", message, None
            run.finished_at = utcnow()
            session.add(AgentEvent(run_id=run_id, event="failed", message=message))


def expire_stale(session: Session, job_id: str):
    runs = session.scalars(select(AgentRun).where(AgentRun.job_id == job_id, AgentRun.active_key.is_not(None)).with_for_update()).all()
    for run in runs:
        started = run.started_at or run.created_at
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
        limit = timedelta(minutes=10 if run.status == "running" else 60)
        if utcnow() - started > limit:
            run.status, run.active_key = "failed", None
            run.error, run.finished_at = "Agent Worker 未在执行期限内完成，请检查 Worker 后重新启动审计。", utcnow()
            session.add(AgentEvent(run_id=run.id, event="expired", message=run.error))
    session.flush()


def persist_result(session, run, tools, result):
    output = result["output"]
    warnings = list(result["warnings"])
    normalized = []
    for item in output.assessments:
        candidate = tools.candidates[str(item.candidate_id)]
        selected = [tools.evidence[key] for key in dict.fromkeys(item.evidence_ids)]
        roles = {item["role"] for item in selected}
        complete = "rule_match" in roles
        if candidate["finding_type"] in {"command_injection", "sql_injection", "deserialization", "dangerous_api", "data_flow"}:
            complete = {"source", "sink"} <= roles
            # Source and Sink must be linked in one actual indexed flow, not unrelated markers.
            relation_ids = {key.removeprefix("relation:") for key in item.evidence_ids if key.startswith("relation:")}
            finding = session.get(Finding, candidate["finding_id"]) if candidate.get("finding_id") else None
            flows = list_flows(session, tools.job.snapshot_id, None, 0, 1000, finding)
            complete = complete and any({flow.source.id, flow.sink.id} <= relation_ids and (
                not candidate.get("flow_id") or flow.id == candidate["flow_id"]) for flow in flows)
        verdict = item.verdict
        if not complete and verdict != "needs_review":
            verdict = "needs_review"
            warnings.append("部分模型判断缺少完整的程序证据，已降为待核实。")
        finding_id = candidate.get("finding_id")
        if finding_id is None and verdict == "likely_vulnerable" and complete and run.provider != "mock":
            flow = session.get(DataFlow, candidate["flow_id"])
            sink = session.get(CodeRelation, flow.sink_id)
            file = session.get(CodeFile, sink.file_id)
            fingerprint = hashlib.sha256(f"ai-flow:{flow.fingerprint}".encode()).hexdigest()
            finding = session.scalar(select(Finding).where(Finding.job_id == run.job_id, Finding.fingerprint == fingerprint))
            if finding is None:
                finding = Finding(job_id=run.job_id, engine="ai", analysis_kind="discovery",
                    finding_type=candidate["finding_type"], title="AI 数据流漏洞候选",
                    severity=item.severity, confidence=item.confidence, file_path=file.file_path,
                    line=sink.line, end_line=sink.end_line, column=sink.column,
                    description=item.rationale, recommendation=item.recommendation, fingerprint=fingerprint)
                session.add(finding)
                session.flush()
                session.add_all(FindingEvidence(finding_id=finding.id, file_path=entry["file_path"],
                    line=entry["line"], snippet=entry["snippet"]) for entry in selected)
            finding_id = finding.id
        session.add(AgentAssessment(run_id=run.id, candidate_id=str(item.candidate_id), finding_id=finding_id,
            verdict=verdict, severity=item.severity, confidence=item.confidence,
            rationale=item.rationale, recommendation=item.recommendation,
            evidence=selected, evidence_complete=complete))
        normalized.append({**item.model_dump(mode="json"), "verdict": verdict, "finding_id": finding_id,
                           "evidence_complete": complete})
    run.summary, run.warnings = output.summary, list(dict.fromkeys(warnings))
    run.model_calls, run.tool_calls = result["model_calls"], min(result["tool_calls"], 12)
    run.status, run.finished_at, run.active_key = "completed", utcnow(), None
    session.add(AgentEvent(run_id=run.id, event="completed", message=f"AI 审计完成，生成 {len(output.assessments)} 项分析，保留人工审核。"))
    return {"summary": run.summary, "warnings": run.warnings, "assessments": normalized}
