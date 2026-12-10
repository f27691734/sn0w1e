from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import FileResponse
from sqlalchemy import select
from pydantic import TypeAdapter, ValidationError

from app.db import get_session
from app.schemas import Envelope
from app.storage import get_storage

from ..contracts import Contract
from ..errors import V2Error
from ..gateways.audit_model import audit_model
from ..gateways.report import ReportGateway
from ..gateways.repository import LocalRepositoryGateway
from ..models import AuditRun, AuditTask, AuditClaim, AuditReport, AuditTrace, ChallengeRecord, ReflectionRecord
from ..service import read_state, save_state
from .contracts import AuditInput, ProjectAuditState, TaskView, TaskCheckpoint, ClaimOutput, ChallengeOutput, ReflectionOutput
from .reporting import ReportDocument
from .service import create_project_audit
from .tasks import control, evolve, add_task
from .reporting import freeze_reports
from .quality import evaluate, QualityResult
from .progress import progress, diagnostics, AuditProgress, DiagnosticPage
from .results import results, result_cards, Group, ResultPage
from ..contracts import SourceEvidence
from ..models import EvidenceRecord


router = APIRouter()
Limit = Annotated[int, Query(ge=1, le=100)]


def require_project(session, identifier):
    row = session.get(AuditRun, str(identifier))
    if row is None:
        raise HTTPException(404, "Project audit not found.")
    if not isinstance(read_state(row), ProjectAuditState):
        raise HTTPException(409, "This is not a project audit.")
    return row


def dispatch(identifier, concurrency):
    from ..worker import enqueue_project_audit
    enqueue_project_audit(identifier, concurrency)


@router.post("/project-audits", status_code=202)
def create(request: AuditInput, session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[dict]:
    try:
        model = audit_model(request.execution_mode)
        row = create_project_audit(session, LocalRepositoryGateway(session, storage), model, request)
        session.commit()
    except V2Error as exc:
        session.rollback()
        raise HTTPException(404 if exc.code == "scan_not_found" else 503 if exc.code == "audit_model_unconfigured" else 409, exc.code) from None
    dispatched = True
    try:
        dispatch(row.id, request.concurrency)
    except Exception:
        # Keep the durable queued audit. Beat or explicit recover can dispatch it
        # after broker recovery; never discard already accepted work.
        dispatched = False
    return Envelope(data={"id": row.id, "state": read_state(row).model_dump(mode="json"), "dispatched": dispatched})


@router.get("/project-audits")
def list_runs(session=Depends(get_session), job_id: UUID | None = None, after: UUID | None = None, limit: Limit = 20) -> Envelope[list[dict]]:
    query = select(AuditRun).where(AuditRun.state["stage"].as_string() == "project_audit")
    if job_id:
        query = query.where(AuditRun.state["request"]["job_id"].as_string() == str(job_id))
    if after:
        query = query.where(AuditRun.id > str(after))
    return Envelope(data=[{"id": row.id, "state": read_state(row).model_dump(mode="json")} for row in session.scalars(query.order_by(AuditRun.id).limit(limit))])


class Control(Contract):
    action: Literal["pause", "resume", "cancel"]


@router.post("/runs/{run_id}/control")
def manage(run_id: UUID, request: Control, session=Depends(get_session)) -> Envelope[dict]:
    try:
        row = control(session, run_id, request.action)
        session.commit()
        if request.action == "resume":
            try:
                dispatch(row.id, read_state(row).request.concurrency)
            except Exception:
                pass
        return Envelope(data=read_state(row).model_dump(mode="json"))
    except V2Error as exc:
        session.rollback()
        raise HTTPException(409, exc.code) from None


@router.post("/runs/{run_id}/recover", status_code=202)
def recover(run_id: UUID, session=Depends(get_session)) -> Envelope[dict]:
    row = require_project(session, run_id)
    state = read_state(row)
    if state.status not in {"queued", "running"}:
        raise HTTPException(409, "Only queued/running audits can be recovered; resume paused audits first.")
    try:
        dispatch(row.id, state.request.concurrency)
    except Exception:
        raise HTTPException(503, "Audit remains durable; broker is unavailable.") from None
    return Envelope(data={"dispatched": True})


@router.get("/runs/{run_id}/tasks")
def tasks(run_id: UUID, session=Depends(get_session), after: UUID | None = None, limit: Limit = 100) -> Envelope[list[TaskView]]:
    require_project(session, run_id)
    query = select(AuditTask).where(AuditTask.run_id == str(run_id))
    if after:
        query = query.where(AuditTask.id > str(after))
    return Envelope(data=[TaskView.model_validate({name: getattr(row, name) for name in TaskView.model_fields})
        for row in session.scalars(query.order_by(AuditTask.id).limit(limit))])


@router.get("/runs/{run_id}/progress")
def execution_progress(run_id: UUID, response: Response, session=Depends(get_session)) -> Envelope[AuditProgress]:
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data=progress(session, require_project(session, run_id)))


@router.get("/runs/{run_id}/diagnostics")
def execution_diagnostics(run_id: UUID, response: Response, session=Depends(get_session),
        before: Annotated[int | None, Query(ge=1)] = None, limit: Limit = 50) -> Envelope[DiagnosticPage]:
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data=diagnostics(session, require_project(session, run_id), before, limit))


@router.get("/runs/{run_id}/quality")
def quality(run_id: UUID, session=Depends(get_session)) -> Envelope[QualityResult]:
    return Envelope(data=evaluate(session, read_state(require_project(session, run_id))))


@router.get("/runs/{run_id}/tasks/{task_id}/checkpoint")
def checkpoint(run_id: UUID, task_id: UUID, session=Depends(get_session)) -> Envelope[dict]:
    require_project(session, run_id)
    row = session.get(AuditTask, str(task_id))
    if row is None or row.run_id != str(run_id):
        raise HTTPException(404, "Task not found in this audit.")
    data = TaskCheckpoint.model_validate(row.checkpoint)
    # Conversation source is exposed only through the explicit trace switch.
    return Envelope(data={"revision": row.checkpoint_revision, "version": data.version,
        "child_run_id": str(data.child_run_id) if data.child_run_id else None, "graph_checkpoint_id": data.graph.get("latest"),
        "has_validated_result": data.result is not None, "generation": row.generation})


@router.get("/runs/{run_id}/claims")
def claims(run_id: UUID, session=Depends(get_session), after: UUID | None = None, limit: Limit = 100) -> Envelope[list[dict]]:
    require_project(session, run_id)
    query = select(AuditClaim).where(AuditClaim.run_id == str(run_id))
    if after:
        query = query.where(AuditClaim.id > str(after))
    result = []
    for row in session.scalars(query.order_by(AuditClaim.id).limit(limit)):
        review = session.scalar(select(ChallengeRecord).where(ChallengeRecord.claim_id == row.id))
        result.append({"id": row.id, "claim": ClaimOutput.model_validate(row.claim).model_dump(mode="json"), "cvss": row.cvss,
            "paths": row.paths, "finding_id": row.finding_id,
            "challenge": ChallengeOutput.model_validate(review.result).model_dump(mode="json") if review else None})
    return Envelope(data=result)


@router.get("/runs/{run_id}/reflections")
def reflections(run_id: UUID, session=Depends(get_session), after: UUID | None = None, limit: Limit = 100) -> Envelope[list[dict]]:
    require_project(session, run_id)
    query = select(ReflectionRecord).where(ReflectionRecord.run_id == str(run_id))
    if after:
        query = query.where(ReflectionRecord.id > str(after))
    return Envelope(data=[{"id": row.id, "claim_ids": row.claim_ids, "result": ReflectionOutput.model_validate(row.result).model_dump(mode="json")}
        for row in session.scalars(query.order_by(ReflectionRecord.id).limit(limit))])


@router.get("/runs/{run_id}/results")
def result_list(run_id: UUID, response: Response, session=Depends(get_session),
        group: Group = "risk", offset: Annotated[int, Query(ge=0)] = 0, limit: Limit = 20,
        q: Annotated[str, Query(max_length=120)] = "") -> Envelope[ResultPage]:
    require_project(session, run_id)
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data=results(session, run_id, group, offset, limit, q))


@router.get("/runs/{run_id}/results/{claim_id}")
def result_detail(run_id: UUID, claim_id: UUID, response: Response, session=Depends(get_session)) -> Envelope[dict]:
    require_project(session, run_id)
    row = session.get(AuditClaim, str(claim_id))
    if row is None or row.run_id != str(run_id):
        raise HTTPException(404, "Result not found in this audit.")
    response.headers["Cache-Control"] = "no-store"
    claim = ClaimOutput.model_validate(row.claim)
    challenge = session.scalar(select(ChallengeRecord).where(ChallengeRecord.claim_id == row.id, ChallengeRecord.run_id == str(run_id)))
    return Envelope(data={"view": next(card.model_dump(mode="json") for card in result_cards(session, run_id) if str(card.id) == str(claim_id) or row.finding_id and str(card.finding_id) == row.finding_id),
        "original": claim.model_dump(mode="json"), "paths": row.paths,
        "evidence": [{"id": str(key), "source": SourceEvidence.model_validate(session.get(EvidenceRecord, str(key)).source).model_dump(mode="json")} for key in claim.evidence_ids],
        "challenge": ChallengeOutput.model_validate(challenge.result).model_dump(mode="json") if challenge else None})


@router.get("/finding-presentations")
def finding_presentations(response: Response, ids: Annotated[str, Query(max_length=4000)], session=Depends(get_session)) -> Envelope[dict]:
    try:
        identifiers = TypeAdapter(list[UUID]).validate_python(ids.split(","))
        if not 1 <= len(identifiers) <= 100:
            raise ValueError()
    except (ValueError, ValidationError):
        raise HTTPException(422, "Supply between 1 and 100 finding IDs.") from None
    wanted = {str(key) for key in identifiers}
    runs = session.scalars(select(AuditClaim.run_id).where(AuditClaim.finding_id.in_(wanted)).distinct())
    views = {}
    for run in runs:
        for card in result_cards(session, run):
            if str(card.finding_id) in wanted:
                views.setdefault(str(card.finding_id), card.model_dump(mode="json"))
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data=views)


@router.get("/runs/{run_id}/reports")
def reports(run_id: UUID, session=Depends(get_session)) -> Envelope[list[dict]]:
    require_project(session, run_id)
    return Envelope(data=[{"id": row.id, "kind": row.kind, "result_version": row.document["result_version"], "artifacts": row.artifacts,
        "language_status": row.document.get("presentation", {}).get("status", "legacy"), "created_at": row.created_at}
        for row in session.scalars(select(AuditReport).where(AuditReport.run_id == str(run_id)).order_by(AuditReport.created_at.desc(), AuditReport.kind))])


@router.post("/runs/{run_id}/reports", status_code=202)
def refresh_reports(run_id: UUID, session=Depends(get_session)) -> Envelope[dict]:
    row = session.scalar(select(AuditRun).where(AuditRun.id == str(run_id)).with_for_update(key_share=True))
    if row is None or not isinstance(read_state(row), ProjectAuditState):
        raise HTTPException(404, "Project audit not found.")
    state = read_state(row)
    if state.status not in {"completed", "incomplete"} or state.phase != "done":
        raise HTTPException(409, "Finish the audit before generating an updated human-review report pair.")
    state = evolve(state, status="running", phase="report", result=None)
    save_state(row, state)
    version = f"{state.run_id}:{state.revision}"
    add_task(session, row.id, "report_snapshot:" + version, "report", {"action": "freeze", "result_version": version})
    session.commit()
    dispatched = True
    try:
        dispatch(row.id, state.request.concurrency)
    except Exception:
        dispatched = False
    return Envelope(data={"dispatched": dispatched, "result_version": f"{state.run_id}:{state.revision}"})


@router.get("/runs/{run_id}/reports/{report_id}/{format}")
def artifact(run_id: UUID, report_id: UUID, format: Literal["json", "html", "pdf", "sarif"], session=Depends(get_session)):
    require_project(session, run_id)
    row = session.get(AuditReport, str(report_id))
    if row is None or row.run_id != str(run_id):
        raise HTTPException(404, "Report not found in this audit.")
    try:
        path, mime = ReportGateway().verified(row, format)
    except Exception:
        raise HTTPException(409, "Report artifact is unavailable or failed verification.") from None
    return FileResponse(path, media_type=mime, headers={"Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'",
        "X-Content-Type-Options": "nosniff"})


@router.get("/runs/{run_id}/trace")
def trace(run_id: UUID, response: Response, session=Depends(get_session), after: Annotated[int, Query(ge=0)] = 0, limit: Limit = 50) -> Envelope[dict]:
    state = read_state(require_project(session, run_id))
    response.headers["Cache-Control"] = "no-store"
    rows = session.scalars(select(AuditTrace).where(AuditTrace.run_id == str(run_id), AuditTrace.id > after).order_by(AuditTrace.id).limit(limit))
    return Envelope(data={"enabled": state.request.trace_enabled, "saved_bytes": state.trace_bytes, "truncated": state.trace_truncated,
        "entries": [{"id": row.id, "task_id": row.task_id, "kind": row.kind, "size_bytes": row.size_bytes} for row in rows]})


@router.get("/runs/{run_id}/trace/{entry_id}")
def trace_detail(run_id: UUID, entry_id: int, response: Response, session=Depends(get_session)) -> Envelope[dict]:
    require_project(session, run_id)
    response.headers["Cache-Control"] = "no-store"
    row = session.get(AuditTrace, entry_id)
    if row is None or row.run_id != str(run_id):
        raise HTTPException(404, "Trace entry not found in this audit.")
    return Envelope(data={"id": row.id, "task_id": row.task_id, "kind": row.kind, "payload": row.payload})
