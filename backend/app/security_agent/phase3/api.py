"""Read-only audit results and explicit lifecycle controls; no Finding review writes."""

from typing import Annotated
from uuid import UUID, uuid4
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from app.db import get_session
from app.storage import get_storage
from app.schemas import Envelope
from ..artifacts.store import ArtifactStore
from ..artifacts.workspace import ArtifactWorkspace
from ..core.errors import AgentError
from ..core.operation import read, save
from ..core.skill_loader import SkillLoader
from ..core.state import OperationStatus, evolve
from ..gateways.repository_gateway import RepositoryGateway
from ..models import Operation, WorkItem
from ..observability.events import event
from .workspace import AuditWorkspace
from .transition import begin_phase_three

router = APIRouter()


def require(session, identifier, storage):
    row = session.get(Operation, str(identifier))
    if row is None:
        raise HTTPException(404, "Operation not found.")
    state = read(row)
    if int(state.phase) != 3:
        raise HTTPException(409, "Phase 3 has not started.")
    work = session.scalar(
        select(WorkItem).where(WorkItem.operation_id == row.id, WorkItem.phase == 3)
    )
    if not work or not work.audit_state:
        raise HTTPException(409, "Audit inputs have not been prepared.")
    loader = SkillLoader()
    return row, AuditWorkspace(
        ArtifactWorkspace(session, ArtifactStore(), state, work, loader),
        RepositoryGateway(session, storage),
        loader,
    )


def dispatch(identifier):
    from ..api import dispatch as send

    return send(identifier)


@router.post("/operations/{operation_id}/phase-3", status_code=202)
def start(operation_id: UUID, session=Depends(get_session)) -> Envelope[dict]:
    try:
        row = begin_phase_three(session, operation_id, ArtifactStore())
        session.commit()
    except AgentError as exc:
        session.rollback()
        raise HTTPException(409, exc.code) from None
    return Envelope(
        data={
            "id": row.id,
            "state": read(row).model_dump(mode="json"),
            "dispatched": dispatch(row.id),
        }
    )


@router.get("/operations/{operation_id}/phase-3")
def detail(
    operation_id: UUID,
    response: Response,
    session=Depends(get_session),
    storage=Depends(get_storage),
) -> Envelope[dict]:
    try:
        row, audit = require(session, operation_id, storage)
        coverage = audit.coverage()
        tasks = audit.state.tasks
        summary = {
            "assets": len(coverage),
            "code_files": sum(r["in_scope"] and r["supported"] for r in coverage),
            "files_reviewed": sum(r["status"] == "reviewed" for r in coverage),
            "unknown_checks": sum(r["unknown_checks"] for r in coverage),
            "unresolved_paths": sum(len(t.result.unresolved_paths) for t in tasks if t.result),
            "files_failed": sum(r["status"] == "failed" for r in coverage),
            "reviewed_bytes": sum(r["reviewed_bytes"] for r in coverage),
            "code_bytes": sum(
                r["size"] for r in coverage if r["in_scope"] and r["supported"]
            ),
            "tasks": len(tasks),
            "tasks_complete": sum(t.status == "complete" for t in tasks),
            "tasks_failed": sum(t.status == "failed" for t in tasks),
            "investigations": sum(t.kind != "baseline" for t in tasks),
            "investigations_complete": sum(
                t.kind != "baseline" and t.status == "complete" for t in tasks
            ),
            "candidates": len(audit.candidates()),
            "phase_completed": audit.state.phase_completed,
            "simulation": audit.operation.identity.simulation,
        }
        bundle = audit.bundle() if audit.state.bundle_ref else None
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    response.headers["Cache-Control"] = "no-store"
    return Envelope(
        data={
            "summary": summary,
            "bundle_available": bundle is not None,
            "has_coverage_gaps": bundle["has_coverage_gaps"] if bundle else None,
            "limitations": audit.inputs().limitations,
            "static_status": {
                "semgrep": {
                    k: v
                    for k, v in audit.inputs().static_results["semgrep"].items()
                    if k != "findings"
                },
                "codeql": audit.inputs().static_results["codeql"],
            },
            "validation_scope": "static_code_investigation_candidates_not_final_report",
            "human_review_modified": False,
            "dynamic_validation_performed": False,
        }
    )


def paginated(values, cursor, limit):
    return {
        "items": values[cursor : cursor + limit],
        "total": len(values),
        "next_cursor": cursor + limit if cursor + limit < len(values) else None,
    }


@router.get("/operations/{operation_id}/phase-3/coverage")
def coverage(
    operation_id: UUID,
    response: Response,
    cursor: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    session=Depends(get_session),
    storage=Depends(get_storage),
) -> Envelope[dict]:
    try:
        _, audit = require(session, operation_id, storage)
        rows = audit.coverage()
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data=paginated(rows, cursor, limit))


@router.get("/operations/{operation_id}/phase-3/tasks")
def tasks(
    operation_id: UUID,
    response: Response,
    cursor: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    failed_only: bool = False,
    session=Depends(get_session),
    storage=Depends(get_storage),
) -> Envelope[dict]:
    try:
        _, audit = require(session, operation_id, storage)
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    response.headers["Cache-Control"] = "no-store"
    return Envelope(
        data=paginated(
            [
                t.model_dump(
                    mode="json",
                    exclude={
                        "delivered_windows",
                        "delivered_evidence_ids",
                        "delivered_context_indexes",
                        "candidates",
                    },
                )
                for t in audit.state.tasks if not failed_only or t.status == "failed"
            ],
            cursor,
            limit,
        )
    )


@router.get("/operations/{operation_id}/phase-3/gaps")
def gaps(
    operation_id: UUID,
    response: Response,
    cursor: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    session=Depends(get_session),
    storage=Depends(get_storage),
) -> Envelope[dict]:
    try:
        _, audit = require(session, operation_id, storage)
        records = [gap.model_dump(mode="json") for gap in audit.gaps()]
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data=paginated(records, cursor, limit))


@router.get("/operations/{operation_id}/phase-3/candidates")
def candidates(
    operation_id: UUID,
    response: Response,
    cursor: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    session=Depends(get_session),
    storage=Depends(get_storage),
) -> Envelope[dict]:
    try:
        _, audit = require(session, operation_id, storage)
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    response.headers["Cache-Control"] = "no-store"
    return Envelope(
        data=paginated(
            [
                {
                    "id": str(r.id),
                    "task_id": str(r.task_id),
                    "title": r.draft.title,
                    "summary": r.draft.summary,
                    "classification": r.classification,
                    "severity": r.severity,
                    "confidence": r.draft.confidence,
                    "location": r.location.model_dump(mode="json"),
                    "review_required": True,
                    "simulation": r.simulation,
                }
                for r in audit.candidates()
            ],
            cursor,
            limit,
        )
    )


@router.get("/operations/{operation_id}/phase-3/candidates/{candidate_id}")
def candidate(
    operation_id: UUID,
    candidate_id: UUID,
    response: Response,
    session=Depends(get_session),
    storage=Depends(get_storage),
) -> Envelope[dict]:
    try:
        _, audit = require(session, operation_id, storage)
        record = next((r for r in audit.candidates() if r.id == candidate_id), None)
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    if record is None:
        raise HTTPException(404, "Candidate not found in this operation.")
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data=record.model_dump(mode="json"))


@router.get("/operations/{operation_id}/phase-3/evidence/{evidence_id}")
def evidence(
    operation_id: UUID,
    evidence_id: UUID,
    response: Response,
    session=Depends(get_session),
    storage=Depends(get_storage),
) -> Envelope[dict]:
    try:
        _, audit = require(session, operation_id, storage)
        audit.repository.verify(
            audit.operation.snapshot_id, audit.operation.snapshot_sha256
        )
        if str(evidence_id) in audit.state.evidence:
            record = audit.evidence.get(
                evidence_id, tuple(UUID(key) for key in audit.state.evidence)
            )
        else:
            from ..evidence.store import MetadataEvidenceStore

            record = MetadataEvidenceStore(
                audit.operation, audit.inputs().metadata_evidence
            ).get(evidence_id)
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data=record.model_dump(mode="json"))


@router.post(
    "/operations/{operation_id}/phase-3/tasks/{task_id}/retry", status_code=202
)
def retry(
    operation_id: UUID,
    task_id: UUID,
    session=Depends(get_session),
    storage=Depends(get_storage),
) -> Envelope[dict]:
    row = session.scalar(
        select(Operation).where(Operation.id == str(operation_id)).with_for_update()
    )
    if row is None:
        raise HTTPException(404, "Operation not found.")
    state = read(row)
    if state.status != "paused" or state.error_code != "audit_tasks_incomplete":
        raise HTTPException(409, "Retry requires paused audit task failure.")
    try:
        _, audit = require(session, operation_id, storage)
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    task = next((t for t in audit.state.tasks if t.id == task_id), None)
    if task is None:
        raise HTTPException(404, "Task not found in this operation.")
    if task.status != "failed":
        raise HTTPException(409, "Only failed tasks can be retried.")
    previous = task.session_id
    audit.task_update(
        task,
        status="pending",
        session_id=uuid4(),
        result=None,
        error_code=None,
        retry_status="retried",
        delivered_evidence_ids=(),
        delivered_windows={},
        delivered_context_indexes=(),
        role_loaded=False,
        tool_ids=(),
        steps=(),
        step_read_counts=(),
        candidates=(),
        unsupported_features=(),
        validation_errors=(),
    )
    audit.update(task_checkpoint={})
    audit.save()
    audit.work.status = "pending"
    save(row, evolve(state, status=OperationStatus.running, error_code=None))
    event(
        session,
        read(row),
        "audit_task_retry_requested",
        {
            "task_id": str(task_id),
            "previous_session_id": str(previous),
            "budgets_reset": False,
            "successful_tasks_preserved": True,
        },
    )
    session.commit()
    return Envelope(
        data={"task_id": str(task_id), "dispatched": dispatch(operation_id)}
    )


@router.post("/operations/{operation_id}/phase-3/finalize-with-gaps", status_code=202)
def finalize_gaps(
    operation_id: UUID, session=Depends(get_session), storage=Depends(get_storage)
) -> Envelope[dict]:
    row = session.scalar(
        select(Operation).where(Operation.id == str(operation_id)).with_for_update()
    )
    if row is None:
        raise HTTPException(404, "Operation not found.")
    state = read(row)
    if state.status != "paused" or state.error_code != "audit_tasks_incomplete":
        raise HTTPException(409, "Only explicitly failed task gaps may be finalized.")
    try:
        _, audit = require(session, operation_id, storage)
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    if any(t.status in {"running", "pending"} for t in audit.state.tasks):
        raise HTTPException(409, "Pending tasks must run first.")
    if state.model_attempts >= state.request.policy.max_model_attempts:
        raise HTTPException(409, "No remaining model budget for artifact synthesis.")
    audit.update(allow_failed_tasks=True)
    audit.save()
    audit.work.status = "pending"
    save(row, evolve(state, status=OperationStatus.running, error_code=None))
    event(
        session,
        read(row),
        "audit_gap_finalization_requested",
        {"failures_preserved": True, "safe_conclusion": False},
    )
    session.commit()
    return Envelope(
        data={"dispatched": dispatch(operation_id), "failures_preserved": True}
    )
