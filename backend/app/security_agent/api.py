from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from sqlalchemy import select

from app.db import get_session
from app.schemas import Envelope
from app.storage import MAX_UPLOAD_BYTES, UploadError, get_storage

from .core.config import CoreCapabilities
from .core.errors import AgentError
from .core.operation import control, create, read
from .core.state import OperationRequest
from .gateways.model_gateway import configured_model
from .gateways.repository_gateway import RepositoryGateway
from .models import Event, Operation, WorkItem
from .schemas.common import Contract


def enabled():
    import os
    if os.getenv("AUDIT_SECURITY_AGENT_ENABLED", "false").lower() != "true":
        raise HTTPException(503, "Security Agent Core is disabled. This batch is not a complete audit engine.")


router = APIRouter(prefix="/api/v1/security-agent", dependencies=[Depends(enabled)])


def require(session, identifier):
    row = session.get(Operation, str(identifier))
    if row is None:
        raise HTTPException(404, "Operation not found.")
    return row


def dispatch(identifier):
    from .worker import enqueue
    try:
        enqueue(str(identifier))
        return True
    except Exception:
        return False  # The accepted operation remains queued and recoverable.


@router.get("/capabilities")
def capabilities() -> Envelope[CoreCapabilities]:
    return Envelope(data=CoreCapabilities())


@router.post("/operations", status_code=202)
def create_operation(request: OperationRequest, session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[dict]:
    try:
        model = configured_model(request.execution_mode, request.policy)
        row = create(session, RepositoryGateway(session, storage), model, request)
        session.commit()
    except AgentError as exc:
        session.rollback()
        raise HTTPException(404 if exc.code == "snapshot_not_found" else 409, exc.code) from None
    return Envelope(data={"id": row.id, "state": read(row).model_dump(mode="json"), "dispatched": dispatch(row.id)})


@router.post("/uploads", status_code=202)
def upload(archive: Annotated[UploadFile, File()], project_name: Annotated[str, Form(min_length=1, max_length=120)],
        execution_mode: Annotated[Literal["simulation", "model"], Form()] = "simulation",
        trace_enabled: Annotated[bool, Form()] = False,
        session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[dict]:
    if (not archive.filename or not archive.filename.lower().endswith(".zip") or not project_name.strip()
            or any(ord(char) < 32 for char in project_name)):
        raise HTTPException(422, "A ZIP and valid project name are required.")
    if archive.size is not None and archive.size > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "ZIP exceeds 32 MiB.")
    stored = None
    try:
        from .core.config import ExecutionPolicy
        policy = ExecutionPolicy(trace_enabled=trace_enabled)
        model = configured_model(execution_mode, policy)
        stored = storage.save(archive.file)
        repository = RepositoryGateway(session, storage)
        snapshot = repository.accept_upload(stored, project_name.strip())
        request = OperationRequest(snapshot_id=snapshot.id, execution_mode=execution_mode, policy=policy)
        row = create(session, repository, model, request)
        session.commit()
    except Exception as exc:
        session.rollback()
        if stored:
            storage.delete(stored.key)
        code = exc.code if isinstance(exc, AgentError) else "upload_invalid"
        raise HTTPException(422 if isinstance(exc, UploadError) else 409, code) from None
    return Envelope(data={"id": row.id, "snapshot_id": str(snapshot.id), "state": read(row).model_dump(mode="json"),
        "dispatched": dispatch(row.id), "requires_static_scan": False})


@router.get("/operations/{operation_id}")
def detail(operation_id: UUID, response: Response, session=Depends(get_session)) -> Envelope[dict]:
    row = require(session, operation_id)
    work = session.scalar(select(WorkItem).where(WorkItem.operation_id == row.id, WorkItem.phase == int(read(row).phase)))
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data={"id": row.id, "state": read(row).model_dump(mode="json"),
        "work": {"id": work.id, "status": work.status, "generation": work.generation,
            "has_checkpoint": bool(work.checkpoint), "active_seconds": work.active_seconds},
        "stage_completed": False, "artifact_engine_available": False})


class Control(Contract):
    action: Literal["pause", "resume", "cancel"]


@router.post("/operations/{operation_id}/control")
def manage(operation_id: UUID, request: Control, session=Depends(get_session)) -> Envelope[dict]:
    require(session, operation_id)
    try:
        row = control(session, operation_id, request.action)
        session.commit()
    except AgentError as exc:
        session.rollback()
        raise HTTPException(409, exc.code) from None
    if request.action == "resume":
        dispatch(row.id)
    return Envelope(data=read(row).model_dump(mode="json"))


@router.post("/operations/{operation_id}/recover", status_code=202)
def recover(operation_id: UUID, session=Depends(get_session)) -> Envelope[dict]:
    row = require(session, operation_id)
    if row.status not in {"queued", "running"}:
        raise HTTPException(409, "Only queued/running operations can be dispatched.")
    return Envelope(data={"dispatched": dispatch(row.id)})


def event_page(operation_id, response, session, after, limit, private):
    state = read(require(session, operation_id))
    if private and not state.request.policy.trace_enabled:
        raise HTTPException(409, "Model conversation recording was not enabled for this operation.")
    rows = session.scalars(select(Event).where(Event.operation_id == str(operation_id), Event.private == private,
        Event.id > after).order_by(Event.id).limit(limit + 1)).all()
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data={"entries": [{"id": row.id, "phase": row.phase, "session_id": row.session_id,
        "kind": row.kind, "simulation": row.simulation, "payload": row.payload, "created_at": row.created_at} for row in rows[:limit]],
        "next_after": rows[limit - 1].id if len(rows) > limit else None, "trace_truncated": state.trace_truncated})


@router.get("/operations/{operation_id}/events")
def events(operation_id: UUID, response: Response, session=Depends(get_session),
        after: Annotated[int, Query(ge=0)] = 0, limit: Annotated[int, Query(ge=1, le=100)] = 50):
    return event_page(operation_id, response, session, after, limit, False)


@router.get("/operations/{operation_id}/trace")
def trace(operation_id: UUID, response: Response, session=Depends(get_session),
        after: Annotated[int, Query(ge=0)] = 0, limit: Annotated[int, Query(ge=1, le=100)] = 20):
    return event_page(operation_id, response, session, after, limit, True)
