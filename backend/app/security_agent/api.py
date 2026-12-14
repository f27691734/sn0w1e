import logging
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from sqlalchemy import select,func
from sqlalchemy.exc import SQLAlchemyError

from app.access import Actor, allowed_operations
from app.db import get_session
from app.schemas import Envelope
from app.storage import MAX_UPLOAD_BYTES, UploadError, get_storage

from .core.config import CoreCapabilities
from .core.errors import AgentError, storage_error_code
from .core.operation import control, create, read
from .core.state import OperationRequest
from .core.synthesis_retry import MODEL_FAILURES, available
from .gateways.model_gateway import configured_model
from .gateways.repository_gateway import RepositoryGateway
from .models import ArtifactRecord, Event, ManifestRecord, Operation, WorkItem
from .schemas.common import Contract


def enabled():
    import os
    if os.getenv("AUDIT_SECURITY_AGENT_ENABLED", "true").lower() != "true":
        raise HTTPException(503, "Security Agent is disabled.")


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


@router.get("/operations")
def list_operations(response: Response, actor: Actor, session=Depends(get_session),
        offset: Annotated[int,Query(ge=0)]=0, limit: Annotated[int,Query(ge=1,le=100)]=20,
        q: Annotated[str, Query(max_length=120)]="", status: Annotated[str, Query(max_length=40)]="") -> Envelope[list[dict]]:
    from .gateways.repository_gateway import named_operations, project_matches
    query = allowed_operations(named_operations(Operation), actor)
    if q:
        if "\x00" in q:
            raise HTTPException(422, "Invalid project query.")
        query = query.where(project_matches(q) | Operation.id.icontains(q, autoescape=True))
    if status:
        query = query.where(Operation.status == status)
    rows = session.execute(query.order_by(Operation.created_at.desc(), Operation.id).offset(offset).limit(limit))
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data=[{"id":row.id, "project_name":name, "created_at":row.created_at,
        "updated_at":row.updated_at, "state":read(row).model_dump(mode="json")} for row,name in rows])


@router.post("/operations", status_code=202)
def create_operation(request: OperationRequest, actor: Actor, session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[dict]:
    if actor and request.policy.trace_enabled and not actor.trace:
        raise HTTPException(403, "无模型对话记录权限。")
    try:
        model = configured_model(request.execution_mode, request.policy)
        row = create(session, RepositoryGateway(session, storage), model, request)
        session.commit()
    except AgentError as exc:
        session.rollback()
        raise HTTPException(404 if exc.code == "snapshot_not_found" else 409, exc.code) from None
    return Envelope(data={"id": row.id, "state": read(row).model_dump(mode="json"), "dispatched": dispatch(row.id)})


@router.post("/uploads", status_code=202)
def upload(actor: Actor, archive: Annotated[UploadFile, File()], project_name: Annotated[str, Form(min_length=1, max_length=120)],
        execution_mode: Annotated[Literal["simulation", "model"], Form()] = "simulation",
        trace_enabled: Annotated[bool, Form()] = False,
        execution_scope: Annotated[Literal["information_collection","threat_surface","full_audit"],Form()] = "full_audit",
        auxiliary_static: Annotated[bool,Form()] = True,
        session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[dict]:
    if (not archive.filename or not archive.filename.lower().endswith(".zip") or not project_name.strip()
            or any(ord(char) < 32 for char in project_name)):
        raise HTTPException(422, "A ZIP and valid project name are required.")
    if archive.size is not None and archive.size > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "ZIP exceeds 32 MiB.")
    if actor and trace_enabled and not actor.trace:
        raise HTTPException(403, "无模型对话记录权限。")
    stored = None
    try:
        from .core.config import ExecutionPolicy
        policy = ExecutionPolicy(trace_enabled=trace_enabled,max_output_tokens=8000,max_model_attempts=4096,max_iterations=128,context_bytes=128000,auxiliary_static=auxiliary_static)
        model = configured_model(execution_mode, policy)
        stored = storage.save(archive.file)
        repository = RepositoryGateway(session, storage)
        snapshot = repository.accept_upload(stored, project_name.strip())
        request = OperationRequest(snapshot_id=snapshot.id, execution_mode=execution_mode, execution_kind=execution_scope, task_description="按当前阶段依次完成项目信息收集、威胁面分析及静态代码调查；结果仅作为人工复核候选。", policy=policy)
        row = create(session, repository, model, request)
        if actor:
            from .observability.events import event
            event(session, read(row), "operation_owner", {"operator": actor.name})
        session.commit()
    except Exception as exc:
        session.rollback()
        if stored:
            try:
                storage.delete(stored.key)
            except OSError as cleanup:
                logging.getLogger(__name__).warning("Upload cleanup failed errno=%s", cleanup.errno)
        if isinstance(exc, UploadError):
            raise HTTPException(422, "upload_invalid") from None
        if isinstance(exc, AgentError):
            raise HTTPException(409, exc.code) from None
        if isinstance(exc, OSError):
            code = storage_error_code(exc)
            raise HTTPException(507 if code == "storage_capacity_exhausted" else 503, code) from None
        if isinstance(exc, SQLAlchemyError):
            raise HTTPException(503, "database_operation_failed") from None
        raise
    return Envelope(data={"id": row.id, "snapshot_id": str(snapshot.id), "state": read(row).model_dump(mode="json"),
        "dispatched": dispatch(row.id), "requires_static_scan": False})


def _last_model_failure(session, work):
    if work is None:
        return None
    last = session.scalar(select(Event).where(
        Event.operation_id == work.operation_id, Event.session_id == work.session_id,
        Event.kind.in_(("model_call_failed", "model_turn_returned", "context_measured",
                        "recon_synthesis_retry_requested", "synthesis_retry_requested")),
        Event.private.is_(False),
    ).order_by(Event.id.desc()).limit(1))
    return last.payload if last and last.kind == "model_call_failed" else None


@router.get("/operations/{operation_id}")
def detail(operation_id: UUID, response: Response, session=Depends(get_session)) -> Envelope[dict]:
    row = require(session, operation_id)
    state = read(row)
    work = session.scalar(select(WorkItem).where(WorkItem.operation_id == row.id, WorkItem.phase == int(state.phase)))
    response.headers["Cache-Control"] = "no-store"
    completed = state.status in {"phase_1_completed", "phase_2_completed", "phase_3_completed", "phase_3_completed_with_gaps"}
    failure = _last_model_failure(session, work) if state.error_code in MODEL_FAILURES else None
    submission_failure = None
    if work and state.error_code == "stage_submission_invalid":
        submission_failure = session.scalar(select(Event.payload).where(
            Event.operation_id == row.id, Event.session_id == work.session_id,
            Event.kind == "stage_submission_rejected", Event.private.is_(False),
        ).order_by(Event.id.desc()).limit(1))
    budget = session.scalar(select(Event).where(
        Event.operation_id == row.id, Event.phase == int(state.phase),
        (Event.kind == "context_measured") | (
            (Event.kind == "model_call_failed") & (Event.payload["cause"].as_string() == "context_limit")
        ),
        Event.private.is_(False),
    ).order_by(Event.id.desc()).limit(1))
    latest = session.scalar(select(Event).where(
        Event.operation_id == row.id, Event.phase == int(state.phase), Event.private.is_(False),
    ).order_by(Event.id.desc()).limit(1))
    activity = None
    if latest:
        activity = {"kind": latest.kind, "created_at": latest.created_at}
        if latest.kind == "model_stream_progress":
            activity.update(latest.payload)
    return Envelope(data={"id": row.id, "state": state.model_dump(mode="json"),
        "activity": activity,
        "coverage_ready": bool(work.audit_state.get("input_ref")) if int(state.phase)==3 else False,
        "profile_saved": bool(work.recon_state.get("profile")) if int(state.phase) == 1 else None,
        "context_usage": budget.payload if budget and "total_bytes" in budget.payload else None,
        "submission_failure": submission_failure,
        "can_retry_synthesis": available(state, work, failure), "model_failure": failure,
        "work": {"id": work.id, "status": work.status, "generation": work.generation,
            "has_checkpoint": bool(work.checkpoint), "active_seconds": work.active_seconds,
            "recoveries": work.recoveries,
            "artifact_repair_count": work.artifact_state.get("repair_count", 0),
            "artifact_errors": work.artifact_state.get("issues", [])},
        "stage_completed": completed, "vulnerability_audit_performed": completed and int(state.phase)==3 and not state.identity.simulation,
        "recon_tasks": {"total": len(work.recon_state.get("tasks", [])), "complete": len(work.recon_state.get("completed_task_ids", [])),
            "failed": sum(t["status"] == "failed" for t in work.recon_state.get("tasks", []))},
        "threat_tasks": {"total":len(work.threat_state.get("tasks",[])),
            "complete":sum(t["status"]=="complete" for t in work.threat_state.get("tasks",[])),
            "failed":sum(t["status"]=="failed" for t in work.threat_state.get("tasks",[]))},
        "artifact_engine_available": state.artifact_contract_hash is not None,
        "artifact_contract_validated": state.artifact_manifest_id is not None})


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


@router.post("/operations/{operation_id}/retry-synthesis", status_code=202)
def retry_synthesis(operation_id: UUID, session=Depends(get_session)) -> Envelope[dict]:
    from .core.operation import save
    from .core.state import evolve, OperationStatus
    from .observability.events import event

    row = session.scalar(select(Operation).where(Operation.id == str(operation_id)).with_for_update())
    if row is None:
        raise HTTPException(404, "Operation not found.")
    state = read(row)
    work = session.scalar(select(WorkItem).where(
        WorkItem.operation_id == row.id, WorkItem.phase == int(state.phase),
    ).with_for_update())
    if not available(state, work, _last_model_failure(session, work)):
        raise HTTPException(409, "Only eligible main-session failures after completed tasks can resume within the original budgets.")
    try:
        model = configured_model(state.request.execution_mode, state.request.policy)
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    if model.identity.configuration_hash != state.identity.configuration_hash:
        raise HTTPException(409, "Model configuration changed; restore the original configuration first.")
    work.status, work.owner, work.lease_until = "pending", None, None
    work.generation += 1
    save(row, evolve(state, status=OperationStatus.running, error_code=None))
    event(session, read(row), "recon_synthesis_retry_requested" if int(state.phase) == 1 else "synthesis_retry_requested", {
        "checkpoint_preserved": True, "completed_tasks_preserved": True, "budgets_reset": False,
    })
    session.commit()
    return Envelope(data={"dispatched": dispatch(operation_id), "completed_tasks_preserved": True})


@router.post("/operations/{operation_id}/recover", status_code=202)
def recover(operation_id: UUID, session=Depends(get_session)) -> Envelope[dict]:
    row = require(session, operation_id)
    if row.status not in {"queued", "running"}:
        raise HTTPException(409, "Only queued/running operations can be dispatched.")
    return Envelope(data={"dispatched": dispatch(row.id)})


def event_page(operation_id, response, session, after, limit, private, *, latest=False, before=None):
    state = read(require(session, operation_id))
    if private and not state.request.policy.trace_enabled:
        raise HTTPException(409, "Model conversation recording was not enabled for this operation.")
    query = select(Event).where(
        Event.operation_id == str(operation_id), Event.private == private, Event.id > after
    )
    if before is not None:
        if not latest or after:
            raise HTTPException(422, "Use before with latest=true and no after cursor.")
        query = query.where(Event.id < before)
    rows = session.scalars(query.order_by(Event.id.desc() if latest else Event.id).limit(limit + 1)).all()
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data={"entries": [{"id": row.id, "phase": row.phase, "session_id": row.session_id,
        "kind": row.kind, "simulation": row.simulation, "payload": row.payload, "created_at": row.created_at} for row in rows[:limit]],
        "next_after": rows[limit - 1].id if not latest and len(rows) > limit else None,
        "next_before": rows[limit - 1].id if latest and len(rows) > limit else None, "trace_truncated": state.trace_truncated})


@router.get("/operations/{operation_id}/events")
def events(operation_id: UUID, response: Response, session=Depends(get_session),
        after: Annotated[int, Query(ge=0)] = 0, limit: Annotated[int, Query(ge=1, le=100)] = 50,
        latest: bool = False, before: Annotated[int | None, Query(gt=0)] = None):
    return event_page(operation_id, response, session, after, limit, False, latest=latest, before=before)


@router.get("/operations/{operation_id}/trace")
def trace(operation_id: UUID, response: Response, session=Depends(get_session),
        after: Annotated[int, Query(ge=0)] = 0, limit: Annotated[int, Query(ge=1, le=100)] = 20,
        latest: bool = False, before: Annotated[int | None, Query(gt=0)] = None):
    return event_page(operation_id, response, session, after, limit, True, latest=latest, before=before)


@router.get("/operations/{operation_id}/artifacts")
def artifacts(operation_id: UUID, response: Response, session=Depends(get_session),
        after: UUID | None = None, limit: Annotated[int, Query(ge=1, le=100)] = 50, latest: Annotated[bool,Query()] = False) -> Envelope[dict]:
    require(session, operation_id)
    query = select(ArtifactRecord).where(ArtifactRecord.operation_id == str(operation_id))
    if latest:
        newest=select(ArtifactRecord.phase,ArtifactRecord.path,func.max(ArtifactRecord.revision).label('revision')).where(ArtifactRecord.operation_id==str(operation_id)).group_by(ArtifactRecord.phase,ArtifactRecord.path).subquery()
        query=query.join(newest,(ArtifactRecord.phase==newest.c.phase)&(ArtifactRecord.path==newest.c.path)&(ArtifactRecord.revision==newest.c.revision))
    if after:
        query = query.where(ArtifactRecord.id > str(after))
    rows = session.scalars(query.order_by(ArtifactRecord.id).limit(limit + 1)).all()
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data={"entries": [{"id": row.id, "phase": row.phase, "path": row.path, "revision": row.revision,
        "status": row.status, "content_hash": row.content_hash, "size_bytes": row.size_bytes,
        "metadata": row.metadata_json, "errors": row.errors, "reference_ids": row.reference_ids} for row in rows[:limit]],
        "next_after": rows[limit - 1].id if len(rows) > limit else None})


@router.get("/operations/{operation_id}/artifacts/{artifact_id}")
def artifact_content(operation_id: UUID, artifact_id: UUID, response: Response, session=Depends(get_session)) -> Envelope[dict]:
    from .artifacts.store import ArtifactStore
    require(session, operation_id)
    row = session.get(ArtifactRecord, str(artifact_id))
    if row is None or row.operation_id != str(operation_id):
        raise HTTPException(404, "Artifact not found in this operation.")
    try:
        markdown = ArtifactStore().read(row).decode()
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data={"id": row.id, "path": row.path, "status": row.status,
        "markdown": markdown, "metadata": row.metadata_json, "errors": row.errors})


@router.get("/operations/{operation_id}/manifest")
def artifact_manifest(operation_id: UUID, response: Response, phase: Annotated[int|None, Query(ge=1,le=3)]=None, session=Depends(get_session)) -> Envelope[dict]:
    from .artifacts.manifest import StageCompletionGate
    from .artifacts.store import ArtifactStore
    state = read(require(session, operation_id))
    if phase is not None:
        record=session.scalar(select(ManifestRecord).where(ManifestRecord.operation_id==str(operation_id),ManifestRecord.phase==phase))
        state=state.model_copy(update={"artifact_manifest_id":UUID(record.id) if record else None})
    if state.artifact_manifest_id is None:
        raise HTTPException(409, "No complete validated artifact manifest is available.")
    try:
        manifest = StageCompletionGate(session, ArtifactStore()).verify(state.artifact_manifest_id, state)
    except AgentError as exc:
        raise HTTPException(409, exc.code) from None
    work=session.get(WorkItem,session.get(ManifestRecord,str(manifest.id)).work_id)
    completed=work.status in {"phase_1_completed","phase_2_completed","phase_3_completed","phase_3_completed_with_gaps"}
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data={"manifest": manifest.model_dump(mode="json"), "stage_completed": completed,
        "validation_scope": "artifact_contract", "product_audit_performed": False})


def recon_workspace(session,operation_id):
    from .artifacts.store import ArtifactStore
    from .artifacts.workspace import ArtifactWorkspace
    from .core.skill_loader import SkillLoader
    from .phase1.workspace import ReconWorkspace
    state=read(require(session,operation_id))
    if state.request.execution_kind not in {'information_collection','threat_surface','full_audit'}:raise HTTPException(409,'Not a Phase 1 operation.')
    work=session.scalar(select(WorkItem).where(WorkItem.operation_id==str(operation_id),WorkItem.phase==1))
    if not work.recon_state:raise HTTPException(409,'Metadata collection has not started.')
    from .gateways.threat_gateway import phase_one_scope
    state,work=phase_one_scope(session,state)
    return ReconWorkspace(ArtifactWorkspace(session,ArtifactStore(),state,work,SkillLoader()),None)


@router.get('/operations/{operation_id}/phase-1')
def project_profile(operation_id:UUID,response:Response,session=Depends(get_session)) -> Envelope[dict]:
    try:
        recon=recon_workspace(session,operation_id);cache=recon.cache()
    except AgentError as exc:raise HTTPException(409,exc.code) from None
    response.headers['Cache-Control']='no-store'
    return Envelope(data={'summary':cache['summary'],'history':cache['history'],
        'project_profile':recon.state.profile.model_dump(mode='json') if recon.state.profile else None,
        'stage_completed':recon.state.phase_completed,'vulnerability_audit_performed':False,
        'simulation':recon.operation.identity.simulation})


@router.get('/operations/{operation_id}/phase-1/tasks')
def recon_tasks(operation_id:UUID,response:Response,session=Depends(get_session),
        cursor:Annotated[int,Query(ge=0)]=0,limit:Annotated[int,Query(ge=1,le=50)]=20,
        status:Annotated[Literal['pending','running','complete','failed']|None,Query()]=None) -> Envelope[dict]:
    recon=recon_workspace(session,operation_id)
    rows=[task for task in recon.state.tasks if status is None or task.status==status]
    response.headers['Cache-Control']='no-store'
    return Envelope(data={'items':[task.model_dump(mode='json') for task in rows[cursor:cursor+limit]],
        'total':len(rows),'next_cursor':cursor+limit if cursor+limit<len(rows) else None})


@router.get('/operations/{operation_id}/phase-1/files')
def recon_files(operation_id:UUID,response:Response,session=Depends(get_session),
        cursor:Annotated[int,Query(ge=0)]=0,limit:Annotated[int,Query(ge=1,le=100)]=50) -> Envelope[dict]:
    try:
        recon=recon_workspace(session,operation_id);files=recon.cache()['files']
    except AgentError as exc:raise HTTPException(409,exc.code) from None
    response.headers['Cache-Control']='no-store'
    return Envelope(data={'items':files[cursor:cursor+limit],'total':len(files),
        'next_cursor':cursor+limit if cursor+limit<len(files) else None})


@router.post('/operations/{operation_id}/phase-1/tasks/{task_id}/retry',status_code=202)
def retry_recon_task(operation_id:UUID,task_id:UUID,session=Depends(get_session)) -> Envelope[dict]:
    from .core.operation import save
    from .core.state import evolve,OperationStatus
    from .observability.events import event
    # Reuse the same operation lock as cancellation/admission. Only the named
    # failed task is reset; completed tasks, original events and budgets survive.
    row=session.scalar(select(Operation).where(Operation.id==str(operation_id)).with_for_update())
    if row is None:raise HTTPException(404,'Operation not found.')
    state=read(row)
    if state.status!='paused' or state.error_code!='recon_tasks_incomplete':raise HTTPException(409,'Retry requires a paused task failure.')
    recon=recon_workspace(session,operation_id)
    task=next((t for t in recon.state.tasks if t.task_id==task_id),None)
    if task is None:raise HTTPException(404,'Task not found in this operation.')
    if task.status!='failed':raise HTTPException(409,'Only a failed task may be retried.')
    from uuid import uuid4
    previous_session=task.session_id
    recon.task_update(task,status='pending',session_id=uuid4(),error_code=None,validation_errors=(),repair_attempts=0)
    recon.update(delivered_fact_indexes=tuple(index for index in recon.state.delivered_fact_indexes if not task.first<=index<task.end))
    recon.save();recon.work.status='pending';recon.work.checkpoint={}
    save(row,evolve(state,status=OperationStatus.running,error_code=None))
    event(session,read(row),'recon_task_retry_requested',{'task_id':str(task_id),'previous_session_id':str(previous_session),
        'budgets_reset':False,'completed_tasks_preserved':True})
    session.commit()
    return Envelope(data={'task_id':str(task_id),'dispatched':dispatch(operation_id)})


@router.post('/operations/{operation_id}/phase-2',status_code=202)
def start_threat_surface(operation_id:UUID,session=Depends(get_session)) -> Envelope[dict]:
    from .artifacts.store import ArtifactStore
    from .phase2.transition import begin_phase_two
    try:
        row=begin_phase_two(session,operation_id,ArtifactStore())
        session.commit()
    except AgentError as exc:
        session.rollback()
        raise HTTPException(409,exc.code) from None
    return Envelope(data={'id':row.id,'state':read(row).model_dump(mode='json'),'dispatched':dispatch(row.id)})


def threat_workspace(session,operation_id):
    from .artifacts.store import ArtifactStore
    from .artifacts.workspace import ArtifactWorkspace
    from .core.skill_loader import SkillLoader
    from .phase2.workspace import ThreatWorkspace
    state=read(require(session,operation_id))
    if int(state.phase) not in {2,3}:raise HTTPException(409,'Phase 2 has not started.')
    if int(state.phase)==3:
        from .gateways.code_gateway import phase_two_scope
        state,_=phase_two_scope(session,state)
    work=session.scalar(select(WorkItem).where(WorkItem.operation_id==str(operation_id),WorkItem.phase==2))
    if not work or not work.threat_state:raise HTTPException(409,'Threat inputs have not been prepared.')
    return ThreatWorkspace(ArtifactWorkspace(session,ArtifactStore(),state,work,SkillLoader()),SkillLoader())


@router.get('/operations/{operation_id}/phase-2')
def threat_surface(operation_id:UUID,response:Response,session=Depends(get_session)) -> Envelope[dict]:
    try:
        threat=threat_workspace(session,operation_id)
        model=threat.published_model().model_dump(mode='json') if threat.state.model_ref else None
    except AgentError as exc:raise HTTPException(409,exc.code) from None
    response.headers['Cache-Control']='no-store'
    return Envelope(data={'context':threat.state.context.model_dump(mode='json') if threat.state.context else None,
        'context_version':str(threat.state.context_version) if threat.state.context_version else None,
        'model':model,'interfaces':len(threat.inputs().interfaces),'stage_completed':threat.state.phase_completed,
        'simulation':threat.operation.identity.simulation,'vulnerability_audit_performed':False})


@router.get('/operations/{operation_id}/phase-2/tasks')
def threat_tasks(operation_id:UUID,response:Response,session=Depends(get_session),
        cursor:Annotated[int,Query(ge=0)]=0,limit:Annotated[int,Query(ge=1,le=50)]=20, failed_only: bool = False) -> Envelope[dict]:
    try:threat=threat_workspace(session,operation_id)
    except AgentError as exc:raise HTTPException(409,exc.code) from None
    response.headers['Cache-Control']='no-store'
    tasks = [task for task in threat.state.tasks if not failed_only or task.status == "failed"]
    return Envelope(data={"items": [task.model_dump(mode="json") for task in tasks[cursor:cursor+limit]],
        "total":len(tasks), "next_cursor":cursor+limit if cursor+limit<len(tasks) else None})


@router.get('/operations/{operation_id}/phase-2/evidence/{evidence_id}')
def threat_evidence(operation_id:UUID,evidence_id:UUID,response:Response,session=Depends(get_session)) -> Envelope[dict]:
    try:
        record=threat_workspace(session,operation_id).evidence.get(evidence_id)
    except AgentError as exc:raise HTTPException(409,exc.code) from None
    response.headers['Cache-Control']='no-store'
    return Envelope(data=record.model_dump(mode='json'))


@router.post('/operations/{operation_id}/phase-2/tasks/{task_id}/retry',status_code=202)
def retry_threat_task(operation_id:UUID,task_id:UUID,session=Depends(get_session)) -> Envelope[dict]:
    from uuid import uuid4
    from .core.operation import save
    from .core.state import evolve,OperationStatus
    from .observability.events import event
    row=session.scalar(select(Operation).where(Operation.id==str(operation_id)).with_for_update())
    if row is None:raise HTTPException(404,'Operation not found.')
    state=read(row)
    if state.status!='paused' or state.error_code!='threat_tasks_incomplete':raise HTTPException(409,'Retry requires paused task failure.')
    threat=threat_workspace(session,operation_id)
    task=next((task for task in threat.state.tasks if task.id==task_id),None)
    if task is None:raise HTTPException(404,'Task not found in this operation.')
    if task.status!='failed':raise HTTPException(409,'Only a failed task may be retried.')
    previous=task.session_id
    threat.task_update(task,status='pending',session_id=uuid4(),result=None,error_code=None,validation_errors=(),
        delivered_evidence_ids=(),delivered_interface_ids=(),delivered_context_indexes=(),context_read=False)
    threat.update(task_checkpoint={})
    threat.save();threat.work.status='pending'
    save(row,evolve(state,status=OperationStatus.running,error_code=None))
    event(session,read(row),'threat_task_retry_requested',{'task_id':str(task_id),'previous_session_id':str(previous),'budgets_reset':False})
    session.commit()
    return Envelope(data={'task_id':str(task_id),'dispatched':dispatch(operation_id)})


from .phase3.api import router as phase3_router
router.include_router(phase3_router)
