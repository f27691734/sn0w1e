"""Opt-in R0–R3 API. No legacy candidate compatibility layer."""
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select

from app.db import get_session
from app.schemas import Envelope
from app.storage import get_storage

from .config import require_enabled
from .contracts import Contract, ExecutionEvent, R0Input, SourceEvidence
from .errors import V2Error
from .gateways.repository import LocalRepositoryGateway
from .models import AuditRun, EventRecord, EvidenceRecord, ProfileVersion, MetadataEvidenceRecord, GitHistory, GitCommitRecord
from .service import create_run, read_state
from .state import AuditState
from .recon.contracts import ReconInput, ReconOptions, ReconState, ProjectProfile, MetadataEvidence, GitCommitMetadata
from .recon.service import create_recon_run, summary
from .gateways.metadata import MetadataGateway
from .threat_model.contracts import ThreatModelInput, ThreatModelState, ThreatModel, ThreatContextRequest
from .threat_model.service import create_threat_run
from .threat_model.context import SharedThreatContext, load_profile
from .models import ThreatModelVersion
from .baseline.contracts import BaselineInput, BaselineState, UnitOutput, CoverageFileView, AuditUnitView
from .baseline.service import create_baseline_run
from .baseline.coverage import metrics as coverage_metrics
from .gateways.baseline_model import baseline_model
from .models import CoverageFile, AuditUnit
from .audit.contracts import ProjectAuditState


class RunView(Contract):
    id: UUID
    state: AuditState | ReconState | ThreatModelState | BaselineState | ProjectAuditState
    created_at: datetime
    updated_at: datetime


def enabled():
    try:
        require_enabled()
    except V2Error:
        raise HTTPException(503, "Agent V2 is disabled; V1 remains available.") from None


router = APIRouter(prefix="/api/v1/agent-v2", dependencies=[Depends(enabled)])


def require_run(session, run_id):
    row = session.get(AuditRun, str(run_id))
    if row is None:
        raise HTTPException(404, "V2 run not found.")
    return row


def view(row):
    return RunView(id=row.id, state=read_state(row), created_at=row.created_at, updated_at=row.updated_at)


@router.get("/capabilities")
def capabilities() -> Envelope[dict]:
    return Envelope(data={"engine_version": "v2", "milestone": "R7", "simulation_only": False,
        "audit_available": True, "automatic_dispatch": True, "v1_fallback": True,
        "execution": "celery_or_local_cli", "metadata_only_available": True, "threat_model_available": True,
        "baseline_available": True, "deep_audit_available": True,
        "implemented_stages": ["r0_contract", "recon", "threat_model", "baseline", "investigate", "challenge", "reflection", "report"]})


@router.post("/runs", status_code=201)
def create(request: R0Input, session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[RunView]:
    try:
        row = create_run(session, LocalRepositoryGateway(session, storage), request)
        session.commit()
        return Envelope(data=view(row))
    except V2Error as exc:
        session.rollback()
        raise HTTPException(404 if exc.code == "snapshot_not_found" else 409, exc.code) from None


@router.get("/runs/{run_id}")
def detail(run_id: UUID, session=Depends(get_session)) -> Envelope[RunView]:
    return Envelope(data=view(require_run(session, run_id)))


@router.get("/runs/{run_id}/events")
def events(run_id: UUID, session=Depends(get_session), after: Annotated[int, Query(ge=0)] = 0,
           limit: Annotated[int, Query(ge=1, le=100)] = 100) -> Envelope[list[dict]]:
    require_run(session, run_id)
    rows = session.scalars(select(EventRecord).where(EventRecord.run_id == str(run_id), EventRecord.id > after)
        .order_by(EventRecord.id).limit(limit))
    return Envelope(data=[{"id": row.id, **ExecutionEvent.model_validate(row.payload).model_dump(mode="json")} for row in rows])


@router.get("/runs/{run_id}/evidence")
def evidence(run_id: UUID, session=Depends(get_session), after: UUID | None = None,
             limit: Annotated[int, Query(ge=1, le=100)] = 100) -> Envelope[list[dict]]:
    require_run(session, run_id)
    query = select(EvidenceRecord).where(EvidenceRecord.run_id == str(run_id))
    if after:
        query = query.where(EvidenceRecord.id > str(after))
    rows = session.scalars(query.order_by(EvidenceRecord.id).limit(limit))
    return Envelope(data=[{"id": row.id, **SourceEvidence.model_validate(row.source).model_dump(mode="json")} for row in rows])


@router.post("/recon-runs", status_code=201)
def create_recon(request: ReconInput, session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[RunView]:
    try:
        row = create_recon_run(session, MetadataGateway(session, storage), request)
        session.commit()
        return Envelope(data=view(row))
    except V2Error as exc:
        session.rollback()
        raise HTTPException(404 if exc.code == "snapshot_not_found" else 409, exc.code) from None


@router.post("/scans/{job_id}/recon-runs", status_code=201)
def create_recon_for_scan(job_id: UUID, request: ReconOptions, session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[RunView]:
    try:
        gateway = MetadataGateway(session, storage)
        snapshot = gateway.snapshot_for_scan(job_id)
        row = create_recon_run(session, gateway, ReconInput(snapshot_id=snapshot.snapshot_id, **request.model_dump()))
        session.commit()
        return Envelope(data=view(row))
    except V2Error as exc:
        session.rollback()
        raise HTTPException(404 if exc.code in {"snapshot_not_found", "scan_not_found"} else 409, exc.code) from None


@router.get("/runs/{run_id}/profile")
def profile(run_id: UUID, session=Depends(get_session)) -> Envelope[ProjectProfile]:
    require_run(session, run_id)
    row = session.scalar(select(ProfileVersion).where(ProfileVersion.run_id == str(run_id)))
    if row is None:
        raise HTTPException(409, "Profile is not ready.")
    return Envelope(data=ProjectProfile.model_validate(row.profile))


@router.get("/runs/{run_id}/metadata-evidence")
def metadata_evidence(run_id: UUID, session=Depends(get_session),
                      after: UUID | None = None, limit: Annotated[int, Query(ge=1, le=100)] = 100) -> Envelope[list[dict]]:
    require_run(session, run_id)
    query = select(MetadataEvidenceRecord).where(MetadataEvidenceRecord.run_id == str(run_id))
    if after:
        query = query.where(MetadataEvidenceRecord.id > str(after))
    rows = session.scalars(query.order_by(MetadataEvidenceRecord.id).limit(limit))
    return Envelope(data=[{"id": row.id, **MetadataEvidence.model_validate(row.data).model_dump(mode="json")} for row in rows])


@router.get("/runs/{run_id}/git-history")
def git_history(run_id: UUID, session=Depends(get_session)) -> Envelope[dict]:
    require_run(session, run_id)
    row = session.scalar(select(GitHistory).where(GitHistory.run_id == str(run_id)))
    if row is None:
        raise HTTPException(409, "Git inventory is not ready.")
    return Envelope(data=summary(session, row).model_dump(mode="json"))


@router.get("/runs/{run_id}/git-commits")
def git_commits(run_id: UUID, session=Depends(get_session), after: Annotated[int, Query(ge=0)] = 0,
                limit: Annotated[int, Query(ge=1, le=100)] = 100) -> Envelope[list[dict]]:
    require_run(session, run_id)
    history = session.scalar(select(GitHistory).where(GitHistory.run_id == str(run_id)))
    if history is None:
        raise HTTPException(409, "Git inventory is not ready.")
    rows = session.scalars(select(GitCommitRecord).where(GitCommitRecord.history_id == history.id,
        GitCommitRecord.id > after).order_by(GitCommitRecord.id).limit(limit))
    return Envelope(data=[{"id": row.id, "oid": row.oid, "status": row.status, "error_code": row.error_code,
        "metadata": GitCommitMetadata.model_validate(row.data).model_dump(mode="json") if row.data else None} for row in rows])


@router.post("/threat-model-runs", status_code=201)
def create_threat_model(request: ThreatModelInput, session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[RunView]:
    try:
        row = create_threat_run(session, LocalRepositoryGateway(session, storage), request)
        session.commit()
        return Envelope(data=view(row))
    except V2Error as exc:
        session.rollback()
        raise HTTPException(404 if exc.code == "profile_not_found" else 409, exc.code) from None


@router.get("/profiles/{version_id}")
def pinned_profile(version_id: UUID, session=Depends(get_session)) -> Envelope[ProjectProfile]:
    try:
        return Envelope(data=load_profile(session, version_id))
    except V2Error as exc:
        raise HTTPException(404 if exc.code == "profile_not_found" else 409, exc.code) from None


@router.post("/threat-context")
def shared_threat_context(request: ThreatContextRequest, session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[ThreatModel]:
    try:
        context = SharedThreatContext(session, LocalRepositoryGateway(session, storage))
        return Envelope(data=context.get(request))
    except V2Error as exc:
        raise HTTPException(404 if exc.code == "threat_model_not_found" else 409, exc.code) from None


@router.get("/threat-models/{version_id}")
def threat_model(version_id: UUID, session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[ThreatModel]:
    row = session.get(ThreatModelVersion, str(version_id))
    if row is None:
        raise HTTPException(404, "Threat model not found.")
    return shared_threat_context(ThreatContextRequest(version_id=version_id, snapshot_id=row.snapshot_id,
        profile_version_id=row.profile_id), session, storage)


@router.get("/runs/{run_id}/threat-model")
def model_for_run(run_id: UUID, session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[ThreatModel]:
    require_run(session, run_id)
    row = session.scalar(select(ThreatModelVersion).where(ThreatModelVersion.run_id == str(run_id)))
    if row is None:
        raise HTTPException(409, "Threat model is not ready.")
    return threat_model(UUID(row.id), session, storage)


@router.post("/baseline-runs", status_code=201)
def create_baseline(request: BaselineInput, session=Depends(get_session), storage=Depends(get_storage)) -> Envelope[RunView]:
    try:
        model_gateway = baseline_model(request.execution_mode)
        row = create_baseline_run(session, LocalRepositoryGateway(session, storage), model_gateway, request)
        session.commit()
        return Envelope(data=view(row))
    except V2Error as exc:
        session.rollback()
        status = 404 if exc.code == "threat_model_not_found" else 503 if exc.code == "baseline_model_unconfigured" else 409
        raise HTTPException(status, exc.code) from None


def require_baseline(session, run_id):
    state = read_state(require_run(session, run_id))
    if isinstance(state, ProjectAuditState):
        identifier = state.baseline_run_id
        if identifier is None:
            from .models import AuditTask
            task = session.scalar(select(AuditTask).where(AuditTask.run_id == str(run_id), AuditTask.kind == "baseline"))
            identifier = task.checkpoint.get("child_run_id") if task else None
        if identifier:
            state = read_state(require_run(session, identifier))
    if not isinstance(state, BaselineState):
        raise HTTPException(409, "This is not a baseline run.")
    return state


@router.get("/runs/{run_id}/coverage")
def coverage(run_id: UUID, session=Depends(get_session)) -> Envelope[dict]:
    state = require_baseline(session, run_id)
    return Envelope(data={"initialized": state.initialized, "simulation": state.identity.simulation,
        "metrics": coverage_metrics(session, state).model_dump(mode="json")})


@router.get("/runs/{run_id}/coverage-files")
def coverage_files(run_id: UUID, session=Depends(get_session), after: Annotated[int, Query(ge=-1)] = -1,
                   limit: Annotated[int, Query(ge=1, le=100)] = 100) -> Envelope[list[CoverageFileView]]:
    baseline = require_baseline(session, run_id)
    rows = session.scalars(select(CoverageFile).where(CoverageFile.run_id == str(baseline.run_id), CoverageFile.ordinal > after)
        .order_by(CoverageFile.ordinal).limit(limit))
    return Envelope(data=[CoverageFileView.model_validate({column.name: getattr(row, column.name) for column in CoverageFile.__table__.columns}) for row in rows])


@router.get("/runs/{run_id}/audit-units")
def audit_units(run_id: UUID, file_id: UUID, session=Depends(get_session), after: Annotated[int, Query(ge=-1)] = -1,
                limit: Annotated[int, Query(ge=1, le=100)] = 100) -> Envelope[list[AuditUnitView]]:
    baseline = require_baseline(session, run_id)
    file = session.get(CoverageFile, str(file_id))
    if file is None or file.run_id != str(baseline.run_id):
        raise HTTPException(404, "Coverage file not found in this run.")
    rows = session.scalars(select(AuditUnit).where(AuditUnit.coverage_id == file.id, AuditUnit.ordinal > after)
        .order_by(AuditUnit.ordinal).limit(limit))
    return Envelope(data=[AuditUnitView.model_validate({"id": row.id, "ordinal": row.ordinal, "start_byte": row.start_byte, "end_byte": row.end_byte,
        "status": row.status, "reason": row.reason, "evidence_id": row.evidence_id,
        "result": UnitOutput.model_validate(row.result).model_dump(mode="json") if row.result else None}) for row in rows])


from .audit.api import router as project_router
router.include_router(project_router)
