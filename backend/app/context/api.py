from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..db import get_session
from ..models import CodeFile, CodeRelation, CodeSymbol, Finding, ScanJob
from ..schemas import Envelope
from ..storage import LocalStorage, get_storage
from .schemas import ContextRequest, ContextResponse, FlowView, RelationView, SymbolView
from .service import (
    list_flows, relation_query, relation_view, render_context,
    require_symbol, symbol_query, symbol_view,
)

router = APIRouter(prefix="/api/v1/scans")
Db = Annotated[Session, Depends(get_session)]
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0)]


def require_scan(session: Session, identifier: UUID):
    job = session.get(ScanJob, str(identifier))
    if job is None:
        raise HTTPException(404, "Scan not found.")
    return job


@router.get("/{job_id}/symbols")
def symbols(
    job_id: UUID, session: Db, limit: Limit = 30, offset: Offset = 0,
    q: Annotated[str | None, Query(max_length=120, pattern=r"^[^\x00]*$")] = None,
    file_path: Annotated[str | None, Query(max_length=512, pattern=r"^[^\x00]+$")] = None,
    kind: Literal["module", "class", "struct", "interface", "enum", "function", "method"] | None = None,
) -> Envelope[list[SymbolView]]:
    job = require_scan(session, job_id)
    query = symbol_query(job.snapshot_id)
    if q:
        query = query.where(CodeSymbol.qualified_name.icontains(q, autoescape=True))
    if file_path:
        query = query.where(CodeFile.file_path == file_path)
    if kind:
        query = query.where(CodeSymbol.kind == kind)
    rows = session.execute(query.order_by(CodeFile.file_path, CodeSymbol.line, CodeSymbol.start_byte).offset(offset).limit(limit))
    return Envelope(data=[symbol_view(item, path) for item, path in rows])


@router.get("/{job_id}/symbols/{symbol_id}")
def symbol(job_id: UUID, symbol_id: UUID, session: Db) -> Envelope[SymbolView]:
    job = require_scan(session, job_id)
    return Envelope(data=symbol_view(*require_symbol(session, job.snapshot_id, str(symbol_id))))


@router.get("/{job_id}/relations")
def relations(
    job_id: UUID, session: Db, limit: Limit = 50, offset: Offset = 0,
    symbol_id: UUID | None = None,
    direction: Literal["outgoing", "incoming", "both"] = "outgoing",
    kind: Literal["call", "reference", "import", "assignment"] | None = None,
    security_role: Literal["source", "sink", "sanitizer"] | None = None,
) -> Envelope[list[RelationView]]:
    job = require_scan(session, job_id)
    query = relation_query(job.snapshot_id)
    if symbol_id:
        key = str(symbol_id)
        require_symbol(session, job.snapshot_id, key)
        conditions = []
        if direction in {"outgoing", "both"}:
            conditions.append(CodeRelation.source_id == key)
        if direction in {"incoming", "both"}:
            conditions.append(CodeRelation.target_id == key)
        query = query.where(or_(*conditions))
    if kind:
        query = query.where(CodeRelation.kind == kind)
    if security_role:
        query = query.where(CodeRelation.security_role == security_role)
    rows = session.execute(query.order_by(CodeFile.file_path, CodeRelation.line, CodeRelation.column).offset(offset).limit(limit))
    return Envelope(data=[relation_view(item, path) for item, path in rows])


@router.get("/{job_id}/flows")
def flows(
    job_id: UUID, session: Db, symbol_id: UUID | None = None, finding_id: UUID | None = None,
    limit: Limit = 20, offset: Offset = 0,
) -> Envelope[list[FlowView]]:
    job = require_scan(session, job_id)
    finding = None
    if finding_id:
        finding = session.scalar(select(Finding).where(Finding.id == str(finding_id), Finding.job_id == job.id))
        if finding is None:
            raise HTTPException(404, "Finding not found in this scan.")
    return Envelope(data=list_flows(session, job.snapshot_id, str(symbol_id) if symbol_id else None, offset, limit, finding))


@router.post("/{job_id}/context")
def context(
    job_id: UUID, request: ContextRequest, session: Db,
    storage: Annotated[LocalStorage, Depends(get_storage)],
) -> Envelope[ContextResponse]:
    job = require_scan(session, job_id)
    return Envelope(data=render_context(session, job, request, storage))
