"""Read the existing structural index; never invoke a parser/scanner/flow solver."""
import re
from uuid import UUID, uuid5

from sqlalchemy import func, select, or_

from app.models import CodeFile, CodeRelation, CodeSymbol, ScanJob

from ..errors import V2Error
from ..threat_model.contracts import SecurityIndexPage, SecurityObservation


def input_kind(name, resolution):
    lowered = name.lower()
    if "getenv" in lowered or "environ" in lowered:
        return "environment"
    if resolution == "entry_parameter":
        return "framework_parameter"
    if any(part in lowered for part in ("request", "getparameter", "formvalue", ".args", ".getheader", ".query")):
        return "request_api"
    if lowered.split(".")[-1] in {"input", "read", "recv", "fgets", "gets", "scanf", "getline"}:
        return "process_input"
    return "unknown"


class SecurityIndexGateway:
    def __init__(self, session):
        self.session = session
        self._catalogs = {}

    def page(self, snapshot_id: UUID, after: UUID | None = None, limit=100) -> SecurityIndexPage:
        if not 1 <= limit <= 100:
            raise V2Error("index_page_size_invalid")
        if snapshot_id not in self._catalogs:
            self._catalogs[snapshot_id] = self._catalog(snapshot_id)
        catalog, limitations = self._catalogs[snapshot_id]
        remaining = [item for item in catalog if after is None or str(item.id) > str(after)]
        page = remaining[:limit]
        return SecurityIndexPage(snapshot_id=snapshot_id, observations=page, total=len(catalog),
            next_cursor=page[-1].id if len(remaining) > limit else None, limitations=limitations)

    def _catalog(self, snapshot_id):
        snapshot = str(snapshot_id)
        limitations = []
        symbols = self.session.scalar(select(func.count()).select_from(CodeSymbol).where(CodeSymbol.snapshot_id == snapshot))
        if not symbols:
            limitations.append("structural_index_unavailable")
        job = self.session.scalar(select(ScanJob).where(ScanJob.snapshot_id == snapshot, ScanJob.scanner == "static")
            .order_by(ScanJob.created_at.desc(), ScanJob.id).limit(1))
        if job is not None and job.context_status != "indexed":
            limitations.append("structural_index_partial")
        incomplete = self.session.scalar(select(func.count()).select_from(CodeFile).where(CodeFile.snapshot_id == snapshot,
            CodeFile.language.in_(["Python", "Java", "C", "C++", "Go"]), CodeFile.parse_status != "parsed"))
        if incomplete:
            limitations.append("source_files_not_fully_indexed")
        base = (select(CodeRelation, CodeFile.language).join(CodeFile, CodeRelation.file_id == CodeFile.id)
            .join(CodeSymbol, CodeRelation.source_id == CodeSymbol.id)
            .where(CodeRelation.snapshot_id == snapshot, CodeFile.snapshot_id == snapshot, CodeSymbol.snapshot_id == snapshot,
                   CodeRelation.security_role.in_(["source", "sink", "sanitizer"])))
        rows = self.session.execute(base).all()
        observations = [SecurityObservation(id=row.id, snapshot_id=snapshot_id, file_id=row.file_id,
            symbol_id=row.source_id, line=row.line, language=language, role=row.security_role,
            category=row.security_category or "unknown", api_name=row.target_name,
            input_kind=input_kind(row.target_name, row.resolution) if row.security_role == "source" else "unknown")
            for row, language in rows]
        # Headers already extracted by the mature AST engine, not a new parser.
        symbols = self.session.scalars(select(CodeSymbol).join(CodeFile, CodeSymbol.file_id == CodeFile.id).where(
            CodeSymbol.snapshot_id == snapshot, CodeFile.snapshot_id == snapshot,
            CodeSymbol.kind.in_(["function", "method"]), or_(CodeSymbol.signature.contains("@"),
                CodeSymbol.name == "main", CodeSymbol.signature.contains("ResponseWriter")))).all()
        routes = re.compile(r"@(?:[A-Za-z_]\w*\.)+(?:get|post|put|patch|delete|route|websocket)\s*\(|@(?:GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping|GET|POST|PUT|DELETE)\b")
        controls = re.compile(r"@(?:[A-Za-z_]\w*\.)*(?:PreAuthorize|Secured|RolesAllowed|login_required|permission_required|requires_auth)\b")
        for symbol in symbols:
            for role, category, pattern in (("source", "route_declaration", routes), ("sanitizer", "authorization_annotation", controls)):
                for match in pattern.finditer(symbol.signature):
                    identifier = uuid5(UUID(symbol.id), f"{role}:{match.start()}:{match.group()}")
                    observations.append(SecurityObservation(id=identifier, anchor_kind="declaration", snapshot_id=snapshot_id,
                        file_id=symbol.file_id, symbol_id=symbol.id, line=symbol.line + symbol.signature[:match.start()].count("\n"),
                        language=symbol.language, role=role, category=category, api_name=match.group().strip(),
                        input_kind="route_declaration" if role == "source" else "unknown"))
            entry = symbol.name == "main" and symbol.language in {"C", "C++", "Go", "Java"}
            handler = symbol.language == "Go" and "ResponseWriter" in symbol.signature and ".Request" in symbol.signature
            if entry or handler:
                observations.append(SecurityObservation(id=uuid5(UUID(symbol.id), "entry_declaration"), anchor_kind="declaration",
                    snapshot_id=snapshot_id, file_id=symbol.file_id, symbol_id=symbol.id, line=symbol.line,
                    language=symbol.language, role="source", category="entry_declaration", api_name=symbol.name,
                    input_kind="request_api" if handler else "process_input"))
        return tuple(sorted(observations, key=lambda item: str(item.id))), tuple(limitations)
