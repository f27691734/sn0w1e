from collections import OrderedDict, deque
from dataclasses import dataclass
import hashlib
import zlib
from zipfile import BadZipFile, ZipFile

from fastapi import HTTPException
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..models import CodeFile, CodeRelation, CodeSymbol, DataFlow, Finding, RepositorySnapshot, ScanJob
from ..scanner import MAX_SOURCE_BYTES, validate_directory, validate_members
from ..storage import LocalStorage
from .schemas import ContextRequest, ContextResponse, ContextSnippet, FlowView, RelationView, SymbolView

MAX_CONTEXT_SYMBOLS = 60
MAX_CONTEXT_RELATIONS = 200


def symbol_query(snapshot_id):
    return select(CodeSymbol, CodeFile.file_path).join(CodeFile, CodeSymbol.file_id == CodeFile.id).where(CodeSymbol.snapshot_id == snapshot_id)


def symbol_view(symbol, path):
    return SymbolView(**{name: getattr(symbol, name) for name in SymbolView.model_fields if name != "file_path"}, file_path=path)


def relation_query(snapshot_id):
    return select(CodeRelation, CodeFile.file_path).join(CodeFile, CodeRelation.file_id == CodeFile.id).where(CodeRelation.snapshot_id == snapshot_id)


def relation_view(relation, path):
    return RelationView(**{name: getattr(relation, name) for name in RelationView.model_fields if name != "file_path"}, file_path=path)


def require_symbol(session: Session, snapshot_id: str, symbol_id: str):
    result = session.execute(symbol_query(snapshot_id).where(CodeSymbol.id == symbol_id)).one_or_none()
    if result is None:
        raise HTTPException(404, "Symbol not found in this scan.")
    return result


def list_flows(session: Session, snapshot_id: str, symbol_id: str | None, offset: int, limit: int, finding=None):
    query = select(DataFlow).where(DataFlow.snapshot_id == snapshot_id).order_by(DataFlow.id)
    flows = session.scalars(query).all()
    relevant = None
    if symbol_id:
        require_symbol(session, snapshot_id, symbol_id)
        relevant = set(session.scalars(select(CodeRelation.id).where(
            CodeRelation.snapshot_id == snapshot_id, CodeRelation.source_id == symbol_id,
        )))
        flows = [flow for flow in flows if flow.symbol_id == symbol_id or relevant.intersection(flow.path)]
    if finding is not None:
        category = {
            "command_injection": "command", "sql_injection": "sql",
            "deserialization": "deserialization", "dangerous_api": "memory",
        }.get(finding.finding_type)
        sink_ids = set(session.scalars(
            select(CodeRelation.id).join(CodeFile, CodeRelation.file_id == CodeFile.id).where(
                CodeRelation.snapshot_id == snapshot_id, CodeFile.file_path == finding.file_path,
                CodeRelation.security_role == "sink", CodeRelation.line >= finding.line,
                CodeRelation.line <= (finding.end_line or finding.line),
                or_(CodeRelation.line > finding.line, CodeRelation.column >= (finding.column or 1)),
                or_(
                    CodeRelation.line < (finding.end_line or finding.line),
                    CodeRelation.column <= (finding.end_column or 2_097_153),
                ),
            )
        ))
        flows = [flow for flow in flows if flow.sink_id in sink_ids and flow.category == category]
    selected = flows[offset:offset + limit]
    relation_ids = {identifier for flow in selected for identifier in flow.path}
    rows = session.execute(relation_query(snapshot_id).where(CodeRelation.id.in_(relation_ids)))
    relations = {item.id: relation_view(item, path) for item, path in rows}
    return [
        FlowView(
            id=flow.id, category=flow.category, symbol_id=flow.symbol_id,
            source=relations[flow.source_id], sink=relations[flow.sink_id],
            path=[relations[key] for key in flow.path],
            sanitizer_contexts=sorted({
                relations[key].security_category for key in flow.path
                if relations[key].security_role == "sanitizer" and relations[key].security_category
            }),
        )
        for flow in selected
    ]


@dataclass
class Selection:
    symbols: list[tuple[CodeSymbol, str, str]]
    relations: list[RelationView]
    truncated: bool


def select_context(session: Session, job: ScanJob, request: ContextRequest):
    seed_ids = list(dict.fromkeys(str(value) for value in request.seed_symbol_ids))
    focus = None
    if request.finding_id:
        finding = session.scalar(select(Finding).where(Finding.id == str(request.finding_id), Finding.job_id == job.id))
        if finding is None:
            raise HTTPException(404, "Finding not found in this scan.")
        focus = (finding.file_path, finding.line)
        owner_query = symbol_query(job.snapshot_id).where(
            CodeFile.file_path == finding.file_path, CodeSymbol.line <= finding.line, CodeSymbol.end_line >= finding.line,
        )
        if finding.column is not None:
            owner_query = owner_query.where(
                or_(CodeSymbol.line < finding.line, CodeSymbol.column <= finding.column),
                or_(CodeSymbol.end_line > finding.line, CodeSymbol.end_column >= finding.column),
            )
        owners = session.execute(owner_query.order_by((CodeSymbol.end_byte - CodeSymbol.start_byte).asc())).all()
        if owners:
            owner = owners[0][0]
            if finding.column is None and any(
                not (candidate.start_byte <= owner.start_byte and candidate.end_byte >= owner.end_byte)
                for candidate, _ in owners if candidate.kind in {"function", "method"}
            ):
                raise HTTPException(409, "Finding location is ambiguous without a column. Select a symbol explicitly.")
            seed_ids.append(owner.id)
    if not seed_ids:
        raise HTTPException(409, "This scan has no context index for the selected finding. Run a new static scan.")
    excluded = set(str(value) for value in request.exclude_symbol_ids)
    for identifier in excluded:
        require_symbol(session, job.snapshot_id, identifier)
    queue = deque((identifier, 0, "seed") for identifier in dict.fromkeys(seed_ids))
    visited, selected, selected_relations = set(), [], {}
    truncated = False
    while queue and len(visited) < MAX_CONTEXT_SYMBOLS:
        identifier, depth, reason = queue.popleft()
        if identifier in visited:
            continue
        symbol, path = require_symbol(session, job.snapshot_id, identifier)
        visited.add(identifier)
        if identifier not in excluded:
            selected.append((symbol, path, reason))
        if depth >= request.depth:
            continue
        conditions = []
        if request.include_callees:
            conditions.append(CodeRelation.source_id == identifier)
        if request.include_callers:
            conditions.append(CodeRelation.target_id == identifier)
        if conditions:
            rows = session.execute(relation_query(job.snapshot_id).where(
                CodeRelation.kind == "call", or_(*conditions),
            ).order_by(CodeRelation.file_id, CodeRelation.line, CodeRelation.column).limit(MAX_CONTEXT_RELATIONS + 1)).all()
            if len(rows) > MAX_CONTEXT_RELATIONS:
                truncated = True
            for relation, file_path in rows[:MAX_CONTEXT_RELATIONS]:
                if len(selected_relations) < MAX_CONTEXT_RELATIONS:
                    selected_relations[relation.id] = relation_view(relation, file_path)
                if relation.source_id == identifier and relation.target_id and request.include_callees:
                    queue.append((relation.target_id, depth + 1, "callee"))
                elif relation.target_id == identifier and request.include_callers:
                    queue.append((relation.source_id, depth + 1, "caller"))
    truncated = truncated or bool(queue)
    # Class declarations and module headers follow the call graph in priority.
    parents = []
    for symbol, _, _ in selected:
        while symbol.parent_id and symbol.parent_id not in visited and len(visited) < MAX_CONTEXT_SYMBOLS:
            parent, path = require_symbol(session, job.snapshot_id, symbol.parent_id)
            visited.add(parent.id)
            if parent.id not in excluded:
                parents.append((parent, path, "module_header" if parent.kind == "module" else "type_header"))
            symbol = parent
        if symbol.parent_id and symbol.parent_id not in visited:
            truncated = True
    return Selection(selected + parents, list(selected_relations.values()), truncated), focus


def estimate_tokens(text: str) -> int:
    # Byte count is a conservative budget for byte-based tokenizers. The internal
    # model's exact tokenizer can replace this function when its adapter is added.
    return len(text.encode("utf-8"))


class SourceReader:
    def __init__(self, storage: LocalStorage, snapshot: RepositorySnapshot):
        self.path = storage.path(snapshot.storage_key)
        self.stream = None
        self.archive = None
        self.cache = OrderedDict()

    def __enter__(self):
        try:
            self.stream = self.path.open("rb")
            validate_directory(self.stream)
            self.archive = ZipFile(self.stream)
            validate_members(self.archive.infolist())
        except (OSError, ValueError, BadZipFile) as exc:
            self.__exit__(None, None, None)
            raise HTTPException(409, "Repository snapshot is unavailable or invalid.") from exc
        return self

    def __exit__(self, *args):
        if self.archive:
            self.archive.close()
        if self.stream:
            self.stream.close()

    def read(self, file: CodeFile):
        if file.id not in self.cache:
            try:
                member = self.archive.getinfo(file.file_path)
                if member.file_size > MAX_SOURCE_BYTES:
                    raise ValueError("Source size exceeded.")
                with self.archive.open(member) as source:
                    content = source.read(MAX_SOURCE_BYTES + 1)
                if len(content) > MAX_SOURCE_BYTES or hashlib.sha256(content).hexdigest() != file.sha256:
                    raise ValueError("Source digest mismatch.")
            except (OSError, KeyError, ValueError, BadZipFile, zlib.error) as exc:
                raise HTTPException(409, "Repository source does not match its indexed snapshot.") from exc
            self.cache[file.id] = content
            if len(self.cache) > 8:
                self.cache.popitem(last=False)
        self.cache.move_to_end(file.id)
        return self.cache[file.id]


def line_offset(raw: bytes, line: int) -> int:
    position = 0
    for _ in range(line - 1):
        end = raw.find(b"\n", position)
        if end == -1:
            return len(raw)
        position = end + 1
    return position


def source_window(raw: bytes, symbol: CodeSymbol, reason: str, focus):
    start, end = symbol.start_byte, symbol.end_byte
    if reason == "module_header":
        end = min(end, line_offset(raw, symbol.line + 30))
    elif reason == "type_header":
        end = min(end, line_offset(raw, symbol.line + 8))
    if focus is not None and reason == "seed":
        start = max(start, line_offset(raw, max(symbol.line, focus - 6)))
        end = min(end, line_offset(raw, focus + 13))
    position = start
    for _ in range(2000):
        next_line = raw.find(b"\n", position, end)
        if next_line == -1:
            return start, end, False
        position = next_line + 1
    return start, min(position, end), position < end


def first_uncovered(start: int, end: int, intervals):
    for low, high in sorted(intervals):
        if low <= start < high:
            start = high
        elif start < low < end:
            end = low
            break
    return start, end


def render_context(session: Session, job: ScanJob, request: ContextRequest, storage: LocalStorage):
    if job.context_status not in {"indexed", "partial"}:
        raise HTTPException(409, "This scan has no context index. Run a new static scan.")
    selection, focus = select_context(session, job, request)
    if request.focus_line is not None:
        seeds = [(symbol, path) for symbol, path, reason in selection.symbols if reason == "seed"]
        if len(seeds) != 1 or not seeds[0][0].line <= request.focus_line <= seeds[0][0].end_line:
            raise HTTPException(422, "focus_line must be inside a single selected symbol.")
        focus = (seeds[0][1], request.focus_line)
    snapshot = session.get(RepositorySnapshot, job.snapshot_id)
    chunks, snippets, covered = [], [], {}
    for identifier in request.exclude_symbol_ids:
        excluded, _ = require_symbol(session, job.snapshot_id, str(identifier))
        covered.setdefault(excluded.file_id, []).append((excluded.start_byte, excluded.end_byte))
    used = 0
    truncated = selection.truncated
    warnings = list(job.warnings) if job.context_status == "partial" else []
    with SourceReader(storage, snapshot) as reader:
        for symbol, path, reason in selection.symbols:
            if request.token_budget - used < 16:
                truncated = True
                break
            file = session.get(CodeFile, symbol.file_id)
            raw = reader.read(file)
            if symbol.end_byte > len(raw):
                raise HTTPException(409, "Symbol range does not match the indexed source.")
            selected_focus = focus[1] if focus and focus[0] == path else None
            start, end, line_limited = source_window(raw, symbol, reason, selected_focus)
            if reason in {"module_header", "type_header"}:
                first_child = session.scalar(select(func.min(CodeSymbol.start_byte)).where(
                    CodeSymbol.parent_id == symbol.id, CodeSymbol.file_id == symbol.file_id,
                    CodeSymbol.start_byte >= symbol.start_byte))
                if first_child is not None:
                    end = min(end, first_child)
            start, end = first_uncovered(start, end, covered.get(file.id, []))
            if start >= end:
                continue
            line = raw.count(b"\n", 0, start) + 1
            column = start - raw.rfind(b"\n", 0, start)

            def header_for(last_line):
                return f"### {path}:{line}:{column}-{last_line} [{symbol.qualified_name}]\n"

            separator = "\n\n" if chunks else ""
            try:
                content = raw[start:end].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise HTTPException(409, "Context retrieval requires UTF-8 source files.") from exc
            last_line = line + content.count("\n")
            header = header_for(last_line)
            remaining = request.token_budget - used - estimate_tokens(separator + header)
            if remaining <= 0:
                truncated = True
                continue
            clipped = len(content.encode("utf-8")) > remaining
            if clipped:
                content = content.encode("utf-8")[:remaining].decode("utf-8", errors="ignore")
                last_line = line + content.count("\n")
                header = header_for(last_line)
            rendered = separator + header + content
            if not content or used + estimate_tokens(rendered) > request.token_budget:
                truncated = True
                continue
            end = start + len(content.encode("utf-8"))
            used += estimate_tokens(rendered)
            chunks.append(rendered)
            snippets.append(ContextSnippet(
                symbol_id=symbol.id, qualified_name=symbol.qualified_name, file_path=path,
                line=line, end_line=last_line, sha256=file.sha256, column=column,
                start_byte=start, end_byte=end, reason=reason,
                content=content, truncated=clipped or line_limited,
            ))
            covered.setdefault(file.id, []).append((start, end))
            truncated = truncated or clipped or line_limited
    if any(item.resolution == "declared_type" for item in selection.relations):
        warnings.append("部分关系按声明类型解析，运行时分派目标仍需确认。")
    if truncated:
        warnings.append("上下文受到 Token 预算或扩展数量限制，可调整预算或定位行继续扩展。")
    return ContextResponse(
        text="".join(chunks), estimated_tokens=used, token_budget=request.token_budget,
        depth=request.depth, truncated=truncated, snippets=snippets,
        relations=selection.relations, warnings=list(dict.fromkeys(warnings)),
    )
