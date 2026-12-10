"""Bounded, read-only access to existing structural/context/data-flow indexes.

No parser, static scanner, build command or V1 repository tool is invoked.
Call paths describe indexed structure, not proven runtime reachability/taint.
"""
from collections import deque
from uuid import UUID, uuid5

from sqlalchemy import or_, select

from app.context.schemas import ContextRequest
from app.context.service import render_context
from app.models import CodeFile, CodeRelation, CodeSymbol, DataFlow, ScanJob

from ..contracts import SourceRange
from ..errors import V2Error


class ContextGateway:
    def __init__(self, session, repository, snapshot_id, run_id, evidence):
        self.session, self.repository = session, repository
        self.snapshot_id, self.run_id, self.evidence = UUID(str(snapshot_id)), UUID(str(run_id)), evidence

    def symbol(self, identifier):
        row = self.session.get(CodeSymbol, str(identifier))
        if row is None or row.snapshot_id != str(self.snapshot_id):
            raise V2Error("context_symbol_outside_snapshot")
        return row

    @staticmethod
    def symbol_view(row):
        return {"id": row.id, "file_id": row.file_id, "name": row.qualified_name, "kind": row.kind,
            "parameters": row.parameters, "language": row.language}

    def symbols(self, file_id=None, after=None, limit=30):
        query = select(CodeSymbol).where(CodeSymbol.snapshot_id == str(self.snapshot_id))
        if file_id:
            query = query.where(CodeSymbol.file_id == str(file_id))
        if after:
            query = query.where(CodeSymbol.id > str(after))
        rows = self.session.scalars(query.order_by(CodeSymbol.id).limit(limit + 1)).all()
        return {"items": [self.symbol_view(row) for row in rows[:limit]],
            "next_cursor": rows[limit - 1].id if len(rows) > limit else None}

    def read_symbol(self, identifier, offset=0, size=4000):
        row = self.symbol(identifier)
        file = self.repository.read_file(self.snapshot_id, UUID(row.file_id))
        start, end = row.start_byte + offset, min(row.end_byte, row.start_byte + offset + size)
        if not row.start_byte <= start < end <= len(file.raw):
            raise V2Error("context_symbol_range_invalid")
        # Offsets must be exact UTF-8 boundaries; the model cannot supply excerpts.
        while end > start:
            try:
                file.raw[start:end].decode("utf-8")
                break
            except UnicodeDecodeError as exc:
                if exc.start == 0 and exc.reason == "invalid start byte":
                    raise V2Error("context_utf8_offset_invalid") from None
                end -= 1
        identifier = self.evidence.register_window(self.run_id, UUID(row.file_id), start, end)
        return {"symbol": self.symbol_view(row), "evidence_id": str(identifier),
            "source": self.repository.source_window(self.snapshot_id, UUID(row.file_id), start, end).model_dump(mode="json"),
            "next_offset": end - row.start_byte if end < row.end_byte else None}

    def expand(self, identifier, direction="both", byte_budget=8000):
        self.symbol(identifier)
        job = self.session.scalar(select(ScanJob).where(ScanJob.snapshot_id == str(self.snapshot_id),
            ScanJob.context_status.in_(["indexed", "partial"])).order_by(ScanJob.id).limit(1))
        if job is None:
            raise V2Error("context_index_unavailable")
        result = render_context(self.session, job, ContextRequest(seed_symbol_ids=[identifier], token_budget=byte_budget,
            depth=1, include_callers=direction in {"callers", "both"}, include_callees=direction in {"callees", "both"}), self.repository.storage)
        items = []
        for item in result.snippets:
            symbol = self.symbol(item.symbol_id)
            identifier = self.evidence.register_window(self.run_id, UUID(symbol.file_id), item.start_byte, item.end_byte)
            items.append({"evidence_id": str(identifier), "symbol_id": symbol.id, "truncated": item.truncated,
                "source": self.repository.source_window(self.snapshot_id, UUID(symbol.file_id), item.start_byte, item.end_byte).model_dump(mode="json")})
        return {"items": items, "relations": [item.model_dump() for item in result.relations],
            "truncated": result.truncated, "warnings": result.warnings}

    def neighbors(self, identifier, direction, after=None, limit=30):
        self.symbol(identifier)
        query = select(CodeRelation).where(CodeRelation.snapshot_id == str(self.snapshot_id), CodeRelation.kind == "call",
            CodeRelation.source_id == str(identifier) if direction == "callees" else CodeRelation.target_id == str(identifier))
        if after:
            query = query.where(CodeRelation.id > str(after))
        rows = self.session.scalars(query.order_by(CodeRelation.id).limit(limit + 1)).all()
        return {"items": [self.relation(row) for row in rows[:limit]], "next_cursor": rows[limit - 1].id if len(rows) > limit else None}

    def relation(self, row):
        if row.snapshot_id != str(self.snapshot_id):
            raise V2Error("context_relation_outside_snapshot")
        identifier = self.evidence.register(self.run_id, SourceRange(file_id=row.file_id, line=row.line, end_line=row.line))
        return {"id": row.id, "source_id": row.source_id, "target_id": row.target_id, "target_name": row.target_name,
            "resolution": row.resolution, "candidates": row.candidates, "role": row.security_role,
            "category": row.security_category, "evidence_id": str(identifier),
            "source": self.repository.source(self.snapshot_id, SourceRange(file_id=row.file_id, line=row.line, end_line=row.line)).model_dump(mode="json")}

    def paths(self, identifier, direction, depth=3, limit=12):
        self.symbol(identifier)
        queue = deque([(str(identifier), [str(identifier)], [])])
        paths, incomplete, expanded = [], False, 0
        while queue and len(paths) < limit and expanded < 100:
            current, symbols, edges = queue.popleft()
            expanded += 1
            neighbors = self.neighbors(UUID(current), direction, limit=30)
            incomplete |= neighbors["next_cursor"] is not None
            eligible = []
            for edge in neighbors["items"]:
                target = edge["target_id"] if direction == "callees" else edge["source_id"]
                if not target or edge["resolution"] not in {"resolved", "declared_type"}:
                    incomplete = True
                    continue
                self.symbol(target)
                if target in symbols:
                    incomplete = True
                    continue
                eligible.append((target, edge))
            if not eligible or len(edges) >= depth:
                incomplete |= bool(eligible)
                if edges:
                    path_id = uuid5(self.run_id, direction + ":" + ":".join(edge["id"] for edge in edges))
                    paths.append({"id": str(path_id), "direction": direction, "symbol_ids": symbols, "edges": edges,
                        "precision": "indexed_call_structure", "runtime_reachability": "unknown", "data_flow": "not_proven"})
            else:
                queue.extend((target, symbols + [target], edges + [edge]) for target, edge in eligible)
        return {"paths": paths, "truncated": incomplete or bool(queue), "expanded_nodes": expanded}

    def markers(self, file_id=None, after=None, limit=30):
        query = select(CodeRelation).where(CodeRelation.snapshot_id == str(self.snapshot_id), CodeRelation.security_role.is_not(None))
        if file_id:
            query = query.where(CodeRelation.file_id == str(file_id))
        if after:
            query = query.where(CodeRelation.id > str(after))
        rows = self.session.scalars(query.order_by(CodeRelation.id).limit(limit + 1)).all()
        return {"items": [self.relation(row) for row in rows[:limit]], "next_cursor": rows[limit - 1].id if len(rows) > limit else None,
            "warning": "Sanitizer markers do not prove effective validation or authorization."}

    def flows(self, symbol_id, after=None, limit=10):
        self.symbol(symbol_id)
        query = select(DataFlow).where(DataFlow.snapshot_id == str(self.snapshot_id), DataFlow.symbol_id == str(symbol_id))
        if after:
            query = query.where(DataFlow.id > str(after))
        rows = self.session.scalars(query.order_by(DataFlow.id).limit(limit + 1)).all()
        items = []
        for row in rows[:limit]:
            relations = [self.session.get(CodeRelation, key) for key in row.path]
            if any(item is None or item.snapshot_id != str(self.snapshot_id) for item in relations):
                raise V2Error("context_flow_invalid")
            items.append({"id": row.id, "precision": "approximate_static_data_flow", "category": row.category,
                "source_id": row.source_id, "sink_id": row.sink_id, "relations": [self.relation(item) for item in relations]})
        return {"items": items, "next_cursor": rows[limit - 1].id if len(rows) > limit else None}
