import json
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import or_, select

from ..context.schemas import ContextRequest
from ..context.service import SourceReader, list_flows, relation_query, relation_view, render_context, symbol_query, symbol_view
from ..models import CodeFile, CodeRelation, CodeSymbol, DataFlow, Finding, RepositorySnapshot
from .skills import SKILLS


class Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ContextArgs(Arguments):
    candidate_id: UUID | None = None
    symbol_id: UUID | None = None
    depth: int = Field(default=1, ge=0, le=3)
    token_budget: int = Field(default=4096, ge=256, le=8192)


class SearchArgs(Arguments):
    q: str = Field(default="", max_length=120, pattern=r"^[^\x00]*$")
    kind: Literal["function", "method", "class", "struct", "module"] | None = None


class RelationArgs(Arguments):
    symbol_id: UUID
    kind: Literal["call", "reference", "import", "assignment"] = "call"


class FlowArgs(Arguments):
    candidate_id: UUID | None = None


class SkillArgs(Arguments):
    name: Literal["standards", "discovery"]


TOOL_ARGS = {"get_context": ContextArgs, "search_symbols": SearchArgs,
             "get_relations": RelationArgs, "get_flows": FlowArgs, "get_security_skill": SkillArgs}
DESCRIPTIONS = {
    "get_context": "Read exact repository code around a candidate or symbol, including callers/callees. Read-only.",
    "search_symbols": "Search current snapshot's structural symbol index. Read-only.",
    "get_relations": "Read current symbol's calls or references, including ambiguous targets. Read-only.",
    "get_flows": "Read approximate Source/Sink paths and program-bound evidence IDs for a candidate. Read-only.",
    "get_security_skill": "Read a built-in, versioned security investigation checklist. Read-only.",
}


def tool_specs():
    return [{"type": "function", "function": {"name": name, "description": DESCRIPTIONS[name],
             "parameters": schema.model_json_schema()}} for name, schema in TOOL_ARGS.items()]


class RepositoryTools:
    def __init__(self, session, job, storage, mode, limit, budget):
        self.session, self.job, self.storage = session, job, storage
        self.mode, self.limit, self.budget = mode, limit, budget
        self.evidence, self.candidates = {}, {}
        self.disclosed = set()

    def evidence_at(self, identifier, path, line, end_line, role, reader):
        if identifier not in self.evidence:
            file = self.session.scalar(select(CodeFile).where(
                CodeFile.snapshot_id == self.job.snapshot_id, CodeFile.file_path == path))
            if file is None:
                raise ValueError("Indexed evidence file is missing.")
            lines = reader.read(file).split(b"\n")
            if line < 1 or line > len(lines):
                raise ValueError("Indexed evidence line is invalid.")
            last = min(end_line or line, line + 5, len(lines))
            snippet = b"\n".join(lines[line - 1:last]).decode("utf-8")
            # Evidence remains bounded independently of unusual, very long lines.
            truncated = len(snippet.encode()) > 2000
            snippet = snippet.encode()[:2000].decode("utf-8", errors="ignore").replace("\x00", "\ufffd")
            self.evidence[identifier] = {"id": identifier, "file_path": path, "line": line,
                "end_line": line + snippet.count("\n"), "sha256": file.sha256, "role": role,
                "snippet": snippet, "truncated": truncated}
        return self.evidence[identifier]

    def flow_evidence(self, flow, reader):
        ids = []
        rows = self.session.execute(relation_query(self.job.snapshot_id).where(CodeRelation.id.in_(flow.path)))
        mapping = {item.id: (item, path) for item, path in rows}
        for key in flow.path:
            relation, path = mapping[key]
            evidence = self.evidence_at("relation:" + key, path, relation.line, relation.end_line,
                                        relation.security_role or relation.kind, reader)
            ids.append(evidence["id"])
        return ids

    def prepare(self):
        kinds = [kind for kind, enabled in [("standards", self.job.standards), ("discovery", self.job.discovery)]
                 if enabled and self.mode in {"both", kind}]
        findings = self.session.scalars(select(Finding).where(
            Finding.job_id == self.job.id, Finding.engine == "semgrep", Finding.analysis_kind.in_(kinds),
        ).order_by(Finding.file_path, Finding.line, Finding.id).limit(self.limit + 1)).all()
        snapshot = self.session.get(RepositorySnapshot, self.job.snapshot_id)
        warnings = []
        with SourceReader(self.storage, snapshot) as reader:
            for finding in findings[:self.limit]:
                key = "finding:" + finding.id
                self.evidence_at(key, finding.file_path, finding.line, finding.end_line, "rule_match", reader)
                self.candidates[finding.id] = {"id": finding.id, "finding_id": finding.id,
                    "title": finding.title, "finding_type": finding.finding_type,
                    "analysis_kind": finding.analysis_kind, "severity": finding.severity.value,
                    "evidence_ids": [key]}
            if "discovery" in kinds:
                flows = self.session.scalars(select(DataFlow).where(
                    DataFlow.snapshot_id == self.job.snapshot_id).order_by(DataFlow.id).limit(1001)).all()
                covered = {(finding.file_path, finding.line) for finding in findings[:self.limit]}
                for flow in flows:
                    if len(self.candidates) >= self.limit:
                        break
                    sink = self.session.get(CodeRelation, flow.sink_id)
                    file = self.session.get(CodeFile, sink.file_id)
                    if (file.file_path, sink.line) in covered:
                        continue
                    self.candidates[flow.id] = {"id": flow.id, "flow_id": flow.id,
                        "title": "跨文件数据依赖候选", "finding_type": {
                            "command": "command_injection", "sql": "sql_injection",
                            "memory": "dangerous_api", "deserialization": "deserialization",
                        }.get(flow.category, "data_flow"), "analysis_kind": "discovery", "severity": "high",
                        "symbol_id": flow.symbol_id, "evidence_ids": self.flow_evidence(flow, reader)}
                if len(self.candidates) >= self.limit and len(flows) + len(findings) > self.limit:
                    warnings.append("候选数量达到本次审计上限，未覆盖的候选需另行审计。")
            if len(findings) > self.limit:
                warnings.append("静态发现超过本次候选上限，当前仅调查排序靠前的候选。")
        initial = {"project": {"languages": self.job.languages, "technologies": self.job.technologies},
                   "mode": self.mode, "skills": [SKILLS[k] for k in kinds],
                   "candidates": list(self.candidates.values()), "evidence": list(self.evidence.values())}
        # Candidate snippets are individually bounded, but the whole prompt also has a hard cap.
        if len(json.dumps(initial, ensure_ascii=False).encode()) > self.budget:
            raise ValueError("初始候选超过上下文预算，请减少候选数量或增大预算。")
        self.disclosed.update(self.evidence)
        return initial, warnings

    def execute(self, name, raw):
        if name not in TOOL_ARGS:
            return {"error": "Tool is not available."}
        try:
            args = TOOL_ARGS[name].model_validate_json(raw)
            if name == "get_security_skill":
                return SKILLS[args.name]
            if name == "search_symbols":
                query = symbol_query(self.job.snapshot_id).where(CodeSymbol.qualified_name.icontains(args.q, autoescape=True))
                if args.kind:
                    query = query.where(CodeSymbol.kind == args.kind)
                return [symbol_view(item, path).model_dump() for item, path in self.session.execute(
                    query.order_by(CodeSymbol.qualified_name, CodeSymbol.start_byte).limit(10))]
            if name == "get_relations":
                from ..context.service import require_symbol
                require_symbol(self.session, self.job.snapshot_id, str(args.symbol_id))
                rows = self.session.execute(relation_query(self.job.snapshot_id).where(
                    or_(CodeRelation.source_id == str(args.symbol_id), CodeRelation.target_id == str(args.symbol_id)),
                    CodeRelation.kind == args.kind,
                ).order_by(CodeRelation.line).limit(20))
                return [relation_view(item, path).model_dump() for item, path in rows]
            candidate = self.candidates.get(str(args.candidate_id)) if args.candidate_id else None
            if args.candidate_id and candidate is None:
                return {"error": "Candidate does not belong to this run."}
            if name == "get_context":
                if args.symbol_id:
                    request = ContextRequest(seed_symbol_ids=[args.symbol_id], depth=args.depth, token_budget=args.token_budget)
                elif candidate and candidate.get("finding_id"):
                    request = ContextRequest(finding_id=candidate["finding_id"], depth=args.depth, token_budget=args.token_budget)
                elif candidate:
                    request = ContextRequest(seed_symbol_ids=[candidate["symbol_id"]], depth=args.depth, token_budget=args.token_budget)
                else:
                    return {"error": "Provide a candidate_id or symbol_id."}
                return render_context(self.session, self.job, request, self.storage).model_dump()
            # Flow results and evidence are disclosed together. The graph remains approximate.
            finding = self.session.get(Finding, candidate["finding_id"]) if candidate and candidate.get("finding_id") else None
            flows = list_flows(self.session, self.job.snapshot_id, None, 0, 3, finding)
            if candidate and candidate.get("flow_id"):
                flows = [flow for flow in list_flows(self.session, self.job.snapshot_id, candidate["symbol_id"], 0, 20)
                         if flow.id == candidate["flow_id"]]
            evidence = []
            snapshot = self.session.get(RepositorySnapshot, self.job.snapshot_id)
            with SourceReader(self.storage, snapshot) as reader:
                for flow in flows:
                    stored = self.session.get(DataFlow, flow.id)
                    for key in self.flow_evidence(stored, reader):
                        if self.evidence[key] not in evidence:
                            evidence.append(self.evidence[key])
            return {"flows": [flow.model_dump() for flow in flows], "evidence": evidence}
        except Exception:
            # Invalid IDs, source failures and schemas never escape as model-facing stack traces.
            return {"error": "Tool arguments or repository evidence are invalid for this snapshot."}
