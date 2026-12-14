"""Phase 3 snapshot capability. Reuses parsing, Context Engine and SourceReader only."""

from dataclasses import asdict
from collections import OrderedDict
from pathlib import Path
import time
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from uuid import UUID, uuid5

from billiard.exceptions import SoftTimeLimitExceeded
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from app.analysis.parsing import AstParser
from app.analysis.schemas import IndexedFile, StaticResult
from app.analysis.semgrep import run_semgrep
from app.context.index import ContextBuilder
from app.context.service import SourceReader

from ..artifacts.manifest import StageCompletionGate
from ..artifacts.workspace import ArtifactWorkspace
from ..core.errors import AgentError
from ..evidence.store import digest
from ..models import ManifestRecord, WorkItem
from ..phase2.workspace import ThreatWorkspace
from ..phase3.contracts import AuditInput, CodeAsset, Seed


def phase_two_scope(session, operation):
    work = session.scalar(
        select(WorkItem).where(
            WorkItem.operation_id == str(operation.operation_id), WorkItem.phase == 2
        )
    )
    if not work or not work.threat_state:
        raise AgentError("phase2_handoff_unavailable")
    scoped = operation.model_copy(
        update={
            "phase": 2,
            "session_id": UUID(work.session_id),
            "artifact_contract_hash": work.artifact_state["contract_hash"],
        }
    )
    return scoped, work


def handoff(session, store, operation, loader):
    scoped, work = phase_two_scope(session, operation)
    if work.status != "phase_2_completed" or not work.threat_state.get(
        "phase_completed"
    ):
        raise AgentError("phase2_handoff_incomplete")
    record = session.scalar(
        select(ManifestRecord).where(ManifestRecord.work_id == work.id)
    )
    if not record:
        raise AgentError("phase2_handoff_unavailable")
    manifest = StageCompletionGate(session, store, loader).verify(
        record.id, operation, 3
    )
    threat = ThreatWorkspace(
        ArtifactWorkspace(session, store, scoped, work, loader), loader
    )
    model = threat.published_model()
    return threat.inputs(), model, (*manifest.upstream_manifest_ids, manifest.id)


class CodeGateway:
    def __init__(self, repository, operation, inputs=None, check=lambda: None):
        self.repository, self.operation, self.inputs, self.check = (
            repository,
            operation,
            inputs,
            check,
        )
        self._source_cache = OrderedDict()

    def read(self, asset):
        self.check()
        if not asset.in_scope or asset.size > 2097152:
            raise AgentError("code_read_size_or_scope_limit")
        key = str(asset.file_id)
        if key in self._source_cache:
            self._source_cache.move_to_end(key)
            return self._source_cache[key]
        file = SimpleNamespace(
            id=str(asset.file_id), file_path=asset.path, sha256=asset.sha256
        )
        try:
            with SourceReader(
                self.repository.storage,
                self.repository.snapshot(self.operation.snapshot_id),
            ) as reader:
                raw = reader.read(file)
            raw.decode("utf-8")
        except (HTTPException, UnicodeError):
            raise AgentError("code_read_integrity_or_encoding_failed") from None
        self._source_cache[key] = raw
        if len(self._source_cache) > 8:
            self._source_cache.popitem(last=False)
        self.check()
        return raw

    def collect(self, frozen, threat_model, manifests):
        self.repository.verify(
            self.operation.snapshot_id, self.operation.snapshot_sha256, self.check
        )
        builder, parser = ContextBuilder(), AstParser()
        assets = []
        statuses = []
        limitations = []
        deadline = time.monotonic() + 80
        with TemporaryDirectory(prefix="audit-agent-context-") as directory:
            root = Path(directory)
            workspace = root / "source"
            state = root / "state"
            workspace.mkdir()
            state.mkdir()
            for item in frozen.files:
                self.check()
                code = item["supported"]
                in_scope = item["file_type"] != "git_internal"
                asset = CodeAsset(
                    file_id=item["file_id"],
                    path=item["path"],
                    language=item["language"],
                    sha256=item["content_hash"],
                    size=item["size"],
                    supported=code,
                    file_type=item["file_type"],
                    in_scope=in_scope,
                    parse_status="pending" if code else "unsupported",
                    line_count=0,
                    reason=None if code else "非支持代码语言；仍保留完整资产元数据。",
                )
                if not in_scope:
                    asset = asset.model_copy(
                        update={
                            "parse_status": "excluded",
                            "reason": "Git内部对象不是业务源码。",
                        }
                    )
                elif code:
                    methods = list(asset.attempted_methods)
                    try:
                        if time.monotonic() > deadline:
                            raise AgentError("context_preparation_time_limit")
                        methods.append("verified_source_read")
                        raw = self.read(asset)
                        methods.append("nul_check")
                        if b"\x00" in raw:
                            raise AgentError("binary_code_not_supported")
                        methods.append("tree_sitter_parse")
                        metadata = parser.parse(
                            asset.language,
                            raw,
                            lambda tree: builder.add_file(
                                asset.path, asset.language, raw, tree
                            ),
                        )
                        if metadata[
                            "parse_status"
                        ] == "syntax_error" and not metadata.get("reason"):
                            metadata["reason"] = (
                                "语法错误，符号和调用索引不完整；基础审阅继续使用代码窗口。"
                            )
                        if (
                            metadata["parse_status"] == "parsed"
                            and asset.path not in builder.index.units
                        ):
                            metadata["parse_status"] = "context_limited"
                            metadata["reason"] = (
                                "Context Engine资源限制，函数和调用索引不完整，基础审阅继续使用文件窗口。"
                            )
                        asset = asset.model_copy(
                            update={
                                "parse_status": metadata["parse_status"],
                                "reason": metadata.get("reason"),
                                "line_count": len(raw.splitlines()),
                            }
                        )
                        target = workspace / asset.path
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(raw)
                    except AgentError as exc:
                        asset = asset.model_copy(
                            update={"parse_status": "failed", "reason": exc.code}
                        )
                    asset = asset.model_copy(
                        update={"attempted_methods": tuple(methods)}
                    )
                elif in_scope and asset.path.rsplit("/", 1)[-1] == "go.mod":
                    try:
                        builder.add_manifest(
                            asset.path, self.read(asset).decode("utf-8")
                        )
                    except AgentError:
                        limitations.append("go.mod元数据读取失败，模块解析精度受限。")
                assets.append(asset)
                statuses.append(
                    IndexedFile(
                        asset.path,
                        asset.language if code else None,
                        asset.sha256,
                        asset.size,
                        asset.line_count,
                        "parsed"
                        if asset.parse_status == "context_limited"
                        else asset.parse_status,
                        asset.reason,
                    )
                )
            context = builder.finish()
            limitations.extend(context.warnings)
            result = StaticResult(
                statuses, sorted({a.language for a in assets if a.supported}), []
            )
            static = {
                "semgrep": {"status": "disabled", "findings": [], "limitations": []},
                "codeql": {
                    "status": "unsupported",
                    "reason": "当前底层没有可用CodeQL适配器；未执行构建或查询。",
                },
            }
            if self.operation.request.policy.auxiliary_static:
                try:
                    self.check()
                    run_semgrep(
                        workspace, state, result, standards=True, discovery=True
                    )
                    self.check()
                    static["semgrep"] = {
                        "status": "complete" if not result.warnings else "partial",
                        "findings": [
                            r.model_dump(mode="json") for r in result.findings
                        ],
                        "limitations": result.warnings,
                        "executed": result.semgrep_executed,
                    }
                except (AgentError, SoftTimeLimitExceeded, SQLAlchemyError):
                    raise
                except Exception:
                    static["semgrep"] = {
                        "status": "failed",
                        "findings": [],
                        "limitations": ["静态工具失败或超时；不解释为无漏洞。"],
                    }
        symbols, relations, flows = self.freeze_context(context)
        files = {a.path: a for a in assets}
        seeds = []

        def owner(interface):
            name = interface.declaration.get("first_receiver", "unknown")
            candidates = [
                s
                for s in symbols
                if s["file_path"] == interface.path
                and s["kind"] in {"function", "method"}
                and (s["qualified_name"].endswith("." + name) or s["name"] == name)
            ]
            if len(candidates) == 1:
                return candidates[0]["id"]
            candidates = [
                s
                for s in candidates
                if interface.line and s["line"] <= interface.line <= s["end_line"]
            ]
            return candidates[0]["id"] if len(candidates) == 1 else None

        def add(
            strategy, path, anchor, priority, role, hypothesis, symbol=None, factors=()
        ):
            asset = files.get(path)
            if not asset or not asset.in_scope or not asset.supported:
                return
            seeds.append(
                Seed(
                    id=uuid5(
                        self.operation.operation_id,
                        "seed:" + strategy + ":" + str(anchor),
                    ),
                    strategy=strategy,
                    file_id=asset.file_id,
                    symbol_id=symbol,
                    anchor_id=str(anchor),
                    factors=factors,
                    priority=priority,
                    role=role,
                    hypothesis=hypothesis,
                )
            )

        entries = []
        for interface in frozen.interfaces:
            symbol = owner(interface)
            entries.append(
                {
                    "interface_id": str(interface.interface_id),
                    "symbol_id": symbol,
                    "path": interface.path,
                    "line": interface.line,
                    "declaration": interface.declaration,
                    "resolution": "declaration_bound" if symbol else "unresolved",
                }
            )
            exposure = interface.declaration.get("interface_type")
            priority = (
                85
                if exposure in {"REST", "WebSocket", "gRPC", "Network Listener"}
                else 70
                if exposure in {"CLI", "IPC", "Message Consumer"}
                else 45
            )
            surface = next(
                (
                    s
                    for s in threat_model.surfaces
                    if s.interface_id == interface.interface_id
                ),
                None,
            )
            if surface and surface.risk_priority == "high":
                priority = max(priority, 85)
            elif surface and surface.risk_priority == "medium":
                priority = max(priority, 65)
            add(
                "attack_surface",
                interface.path,
                interface.interface_id,
                priority,
                "authorization-auditor",
                "从声明入口调查输入、权限主体、资源归属、租户和敏感操作。",
                symbol,
                ("声明入口，外部可达性及权限需代码调查。",),
            )
        for relation in relations:
            if relation["security_role"] == "sink":
                add(
                    "sink",
                    relation["file_path"],
                    relation["id"],
                    85,
                    "injection-auditor"
                    if relation.get("security_category") != "memory"
                    else "memory-safety-auditor",
                    "从危险操作向上调查所有调用者、输入与参数约束；危险API本身不证明漏洞。",
                    relation["source_id"],
                    (
                        relation["target_name"],
                        relation.get("security_category") or "unknown",
                    ),
                )
        components = {}
        for a in assets:
            if a.in_scope and a.supported:
                components.setdefault(
                    next(
                        (
                            f["component_id"]
                            for f in frozen.files
                            if f["path"] == a.path
                        ),
                        "root",
                    ),
                    [],
                ).append(a)
        for component, values in components.items():
            first = values[0]
            add(
                "business_logic",
                first.path,
                component,
                60,
                "business-logic-auditor",
                "主动调查主体、操作、资源、状态、授权、幂等和跨模块上下文；不依赖静态候选。",
                factors=("项目结构与业务权限/状态边界。",),
            )
        for finding in static["semgrep"]["findings"]:
            matching = [
                s
                for s in symbols
                if s["file_path"] == finding["file_path"]
                and s["line"] <= finding["line"] <= s["end_line"]
            ]
            symbol = (
                min(matching, key=lambda r: r["end_byte"] - r["start_byte"])["id"]
                if matching
                else None
            )
            add(
                "rule",
                finding["file_path"],
                finding["fingerprint"],
                75,
                "injection-auditor",
                "核查静态候选的真实安全影响、输入传播和控制有效性，不直接发布扫描命中。",
                symbol,
                (finding["rule_id"],),
            )
        history_paths = set()
        for evidence in frozen.evidence:
            if evidence.kind == "history_metadata":
                for field in ("changed_file", "hot_file"):
                    path = evidence.payload.get(field, {}).get("path")
                    if path in files:
                        history_paths.add(path)
        for path in sorted(history_paths):
            add(
                "historical_risk",
                path,
                path,
                65,
                "business-logic-auditor",
                "依据已验证Git变更元数据调查当前代码；历史变更不等于漏洞。",
                factors=("有可用本地历史变更。",),
            )
        static["entry_points"] = entries
        return AuditInput(
            operation_id=self.operation.operation_id,
            project_id=self.operation.project_id,
            snapshot_id=self.operation.snapshot_id,
            snapshot_sha256=self.operation.snapshot_sha256,
            upstream_manifest_ids=manifests,
            profile=frozen.profile,
            threat_model=threat_model.model_dump(mode="json"),
            metadata_evidence=frozen.evidence,
            files=tuple(assets),
            symbols=tuple(symbols),
            relations=tuple(relations),
            flows=tuple(flows),
            static_results=static,
            seeds=tuple({str(s.id): s for s in seeds}.values()),
            limitations=tuple(
                dict.fromkeys(
                    (
                        *limitations,
                        "动态分派、异步、IPC和近似数据依赖不能据此宣称完整可达性。",
                    )
                )
            ),
        )

    def freeze_context(self, context):
        ids = {
            s.id: str(
                uuid5(
                    self.operation.snapshot_id,
                    f"symbol:{s.file_path}:{s.start_byte}:{s.kind}",
                )
            )
            for s in context.symbols
        }
        ids.update(
            {
                r.id: str(
                    uuid5(
                        self.operation.snapshot_id,
                        f"relation:{r.file_path}:{r.start_byte}:{r.kind}",
                    )
                )
                for r in context.relations
            }
        )
        symbols = []
        for symbol in context.symbols:
            value = asdict(symbol)
            value["id"] = ids[symbol.id]
            value["parent_id"] = ids.get(symbol.parent_id)
            symbols.append(value)
        arguments = {}

        def visit(value, depth=0):
            if depth > 100:
                return
            if isinstance(value, dict):
                if value.get("kind") == "call" and value.get("relation_id"):
                    arguments[ids[value["relation_id"]]] = {
                        "receiver": value.get("receiver"),
                        "arguments": value.get("children", []),
                        "precision": "syntax_dependencies_not_path_sensitive",
                    }
                for item in value.values():
                    visit(item, depth + 1)
            elif isinstance(value, list):
                for item in value:
                    visit(item, depth + 1)

        for rows in context.statements.values():
            visit([asdict(row) for row in rows])

        def remap(value):
            if isinstance(value, str):
                return ids.get(value, value)
            if isinstance(value, list):
                return [remap(row) for row in value]
            if isinstance(value, dict):
                return {k: remap(v) for k, v in value.items()}
            return value

        relations = []
        for relation in context.relations:
            value = remap(asdict(relation))
            value["argument_mapping"] = remap(
                arguments.get(value["id"], {"arguments": [], "precision": "unresolved"})
            )
            relations.append(value)
        flows = []
        for flow in context.flows:
            value = remap(asdict(flow))
            value["id"] = str(
                uuid5(self.operation.snapshot_id, "flow:" + digest(value["path"]))
            )
            value["precision"] = "approximate"
            flows.append(value)
        return symbols, relations, flows
