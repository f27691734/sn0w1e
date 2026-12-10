from typing import TypedDict
from uuid import uuid4

from langgraph.graph import END, START, StateGraph

from ..contracts import EventDetail, EventKind, SourceRange
from ..errors import V2Error
from ..recon.contracts import ProjectProfile
from .builder import build_model
from .context import validate_evidence
from .contracts import BoundObservation, EvidenceRef, SecurityIndexPage, ThreatModel, ThreatModelState


class ModelingGraph(TypedDict, total=False):
    state: ThreatModelState
    profile: ProjectProfile
    observations: tuple[BoundObservation, ...]
    total: int
    limitations: tuple[str, ...]
    cursor: object
    failed: tuple
    model: ThreatModel


class ThreatModelOrchestrator:
    def __init__(self, session, index, evidence, repository, emit):
        self.session, self.index, self.evidence, self.repository, self.emit = session, index, evidence, repository, emit

    def call(self, state, operation, target, callback):
        identifier = uuid4()
        detail = EventDetail(operation=operation, operation_id=identifier, target_id=str(target))
        self.emit(state, EventKind.requested, detail)
        try:
            result = callback()
        except Exception as exc:
            code = exc.code if isinstance(exc, V2Error) else "threat_gateway_failed"
            self.emit(state, EventKind.gateway_failed, EventDetail(operation=operation, operation_id=identifier,
                target_id=str(target), error_code=code))
            raise V2Error(code) from None
        self.emit(state, EventKind.returned, detail)
        return result

    def collect(self, graph):
        state = ThreatModelState.model_validate(graph["state"])
        observations, failed, limitations, seen = [], [], set(), set()
        cursor, total = None, None
        while len(seen) < state.request.observation_limit:
            page = self.call(state, "security_index", state.snapshot_id, lambda:
                SecurityIndexPage.model_validate(self.index.page(state.snapshot_id, cursor,
                    min(100, state.request.observation_limit - len(seen)))))
            if page.snapshot_id != state.snapshot_id or total is not None and page.total != total:
                raise V2Error("security_index_scope_changed")
            total = page.total
            limitations.update(page.limitations)
            previous = str(cursor) if cursor else ""
            for item in page.observations:
                if item.snapshot_id != state.snapshot_id or item.id in seen or str(item.id) <= previous:
                    raise V2Error("security_observation_scope_invalid")
                previous = str(item.id)
                seen.add(item.id)
                try:
                    evidence_id = self.call(state, "source_evidence", item.id, lambda:
                        self.evidence.register(state.run_id, SourceRange(file_id=item.file_id, line=item.line, end_line=item.line)))
                    observations.append(BoundObservation(observation=item, evidence=EvidenceRef(kind="source", evidence_id=evidence_id)))
                except V2Error:
                    failed.append(item.id)
                    limitations.add("source_evidence_unavailable")
            if page.next_cursor and (not page.observations or page.next_cursor != page.observations[-1].id):
                raise V2Error("security_index_cursor_invalid")
            cursor = page.next_cursor
            if cursor is None:
                break
        if cursor:
            limitations.add("observation_limit_reached")
        return {"observations": tuple(observations), "failed": tuple(failed), "total": total or 0,
                "limitations": tuple(sorted(limitations)), "cursor": cursor}

    def compose(self, graph):
        model = build_model(graph["state"], graph["profile"], graph["observations"], graph["total"],
            graph["limitations"], graph["cursor"], graph["failed"])
        return {"model": ThreatModel.model_validate(model)}

    def verify(self, graph):
        model = ThreatModel.model_validate(graph["model"])
        validate_evidence(self.session, model, self.repository)
        self.emit(graph["state"], EventKind.validated, EventDetail(operation="threat_model", target_id=str(model.version_id)))
        return {"model": model}

    def run(self, state, profile):
        graph = StateGraph(ModelingGraph)
        graph.add_node("read_and_bind_index", self.collect)
        graph.add_node("compose_threat_baseline", self.compose)
        graph.add_node("verify_model_evidence", self.verify)
        graph.add_edge(START, "read_and_bind_index")
        graph.add_edge("read_and_bind_index", "compose_threat_baseline")
        graph.add_edge("compose_threat_baseline", "verify_model_evidence")
        graph.add_edge("verify_model_evidence", END)
        result = graph.compile().invoke({"state": state, "profile": profile}, config={"recursion_limit": 8})
        return ThreatModel.model_validate(result["model"])
