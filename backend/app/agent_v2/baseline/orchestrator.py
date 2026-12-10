from typing import TypedDict
from uuid import UUID, uuid4

from langgraph.graph import END, START, StateGraph

from ..contracts import EventDetail, EventKind, SourceEvidence
from ..errors import V2Error
from ..models import EvidenceRecord
from .contracts import BaselineModelInput, UnitOutput


class UnitGraph(TypedDict, total=False):
    request: BaselineModelInput
    output: UnitOutput


class BaselineOrchestrator:
    """Bounded checklist only. No tool loop or attack-chain investigation."""
    def __init__(self, session, evidence, model, state, emit, trace=None):
        self.session, self.evidence, self.model, self.state, self.emit = session, evidence, model, state, emit
        self.trace = trace

    def review(self, graph):
        if self.trace is None:
            output = self.model.complete(graph["request"], self.state.request.context_byte_budget)
        else:
            output = self.model.complete(graph["request"], self.state.request.context_byte_budget, trace=self.trace)
        return {"output": UnitOutput.model_validate(output)}

    def validate(self, graph):
        request, output = graph["request"], UnitOutput.model_validate(graph["output"])
        if (output.run_id != request.run_id or output.unit_id != request.unit_id
                or output.simulation != self.state.identity.simulation
                or any(check.evidence_id != request.evidence_id for check in output.checks)):
            raise V2Error("baseline_output_scope_invalid")
        self.evidence.verify_references(request.run_id, self.state.snapshot_id, (request.evidence_id,))
        return {"output": output}

    def run(self, unit, file, threat):
        operation = uuid4()
        self.emit(EventKind.requested, EventDetail(operation="baseline_review", operation_id=operation, target_id=unit.id))
        try:
            identifier = self.evidence.register_window(self.state.run_id, UUID(file.code_file_id), unit.start_byte, unit.end_byte)
            unit.evidence_id = str(identifier)
            source = SourceEvidence.model_validate(self.session.get(EvidenceRecord, str(identifier)).source)
            if source.file_sha256 != file.sha256:
                raise V2Error("baseline_source_changed")
            local = {item.observation.id for item in threat.observations if str(item.observation.file_id) == file.code_file_id}
            patterns = tuple((entity.kind + ":" + entity.status + ":" + entity.assertion + ":" + entity.label[:100])
                for entity in threat.entities if entity.observation_id in local)[:8]
            request = BaselineModelInput(run_id=self.state.run_id, unit_id=UUID(unit.id),
                threat_model_version_id=threat.version_id, profile_version_id=threat.profile_version_id,
                simulation=self.state.identity.simulation, evidence_id=identifier, source=source,
                language=file.language,
                local_patterns=patterns, unknowns=tuple(item[:120] for item in threat.unknowns[:8]))
            graph = StateGraph(UnitGraph)
            graph.add_node("review_checklist", self.review)
            graph.add_node("validate_review", self.validate)
            graph.add_edge(START, "review_checklist")
            graph.add_edge("review_checklist", "validate_review")
            graph.add_edge("validate_review", END)
            result = graph.compile().invoke({"request": request}, config={"recursion_limit": 5})
            output = UnitOutput.model_validate(result["output"])
            self.emit(EventKind.returned, EventDetail(operation="baseline_review", operation_id=operation,
                target_id=unit.id, evidence_ids=(identifier,)))
            return identifier, output
        except Exception as exc:
            code = exc.code if isinstance(exc, V2Error) else "baseline_review_failed"
            self.emit(EventKind.gateway_failed, EventDetail(operation="baseline_review", operation_id=operation,
                target_id=unit.id, error_code=code))
            raise V2Error(code) from None
