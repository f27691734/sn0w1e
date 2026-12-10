"""An independent R0 graph. No Recon, investigation, or publication nodes."""
from typing import TypedDict
from uuid import uuid4

from langgraph.graph import END, START, StateGraph

from .contracts import EventDetail, EventKind, ModelStageInput, R0Result, StageOutput
from .errors import V2Error
from .evidence import EvidenceStore
from .gateways.ports import ModelPort
from .state import AuditState, evolve


class GraphState(TypedDict):
    audit: AuditState


class R0Orchestrator:
    def __init__(self, model: ModelPort, evidence: EvidenceStore, emit):
        self.model, self.evidence, self.emit = model, evidence, emit
        self.current = None

    def invoke_gateway(self, audit, operation, callback):
        identifier = uuid4()
        detail = EventDetail(operation=operation, operation_id=identifier)
        self.emit(audit, EventKind.requested, detail)
        try:
            output = callback()
        except Exception as exc:
            code = exc.code if isinstance(exc, V2Error) else "gateway_execution_failed"
            self.emit(audit, EventKind.gateway_failed,
                EventDetail(operation=operation, operation_id=identifier, error_code=code))
            raise V2Error(code) from None
        return output, identifier

    def bind_evidence(self, state: GraphState):
        audit = state["audit"]
        identifiers = []
        for request in audit.request.evidence_requests:
            identifier, operation = self.invoke_gateway(audit, "source_evidence",
                lambda: self.evidence.register(audit.run_id, request))
            identifiers.append(identifier)
            self.emit(audit, EventKind.returned, EventDetail(operation="source_evidence", operation_id=operation,
                evidence_ids=(identifier,)))
        self.current = evolve(audit, evidence_ids=tuple(dict.fromkeys(identifiers)))
        return {"audit": self.current}

    def simulate(self, state: GraphState):
        audit = state["audit"]
        if audit.model_calls >= audit.request.policy.max_model_calls:
            raise V2Error("model_call_budget_exceeded")
        self.current = evolve(audit, model_calls=audit.model_calls + 1)
        request = ModelStageInput(run_id=audit.run_id, snapshot_id=audit.request.snapshot_id,
            evidence_ids=audit.evidence_ids)
        output, operation = self.invoke_gateway(audit, "model", lambda:
            StageOutput[R0Result].model_validate(self.model.complete(request, audit.request.policy)))
        self.emit(audit, EventKind.returned, EventDetail(operation="model", operation_id=operation))
        if (output.run_id != audit.run_id or output.snapshot_id != audit.request.snapshot_id
                or output.stage != audit.stage or not output.simulation
                or set(output.payload.evidence_ids) - set(audit.evidence_ids)):
            raise V2Error("stage_output_scope_invalid")
        self.current = evolve(self.current, result=output)
        return {"audit": self.current}

    def validate(self, state: GraphState):
        audit = state["audit"]
        if audit.result is None:
            raise V2Error("stage_output_missing")
        self.evidence.verify_references(audit.run_id, audit.request.snapshot_id, audit.result.payload.evidence_ids)
        self.emit(audit, EventKind.validated, EventDetail(evidence_ids=audit.result.payload.evidence_ids))
        return {"audit": AuditState.model_validate(audit.model_dump())}

    def run(self, audit: AuditState) -> AuditState:
        self.current = audit
        graph = StateGraph(GraphState)
        graph.add_node("bind_program_evidence", self.bind_evidence)
        graph.add_node("simulate_contract", self.simulate)
        graph.add_node("validate_contract", self.validate)
        graph.add_edge(START, "bind_program_evidence")
        graph.add_edge("bind_program_evidence", "simulate_contract")
        graph.add_edge("simulate_contract", "validate_contract")
        graph.add_edge("validate_contract", END)
        result = graph.compile().invoke({"audit": audit}, config={"recursion_limit": 8})
        return AuditState.model_validate(result["audit"])
