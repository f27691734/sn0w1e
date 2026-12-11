"""Construct candidate records from already delivered evidence, never human review writes."""

import re
from uuid import uuid5
from .contracts import CandidateDraft, CandidateRecord
from .cvss import calculate
from ..core.errors import AgentError
from ..artifacts.references import ReferenceResolver

NEGATIVE = re.compile(
    r"no security impact|not (?:a |an )?(?:security |exploitable )?(?:issue|vulnerability)|不(?:是|构成|存在)安全问题|无安全影响|不存在漏洞",
    re.I,
)


def validate_controls(workspace, task, controls):
    for control in controls:
        for identifier in control.evidence_ids:
            workspace.evidence.get(identifier, task.delivered_evidence_ids)
        if control.effectiveness == "effective" and control.unresolved:
            raise AgentError("control_effectiveness_unresolved")
        if control.effectiveness == "effective" and (
            len(set(control.evidence_ids)) < 2 or len(control.downstream_scope) < 5
        ):
            raise AgentError("control_effectiveness_requires_scope_evidence")


def construct(workspace, task, value):
    draft = CandidateDraft.model_validate(value)
    if NEGATIVE.search(draft.title + " " + draft.summary + " " + draft.security_impact):
        raise AgentError("non_security_finding_denied")
    if task.kind == "baseline":
        raise AgentError("candidate_requires_deep_investigation")
    if len(task.steps) < 2:
        raise AgentError("candidate_requires_investigation_loop")
    identifiers = (
        set(draft.evidence_ids)
        | {draft.primary_evidence_id}
        | set(draft.source_evidence_ids)
        | set(draft.sink_evidence_ids)
    )
    for control in (*draft.parameter_validation, *draft.security_controls):
        identifiers.update(control.evidence_ids)
    identifiers.update(claim.evidence_id for claim in draft.evidence_claims)
    identifiers.update(key for path in draft.call_paths for key in path)
    if len(identifiers) > 80:
        raise AgentError("candidate_evidence_limit")
    contextual = {
        claim.evidence_id
        for claim in draft.evidence_claims
        if claim.relation == "contextualizes"
    }
    for identifier in identifiers:
        if str(identifier) in workspace.state.evidence:
            workspace.evidence.get(identifier, task.delivered_evidence_ids)
        elif identifier in contextual:
            workspace.evidence.verified(identifier, task.delivered_evidence_ids)
        else:
            raise AgentError("candidate_requires_code_evidence")
    draft = CandidateDraft.model_validate(
        {**draft.model_dump(), "evidence_ids": tuple(sorted(identifiers, key=str))}
    )
    primary = workspace.evidence.get(
        draft.primary_evidence_id, task.delivered_evidence_ids
    )
    if (
        not primary.excerpt.strip()
        or primary.location.end_byte == primary.location.start_byte
    ):
        raise AgentError("candidate_requires_code")
    for identifier in draft.entry_symbol_ids:
        if str(identifier) not in {
            row["symbol_id"]
            for row in workspace.inputs().static_results["entry_points"]
            if row["symbol_id"]
        }:
            raise AgentError("candidate_entry_not_verified")
    notes = []
    path_complete = False
    claimed_entries = set(map(str, draft.entry_symbol_ids))
    for path in draft.call_paths:
        if not path:
            raise AgentError("candidate_empty_call_path")
        previous = None
        complete = True
        first_relation = workspace.evidence.get(
            path[0], task.delivered_evidence_ids
        ).payload.get("relation", {})
        if claimed_entries and first_relation.get("source_id") not in claimed_entries:
            raise AgentError("candidate_call_path_entry_mismatch")
        for identifier in path:
            evidence = workspace.evidence.get(identifier, task.delivered_evidence_ids)
            if evidence.kind != "call":
                raise AgentError("candidate_path_requires_call_evidence")
            relation = evidence.payload["relation"]
            if previous and previous != relation["source_id"]:
                raise AgentError("candidate_call_path_disconnected")
            previous = relation["target_id"]
            complete &= (
                relation["resolution"] == "resolved"
                and previous is not None
                and not evidence.payload.get("partial_code")
            )
        path_complete |= complete
    validate_controls(
        workspace, task, (*draft.parameter_validation, *draft.security_controls)
    )
    resolver = ReferenceResolver(
        workspace.operation,
        workspace.artifacts.execution,
        workspace.artifacts.upstream,
        lambda identifier: workspace.evidence.verified(
            identifier, task.delivered_evidence_ids
        ),
    )
    resolver.check(
        draft.model_dump_json()
        + "".join(f" [证据](evidence://{identifier})" for identifier in identifiers)
    )
    classification = draft.classification
    if classification in {"confirmed_vulnerability", "high_confidence_vulnerability"}:
        unknown_control = any(
            row.effectiveness in {"unknown", "partial"}
            for row in (*draft.parameter_validation, *draft.security_controls)
        )
        if (
            not (
                draft.entry_symbol_ids
                and draft.source_evidence_ids
                and draft.sink_evidence_ids
                and path_complete
            )
            or draft.unknowns
            or draft.assumptions
            or draft.unresolved_paths
            or unknown_control
        ):
            classification = "potential_vulnerability"
            notes.append(
                "输入、调用路径或控制证据不完整，程序降为待核实候选，不确认可利用性。"
            )
        elif classification == "confirmed_vulnerability":
            classification = "high_confidence_vulnerability"
            notes.append("仅进行静态代码调查；保留高置信候选，最终裁决属于人工。")
    if not draft.entry_symbol_ids and classification not in {
        "security_weakness",
        "unknown",
    }:
        classification = "security_weakness"
        notes.append(
            "没有程序绑定的攻击入口，保留不安全编码弱点，不声称远程可利用漏洞。"
        )
    remote_entry = any(
        row["symbol_id"] in set(map(str, draft.entry_symbol_ids))
        and row["declaration"].get("interface_type")
        in {"REST", "WebSocket", "gRPC", "Network Listener"}
        for row in workspace.inputs().static_results["entry_points"]
    )
    vector, score, severity = (None, None, draft.severity)
    if draft.cvss_metrics and draft.cvss_metrics.AV == "N" and not remote_entry:
        notes.append("尚未证明网络入口，不计算模型提出的网络向量，保留指标供人工复核。")
    elif draft.cvss_metrics:
        vector, score, severity = calculate(draft.cvss_metrics)
        if score == 0 and classification not in {"security_weakness", "unknown"}:
            raise AgentError("zero_impact_vulnerability_denied")
    identifier = uuid5(
        workspace.operation.operation_id,
        "candidate:"
        + draft.vulnerability_type
        + ":"
        + primary.location.model_dump_json(),
    )
    return CandidateRecord(
        id=identifier,
        operation_id=workspace.operation.operation_id,
        task_id=task.id,
        project_id=workspace.operation.project_id,
        snapshot_id=workspace.operation.snapshot_id,
        model=workspace.operation.identity.model,
        simulation=workspace.operation.identity.simulation,
        draft=draft,
        classification=classification,
        classification_notes=tuple(notes),
        location=primary.location,
        code_excerpt=primary.excerpt,
        cvss_vector=vector,
        cvss_score=score,
        severity=severity,
    )
