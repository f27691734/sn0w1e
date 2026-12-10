import hashlib
import json
from uuid import UUID, uuid4

from sqlalchemy import select

from ..contracts import EventDetail, EventKind
from ..errors import V2Error
from ..events import record
from ..evidence import EvidenceStore
from ..gateways.context import ContextGateway
from ..gateways.audit_model import COMMON, PROMPTS
from ..models import AuditClaim, ChallengeRecord, EvidenceRecord, ReflectionRecord
from ..threat_model.context import SharedThreatContext
from ..threat_model.context import load_profile
from ..threat_model.contracts import ThreatContextRequest
from .contracts import ChallengeOutput, ClaimOutput, InvestigationSpec, LoopState, ReflectionOutput, TaskCheckpoint
from .cvss import calculate
from .loop import ProfessionalLoop
from .tools import AuditTools
from .shared import SharedAuditContext
from .skills import select_plays


SCHEMAS = {"investigate": ClaimOutput, "challenge": ChallengeOutput, "reflection": ReflectionOutput}


def cluster_key(claim):
    dimensions = {"preconditions": sorted(set(claim.preconditions)), "component": claim.component,
        "attack_surface": claim.attack_surface, "root_cause": claim.root_cause,
        "security_controls": sorted(set(claim.security_controls))}
    return hashlib.sha256(json.dumps(dimensions, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def first_window(repository, state, file_id):
    file = repository.read_file(state.snapshot_id, UUID(str(file_id)))
    end = min(len(file.raw), 2000)
    while end:
        try:
            file.raw[:end].decode("utf-8"); break
        except UnicodeDecodeError:
            end -= 1
    if not end:
        raise V2Error("audit_empty_seed")
    return {"file_id": str(file_id), "start_byte": 0, "end_byte": end}


def initial_context(session, task, state, repository, evidence, threat):
    phase = task.kind
    schema = SCHEMAS[phase]
    initial = {"run_id": str(state.run_id), "task_id": task.id, "simulation": state.identity.simulation,
        "phase": phase, "output_schema": schema.model_json_schema(),
        "threat_context": {"version_id": str(threat.version_id), "profile_version_id": str(threat.profile_version_id),
            "unknowns": threat.unknowns[:8], "limitations": threat.limitations[:8],
            "assumptions": [entity.label for entity in threat.entities if entity.status == "assumption"][:8]}}
    if phase == "investigate":
        spec = InvestigationSpec.model_validate(task.payload)
        initial["spec"] = spec.model_dump(mode="json")
        initial["security_plays"] = select_plays(spec.driver, spec.category)
        seed = first_window(repository, state, spec.file_id)
    else:
        claim_ids = [task.payload["claim_id"]] if phase == "challenge" else task.payload["claim_ids"]
        rows = [session.get(AuditClaim, key) for key in claim_ids]
        if any(row is None or row.run_id != str(state.run_id) for row in rows):
            raise V2Error("audit_claim_scope_invalid")
        claims = [ClaimOutput.model_validate(row.claim) for row in rows]
        primary = session.get(EvidenceRecord, str(claims[0].primary_evidence_id))
        if primary is None or primary.run_id != str(state.run_id):
            raise V2Error("audit_claim_evidence_invalid")
        seed = {"file_id": primary.file_id, "start_byte": primary.start_byte, "end_byte": min(primary.end_byte, primary.start_byte + 2000)}
        raw = repository.read_file(state.snapshot_id, UUID(primary.file_id)).raw
        while seed["end_byte"] > seed["start_byte"]:
            try:
                raw[seed["start_byte"]:seed["end_byte"]].decode("utf-8"); break
            except UnicodeDecodeError:
                seed["end_byte"] -= 1
        if phase == "challenge":
            # Deliberately exclude original rationale, confidence, transcript, tool
            # history, review result and recommendations. Fresh model thread/tools.
            initial["proposition"] = {"claim_id": rows[0].id, "verdict": claims[0].verdict,
                "title": claims[0].title, "category": claims[0].category, "preconditions": claims[0].preconditions}
        else:
            initial["cluster_id"] = task.payload["cluster_id"]
            initial["hypotheses"] = [{"claim_id": row.id, "component": claim.component, "attack_surface": claim.attack_surface,
                "root_cause": claim.root_cause, "preconditions": claim.preconditions, "security_controls": claim.security_controls,
                "verdict": claim.verdict} for row, claim in zip(rows, claims)]
    identifier = evidence.register_window(state.run_id, UUID(seed["file_id"]), seed["start_byte"], seed["end_byte"])
    source = repository.source_window(state.snapshot_id, UUID(seed["file_id"]), seed["start_byte"], seed["end_byte"])
    initial["seed"] = seed
    initial["evidence"] = [{"id": str(identifier), "source": source.model_dump(mode="json")}]
    return LoopState(messages=[{"role": "system", "content": COMMON + PROMPTS[phase]},
        {"role": "user", "content": json.dumps(initial, ensure_ascii=False)}], evidence_ids=[identifier])


def run_professional_step(session, task, state, repository, model, trace):
    checkpoint = TaskCheckpoint.model_validate(task.checkpoint)
    if model.identity != state.identity:
        raise V2Error("audit_model_configuration_changed")
    threat = SharedThreatContext(session, repository).get(ThreatContextRequest(version_id=state.threat_model_version_id,
        snapshot_id=state.snapshot_id, profile_version_id=state.profile_version_id))
    evidence = EvidenceStore(session, repository)
    emit = lambda kind, detail: record(session, state, kind, detail)
    with repository.verified_scope(state.snapshot_id):
        context = ContextGateway(session, repository, state.snapshot_id, state.run_id, evidence)
        profile = load_profile(session, state.profile_version_id)
        shared = SharedAuditContext(session, threat, profile, evidence, state.run_id, repository)
        initial = None if checkpoint.graph else initial_context(session, task, state, repository, evidence, threat)
        loop = ProfessionalLoop(task.id, model, AuditTools(context, emit, shared), SCHEMAS[task.kind], state.request,
            lambda: None, trace, emit)  # A call was durably reserved by task admission.
        output, graph = loop.step(initial, checkpoint.graph)
        evidence.verify_references(state.run_id, state.snapshot_id, output.evidence_ids)
        if output.final:
            result = SCHEMAS[task.kind].model_validate(output.final)
            if result.run_id != state.run_id:
                raise V2Error("audit_output_scope_invalid")
            selected = set(result.evidence_ids)
            if task.kind == "investigate":
                for key in result.path_ids:
                    for edge in output.paths[str(key)]["edges"]:
                        if UUID(edge["evidence_id"]) not in selected:
                            raise V2Error("audit_path_evidence_missing")
                session.add(AuditClaim(id=str(uuid4()), run_id=str(state.run_id), task_id=task.id,
                    claim=result.model_dump(mode="json"), paths={str(key): output.paths[str(key)] for key in result.path_ids},
                    cvss=calculate(result.cvss_vector) if result.cvss_vector else None))
            elif task.kind == "challenge":
                if str(result.claim_id) != task.payload["claim_id"]:
                    raise V2Error("challenge_claim_scope_invalid")
                for example in result.counterexamples:
                    evidence.verify_references(state.run_id, state.snapshot_id, example.evidence_ids)
                session.add(ChallengeRecord(id=str(uuid4()), run_id=str(state.run_id), claim_id=str(result.claim_id), task_id=task.id,
                    result=result.model_dump(mode="json")))
            else:
                if result.cluster_id != task.payload["cluster_id"]:
                    raise V2Error("reflection_cluster_scope_invalid")
                session.add(ReflectionRecord(id=str(uuid4()), run_id=str(state.run_id), cluster_id=result.cluster_id,
                    task_id=task.id, claim_ids=task.payload["claim_ids"], result=result.model_dump(mode="json")))
            emit(EventKind.validated, EventDetail(operation={"investigate": "investigation", "challenge": "challenge_review", "reflection": "reflection_review"}[task.kind], target_id=task.id))
    return bool(output.final), TaskCheckpoint(graph=graph, result=output.final)
