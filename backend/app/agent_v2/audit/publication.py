from uuid import UUID

from sqlalchemy import select

from ..contracts import EventDetail, EventKind, SourceEvidence
from ..errors import V2Error
from ..events import record
from ..evidence import EvidenceStore
from ..gateways.publication import FindingPublicationGateway
from ..models import AuditClaim, ChallengeRecord, EvidenceRecord
from .contracts import ChallengeOutput, ClaimOutput
from .cvss import calculate


def publish_claim(session, state, claim_id, repository):
    row = session.get(AuditClaim, str(claim_id))
    if row is None or row.run_id != str(state.run_id):
        raise V2Error("audit_claim_scope_invalid")
    claim = ClaimOutput.model_validate(row.claim)
    if claim.simulation or claim.verdict != "vulnerable":
        return None
    challenge = session.scalar(select(ChallengeRecord).where(ChallengeRecord.claim_id == row.id))
    if challenge is None:
        raise V2Error("challenge_review_required")
    result = ChallengeOutput.model_validate(challenge.result)
    if result.claim_id != UUID(row.id) or result.run_id != state.run_id or result.simulation:
        raise V2Error("challenge_review_scope_invalid")
    store = EvidenceStore(session, repository)
    store.verify_references(state.run_id, state.snapshot_id, claim.evidence_ids)
    store.verify_references(state.run_id, state.snapshot_id, result.evidence_ids)
    sources = {str(key): SourceEvidence.model_validate(session.get(EvidenceRecord, str(key)).source) for key in claim.evidence_ids}
    cvss = calculate(claim.cvss_vector)
    if cvss != row.cvss:
        raise V2Error("claim_score_changed")
    identifier = FindingPublicationGateway(session).publish(state.request.job_id, claim, sources, cvss, result)
    row.finding_id = str(identifier)
    record(session, state, EventKind.validated, EventDetail(operation="publication", target_id=row.id, evidence_ids=claim.evidence_ids[:8]))
    return identifier
