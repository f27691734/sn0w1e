"""Pinned, read-only V2 context shared by later workflows. Never selects latest."""
from uuid import UUID

from ..errors import V2Error
from ..evidence import EvidenceStore
from ..models import AuditRun, MetadataEvidenceRecord, ProfileVersion, ThreatModelVersion
from ..recon.contracts import MetadataEvidence, ProjectProfile, ReconState
from ..recon.profile import inventory_values
from ..service import read_state
from .contracts import ThreatContextRequest, ThreatModel


def load_profile(session, identifier: UUID):
    row = session.get(ProfileVersion, str(identifier))
    if row is None:
        raise V2Error("profile_not_found")
    profile = ProjectProfile.model_validate(row.profile)
    if (str(profile.version_id) != row.id or str(profile.run_id) != row.run_id
            or str(profile.snapshot_id) != row.snapshot_id or str(profile.project_id) != row.project_id):
        raise V2Error("profile_scope_invalid")
    origin = session.get(AuditRun, row.run_id)
    state = read_state(origin) if origin else None
    if (not isinstance(state, ReconState) or state.status not in {"completed", "incomplete"}
            or state.result.payload.profile_version_id != profile.version_id):
        raise V2Error("profile_not_finalized")
    if not profile.facts:
        raise V2Error("profile_evidence_missing")
    for fact in profile.facts:
        evidence = session.get(MetadataEvidenceRecord, str(fact.evidence_id))
        if not evidence or evidence.run_id != row.run_id or evidence.snapshot_id != row.snapshot_id:
            raise V2Error("profile_evidence_scope_invalid")
        data = MetadataEvidence.model_validate(evidence.data)
        if data.run_id != profile.run_id or data.snapshot_id != profile.snapshot_id:
            raise V2Error("profile_evidence_scope_invalid")
        if data.inventory:
            values = inventory_values(data.inventory).get(fact.key)
            locator = "/inventory/" + fact.key
            if data.inventory.snapshot.sha256 != profile.snapshot_sha256 or data.inventory.project_id != profile.project_id:
                raise V2Error("profile_evidence_changed")
        else:
            values = data.manifest.fields.get(fact.key)
            locator = data.manifest.path + "#/fields/" + fact.key
        if values != fact.values or locator != fact.locator:
            raise V2Error("profile_evidence_changed")
    return profile


def validate_evidence(session, model: ThreatModel, repository):
    profile = load_profile(session, model.profile_version_id)
    if (profile.project_id != model.project_id or profile.snapshot_id != model.snapshot_id
            or profile.snapshot_sha256 != model.snapshot_sha256):
        raise V2Error("threat_profile_scope_invalid")
    metadata_ids = {fact.evidence_id for fact in profile.facts}
    source_ids = {item.evidence.evidence_id for item in model.observations}
    for entity in model.entities:
        for ref in entity.evidence:
            if ref.evidence_id not in (metadata_ids if ref.kind == "profile_metadata" else source_ids):
                raise V2Error("threat_evidence_reference_invalid")
    EvidenceStore(session, repository).verify_references(model.run_id, model.snapshot_id, tuple(source_ids))


class SharedThreatContext:
    def __init__(self, session, repository):
        self.session, self.repository = session, repository

    def get(self, request: ThreatContextRequest) -> ThreatModel:
        request = ThreatContextRequest.model_validate(request)
        row = self.session.get(ThreatModelVersion, str(request.version_id))
        if row is None:
            raise V2Error("threat_model_not_found")
        model = ThreatModel.model_validate(row.model)
        if (model.version_id != request.version_id or model.snapshot_id != request.snapshot_id
                or model.profile_version_id != request.profile_version_id
                or str(model.run_id) != row.run_id or str(model.project_id) != row.project_id
                or str(model.snapshot_id) != row.snapshot_id or str(model.profile_version_id) != row.profile_id
                or (str(model.parent_version_id) if model.parent_version_id else None) != row.parent_id):
            raise V2Error("threat_context_scope_invalid")
        with self.repository.verified_scope(model.snapshot_id):
            validate_evidence(self.session, model, self.repository)
        return model
