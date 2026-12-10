"""Version-pinned, pageable project context shared by every professional workflow."""
from uuid import UUID

from ..contracts import SourceEvidence
from ..errors import V2Error
from ..models import EvidenceRecord


class SharedAuditContext:
    def __init__(self, session, threat, profile, evidence, run_id, repository):
        self.session, self.threat, self.profile = session, threat, profile
        self.evidence, self.run_id, self.repository = evidence, run_id, repository

    def threat_page(self, after=0, limit=8):
        items = []
        for entity in self.threat.entities[after:after + limit]:
            data = entity.model_dump(mode="json", exclude={"evidence"})
            refs = []
            for ref in entity.evidence:
                if ref.kind == "profile_metadata":
                    refs.append({"metadata_evidence_id": str(ref.evidence_id)})
                else:
                    original = self.session.get(EvidenceRecord, str(ref.evidence_id))
                    if original is None or original.snapshot_id != str(self.threat.snapshot_id) or original.run_id != str(self.threat.run_id):
                        raise V2Error("shared_threat_evidence_invalid")
                    source = SourceEvidence.model_validate(original.source)
                    identifier = self.evidence.register_window(self.run_id, source.file_id, source.start_byte, source.end_byte)
                    refs.append({"evidence_id": str(identifier), "source": source.model_dump(mode="json")})
            items.append({**data, "evidence": refs})
        return {"version_id": str(self.threat.version_id), "profile_version_id": str(self.profile.version_id), "items": items,
            "next_offset": after + limit if after + limit < len(self.threat.entities) else None,
            "unknowns": self.threat.unknowns, "limitations": self.threat.limitations}

    def profile_page(self, after=0, limit=8):
        facts = self.profile.facts[after:after + limit]
        items = [{"key": fact.key, "values": fact.values, "metadata_evidence_id": str(fact.evidence_id), "locator": fact.locator} for fact in facts]
        return {"version_id": str(self.profile.version_id), "items": items,
            "assumptions": self.profile.assumptions, "unknowns": self.profile.unknowns, "git": self.profile.git.model_dump(mode="json"),
            "next_offset": after + limit if after + limit < len(self.profile.facts) else None}
