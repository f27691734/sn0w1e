from uuid import uuid4

from yaml import YAMLError

from sqlalchemy import select

from ..core.errors import AgentError
from ..models import ArtifactRecord, ManifestRecord, WorkItem, now
from .contracts import ArtifactManifest, ManifestEntry
from .validator import parse_document
from .contract_loader import contract
from ..core.skill_loader import SkillLoader


def publish(session, store, operation, work, execution, records):
    existing = session.scalar(select(ManifestRecord).where(ManifestRecord.work_id == work.id))
    if existing:
        manifest = ArtifactManifest.model_validate(existing.manifest)
        store.verify_bundle(manifest, existing.content_hash)
        return manifest
    entries = tuple(ManifestEntry(artifact_id=row.id, operation_id=operation.operation_id, phase=operation.phase,
        path=row.path, snapshot_id=operation.snapshot_id, content_hash=row.content_hash,
        created_at=row.metadata_json["created_at"], model_version=row.metadata_json["model_version"],
        attempt_id=row.metadata_json["attempt_id"]) for row in records)
    manifest = ArtifactManifest(id=uuid4(), operation_id=operation.operation_id, session_id=operation.session_id,
        snapshot_id=operation.snapshot_id, phase=operation.phase, simulation=operation.identity.simulation,
        contract_hash=execution.contract_hash, entries=entries, created_at=now(), upstream_manifest_ids=execution.upstream_manifest_ids)
    digest = store.bundle(manifest, records)
    store.verify_bundle(manifest, digest)
    session.add(ManifestRecord(id=str(manifest.id), operation_id=str(operation.operation_id), work_id=work.id,
        phase=int(operation.phase), manifest=manifest.model_dump(mode="json"), content_hash=digest))
    session.flush()
    return manifest


class StageCompletionGate:
    """Verify an artifact bundle, not the correctness of a security conclusion."""
    def __init__(self, session, store, loader=None):
        self.session, self.store = session, store
        self.loader = loader or SkillLoader()

    def verify(self, identifier, operation, consumer_phase=None):
        record = self.session.get(ManifestRecord, str(identifier))
        if record is None or record.operation_id != str(operation.operation_id):
            raise AgentError("artifact_manifest_not_authorized")
        try:
            manifest = ArtifactManifest.model_validate(record.manifest)
        except ValueError:
            raise AgentError("artifact_manifest_contract_invalid") from None
        specification, digest = contract(self.loader, manifest.phase)
        if (manifest.contract_hash != digest or {entry.path for entry in manifest.entries}
                != {item.path for item in specification.required_artifacts}):
            raise AgentError("artifact_manifest_contract_invalid")
        work = self.session.get(WorkItem, record.work_id)
        if (str(manifest.id) != record.id or manifest.operation_id != operation.operation_id or manifest.snapshot_id != operation.snapshot_id
                or manifest.simulation != operation.identity.simulation
                or record.phase != int(manifest.phase) or work is None or work.operation_id != record.operation_id
                or (work.artifact_state or {}).get("manifest_id") != record.id
                or work.session_id != str(manifest.session_id) or work.phase != int(manifest.phase)
                or consumer_phase is not None and manifest.phase >= consumer_phase):
            raise AgentError("artifact_manifest_scope_invalid")
        self.store.verify_bundle(manifest, record.content_hash)
        for entry in manifest.entries:
            artifact = self.session.get(ArtifactRecord, str(entry.artifact_id))
            if (artifact is None or artifact.work_id != work.id or artifact.status != "validated" or artifact.content_hash != entry.content_hash
                    or artifact.operation_id != record.operation_id or artifact.phase != int(manifest.phase)
                    or artifact.path != entry.path or artifact.metadata_json.get("snapshot_id") != str(operation.snapshot_id)):
                raise AgentError("artifact_manifest_entry_invalid")
            try:
                metadata, body = parse_document(self.store.read(artifact))
            except (ValueError, YAMLError, RecursionError):
                raise AgentError("artifact_manifest_metadata_invalid") from None
            if (metadata.model_dump(mode="json") != artifact.metadata_json or metadata.artifact_id != entry.artifact_id
                    or metadata.snapshot_id != manifest.snapshot_id or metadata.operation_id != manifest.operation_id
                    or metadata.phase != manifest.phase or metadata.session_id != manifest.session_id
                    or metadata.simulation != manifest.simulation or not body.strip()
                    or metadata.attempt_id != entry.attempt_id or metadata.model_version != entry.model_version
                    or metadata.created_at != entry.created_at):
                raise AgentError("artifact_manifest_metadata_invalid")
        return manifest
