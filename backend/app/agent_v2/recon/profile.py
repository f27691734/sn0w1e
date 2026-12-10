from uuid import UUID, uuid4

from sqlalchemy import select

from ..errors import V2Error
from ..models import MetadataEvidenceRecord, ProfileVersion
from .contracts import MetadataEvidence, ProfileFact, ProjectProfile, RepositoryMetadata


def inventory_values(metadata):
    languages = sorted({item.language for item in metadata.files if item.language})
    names = {item.path.rsplit("/", 1)[-1] for item in metadata.files}
    builds = sorted({label for name, label in (("CMakeLists.txt", "CMake"), ("build.gradle", "Gradle"),
        ("build.gradle.kts", "Gradle"), ("pom.xml", "Maven"), ("go.mod", "Go modules"),
        ("pyproject.toml", "Python packaging")) if name in names})
    return {"languages": tuple(languages), "file_count": (str(len(metadata.files)),), "build_systems": tuple(builds)}


def store_metadata(session, state, metadata: RepositoryMetadata):
    records = [MetadataEvidence(run_id=state.run_id, snapshot_id=state.request.snapshot_id,
        kind="archive_inventory", inventory=metadata)]
    records.extend(MetadataEvidence(run_id=state.run_id, snapshot_id=state.request.snapshot_id,
        kind="manifest_fields", manifest=item) for item in metadata.manifests)
    for evidence in records:
        session.add(MetadataEvidenceRecord(id=str(uuid4()), run_id=str(state.run_id),
            snapshot_id=str(state.request.snapshot_id), data=evidence.model_dump(mode="json")))
    session.flush()


def publish_profile(session, state, git_summary):
    rows = session.scalars(select(MetadataEvidenceRecord).where(MetadataEvidenceRecord.run_id == str(state.run_id))).all()
    facts, inventory = [], None
    for row in rows:
        evidence = MetadataEvidence.model_validate(row.data)
        if evidence.snapshot_id != state.request.snapshot_id or evidence.run_id != state.run_id:
            raise V2Error("metadata_evidence_scope_invalid")
        if evidence.inventory:
            inventory = evidence.inventory
            if inventory.snapshot.sha256 != state.snapshot_sha256:
                raise V2Error("metadata_evidence_changed")
            for key, values in inventory_values(inventory).items():
                if values:
                    facts.append(ProfileFact(key=key, values=values, evidence_id=UUID(row.id), locator="/inventory/" + key))
        elif evidence.manifest:
            for key, values in evidence.manifest.fields.items():
                facts.append(ProfileFact(key=key, values=values, evidence_id=UUID(row.id),
                    locator=evidence.manifest.path + "#/fields/" + key))
    if inventory is None:
        raise V2Error("metadata_evidence_missing")
    unknowns = {"project_business_purpose", "deployment_topology", "business_security_requirements", *inventory.limitations}
    if git_summary.status == "unavailable":
        unknowns.add("git_history_unavailable")
    if git_summary.source_id:
        unknowns.add("archive_git_tree_equivalence_not_verified")
    if git_summary.status == "incomplete":
        unknowns.add("git_history_incomplete")
    profile = ProjectProfile(version_id=uuid4(), run_id=state.run_id, snapshot_id=state.request.snapshot_id,
        snapshot_sha256=state.snapshot_sha256, project_id=inventory.project_id, facts=tuple(facts),
        unknowns=tuple(sorted(unknowns)), git=git_summary)
    session.add(ProfileVersion(id=str(profile.version_id), run_id=str(state.run_id),
        snapshot_id=str(profile.snapshot_id), project_id=str(profile.project_id), profile=profile.model_dump(mode="json")))
    session.flush()
    return profile
