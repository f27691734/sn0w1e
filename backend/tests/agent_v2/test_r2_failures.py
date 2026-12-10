from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from app.agent_v2.errors import V2Error
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.gateways.security_index import SecurityIndexGateway
from app.agent_v2.models import ProfileVersion, ThreatModelVersion, EventRecord
from app.agent_v2.threat_model.contracts import ThreatModelInput, ThreatModel
from app.agent_v2.threat_model.service import create_threat_run, run_threat_model
from app.models import CodeFile
from r2_fixtures import prepare_profile, PROJECTS
from test_r2_model import execute


def test_failed_source_evidence_is_omitted_and_reported_as_incomplete(repository):
    factory, storage, *_ = repository
    snapshot, profile = prepare_profile(repository, PROJECTS["Python"])
    with factory.begin() as session:
        file = session.scalar(select(CodeFile).where(CodeFile.snapshot_id == snapshot.id))
        file.sha256 = "e" * 64
        row, model = execute(session, storage, profile.id)
        assert row.status == "incomplete" and not model.observations
        assert "source_evidence_unavailable" in model.limitations and model.unverified_observation_ids
        assert not any(e.kind == "attack_surface" for e in model.entities)


def test_forged_profile_metadata_cannot_be_used_for_modeling(repository):
    factory, storage, *_ = repository
    _, profile = prepare_profile(repository, PROJECTS["Python"])
    with factory.begin() as session:
        row = session.get(ProfileVersion, profile.id)
        raw = {**row.profile, "facts": [{**row.profile["facts"][0], "evidence_id": str(uuid4())}]}
        row.profile = raw
        with pytest.raises(V2Error, match="profile_evidence_scope_invalid"):
            create_threat_run(session, LocalRepositoryGateway(session, storage), ThreatModelInput(profile_version_id=UUID(profile.id)))


def test_invalid_parent_scope_is_rejected_without_new_run(repository):
    factory, storage, *_ = repository
    _, profile = prepare_profile(repository, PROJECTS["Python"])
    with factory.begin() as session:
        with pytest.raises(V2Error, match="threat_parent_scope_invalid"):
            create_threat_run(session, LocalRepositoryGateway(session, storage), ThreatModelInput(
                profile_version_id=UUID(profile.id), parent_version_id=uuid4()))


def test_gateway_cannot_inject_observations_for_other_snapshots(repository):
    factory, storage, *_ = repository
    _, profile = prepare_profile(repository, PROJECTS["Python"])
    class ForgedIndex:
        def page(self, *args):
            return {"snapshot_id": str(uuid4()), "observations": [], "total": 0}
    with factory.begin() as session:
        repository_gateway = LocalRepositoryGateway(session, storage)
        row = create_threat_run(session, repository_gateway, ThreatModelInput(profile_version_id=UUID(profile.id)))
        run_threat_model(session, UUID(row.id), repository_gateway, ForgedIndex())
        assert row.status == "failed" and row.state["error_code"] == "security_index_scope_changed"
        assert session.scalar(select(ThreatModelVersion).where(ThreatModelVersion.run_id == row.id)) is None


def test_observed_labels_cannot_be_invented_and_controls_cannot_be_promoted(repository):
    factory, storage, *_ = repository
    _, profile = prepare_profile(repository, {"a.py": "import shlex\ndef f(x):\n return shlex.quote(x)\n"})
    with factory.begin() as session:
        _, model = execute(session, storage, profile.id)
        raw = model.model_dump()
        index = next(i for i, item in enumerate(model.entities) if item.kind == "security_control")
        changed = [item.model_dump() for item in model.entities]
        changed[index]["effectiveness"] = "verified"
        with pytest.raises(ValidationError):
            ThreatModel.model_validate({**raw, "entities": changed})
        changed[index]["effectiveness"] = "unknown"
        changed[index]["label"] = "invented authorization guarantee"
        with pytest.raises(ValidationError):
            ThreatModel.model_validate({**raw, "entities": changed})
