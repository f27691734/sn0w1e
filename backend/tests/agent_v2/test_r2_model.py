from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select

from app.agent_v2.errors import V2Error
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.gateways.security_index import SecurityIndexGateway
from app.agent_v2.models import EvidenceRecord, ThreatModelVersion
from app.agent_v2.service import read_state
from app.agent_v2.threat_model.context import SharedThreatContext
from app.agent_v2.threat_model.contracts import ThreatContextRequest, ThreatEntity, ThreatModel, ThreatModelInput
from app.agent_v2.threat_model.service import create_threat_run, run_threat_model
from app.models import Finding, FindingReview
from r2_fixtures import prepare_profile, PROJECTS


def execute(session, storage, profile_id, **options):
    repository = LocalRepositoryGateway(session, storage)
    row = create_threat_run(session, repository, ThreatModelInput(profile_version_id=UUID(str(profile_id)), **options))
    run_threat_model(session, UUID(row.id), repository, SecurityIndexGateway(session))
    model = session.scalar(select(ThreatModelVersion).where(ThreatModelVersion.run_id == row.id))
    return row, ThreatModel.model_validate(model.model) if model else None


@pytest.mark.parametrize("language", PROJECTS)
def test_five_language_threat_baseline_reuses_index_and_never_investigates_flows(repository, monkeypatch, language):
    factory, storage, *_ = repository
    snapshot, profile = prepare_profile(repository, PROJECTS[language], language)
    monkeypatch.setattr("app.analysis.parsing.AstParser.parse", lambda *_: pytest.fail("R2 re-parsed source"))
    monkeypatch.setattr("app.context.flow.FlowAnalyzer.run", lambda *_: pytest.fail("R2 ran flow analysis"))
    with factory.begin() as session:
        row, model = execute(session, storage, profile.id)
        assert row.status == "completed", read_state(row)
        kinds = {item.kind for item in model.entities}
        assert {"asset", "actor", "principal", "attack_surface", "sensitive_operation", "trust_boundary"} <= kinds
        assert model.snapshot_id == UUID(snapshot.id) and not model.security_audit_performed
        assert all(item.status == "assumption" for item in model.entities if item.kind in {"actor", "principal", "trust_boundary"})
        assert all(item.exposure == "unknown" for item in model.entities if item.kind == "attack_surface")
        assert session.scalar(select(func.count()).select_from(Finding)) == 0
        assert session.scalar(select(func.count()).select_from(FindingReview)) == 0
        assert session.scalar(select(func.count()).select_from(EvidenceRecord).where(EvidenceRecord.run_id == row.id)) > 0
        assert read_state(row).model_calls == 0


def test_routes_without_static_candidates_and_controls_have_unknown_effectiveness(repository):
    factory, storage, *_ = repository
    files = {"api.py": 'from fastapi import FastAPI\nimport shlex\napp=FastAPI()\n@app.get("/health")\ndef health():\n return "ok"\ndef clean(value):\n return shlex.quote(value)\n'}
    _, profile = prepare_profile(repository, files)
    with factory.begin() as session:
        row, model = execute(session, storage, profile.id)
        assert row.status == "completed"
        assert any(o.observation.category == "route_declaration" for o in model.observations)
        controls = [entity for entity in model.entities if entity.kind == "security_control"]
        assert controls and all(entity.effectiveness == "unknown" for entity in controls)
        assert all(entity.status == "assumption" for entity in model.entities if entity.kind == "trust_boundary")


def test_java_declaration_routes_and_authorization_are_patterns_not_proven_controls(repository):
    factory, storage, *_ = repository
    source = 'class Api {\n @GetMapping("/account")\n @PreAuthorize("hasRole(\'ADMIN\')")\n String account() { return "ok"; }\n}'
    _, profile = prepare_profile(repository, {"Api.java": source}, "Java")
    with factory.begin() as session:
        row, model = execute(session, storage, profile.id)
        assert row.status == "completed", read_state(row)
        assert {"route_declaration", "authorization_annotation"} <= {item.observation.category for item in model.observations}
        assert all(item.effectiveness == "unknown" for item in model.entities if item.kind == "security_control")


def test_pinned_versions_are_shared_and_parent_model_is_never_overwritten(repository):
    factory, storage, *_ = repository
    snapshot, profile = prepare_profile(repository, PROJECTS["Python"])
    with factory.begin() as session:
        _, first = execute(session, storage, profile.id)
        original = first.model_dump(mode="json")
        _, second = execute(session, storage, profile.id, parent_version_id=first.version_id)
        assert first.version_id != second.version_id and second.parent_version_id == first.version_id
        reader = SharedThreatContext(session, LocalRepositoryGateway(session, storage))
        pinned = ThreatContextRequest(version_id=first.version_id, snapshot_id=UUID(snapshot.id), profile_version_id=UUID(profile.id))
        assert reader.get(pinned).model_dump(mode="json") == original
        assert reader.get(pinned).version_id == reader.get(pinned).version_id == first.version_id
        with pytest.raises(V2Error, match="threat_context_scope_invalid"):
            reader.get(ThreatContextRequest(version_id=first.version_id, snapshot_id=uuid4(), profile_version_id=UUID(profile.id)))
        with pytest.raises(V2Error, match="threat_context_scope_invalid"):
            reader.get(ThreatContextRequest(version_id=first.version_id, snapshot_id=UUID(snapshot.id), profile_version_id=uuid4()))


@pytest.mark.parametrize("indexed", [False, True])
def test_missing_index_and_observation_limit_are_explicit_incomplete_models(repository, indexed):
    factory, storage, *_ = repository
    _, profile = prepare_profile(repository, PROJECTS["Python"], indexed=indexed)
    with factory.begin() as session:
        row, model = execute(session, storage, profile.id, observation_limit=1)
        assert row.status == "incomplete"
        assert ("observation_limit_reached" if indexed else "structural_index_unavailable") in model.limitations
        assert model.pending_cursor is not None if indexed else not model.observations


def test_schema_rejects_promoted_assumptions_effective_controls_and_dangling_boundaries(repository):
    factory, storage, *_ = repository
    _, profile = prepare_profile(repository, PROJECTS["Python"])
    with factory.begin() as session:
        _, model = execute(session, storage, profile.id)
        actor = next(item for item in model.entities if item.kind == "actor")
        with pytest.raises(ValidationError):
            ThreatEntity.model_validate({**actor.model_dump(), "status": "observed"})
        boundary = next(item for item in model.entities if item.kind == "trust_boundary")
        modified = [item.model_dump() for item in model.entities if item.id != boundary.id]
        modified.append({**boundary.model_dump(), "from_id": uuid4()})
        with pytest.raises(ValidationError):
            ThreatModel.model_validate({**model.model_dump(), "entities": modified})


def test_forged_source_evidence_is_rejected_on_shared_read(repository):
    factory, storage, *_ = repository
    snapshot, profile = prepare_profile(repository, PROJECTS["Python"])
    with factory.begin() as session:
        _, model = execute(session, storage, profile.id)
        record = session.get(ThreatModelVersion, str(model.version_id))
        data = model.model_dump(mode="json")
        data["entities"][0]["evidence"] = [{"kind": "source", "evidence_id": str(uuid4())}]
        record.model = data
        with pytest.raises(V2Error, match="threat_evidence_reference_invalid"):
            SharedThreatContext(session, LocalRepositoryGateway(session, storage)).get(ThreatContextRequest(
                version_id=model.version_id, snapshot_id=UUID(snapshot.id), profile_version_id=UUID(profile.id)))
