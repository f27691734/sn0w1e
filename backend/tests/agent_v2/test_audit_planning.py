from sqlalchemy import select

from app.agent_v2.audit.planning import investigation_specs
from app.agent_v2.audit.service import TaskProcessor, run_one
from app.agent_v2.gateways.planning import PlanningGateway
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.models import AuditRun, AuditUnit, GitCommitRecord, ProfileVersion
from app.agent_v2.service import read_state
from app.models import Finding
from audit_fixtures import MULTIPATH
from test_project_audit import start


def test_project_recon_does_not_read_function_bodies_or_call_graph(repository, monkeypatch):
    identifier, model = start(repository, MULTIPATH)
    def forbidden(*args, **kwargs):
        raise AssertionError("Recon must not read ordinary source or call graphs")
    monkeypatch.setattr(LocalRepositoryGateway, "read_file", forbidden)
    monkeypatch.setattr(LocalRepositoryGateway, "source", forbidden)
    monkeypatch.setattr(LocalRepositoryGateway, "source_window", forbidden)
    state = run_one(repository[0], identifier, TaskProcessor(repository[1], model))
    assert state.phase == "threat_model" and state.profile_version_id


def test_all_five_drivers_are_planned_without_static_finding_candidates(repository):
    identifier, model = start(repository, MULTIPATH)
    factory, storage, *_ = repository
    for _ in range(30):
        state = run_one(factory, identifier, TaskProcessor(storage, model))
        if state.phase == "investigate":
            break
    with factory.begin() as session:
        assert not session.scalar(select(Finding))
        profile = session.get(ProfileVersion, str(state.profile_version_id))
        history_id = profile.profile["git"]["history_id"]
        # Fixtures represent already collected Git metadata and checklist signal.
        session.add(GitCommitRecord(history_id=history_id, oid="a" * 40, status="completed",
            data={"signals": ["security_keyword"], "changes": [{"status": "M", "path": "service.py"}]}))
        unit = session.scalar(select(AuditUnit))
        raw = dict(unit.result)
        raw["checks"] = [{**item, "assessment": "concern" if item["check_id"] == "dangerous_api" else item["assessment"]} for item in raw["checks"]]
        unit.result = raw; session.flush()
        specs = investigation_specs(session, state, PlanningGateway(session))
        assert {spec.driver for _, spec in specs} == {"attack_surface", "sink", "business_logic", "rule", "historical"}
        business_files = {str(spec.file_id) for _, spec in specs if spec.driver == "business_logic"}
        assert len(business_files) == 3
