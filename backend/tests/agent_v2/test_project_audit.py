from uuid import UUID

import pytest
from sqlalchemy import select

from app.agent_v2.audit.contracts import AuditInput
from app.agent_v2.audit.service import create_project_audit, run_one, TaskProcessor
from app.agent_v2.gateways.audit_model import audit_model
from app.agent_v2.gateways.report import ReportGateway
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.models import AuditTask, AuditClaim, AuditReport, ChallengeRecord, ReflectionRecord
from app.models import Finding, FindingReview, ScanJob
from app.reports.storage import ReportStorage
from r2_fixtures import PROJECTS, prepare_profile


def start(repository, files, language="Python", model=None, **options):
    factory, storage, *_ = repository
    snapshot, _ = prepare_profile(repository, files, language)
    model = model or audit_model("simulation")
    with factory.begin() as session:
        job = session.scalar(select(ScanJob).where(ScanJob.snapshot_id == snapshot.id))
        row = create_project_audit(session, LocalRepositoryGateway(session, storage), model, AuditInput(job_id=job.id,
            execution_mode="simulation" if model.identity.simulation else "model", **options))
    return row.id, model


def drain(repository, identifier, model, tmp_path, baseline_gateway=None, steps=300):
    factory, storage, *_ = repository
    processor = TaskProcessor(storage, model, baseline_gateway, ReportGateway(ReportStorage(tmp_path / "reports")))
    for _ in range(steps):
        state = run_one(factory, identifier, processor)
        if state.status in {"completed", "incomplete", "failed", "cancelled"}:
            return state
    with factory() as session:
        tasks = [(row.kind, row.status, row.error_code) for row in session.scalars(select(AuditTask).where(AuditTask.run_id == identifier))]
    pytest.fail(f"Run did not terminate: {state.model_dump()} {tasks}")


@pytest.mark.parametrize("language", PROJECTS)
def test_full_project_simulation_five_languages_without_findings(repository, tmp_path, language):
    identifier, model = start(repository, PROJECTS[language], language)
    state = drain(repository, identifier, model, tmp_path)
    factory, *_ = repository
    with factory() as session:
        tasks = session.scalars(select(AuditTask).where(AuditTask.run_id == identifier)).all()
        assert state.status == "completed", [(row.kind, row.status, row.error_code) for row in tasks]
        assert state.result.simulation and not state.result.coverage_complete and not state.result.published
        assert state.model_calls >= 2
        claims = session.scalars(select(AuditClaim).where(AuditClaim.run_id == identifier)).all()
        assert claims and all(row.claim["simulation"] for row in claims)
        assert len(session.scalars(select(ChallengeRecord).where(ChallengeRecord.run_id == identifier)).all()) == len(claims)
        assert session.scalar(select(ReflectionRecord).where(ReflectionRecord.run_id == identifier))
        reports = session.scalars(select(AuditReport).where(AuditReport.run_id == identifier)).all()
        assert {row.kind for row in reports} == {"vulnerability", "compliance"}
        assert len({row.document["result_version"] for row in reports}) == 1
        for report in reports:
            assert set(report.artifacts) == {"html", "pdf", "json", "sarif"}
            for format in report.artifacts:
                ReportStorage(tmp_path / "reports").verified(report, format)
        assert not session.scalar(select(Finding)) and not session.scalar(select(FindingReview))
