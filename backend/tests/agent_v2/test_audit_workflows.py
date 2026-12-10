import json
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from app.agent_v2.audit.contracts import ClaimOutput
from app.agent_v2.audit.publication import publish_claim
from app.agent_v2.audit.service import TaskProcessor, run_one
from app.agent_v2.audit.workflows import cluster_key
from app.agent_v2.gateways.repository import LocalRepositoryGateway
from app.agent_v2.models import AuditClaim, AuditRun, AuditTask, AuditTrace, ChallengeRecord, ReflectionRecord
from app.agent_v2.service import read_state
from app.findings import review_finding
from app.models import Finding, FindingReview
from app.schemas import ReviewRequest
from audit_fixtures import MULTIPATH, protocol_gateway
from r3_fixtures import real_gateway
from test_project_audit import start, drain


def test_real_wire_loop_independent_challenge_cvss_and_human_authority(repository, tmp_path):
    model, requests = protocol_gateway(explore=True)
    baseline, calls = real_gateway()
    identifier, _ = start(repository, MULTIPATH, model=model, trace_enabled=True, context_byte_budget=64000)
    state = drain(repository, identifier, model, tmp_path, baseline)
    factory, storage, *_ = repository
    with factory() as session:
        tasks = session.scalars(select(AuditTask).where(AuditTask.run_id == identifier)).all()
        assert state.status == "completed", [(row.kind, row.status, row.error_code) for row in tasks]
        assert state.result.coverage_complete and state.result.published
        assert state.model_calls >= 3 and calls
        claims = session.scalars(select(AuditClaim).where(AuditClaim.run_id == identifier)).all()
        assert claims and all(row.cvss["base_score"] == 9.8 for row in claims)
        assert any(row.paths for row in claims)
        assert {path["direction"] for row in claims for path in row.paths.values()} == {"callers", "callees"}
        assert any(len(set(path["symbol_ids"])) > 1 for row in claims for path in row.paths.values())
        challenges = [payload for initial, payload in requests if initial["phase"] == "challenge"]
        assert challenges
        assert all("WIRE_FIXTURE_ORIGINAL_RATIONALE" not in json.dumps(payload) for payload in challenges)
        assert all("confidence" not in json.loads(payload["messages"][1]["content"])["proposition"] for payload in challenges)
        assert session.scalar(select(ReflectionRecord)).result["suggestion"] == "possible_false_positive"
        finding = session.scalar(select(Finding))
        assert finding.status == "pending" and not session.scalar(select(FindingReview))
        review_finding(session, finding, ReviewRequest(status="confirmed", note="human owns final decision"))
        before = {key: getattr(finding, key) for key in ("status", "description", "severity", "confidence")}
        claim = session.scalar(select(AuditClaim).where(AuditClaim.finding_id == finding.id))
        # A repeated AI publication must return the same finding without touching
        # either human review status or any original Finding business fields.
        row = session.get(AuditRun, identifier)
        row.status = "running"; row.state = {**row.state, "status": "running"}
        publish_claim(session, read_state(row), claim.id, LocalRepositoryGateway(session, storage))
        session.refresh(finding)
        assert {key: getattr(finding, key) for key in before} == before
        assert session.scalar(select(FindingReview)).note == "human owns final decision"
        assert session.scalar(select(AuditTrace).where(AuditTrace.run_id == identifier))


@pytest.mark.parametrize("attack", ["foreign_evidence", "invented_path", "human_status", "wrong_run", "wrong_simulation", "no_counterexample"])
def test_invalid_model_claims_fail_in_isolation_and_do_not_publish(repository, tmp_path, attack):
    changed = set()
    def mutate(output, initial, messages):
        # Corrupt exactly one task, preserving other work for isolation checks.
        target_phase = "challenge" if attack == "no_counterexample" else "investigate"
        if initial["phase"] != target_phase or changed and initial["task_id"] not in changed:
            return output
        changed.add(initial["task_id"])
        if attack == "foreign_evidence":
            output["evidence_ids"] = [str(uuid4())]; output["primary_evidence_id"] = output["evidence_ids"][0]
        elif attack == "invented_path":
            output["path_ids"] = [str(uuid4())]
        elif attack == "human_status":
            output["status"] = "false_positive"
        elif attack == "wrong_run":
            output["run_id"] = str(uuid4())
        elif attack == "wrong_simulation":
            output["simulation"] = True
        else:
            output["counterexamples"] = []
        return output
    model, _ = protocol_gateway(mutate)
    baseline, _ = real_gateway()
    identifier, _ = start(repository, MULTIPATH, model=model)
    state = drain(repository, identifier, model, tmp_path, baseline)
    with repository[0]() as session:
        tasks = session.scalars(select(AuditTask).where(AuditTask.run_id == identifier)).all()
        assert state.status == "incomplete" and any(row.status == "failed" for row in tasks)
        assert any(row.kind == "investigate" and row.status == "completed" for row in tasks)
        bad = session.get(AuditTask, next(iter(changed)))
        assert bad.status == "failed"
        if attack != "no_counterexample":
            assert session.scalar(select(AuditClaim).where(AuditClaim.task_id == bad.id)) is None
        else:
            claim = session.get(AuditClaim, bad.payload["claim_id"])
            assert not claim.finding_id and session.scalar(select(ChallengeRecord).where(ChallengeRecord.claim_id == claim.id)) is None


def test_no_issue_requires_specific_counterexample_and_mock_cannot_claim_safety(repository, tmp_path):
    model, requests = protocol_gateway(verdict="no_issue")
    baseline, _ = real_gateway()
    identifier, _ = start(repository, {"plain.py": "def f(value):\n return value + 1\n"}, model=model)
    state = drain(repository, identifier, model, tmp_path, baseline)
    with repository[0]() as session:
        claims = session.scalars(select(AuditClaim).where(AuditClaim.run_id == identifier)).all()
        assert state.status == "completed" and claims
        for row in claims:
            challenge = session.scalar(select(ChallengeRecord).where(ChallengeRecord.claim_id == row.id))
            assert challenge and challenge.result["counterexamples"]
        assert session.scalar(select(Finding)) is None
        raw = claims[0].claim
        with pytest.raises(ValueError):
            ClaimOutput.model_validate({**raw, "simulation": True})


def test_reflection_clusters_all_five_dimensions_and_never_merges_different_controls(repository, tmp_path):
    model, _ = protocol_gateway()
    baseline, _ = real_gateway()
    identifier, _ = start(repository, {"plain.py": "def f(value):\n return value + 1\n"}, model=model)
    drain(repository, identifier, model, tmp_path, baseline)
    with repository[0]() as session:
        row = session.scalar(select(AuditClaim).where(AuditClaim.run_id == identifier))
        original = ClaimOutput.model_validate(row.claim)
        for field, value in {"component": "other", "attack_surface": "internal", "root_cause": "other",
                "preconditions": ["other identity"], "security_controls": ["owner check"]}.items():
            changed = ClaimOutput.model_validate({**original.model_dump(), field: value})
            assert cluster_key(original) != cluster_key(changed)
