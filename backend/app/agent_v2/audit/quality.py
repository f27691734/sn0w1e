"""Execution/coverage metrics and explicitly scoped human-label evaluation."""
from uuid import UUID

from pydantic import Field
from sqlalchemy import select

from ..baseline.coverage import metrics
from ..contracts import Contract, ExecutionEvent
from ..errors import V2Error
from ..gateways.publication import FindingPublicationGateway
from ..models import AuditRun, AuditTask, AuditClaim, ChallengeRecord, EventRecord, ReflectionRecord
from ..service import read_state
from .contracts import ClaimOutput, ChallengeOutput


class QualityResult(Contract):
    run_id: UUID
    simulation: bool
    coverage: dict | None
    planned_tasks: int = Field(ge=0)
    failed_tasks: int = Field(ge=0)
    checkpoint_commits: int = Field(ge=0)
    model_attempts_reserved: int = Field(ge=0)
    tool_calls: int = Field(ge=0)
    tool_failures: int = Field(ge=0)
    claims: int = Field(ge=0)
    challenged_claims: int = Field(ge=0)
    no_issue_claims_without_counterexample: int = Field(ge=0)
    reflection_clusters: int = Field(ge=0)
    human_confirmed: int = Field(ge=0)
    human_false_positive: int = Field(ge=0)
    reviewed_precision: float | None = Field(ge=0, le=1)
    recall: None = None
    limitations: tuple[str, ...]


def evaluate(session, state):
    tasks = session.scalars(select(AuditTask).where(AuditTask.run_id == str(state.run_id))).all()
    claims = session.scalars(select(AuditClaim).where(AuditClaim.run_id == str(state.run_id))).all()
    challenges = {row.claim_id: ChallengeOutput.model_validate(row.result) for row in session.scalars(
        select(ChallengeRecord).where(ChallengeRecord.run_id == str(state.run_id)))}
    confirmed, false_positive, missing = 0, 0, 0
    seen = set()
    for row in claims:
        output = ClaimOutput.model_validate(row.claim)
        if output.verdict == "no_issue" and (row.id not in challenges or not challenges[row.id].counterexamples):
            missing += 1
        if row.finding_id and row.finding_id not in seen:
            seen.add(row.finding_id)
            status = FindingPublicationGateway(session).snapshot(row.finding_id)["status"]
            confirmed += status == "confirmed"
            false_positive += status == "false_positive"
    events = [ExecutionEvent.model_validate(row.payload) for row in session.scalars(select(EventRecord).where(EventRecord.run_id == str(state.run_id)))]
    baseline = session.get(AuditRun, str(state.baseline_run_id)) if state.baseline_run_id else None
    reflections = session.scalars(select(ReflectionRecord).where(ReflectionRecord.run_id == str(state.run_id))).all()
    denominator = confirmed + false_positive
    return QualityResult(run_id=state.run_id, simulation=state.identity.simulation,
        coverage=metrics(session, read_state(baseline)).model_dump(mode="json") if baseline else None,
        planned_tasks=len(tasks), failed_tasks=sum(row.status == "failed" for row in tasks),
        checkpoint_commits=sum(row.checkpoint_revision for row in tasks), model_attempts_reserved=state.model_calls + state.baseline_calls_reserved,
        tool_calls=sum(event.detail.operation == "context" and event.kind == "gateway_requested" for event in events),
        tool_failures=sum(event.detail.operation == "context" and event.kind == "gateway_failed" for event in events),
        claims=len(claims), challenged_claims=len(challenges), no_issue_claims_without_counterexample=missing,
        reflection_clusters=len(reflections), human_confirmed=confirmed, human_false_positive=false_positive,
        reviewed_precision=confirmed / denominator if denominator and not state.identity.simulation else None,
        limitations=("人工已审核发现中的精确率仅反映当前已发布且已打标签的样本，不能代表全仓库检出率。",
            "未提供完整漏洞真值集合，召回率为 null；协议/模拟测试不证明真实模型安全审计质量。"))
