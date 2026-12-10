"""Freeze a same-version pair of reports before any rendering starts."""
from datetime import datetime, timezone
from uuid import UUID, uuid4

from pydantic import Field
from sqlalchemy import select

from ..baseline.contracts import UnitOutput
from ..baseline.coverage import metrics
from ..contracts import Contract, SourceEvidence
from ..errors import V2Error
from ..gateways.publication import FindingPublicationGateway
from ..models import AuditRun, AuditClaim, AuditReport, AuditTask, AuditUnit, ChallengeRecord, CoverageFile, EvidenceRecord, ReflectionRecord, ThreatModelVersion
from ..threat_model.contracts import ThreatModel
from ..service import read_state
from .contracts import ClaimOutput, ChallengeOutput, ReflectionOutput


class ReportDocument(Contract):
    schema_version: str = "v2-1.1"
    report_id: UUID
    run_id: UUID
    kind: str = Field(pattern=r"^(vulnerability|compliance)$")
    result_version: str
    generated_at: str
    simulation: bool
    snapshot_id: UUID
    snapshot_sha256: str
    profile_version_id: UUID
    threat_model_version_id: UUID
    baseline_run_id: UUID
    coverage: dict
    limitations: tuple[str, ...]
    task_gaps: tuple[dict, ...]
    findings: tuple[dict, ...]
    claims: tuple[dict, ...]
    checks: tuple[dict, ...]
    reflections: tuple[dict, ...]
    presentation: dict = Field(default_factory=dict)


def freeze_reports(session, state, result_version=None):
    baseline = read_state(session.get(AuditRun, str(state.baseline_run_id)))
    coverage = metrics(session, baseline).model_dump(mode="json")
    gaps = [{"task_id": row.id, "kind": row.kind, "status": row.status, "reason": row.error_code}
        for row in session.scalars(select(AuditTask).where(AuditTask.run_id == str(state.run_id), AuditTask.status == "failed").order_by(AuditTask.key))]
    files = session.scalars(select(CoverageFile).where(CoverageFile.run_id == str(state.baseline_run_id)).order_by(CoverageFile.ordinal)).all()
    file_gaps = [f"{row.path}: {row.status} ({row.reason or 'not fully reviewed'})" for row in files
        if row.status not in {"reviewed", "empty", "unsupported"}]
    limitations = ["AI 建议和程序锚点不等于人工确认；未执行动态验证、PoC 或自动利用。",
        "调用路径为索引结构，数据流近似；不证明运行时可达性或安全控制有效。",
        "CVSS 3.1 分值由程序计算，指标由模型建议，仍需人工复核。", *file_gaps]
    if state.identity.simulation:
        limitations.insert(0, "模拟结果：未执行真实模型安全审计，不计真实覆盖、不发布 Finding。")
    threat = ThreatModel.model_validate(session.get(ThreatModelVersion, str(state.threat_model_version_id)).model)
    limitations.extend("Threat Model 限制：" + item for item in threat.limitations)
    limitations.extend("项目未知项：" + item for item in threat.unknowns)
    if not state.request.reflection_enabled:
        limitations.append("用户显式关闭了默认开启的误报反思。")
    if not coverage["baseline_complete"]:
        limitations.append("基础审计覆盖未完成，详见文件台账，不能宣称全量审计完成。")
    claims, findings, finding_ids = [], [], set()
    for row in session.scalars(select(AuditClaim).where(AuditClaim.run_id == str(state.run_id)).order_by(AuditClaim.id)):
        claim = ClaimOutput.model_validate(row.claim)
        challenge = session.scalar(select(ChallengeRecord).where(ChallengeRecord.claim_id == row.id))
        source = SourceEvidence.model_validate(session.get(EvidenceRecord, str(claim.primary_evidence_id)).source)
        claims.append({"id": row.id, "claim": claim.model_dump(mode="json"), "cvss": row.cvss, "paths": row.paths,
            "primary_source": source.model_dump(mode="json"), "finding_id": row.finding_id,
            "evidence": [{"id": str(key), "source": SourceEvidence.model_validate(session.get(EvidenceRecord, str(key)).source).model_dump(mode="json")}
                         for key in claim.evidence_ids],
            "challenge": ChallengeOutput.model_validate(challenge.result).model_dump(mode="json") if challenge else None})
        if row.finding_id and row.finding_id not in finding_ids:
            finding_ids.add(row.finding_id)
            findings.append({**FindingPublicationGateway(session).snapshot(row.finding_id), "cvss": row.cvss, "claim_id": row.id})
    checks = []
    for file in files:
        units = session.scalars(select(AuditUnit).where(AuditUnit.coverage_id == file.id).order_by(AuditUnit.ordinal))
        for unit in units:
            source = session.get(EvidenceRecord, unit.evidence_id) if unit.evidence_id else None
            checks.append({"path": file.path, "file_status": file.status, "unit_id": unit.id, "status": unit.status,
                "reason": unit.reason, "start_byte": unit.start_byte, "end_byte": unit.end_byte,
                "source": SourceEvidence.model_validate(source.source).model_dump(mode="json") if source else None,
                "result": UnitOutput.model_validate(unit.result).model_dump(mode="json") if unit.result else None})
        if file.status in {"blocked", "excluded", "unsupported", "empty"}:
            checks.append({"path": file.path, "file_status": file.status, "reason": file.reason, "result": None})
    reflections = [{"claim_ids": row.claim_ids, "result": ReflectionOutput.model_validate(row.result).model_dump(mode="json")}
        for row in session.scalars(select(ReflectionRecord).where(ReflectionRecord.run_id == str(state.run_id)).order_by(ReflectionRecord.cluster_id))]
    timestamp = datetime.now(timezone.utc).isoformat()
    version = result_version or f"{state.run_id}:{state.revision}"
    for kind in ("vulnerability", "compliance"):
        identifier = str(uuid4())
        document = ReportDocument(report_id=identifier, run_id=state.run_id, kind=kind, result_version=version,
            generated_at=timestamp, simulation=state.identity.simulation, snapshot_id=state.snapshot_id,
            snapshot_sha256=state.snapshot_sha256, profile_version_id=state.profile_version_id,
            threat_model_version_id=state.threat_model_version_id, baseline_run_id=state.baseline_run_id,
            coverage=coverage, limitations=limitations, task_gaps=gaps, findings=findings if kind == "vulnerability" else [],
            claims=claims if kind == "vulnerability" else [], checks=checks if kind == "compliance" else [], reflections=reflections)
        if len(document.model_dump_json().encode()) > 32 * 1024 * 1024:
            raise V2Error("audit_report_size_limit")
        session.add(AuditReport(id=identifier, run_id=str(state.run_id), kind=kind, result_version=version,
            document=document.model_dump(mode="json"), storage_key="", artifacts={}))
    session.flush()
