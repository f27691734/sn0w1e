"""The only V2 writer to business Findings: insert pending records, never review.

Existing findings (including human status, notes, severity and description) are
returned unchanged. All positions/snippets are supplied by verified evidence.
"""
import hashlib
from uuid import UUID

from sqlalchemy import select

from app.findings import finding_detail
from app.models import Finding, FindingEvidence, ScanJob

from ..errors import V2Error


class FindingPublicationGateway:
    def __init__(self, session):
        self.session = session

    def publish(self, job_id, claim, sources, cvss, challenge):
        if claim.simulation or claim.verdict != "vulnerable" or not cvss or cvss["score"] <= 0:
            raise V2Error("claim_not_publishable")
        job = self.session.scalar(select(ScanJob).where(ScanJob.id == str(job_id)).with_for_update())
        primary = sources[str(claim.primary_evidence_id)]
        if job is None or str(primary.snapshot_id) != job.snapshot_id or any(str(item.snapshot_id) != job.snapshot_id for item in sources.values()):
            raise V2Error("publication_snapshot_invalid")
        identity = f"v2:{job.snapshot_id}:{primary.file_sha256}:{primary.start_byte}:{primary.end_byte}:{claim.category}:{claim.root_cause}"
        fingerprint = hashlib.sha256(identity.encode()).hexdigest()
        existing = self.session.scalar(select(Finding).where(Finding.job_id == job.id, Finding.fingerprint == fingerprint))
        if existing:
            return UUID(existing.id)
        description = ("AI Security Agent V2\n" + claim.rationale + "\n\n攻击前提：" + "；".join(claim.preconditions)
            + "\nCVSS 3.1：" + cvss["vector"] + f" = {cvss['score']}（模型指标建议，程序计算）"
            + "\n独立挑战建议：" + challenge.recommendation + "；" + challenge.rationale
            + "\n此项为 AI 风险建议，代码锚点已核验；运行时可达性和控制有效性仍需人工确认。")
        category = {"command": "command_injection", "sql": "sql_injection", "memory": "buffer_overflow",
            "path": "path_traversal", "authorization": "authorization_bypass", "authentication": "authentication_bypass"}.get(claim.category, claim.category)
        # Keep the mature business engine contract (AI filter/report semantics);
        # V2 provenance is persisted in AuditClaim and the Finding description.
        finding = Finding(job_id=job.id, engine="ai", analysis_kind="discovery", finding_type=category,
            cwe=claim.cwe, fingerprint=fingerprint, severity=cvss["severity"], confidence=claim.confidence,
            title=claim.title, description=description, recommendation=claim.recommendation,
            file_path=primary.file_path, line=primary.line, end_line=primary.end_line)
        # ReviewStatus is intentionally not imported or assigned. The business
        # model's pending default is the sole initial review state.
        self.session.add(finding); self.session.flush()
        for source in sources.values():
            self.session.add(FindingEvidence(finding_id=finding.id, file_path=source.file_path,
                line=source.line, snippet=source.excerpt))
        return UUID(finding.id)

    def snapshot(self, finding_id):
        finding = self.session.get(Finding, str(finding_id))
        if finding is None:
            raise V2Error("published_finding_missing")
        return finding_detail(self.session, finding).model_dump(mode="json")

    def statuses(self, identifiers):
        return {identifier: status.value for identifier, status in self.session.execute(
            select(Finding.id, Finding.status).where(Finding.id.in_(identifiers)))} if identifiers else {}
