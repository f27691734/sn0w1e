"""Read-only separation of risk candidates, investigation records and human review."""
from typing import Literal
from uuid import UUID

from pydantic import Field
from sqlalchemy import select

from ..contracts import Contract
from ..gateways.presentation import PresentationGateway
from ..gateways.publication import FindingPublicationGateway
from ..models import AuditClaim, AuditReport, ChallengeRecord, EvidenceRecord
from .contracts import ClaimOutput

Group = Literal["risk", "confirmed", "pending", "needs_context", "no_issue", "false_positive", "simulation", "all"]


class ResultCard(Contract):
    id: UUID
    group: str
    group_label: str
    title: str
    summary: str
    recommendation: str
    category: str
    severity: str
    cvss: dict | None
    confidence: float = Field(ge=0, le=1)
    file_path: str | None
    line: int | None
    finding_id: UUID | None
    challenge_label: str
    localized: bool
    human_status: str | None
    investigation_count: int = Field(default=1, ge=1)


class ResultPage(Contract):
    counts: dict[str, int]
    total: int
    offset: int
    items: tuple[ResultCard, ...]


def result_cards(session, run_id):
    rows = session.scalars(select(AuditClaim).where(AuditClaim.run_id == str(run_id))).all()
    statuses = FindingPublicationGateway(session).statuses([row.finding_id for row in rows if row.finding_id])
    reviews = dict(session.execute(select(ChallengeRecord.claim_id, ChallengeRecord.result["recommendation"].as_string())
        .where(ChallengeRecord.run_id == str(run_id))).all())
    sources = {identifier: {"file_path": path, "line": line} for identifier, path, line in session.execute(
        select(EvidenceRecord.id, EvidenceRecord.source["file_path"].as_string(), EvidenceRecord.source["line"].as_integer())
        .where(EvidenceRecord.run_id == str(run_id)))}
    presentation = session.scalar(select(AuditReport.document["presentation"]).where(AuditReport.run_id == str(run_id),
        AuditReport.kind == "vulnerability").order_by(AuditReport.created_at.desc(), AuditReport.id.desc()).limit(1)) or {}
    translated = presentation.get("entries", {})
    cards = []
    for row in rows:
        claim = ClaimOutput.model_validate(row.claim).model_dump(mode="json")
        item = {"id": row.id, "claim": claim, "cvss": row.cvss, "finding_id": row.finding_id,
            "primary_source": sources.get(claim["primary_evidence_id"], {}),
            "challenge": {"recommendation": reviews[row.id]} if row.id in reviews else None}
        cards.append(ResultCard.model_validate(PresentationGateway.present(item, statuses.get(row.finding_id), translated.get(row.id))))
    ranks = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
    ordered = sorted(cards, key=lambda item: (ranks.get(item.severity, 4), item.file_path or "", str(item.id)))
    unique, positions = [], {}
    for card in ordered:
        key = str(card.finding_id)
        if card.finding_id and key in positions:
            index = positions[key]
            previous = unique[index]
            unique[index] = previous.model_copy(update={"investigation_count": previous.investigation_count + 1})
        else:
            if card.finding_id:
                positions[key] = len(unique)
            unique.append(card)
    return unique


def results(session, run_id, group="risk", offset=0, limit=20, q=""):
    cards = result_cards(session, run_id)
    counts = {key: sum(card.group == key for card in cards) for key in PresentationGateway.groups}
    counts["risk"] = counts["confirmed"] + counts["pending"]
    query = q.casefold().strip()
    selected = [card for card in cards if (group == "all" or card.group == group or group == "risk" and card.group in {"pending", "confirmed"})
        and (not query or query in f"{card.title} {card.summary} {card.file_path or ''}".casefold())]
    return ResultPage(counts=counts, total=len(selected), offset=offset, items=selected[offset:offset + limit])
