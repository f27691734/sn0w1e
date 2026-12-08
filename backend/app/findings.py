from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Finding, FindingEvidence, FindingReview
from .scans import log
from .schemas import FindingDetail, FindingView, ReviewRequest


def finding_detail(session: Session, finding: Finding) -> FindingDetail:
    evidence = session.scalars(
        select(FindingEvidence).where(FindingEvidence.finding_id == finding.id)
    ).all()
    reviews = session.scalars(
        select(FindingReview).where(FindingReview.finding_id == finding.id)
        .order_by(FindingReview.created_at.desc(), FindingReview.id)
    ).all()
    return FindingDetail(
        **FindingView.model_validate(finding).model_dump(),
        description=finding.description,
        recommendation=finding.recommendation,
        evidence=evidence,
        reviews=reviews,
    )


def review_finding(session: Session, finding: Finding, request: ReviewRequest) -> FindingReview:
    finding.status = request.status
    review = FindingReview(finding_id=finding.id, status=request.status, note=request.note.strip())
    session.add(review)
    log(session, finding.job_id, "finding_reviewed", f"发现 {finding.id} 审核状态更新为 {request.status}。")
    session.commit()
    return review
