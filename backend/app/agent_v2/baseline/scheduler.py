from sqlalchemy import select

from ..models import AuditUnit, CoverageFile


def next_unit(session, state):
    """Three priority dispatches, then one low-priority slot. No risk exclusion."""
    query = select(AuditUnit, CoverageFile).join(CoverageFile, AuditUnit.coverage_id == CoverageFile.id).where(
        CoverageFile.run_id == str(state.run_id), AuditUnit.status == "pending")
    priority = CoverageFile.priority.asc() if state.dispatch_count % 4 == 3 else CoverageFile.priority.desc()
    return session.execute(query.order_by(priority, CoverageFile.ordinal, AuditUnit.ordinal).limit(1)).first()
