from datetime import datetime, time, timedelta, timezone

from sqlalchemy import Date, cast, func, select
from sqlalchemy.orm import Session

from .models import Finding, ScanJob
from .schemas import DashboardView, TrendPoint


def group_counts(session: Session, column) -> dict[str, int]:
    return dict(session.execute(select(column, func.count()).group_by(column)).all())


def dashboard(session: Session) -> DashboardView:
    today = datetime.now(timezone.utc).date()
    first = today - timedelta(days=13)
    start = datetime.combine(first, time.min, timezone.utc)
    if session.get_bind().dialect.name == "postgresql":
        day = cast(func.timezone("UTC", ScanJob.created_at), Date)
    else:
        day = func.date(ScanJob.created_at)
    counts_by_day = {
        str(date): count
        for date, count in session.execute(
            select(day, func.count()).where(ScanJob.created_at >= start).group_by(day)
        )
    }
    job_statuses = group_counts(session, ScanJob.status)
    severities = group_counts(session, Finding.severity)
    return DashboardView(
        jobs=sum(job_statuses.values()),
        findings=sum(severities.values()),
        job_statuses=job_statuses,
        severities=severities,
        finding_types=group_counts(session, Finding.finding_type),
        trend=[
            TrendPoint(date=date, count=counts_by_day.get(date, 0))
            for date in ((first + timedelta(days=offset)).isoformat() for offset in range(14))
        ],
    )
