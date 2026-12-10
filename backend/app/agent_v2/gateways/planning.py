"""Read structural assets for active planning; no static Finding dependency."""
from uuid import UUID

from sqlalchemy import select

from app.models import CodeFile, CodeSymbol, ScanJob

from ..errors import V2Error
from .security_index import SecurityIndexGateway


class PlanningGateway:
    def __init__(self, session):
        self.session = session

    def scan(self, identifier):
        job = self.session.get(ScanJob, str(identifier))
        if job is None:
            raise V2Error("scan_not_found")
        if job.status != "completed" or job.scanner != "static":
            raise V2Error("scan_index_not_ready")
        # No finding/candidate requirement; partial index is allowed and reported.
        return {"id": job.id, "snapshot_id": job.snapshot_id, "context_status": job.context_status}

    def files(self, snapshot_id):
        rows = self.session.scalars(select(CodeFile).where(CodeFile.snapshot_id == str(snapshot_id)).order_by(CodeFile.file_path))
        return [{"id": row.id, "path": row.file_path, "language": row.language, "size_bytes": row.size_bytes} for row in rows]

    def first_symbol(self, snapshot_id, file_id):
        return self.session.scalar(select(CodeSymbol.id).where(CodeSymbol.snapshot_id == str(snapshot_id),
            CodeSymbol.file_id == str(file_id), CodeSymbol.kind.in_(["function", "method"])).order_by(CodeSymbol.start_byte).limit(1))

    def observations(self, snapshot_id):
        gateway, cursor = SecurityIndexGateway(self.session), None
        while True:
            page = gateway.page(UUID(str(snapshot_id)), cursor)
            yield from page.observations
            if page.next_cursor is None:
                break
            cursor = page.next_cursor
