from uuid import UUID, uuid5

from sqlalchemy import select
from sqlalchemy.orm import Session

from .contracts import SourceEvidence, SourceRange
from .errors import V2Error
from .gateways.ports import RepositoryPort
from .models import AuditRun, EvidenceRecord


class EvidenceStore:
    def __init__(self, session: Session, repository: RepositoryPort):
        self.session, self.repository = session, repository

    def register(self, run_id: UUID, request: SourceRange) -> UUID:
        run = self.session.get(AuditRun, str(run_id))
        if run is None or run.status != "running":
            raise V2Error("evidence_run_not_running")
        # No API takes model-generated excerpts, paths, hashes or byte positions.
        source = SourceEvidence.model_validate(self.repository.source(UUID(run.snapshot_id), request))
        if source.snapshot_id != UUID(run.snapshot_id) or source.file_id != request.file_id:
            raise V2Error("evidence_scope_invalid")
        return self._save(run_id, run.snapshot_id, source)

    def register_window(self, run_id: UUID, file_id: UUID, start: int, end: int) -> UUID:
        run = self.session.get(AuditRun, str(run_id))
        if run is None or run.status != "running":
            raise V2Error("evidence_run_not_running")
        source = SourceEvidence.model_validate(self.repository.source_window(UUID(run.snapshot_id), file_id, start, end))
        if source.snapshot_id != UUID(run.snapshot_id) or source.file_id != file_id or source.start_byte != start or source.end_byte != end:
            raise V2Error("evidence_scope_invalid")
        return self._save(run_id, run.snapshot_id, source)

    def _save(self, run_id, snapshot_id, source):
        existing = self.session.scalar(select(EvidenceRecord).where(
            EvidenceRecord.run_id == str(run_id), EvidenceRecord.file_id == str(source.file_id),
            EvidenceRecord.start_byte == source.start_byte, EvidenceRecord.end_byte == source.end_byte))
        if existing:
            if existing.source != source.model_dump(mode="json"):
                raise V2Error("evidence_changed")
            return UUID(existing.id)
        identifier = uuid5(UUID(str(run_id)), f"source:{source.file_id}:{source.start_byte}:{source.end_byte}")
        # Concurrent professional workflows may read the same code window. A
        # unique-anchor upsert prevents a benign race from failing either task.
        dialect = self.session.get_bind().dialect.name
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert
        elif dialect == "sqlite":
            from sqlalchemy.dialects.sqlite import insert
        else:
            raise V2Error("evidence_database_unsupported")
        values = dict(id=str(identifier), run_id=str(run_id), snapshot_id=str(snapshot_id), file_id=str(source.file_id),
            line=source.line, end_line=source.end_line, start_byte=source.start_byte, end_byte=source.end_byte, source=source.model_dump(mode="json"))
        self.session.execute(insert(EvidenceRecord).values(**values).on_conflict_do_nothing(
            index_elements=["run_id", "file_id", "start_byte", "end_byte"]))
        row = self.session.scalar(select(EvidenceRecord).where(EvidenceRecord.run_id == str(run_id),
            EvidenceRecord.file_id == str(source.file_id), EvidenceRecord.start_byte == source.start_byte,
            EvidenceRecord.end_byte == source.end_byte))
        if row is None or row.source != source.model_dump(mode="json"):
            raise V2Error("evidence_changed")
        return UUID(row.id)

    def verify_references(self, run_id: UUID, snapshot_id: UUID, identifiers: tuple[UUID, ...]):
        for identifier in set(identifiers):
            item = self.session.get(EvidenceRecord, str(identifier))
            if item is None or item.run_id != str(run_id) or item.snapshot_id != str(snapshot_id):
                raise V2Error("evidence_reference_invalid")
            source = SourceEvidence.model_validate(item.source)
            fresh = self.repository.source_window(snapshot_id, UUID(item.file_id), item.start_byte, item.end_byte)
            if source != fresh:
                raise V2Error("evidence_changed")
