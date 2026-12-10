import hashlib
from dataclasses import dataclass
from contextlib import contextmanager
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.context.service import SourceReader
from app.models import CodeFile, RepositorySnapshot
from app.storage import LocalStorage, MAX_UPLOAD_BYTES
from app.scanner import MAX_SOURCE_BYTES

from ..contracts import SnapshotRef, SourceEvidence, SourceRange
from ..errors import V2Error


@dataclass(frozen=True)
class VerifiedFile:
    file_id: UUID
    snapshot_id: UUID
    path: str
    sha256: str
    raw: bytes


class LocalRepositoryGateway:
    """Reuse source validation; expose no path selection or write capability."""

    def __init__(self, session: Session, storage: LocalStorage):
        self.session, self.storage = session, storage
        self._reader = None
        self._reader_snapshot = None

    def _verify_archive(self, snapshot):
        digest, size = hashlib.sha256(), 0
        with self.storage.path(snapshot.storage_key).open("rb") as stream:
            while block := stream.read(64 * 1024):
                size += len(block)
                if size > MAX_UPLOAD_BYTES:
                    raise ValueError("Archive bound exceeded.")
                digest.update(block)
        if size != snapshot.size_bytes or digest.hexdigest() != snapshot.sha256:
            raise ValueError("Archive changed.")

    @contextmanager
    def verified_scope(self, snapshot_id: UUID):
        """Reuse one verified archive handle/cache for a bounded modeling run."""
        if self._reader is not None:
            raise V2Error("source_scope_already_open")
        try:
            snapshot = self._snapshot(snapshot_id)
            self._verify_archive(snapshot)
            with SourceReader(self.storage, snapshot) as reader:
                self._reader, self._reader_snapshot = reader, str(snapshot_id)
                yield self
        except V2Error:
            raise
        except Exception:
            raise V2Error("source_verification_failed") from None
        finally:
            self._reader, self._reader_snapshot = None, None

    def _snapshot(self, snapshot_id):
        snapshot = self.session.get(RepositorySnapshot, str(snapshot_id))
        if snapshot is None:
            raise V2Error("snapshot_not_found")
        return snapshot

    def snapshot(self, snapshot_id: UUID) -> SnapshotRef:
        item = self._snapshot(snapshot_id)
        return SnapshotRef(snapshot_id=item.id, sha256=item.sha256)

    def file_id(self, snapshot_id: UUID, path: str) -> UUID | None:
        item = self.session.scalar(select(CodeFile.id).where(CodeFile.snapshot_id == str(snapshot_id), CodeFile.file_path == path))
        return UUID(item) if item else None

    def read_file(self, snapshot_id: UUID, file_id: UUID) -> VerifiedFile:
        snapshot = self._snapshot(snapshot_id)
        file = self.session.get(CodeFile, str(file_id))
        if file is None or file.snapshot_id != str(snapshot_id):
            raise V2Error("source_outside_snapshot")
        if file.size_bytes > MAX_SOURCE_BYTES:
            raise V2Error("source_size_limit")
        try:
            if self._reader is not None:
                if self._reader_snapshot != str(snapshot_id):
                    raise V2Error("source_outside_snapshot")
                raw = self._reader.read(file)
            else:
                self._verify_archive(snapshot)
                with SourceReader(self.storage, snapshot) as reader:
                    raw = reader.read(file)
            if b"\0" in raw:
                raise V2Error("source_encoding_unsupported")
            return VerifiedFile(UUID(file.id), snapshot_id, file.file_path, file.sha256, raw)
        except V2Error:
            raise
        except Exception:
            raise V2Error("source_verification_failed") from None

    def source_window(self, snapshot_id: UUID, file_id: UUID, start: int, end: int) -> SourceEvidence:
        file = self.read_file(snapshot_id, file_id)
        if not 0 <= start < end <= len(file.raw) or end - start > 16000:
            raise V2Error("source_window_invalid")
        try:
            excerpt = file.raw[start:end]
            return SourceEvidence(snapshot_id=snapshot_id, file_id=file_id, file_path=file.path, file_sha256=file.sha256,
                line=file.raw.count(b"\n", 0, start) + 1, end_line=file.raw.count(b"\n", 0, end - 1) + 1,
                start_byte=start, end_byte=end, excerpt_sha256=hashlib.sha256(excerpt).hexdigest(), excerpt=excerpt.decode("utf-8"))
        except Exception:
            raise V2Error("source_window_invalid") from None

    def source(self, snapshot_id: UUID, request: SourceRange) -> SourceEvidence:
        snapshot = self._snapshot(snapshot_id)
        file = self.session.get(CodeFile, str(request.file_id))
        if file is None or file.snapshot_id != str(snapshot_id):
            raise V2Error("source_outside_snapshot")
        try:
            if self._reader is not None:
                if self._reader_snapshot != str(snapshot_id):
                    raise V2Error("source_outside_snapshot")
                raw = self._reader.read(file)
            else:
                self._verify_archive(snapshot)
                with SourceReader(self.storage, snapshot) as reader:
                    raw = reader.read(file)
            if b"\0" in raw:
                raise ValueError("Binary source.")
            lines = raw.split(b"\n")
            count = len(lines) - int(raw.endswith(b"\n")) if raw else 0
            if request.end_line > count:
                raise ValueError("Unknown line.")
            start = sum(len(line) + 1 for line in lines[:request.line - 1])
            end = min(len(raw), start + sum(len(line) + 1 for line in lines[request.line - 1:request.end_line]))
            excerpt = raw[start:end]
            if len(excerpt) > 16000:
                raise ValueError("Evidence bound exceeded.")
            return SourceEvidence(snapshot_id=snapshot_id, file_id=file.id, file_path=file.file_path,
                file_sha256=file.sha256, line=request.line, end_line=request.end_line,
                start_byte=start, end_byte=end, excerpt_sha256=hashlib.sha256(excerpt).hexdigest(),
                excerpt=excerpt.decode("utf-8"))
        except V2Error:
            raise
        except Exception:
            raise V2Error("source_verification_failed") from None
