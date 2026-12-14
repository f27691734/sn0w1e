"""Snapshot-bound metadata only for Core. Source tools arrive in Phase 3."""
import hashlib
from pathlib import PurePosixPath
import re
from uuid import UUID, uuid5
from zipfile import BadZipFile, ZipFile

from sqlalchemy import select

from app.models import CodeFile, Project, RepositorySnapshot
from app.scanner import validate_directory, validate_members

from ..core.errors import AgentError
from ..schemas.common import Contract


LANGUAGES = {".py": "Python", ".java": "Java", ".c": "C", ".h": "C", ".cpp": "C++", ".cc": "C++", ".cxx": "C++", ".hpp": "C++", ".hh": "C++", ".hxx": "C++", ".go": "Go"}


class SnapshotMetadata(Contract):
    snapshot_id: UUID
    project_id: UUID
    sha256: str
    size: int


class RepositoryGateway:
    def __init__(self, session, storage):
        self.session, self.storage = session, storage

    def snapshot(self, identifier):
        row = self.session.get(RepositorySnapshot, str(identifier))
        if row is None:
            raise AgentError("snapshot_not_found")
        if not re.fullmatch(r"[a-f0-9]{32}\.zip", row.storage_key):
            raise AgentError("snapshot_storage_key_invalid")
        return row

    def verify(self, identifier, expected=None, check=lambda: None):
        row = self.snapshot(identifier)
        path = self.storage.path(row.storage_key)
        try:
            if path.is_symlink() or path.stat().st_size != row.size_bytes:
                raise ValueError()
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                while chunk := stream.read(262144):
                    check()
                    digest.update(chunk)
                if digest.hexdigest() != row.sha256 or expected and row.sha256 != expected:
                    raise ValueError()
                stream.seek(0)
                validate_directory(stream)
                with ZipFile(stream) as archive:
                    validate_members(archive.infolist())
        except (FileNotFoundError, ValueError, BadZipFile, EOFError, NotImplementedError):
            raise AgentError("snapshot_verification_failed") from None
        return SnapshotMetadata(snapshot_id=row.id, project_id=row.project_id, sha256=row.sha256, size=row.size_bytes)

    def inventory(self, identifier, expected, check=lambda: None):
        self.verify(identifier, expected, check)
        row = self.snapshot(identifier)
        index = {item.file_path: item for item in self.session.scalars(select(CodeFile).where(CodeFile.snapshot_id == row.id))}
        with ZipFile(self.storage.path(row.storage_key)) as archive:
            members = sorted((item for item in archive.infolist() if not item.is_dir()), key=lambda item: item.filename)
        cpp = any(PurePosixPath(item.filename).suffix.lower() in {".cpp", ".cc", ".cxx", ".hpp"} for item in members)
        result = []
        for item in members:
            check()
            suffix = PurePosixPath(item.filename).suffix.lower()
            language = "C++" if suffix == ".h" and cpp else LANGUAGES.get(suffix)
            indexed = index.get(item.filename)
            result.append({"file_id": str(uuid5(UUID(row.id), item.filename)), "path": item.filename,
                "language": language or "Other", "size": item.file_size, "supported": language is not None,
                "content_hash": indexed.sha256 if indexed else None,
                "hash_status": "indexed_not_reverified" if indexed else "not_available_without_source_read",
                "code_file_id": indexed.id if indexed else None})
        return result

    def accept_upload(self, stored, project_name):
        # Use the existing upload storage; do not create or enqueue a static ScanJob.
        project = Project(name=project_name)
        self.session.add(project); self.session.flush()
        row = RepositorySnapshot(project_id=project.id, storage_key=stored.key, size_bytes=stored.size, sha256=stored.sha256)
        self.session.add(row); self.session.flush()
        self.verify(row.id)
        return row


def named_operations(operation):
    return (select(operation, Project.name)
            .join(RepositorySnapshot, RepositorySnapshot.id == operation.snapshot_id)
            .join(Project, Project.id == RepositorySnapshot.project_id))


def project_matches(text):
    return Project.name.icontains(text, autoescape=True)
